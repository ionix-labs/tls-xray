#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>

#define BULK_CHUNK_BYTES 65536U

typedef enum {
    MODE_NONE = 0,
    MODE_LATENCY,
    MODE_BULK,
    MODE_BURST
} bench_mode_t;

typedef struct {
    bench_mode_t mode;
    const char *cert_path;
    const char *key_path;
    const char *groups;
    int iters;
    int warmup;
    int mb;
    int threads;
    int seconds;
    int conns;
} bench_cfg_t;

typedef struct {
    int listen_fd;
    SSL_CTX *sctx;
    bench_mode_t mode;
    uint64_t bulk_bytes;
    volatile int stop;
} server_ctx_t;

typedef struct {
    uint16_t port;
    SSL_CTX *cctx;
    uint64_t deadline_ns;
    int target_conns;
    int *claimed_conns;
    uint64_t *ok_conns;
    uint64_t *err_conns;
    pthread_mutex_t *group_mu;
    char *group_buf;
    size_t group_buf_sz;
} burst_worker_t;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void set_tcp_nodelay(int fd) {
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static int configure_tls13_ctx(SSL_CTX *ctx, const char *requested_groups) {
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
        return -1;
    }
    /* Force full TLS 1.3 handshakes (no session ticket / PSK resumption shortcuts). */
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);

    if (SSL_CTX_set1_groups_list(ctx, requested_groups) != 1) {
        ERR_clear_error();
        if (SSL_CTX_set1_groups_list(ctx, "X25519:P-256") != 1) {
            return -1;
        }
    }
    return 0;
}

static void detect_negotiated_group(SSL *ssl, char *out, size_t out_sz) {
#if defined(SSL_CTRL_GET_NEGOTIATED_GROUP) && OPENSSL_VERSION_NUMBER >= 0x30200000L
    int nid = SSL_get_negotiated_group(ssl);
    if (nid > 0) {
        const char *name = SSL_group_to_name(ssl, nid);
        if (!name) {
            name = OBJ_nid2sn(nid);
        }
        if (name && name[0] != '\0') {
            snprintf(out, out_sz, "%s", name);
            return;
        }
    }
#else
    EVP_PKEY *pkey = NULL;
    if (SSL_get_tmp_key(ssl, &pkey) == 1 && pkey != NULL) {
        char gname[64] = {0};
        size_t glen = 0;
        if (EVP_PKEY_get_utf8_string_param(pkey, "group", gname, sizeof(gname), &glen) == 1 &&
            gname[0] != '\0') {
            EVP_PKEY_free(pkey);
            snprintf(out, out_sz, "%s", gname);
            return;
        }
        EVP_PKEY_free(pkey);
    }
#endif
    snprintf(out, out_sz, "unknown");
}

static int ssl_write_all(SSL *ssl, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_write(ssl, buf + off, (int)(len - off));
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int ssl_read_exact(SSL *ssl, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = SSL_read(ssl, buf + off, (int)(len - off));
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void *server_worker_fn(void *arg) {
    server_ctx_t *sc = (server_ctx_t *)arg;
    uint8_t *buf = NULL;
    if (sc->mode == MODE_BULK) {
        buf = (uint8_t *)malloc(BULK_CHUNK_BYTES);
        if (!buf) {
            return NULL;
        }
    }

    while (!__atomic_load_n(&sc->stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pfd;
        pfd.fd = sc->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) {
            continue;
        }

        int cfd = accept(sc->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            break;
        }

        /* Ensure accepted socket is blocking. */
        int fl = fcntl(cfd, F_GETFL, 0);
        if (fl >= 0 && (fl & O_NONBLOCK)) {
            (void)fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
        }
        set_tcp_nodelay(cfd);

        SSL *ssl = SSL_new(sc->sctx);
        if (!ssl) {
            close(cfd);
            continue;
        }
        SSL_set_fd(ssl, cfd);

        if (SSL_accept(ssl) == 1) {
            if (sc->mode == MODE_BULK) {
                uint64_t received = 0;
                while (received < sc->bulk_bytes) {
                    int n = SSL_read(ssl, buf, BULK_CHUNK_BYTES);
                    if (n <= 0) {
                        break;
                    }
                    received += (uint64_t)n;
                }
                if (received >= sc->bulk_bytes) {
                    uint8_t ack = 'K';
                    (void)ssl_write_all(ssl, &ack, 1);
                }
            } else {
                uint8_t ping = 0;
                if (ssl_read_exact(ssl, &ping, 1) == 0) {
                    uint8_t pong = 'Q';
                    (void)ssl_write_all(ssl, &pong, 1);
                }
            }
            (void)SSL_shutdown(ssl);
        }

        SSL_free(ssl);
        close(cfd);
    }

    free(buf);
    return NULL;
}

static int connect_loopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    set_tcp_nodelay(fd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    if (da < db) return -1;
    if (da > db) return 1;
    return 0;
}

static double percentile_sorted(const double *arr, int n, int pct) {
    if (n <= 0) return 0.0;
    int idx = ((pct * n) + 99) / 100 - 1;
    if (idx < 0) idx = 0;
    if (idx >= n) idx = n - 1;
    return arr[idx];
}

static int run_latency(const bench_cfg_t *cfg, uint16_t port, SSL_CTX *cctx) {
    double *samples = (double *)calloc((size_t)cfg->iters, sizeof(double));
    if (!samples) {
        fprintf(stderr, "oom allocating latency samples\n");
        return 1;
    }

    char group_name[64] = "unknown";
    int total = cfg->warmup + cfg->iters;
    double sum_us = 0.0;

    for (int i = 0; i < total; i++) {
        int fd = connect_loopback(port);
        if (fd < 0) {
            fprintf(stderr, "connect failed at iter %d: %s\n", i, strerror(errno));
            free(samples);
            return 1;
        }

        SSL *ssl = SSL_new(cctx);
        if (!ssl) {
            close(fd);
            free(samples);
            return 1;
        }
        SSL_set_fd(ssl, fd);
        (void)SSL_set_tlsext_host_name(ssl, "localhost");

        uint64_t t0 = now_ns();
        int rc = SSL_connect(ssl);
        uint64_t t1 = now_ns();

        if (rc != 1) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            free(samples);
            return 1;
        }

        if (i == 0) {
            detect_negotiated_group(ssl, group_name, sizeof(group_name));
        }

        if (i >= cfg->warmup) {
            double us = (double)(t1 - t0) / 1000.0;
            samples[i - cfg->warmup] = us;
            sum_us += us;
        }

        /* Trigger TLS 1.3 0x17 application-data path before clean close. */
        uint8_t ping = 'P';
        uint8_t pong = 0;
        (void)ssl_write_all(ssl, &ping, 1);
        (void)ssl_read_exact(ssl, &pong, 1);
        (void)SSL_shutdown(ssl);

        SSL_free(ssl);
        close(fd);
    }

    qsort(samples, (size_t)cfg->iters, sizeof(double), cmp_double);
    double p50 = percentile_sorted(samples, cfg->iters, 50);
    double p95 = percentile_sorted(samples, cfg->iters, 95);
    double p99 = percentile_sorted(samples, cfg->iters, 99);
    double mean = sum_us / (double)cfg->iters;

    printf("{\"iters\": %d, \"p50_us\": %.2f, \"p95_us\": %.2f, \"p99_us\": %.2f, \"mean_us\": %.2f, \"group\": \"%s\"}\n",
           cfg->iters, p50, p95, p99, mean, group_name);

    free(samples);
    return 0;
}

static int run_bulk(const bench_cfg_t *cfg, uint16_t port, SSL_CTX *cctx) {
    uint8_t *chunk = (uint8_t *)calloc(1, BULK_CHUNK_BYTES);
    if (!chunk) {
        fprintf(stderr, "oom allocating bulk buffer\n");
        return 1;
    }

    int fd = connect_loopback(port);
    if (fd < 0) {
        fprintf(stderr, "bulk connect failed: %s\n", strerror(errno));
        free(chunk);
        return 1;
    }

    SSL *ssl = SSL_new(cctx);
    if (!ssl) {
        close(fd);
        free(chunk);
        return 1;
    }
    SSL_set_fd(ssl, fd);
    (void)SSL_set_tlsext_host_name(ssl, "localhost");

    if (SSL_connect(ssl) != 1) {
        ERR_print_errors_fp(stderr);
        SSL_free(ssl);
        close(fd);
        free(chunk);
        return 1;
    }

    char group_name[64] = "unknown";
    detect_negotiated_group(ssl, group_name, sizeof(group_name));

    uint64_t total_bytes = (uint64_t)cfg->mb * 1024ULL * 1024ULL;
    uint64_t sent = 0;

    uint64_t t0 = now_ns();
    while (sent < total_bytes) {
        size_t to_send = BULK_CHUNK_BYTES;
        if (total_bytes - sent < to_send) {
            to_send = (size_t)(total_bytes - sent);
        }
        if (ssl_write_all(ssl, chunk, to_send) != 0) {
            ERR_print_errors_fp(stderr);
            SSL_free(ssl);
            close(fd);
            free(chunk);
            return 1;
        }
        sent += to_send;
    }

    uint8_t ack = 0;
    if (ssl_read_exact(ssl, &ack, 1) != 0 || ack != 'K') {
        fprintf(stderr, "bulk server ack failed\n");
        SSL_free(ssl);
        close(fd);
        free(chunk);
        return 1;
    }
    uint64_t t1 = now_ns();

    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
    close(fd);
    free(chunk);

    double elapsed_ms = (double)(t1 - t0) / 1000000.0;
    double elapsed_s = elapsed_ms / 1000.0;
    double throughput_mb_s = elapsed_s > 0.0 ? ((double)cfg->mb / elapsed_s) : 0.0;

    printf("{\"mb\": %d, \"elapsed_ms\": %.2f, \"throughput_mb_s\": %.2f, \"group\": \"%s\"}\n",
           cfg->mb, elapsed_ms, throughput_mb_s, group_name);
    return 0;
}

static void *burst_worker_fn(void *arg) {
    burst_worker_t *w = (burst_worker_t *)arg;
    uint64_t local_ok = 0;
    uint64_t local_err = 0;
    int recorded_group = 0;

    for (;;) {
        if (w->target_conns > 0) {
            int slot = __atomic_fetch_add(w->claimed_conns, 1, __ATOMIC_RELAXED);
            if (slot >= w->target_conns) {
                break;
            }
        } else {
            if (now_ns() >= __atomic_load_n(&w->deadline_ns, __ATOMIC_ACQUIRE)) {
                break;
            }
        }

        int fd = connect_loopback(w->port);
        if (fd < 0) {
            local_err++;
            continue;
        }

        SSL *ssl = SSL_new(w->cctx);
        if (!ssl) {
            close(fd);
            local_err++;
            continue;
        }
        SSL_set_fd(ssl, fd);
        (void)SSL_set_tlsext_host_name(ssl, "localhost");

        if (SSL_connect(ssl) == 1) {
            if (!recorded_group) {
                pthread_mutex_lock(w->group_mu);
                if (strcmp(w->group_buf, "unknown") == 0) {
                    detect_negotiated_group(ssl, w->group_buf, w->group_buf_sz);
                }
                pthread_mutex_unlock(w->group_mu);
                recorded_group = 1;
            }
            uint8_t ping = 'P';
            uint8_t pong = 0;
            if (ssl_write_all(ssl, &ping, 1) == 0 && ssl_read_exact(ssl, &pong, 1) == 0) {
                local_ok++;
            } else {
                local_err++;
            }
            (void)SSL_shutdown(ssl);
        } else {
            ERR_clear_error();
            local_err++;
        }

        SSL_free(ssl);
        close(fd);
    }

    __atomic_fetch_add(w->ok_conns, local_ok, __ATOMIC_RELAXED);
    __atomic_fetch_add(w->err_conns, local_err, __ATOMIC_RELAXED);
    return NULL;
}

static int run_burst(const bench_cfg_t *cfg, uint16_t port, SSL_CTX *cctx) {
    pthread_t *tids = (pthread_t *)calloc((size_t)cfg->threads, sizeof(pthread_t));
    if (!tids) {
        return 1;
    }

    int claimed = 0;
    uint64_t ok_conns = 0;
    uint64_t err_conns = 0;
    pthread_mutex_t group_mu = PTHREAD_MUTEX_INITIALIZER;
    char group_name[64] = "unknown";

    uint64_t t0 = now_ns();
    uint64_t deadline = t0 + (uint64_t)cfg->seconds * 1000000000ULL;

    burst_worker_t w = {
        .port = port,
        .cctx = cctx,
        .deadline_ns = deadline,
        .target_conns = cfg->conns,
        .claimed_conns = &claimed,
        .ok_conns = &ok_conns,
        .err_conns = &err_conns,
        .group_mu = &group_mu,
        .group_buf = group_name,
        .group_buf_sz = sizeof(group_name),
    };

    int created = 0;
    for (int i = 0; i < cfg->threads; i++) {
        if (pthread_create(&tids[i], NULL, burst_worker_fn, &w) != 0) {
            fprintf(stderr, "pthread_create client worker %d failed\n", i);
            __atomic_store_n(&w.deadline_ns, 0, __ATOMIC_RELEASE);
            __atomic_store_n(&claimed, cfg->conns, __ATOMIC_RELEASE);
            for (int j = 0; j < created; j++) {
                (void)pthread_join(tids[j], NULL);
            }
            free(tids);
            pthread_mutex_destroy(&group_mu);
            return 1;
        }
        created++;
    }
    for (int i = 0; i < created; i++) {
        (void)pthread_join(tids[i], NULL);
    }

    uint64_t t1 = now_ns();
    free(tids);
    pthread_mutex_destroy(&group_mu);

    double elapsed_ms = (double)(t1 - t0) / 1000000.0;
    double elapsed_s = elapsed_ms / 1000.0;
    double qps = elapsed_s > 0.0 ? ((double)ok_conns / elapsed_s) : 0.0;

    printf("{\"threads\": %d, \"conns\": %llu, \"elapsed_ms\": %.2f, \"qps\": %.2f, \"errors\": %llu, \"group\": \"%s\"}\n",
           cfg->threads, (unsigned long long)ok_conns, elapsed_ms, qps, (unsigned long long)err_conns, group_name);
    return (err_conns > 0 && ok_conns == 0) ? 1 : 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s --cert <pem> --key <pem> --mode <latency|bulk|burst> [options]\n"
            "  --iters <N>     Latency measured iterations (default: 200)\n"
            "  --warmup <N>    Latency warmup iterations (default: 10)\n"
            "  --mb <N>        Bulk transfer MiB (default: 256)\n"
            "  --threads <N>   Burst worker threads (default: 4)\n"
            "  --seconds <N>   Burst duration seconds (default: 5)\n"
            "  --conns <N>     Burst fixed connection count (overrides --seconds when > 0)\n"
            "  --groups <list> TLS 1.3 groups list (default: X25519MLKEM768:X25519)\n",
            prog);
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    bench_cfg_t cfg = {
        .mode = MODE_NONE,
        .cert_path = NULL,
        .key_path = NULL,
        .groups = "X25519MLKEM768:X25519",
        .iters = 200,
        .warmup = 10,
        .mb = 256,
        .threads = 4,
        .seconds = 5,
        .conns = 0,
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            cfg.cert_path = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            cfg.key_path = argv[++i];
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "latency") == 0) cfg.mode = MODE_LATENCY;
            else if (strcmp(m, "bulk") == 0) cfg.mode = MODE_BULK;
            else if (strcmp(m, "burst") == 0) cfg.mode = MODE_BURST;
            else {
                fprintf(stderr, "unknown mode: %s\n", m);
                return 2;
            }
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            cfg.iters = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            cfg.warmup = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mb") == 0 && i + 1 < argc) {
            cfg.mb = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) {
            cfg.threads = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc) {
            cfg.seconds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--conns") == 0 && i + 1 < argc) {
            cfg.conns = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--groups") == 0 && i + 1 < argc) {
            cfg.groups = argv[++i];
        } else {
            usage(argv[0]);
            return 2;
        }
    }

    if (cfg.mode == MODE_NONE || !cfg.cert_path || !cfg.key_path ||
        cfg.iters <= 0 || cfg.warmup < 0 || cfg.mb <= 0 || cfg.threads <= 0 ||
        (cfg.seconds <= 0 && cfg.conns <= 0)) {
        usage(argv[0]);
        return 2;
    }

    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    if (!sctx || !cctx) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (configure_tls13_ctx(sctx, cfg.groups) != 0 ||
        configure_tls13_ctx(cctx, cfg.groups) != 0) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (SSL_CTX_use_certificate_file(sctx, cfg.cert_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(sctx, cfg.key_path, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(sctx) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    /* Enable real peer X.509 certificate verification against ephemeral cert. */
    SSL_CTX_set_verify(cctx, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_load_verify_locations(cctx, cfg.cert_path, NULL) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int fl = fcntl(listen_fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(listen_fd, F_SETFL, fl | O_NONBLOCK);
    }

    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saddr.sin_port = 0;

    if (bind(listen_fd, (struct sockaddr *)&saddr, sizeof(saddr)) != 0) {
        perror("bind");
        close(listen_fd);
        return 1;
    }
    if (listen(listen_fd, 1024) != 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    socklen_t slen = sizeof(saddr);
    if (getsockname(listen_fd, (struct sockaddr *)&saddr, &slen) != 0) {
        perror("getsockname");
        close(listen_fd);
        return 1;
    }
    uint16_t port = ntohs(saddr.sin_port);

    int srv_threads = (cfg.mode == MODE_BURST) ? cfg.threads : 1;
    pthread_t *srv_tids = (pthread_t *)calloc((size_t)srv_threads, sizeof(pthread_t));
    if (!srv_tids) {
        close(listen_fd);
        return 1;
    }

    server_ctx_t sc = {
        .listen_fd = listen_fd,
        .sctx = sctx,
        .mode = cfg.mode,
        .bulk_bytes = (uint64_t)cfg.mb * 1024ULL * 1024ULL,
        .stop = 0,
    };

    for (int i = 0; i < srv_threads; i++) {
        if (pthread_create(&srv_tids[i], NULL, server_worker_fn, &sc) != 0) {
            fprintf(stderr, "pthread_create server worker %d failed\n", i);
            __atomic_store_n(&sc.stop, 1, __ATOMIC_RELEASE);
            for (int j = 0; j < i; j++) {
                (void)pthread_join(srv_tids[j], NULL);
            }
            free(srv_tids);
            close(listen_fd);
            return 1;
        }
    }

    int rc = 1;
    switch (cfg.mode) {
        case MODE_LATENCY:
            rc = run_latency(&cfg, port, cctx);
            break;
        case MODE_BULK:
            rc = run_bulk(&cfg, port, cctx);
            break;
        case MODE_BURST:
            rc = run_burst(&cfg, port, cctx);
            break;
        default:
            break;
    }

    __atomic_store_n(&sc.stop, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < srv_threads; i++) {
        (void)pthread_join(srv_tids[i], NULL);
    }

    free(srv_tids);
    close(listen_fd);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return rc;
}
