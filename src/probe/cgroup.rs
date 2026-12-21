use std::collections::HashMap;
use std::fs;

const MAX_CGROUP_CACHE: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMeta {
    pub runtime: &'static str,
    pub container_id: String,
    pub pod_uid: Option<String>,
}

/// Parse `/proc/[pid]/cgroup` text (cgroup v2 & v1) into container runtime, 12-char container ID,
/// and optional Kubernetes Pod UID. Pure & cross-platform testable.
pub fn parse_proc_cgroup(content: &str) -> Option<ContainerMeta> {
    for line in content.lines() {
        let Some(path) = line.splitn(3, ':').nth(2) else {
            continue;
        };
        let path = path.trim();
        if path.is_empty() || path == "/" {
            continue;
        }

        let pod_uid = extract_k8s_pod_uid(path);

        // Pattern 1: systemd scopes: cri-containerd-<64hex>.scope / docker-<64hex>.scope / crio-<64hex>.scope
        for seg in path.split('/') {
            let trimmed = seg.strip_suffix(".scope").unwrap_or(seg);
            for (prefix, runtime) in [
                ("cri-containerd-", "containerd"),
                ("containerd-", "containerd"),
                ("docker-", "docker"),
                ("crio-", "cri-o"),
                ("libpod-", "podman"),
            ] {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    if is_hex_id(rest) {
                        return Some(ContainerMeta {
                            runtime,
                            container_id: rest[..12].to_string(),
                            pod_uid,
                        });
                    }
                }
            }
        }

        // Pattern 2: cgroupfs paths: .../docker/<64hex> or .../kubepods/.../<64hex>
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if let Some(&last) = segs.last() {
            if is_hex_id(last) {
                let runtime = if path.contains("docker") {
                    "docker"
                } else if path.contains("crio") {
                    "cri-o"
                } else if path.contains("containerd") || path.contains("kubepods") {
                    "containerd"
                } else {
                    "oci"
                };
                return Some(ContainerMeta {
                    runtime,
                    container_id: last[..12].to_string(),
                    pod_uid,
                });
            }
        }
    }
    None
}

fn is_hex_id(s: &str) -> bool {
    s.len() >= 12 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_k8s_pod_uid(path: &str) -> Option<String> {
    for seg in path.split('/') {
        let trimmed = seg.strip_suffix(".slice").unwrap_or(seg);
        if let Some(rest) = trimmed
            .strip_prefix("kubepods-burstable-pod")
            .or_else(|| trimmed.strip_prefix("kubepods-besteffort-pod"))
            .or_else(|| trimmed.strip_prefix("kubepods-pod"))
            .or_else(|| trimmed.strip_prefix("pod"))
        {
            let normalized = rest.replace('_', "-");
            if normalized.len() >= 32
                && normalized
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'-')
            {
                return Some(normalized);
            }
        }
    }
    None
}

/// Bounded cache resolving `cgroup_id` -> `Option<ContainerMeta>` via `/proc/[pid]/cgroup`
/// (at most 1 `/proc` read per unique cgroup).
#[derive(Debug, Default)]
pub struct CgroupResolver {
    cache: HashMap<u64, Option<ContainerMeta>>,
}

impl CgroupResolver {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, cgroup_id: u64, pid: u32) -> Option<&ContainerMeta> {
        if cgroup_id == 0 || pid == 0 {
            return None;
        }
        if !self.cache.contains_key(&cgroup_id) {
            if self.cache.len() >= MAX_CGROUP_CACHE {
                self.cache.clear();
            }
            // Only cache on successful read so transient ENOENT from short-lived exited processes
            // never permanently poisons container attribution for a live cgroup.
            let Ok(content) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
                return None;
            };
            self.cache.insert(cgroup_id, parse_proc_cgroup(&content));
        }
        self.cache.get(&cgroup_id).and_then(|opt| opt.as_ref())
    }
}
