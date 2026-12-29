"use strict";

(function () {
  const SC081_100D_MILESTONE_MS = Date.UTC(2027, 2, 15, 0, 0, 0);
  const MS_PER_DAY = 86_400_000;

  const state = {
    metadata: null,
    images: [],
    sortKey: "image",
    sortAsc: true,
    expanded: new Set(),
  };

  function daysUntilSc081Milestone(nowMs) {
    const diff = SC081_100D_MILESTONE_MS - nowMs;
    if (diff <= 0) {
      return 0;
    }
    return Math.ceil(diff / MS_PER_DAY);
  }

  // Handle both string ("Compliant47d", "NotApplicableCa", "InvalidDates")
  // and serde externally-tagged object variants ({"FutureReadinessWarning": {"exceeds_limit_days": 47}}).
  function parseSc081Status(rawStatus, days) {
    if (rawStatus === null || rawStatus === undefined) {
      return { kind: "none", label: "No leaf cert", tone: "muted", rank: 0 };
    }
    if (typeof rawStatus === "string") {
      if (rawStatus === "Compliant47d") {
        const suffix = typeof days === "number" ? " (" + days + "d)" : "";
        return { kind: "compliant", label: "Compliant 47d" + suffix, tone: "ok", rank: 1 };
      }
      if (rawStatus === "NotApplicableCa") {
        return { kind: "ca_na", label: "CA / Non-leaf N/A", tone: "muted", rank: 0 };
      }
      if (rawStatus === "InvalidDates") {
        return { kind: "risk", label: "Invalid Dates", tone: "danger", rank: 4 };
      }
      return { kind: "none", label: rawStatus, tone: "muted", rank: 0 };
    }
    if (typeof rawStatus === "object") {
      if (Object.prototype.hasOwnProperty.call(rawStatus, "ActiveViolation")) {
        const lim = rawStatus.ActiveViolation && rawStatus.ActiveViolation.active_limit_days;
        const dStr = typeof days === "number" ? days + "d" : "";
        const limStr = lim ? " >" + lim + "d" : "";
        return {
          kind: "risk",
          label: "Active Violation " + dStr + limStr,
          tone: "danger",
          rank: 4,
        };
      }
      if (Object.prototype.hasOwnProperty.call(rawStatus, "FutureReadinessWarning")) {
        const lim =
          rawStatus.FutureReadinessWarning &&
          rawStatus.FutureReadinessWarning.exceeds_limit_days;
        const dStr = typeof days === "number" ? days + "d " : "";
        const limStr = lim ? ">" + lim + "d warn" : "Readiness warn";
        return { kind: "risk", label: dStr + limStr, tone: "warn", rank: 3 };
      }
    }
    return { kind: "none", label: "Unknown", tone: "muted", rank: 0 };
  }

  function normalizeRow(entry) {
    const e = entry && typeof entry === "object" ? entry : {};
    const obs = e.observation && typeof e.observation === "object" ? e.observation : null;
    const isScanned = e.status === "scanned" && obs !== null;
    const offeredNames = obs && Array.isArray(obs.offered_names) ? obs.offered_names : [];
    const keyShareNames = obs && Array.isArray(obs.key_share_names) ? obs.key_share_names : [];
    const pqcStatus = isScanned ? obs.pqc_status || "UNKNOWN" : "NO_TLS_CLIENT";
    const negotiated = isScanned
      ? obs.negotiated_name || (obs.negotiated_group ? "0x" + obs.negotiated_group.toString(16) : "-")
      : "-";
    const downgrade = isScanned ? Boolean(obs.pqc_downgrade) : false;
    const hrr = isScanned ? Boolean(obs.hrr_triggered) : false;
    const sc081 = isScanned
      ? parseSc081Status(obs.sc081_status, obs.sc081_days)
      : { kind: "none", label: "N/A", tone: "muted", rank: 0 };
    const risk = isScanned ? obs.risk_level || "Unknown" : "NotScanned";

    return {
      raw: e,
      slug: e.slug || e.image || "",
      image: e.image || "",
      category: e.category || "Uncategorized",
      probeScope: e.probe_scope || "unknown",
      status: e.status || "unknown",
      isScanned,
      pqcStatus,
      negotiated,
      downgrade,
      hrr,
      sc081,
      risk,
      offeredNames,
      keyShareNames,
      searchHaystack: [
        e.image,
        e.slug,
        e.category,
        e.probe_scope,
        e.stack_info,
        obs && obs.sni,
        obs && obs.comm,
        obs && obs.negotiated_name,
        obs && obs.pqc_status,
        obs && obs.leaf_cert_cn,
        obs && obs.leaf_cert_alg,
        offeredNames.join(" "),
        keyShareNames.join(" "),
        sc081.label,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase(),
    };
  }

  function computeSummary(rows) {
    let scanned = 0;
    let pqcHybrid = 0;
    let downgrades = 0;
    let hrrs = 0;
    let sc081Risk = 0;
    for (const r of rows) {
      if (r.isScanned) scanned += 1;
      if (r.pqcStatus === "PQC_HYBRID_STD") pqcHybrid += 1;
      if (r.downgrade) downgrades += 1;
      if (r.hrr) hrrs += 1;
      if (r.sc081.kind === "risk") sc081Risk += 1;
    }
    return {
      total: rows.length,
      scanned,
      pqcHybrid,
      downgrades,
      hrrs,
      sc081Risk,
    };
  }

  function createBadge(text, tone) {
    const span = document.createElement("span");
    span.className = "badge badge-" + tone;
    span.textContent = text;
    return span;
  }

  function pqcBadgeInfo(pqcStatus) {
    switch (pqcStatus) {
      case "PQC_HYBRID_STD":
        return { label: "ML-KEM Hybrid", tone: "ok", rank: 4 };
      case "PQC_DRAFT":
        return { label: "Draft PQC", tone: "info", rank: 3 };
      case "PQC_DOWNGRADE":
        return { label: "PQC Downgrade", tone: "danger", rank: 1 };
      case "CLASSICAL_ONLY":
        return { label: "Classical Only", tone: "warn", rank: 2 };
      default:
        return { label: "No TLS Client", tone: "muted", rank: 0 };
    }
  }

  function riskBadgeInfo(risk) {
    switch (risk) {
      case "QuantumSafe":
        return { label: "QUANTUM-SAFE", tone: "ok", rank: 1 };
      case "MediumHybridPartial":
        return { label: "MEDIUM (HYBRID)", tone: "info", rank: 2 };
      case "HighPqcVulnerable":
        return { label: "HIGH (PQC-VULN)", tone: "warn", rank: 3 };
      case "Critical":
        return { label: "CRITICAL", tone: "danger", rank: 4 };
      default:
        return { label: "NOT SCANNED", tone: "muted", rank: 0 };
    }
  }

  function formatTlsVersion(ver) {
    if (ver === 0x0304) return "TLS 1.3";
    if (ver === 0x0303) return "TLS 1.2";
    if (ver === 0x0302) return "TLS 1.1";
    if (ver === 0x0301) return "TLS 1.0";
    return ver ? "0x" + ver.toString(16) : "-";
  }

  function createDetailRow(row) {
    const tr = document.createElement("tr");
    tr.className = "detail-row";
    const td = document.createElement("td");
    td.colSpan = 8;

    const grid = document.createElement("div");
    grid.className = "detail-grid";

    const obs = row.raw.observation;
    const fields = [
      ["Digest", row.raw.digest || "-"],
      ["Image Size", row.raw.image_size_mb ? row.raw.image_size_mb + " MB" : "-"],
      ["TLS Stack", row.raw.stack_info || "-"],
      ["Probe Mode / Scope", (row.raw.probe_mode || "-") + " / " + row.probeScope],
    ];

    if (obs) {
      fields.push(
        ["Process / Transport", (obs.comm || "-") + " (" + (obs.transport || "tcp") + ")"],
        ["TLS Version / SNI", formatTlsVersion(obs.tls_version) + " / " + (obs.sni || "-")],
        ["Offered Groups", (Array.isArray(obs.offered_names) ? obs.offered_names : []).join(", ") || "-"],
        ["Key Share Groups", (Array.isArray(obs.key_share_names) ? obs.key_share_names : []).join(", ") || "-"],
        ["Negotiated Group", row.negotiated],
        [
          "Leaf Certificate",
          obs.leaf_cert_cn
            ? obs.leaf_cert_cn + " (" + (obs.leaf_cert_alg || "unknown") + ")"
            : "Not observed",
        ],
        [
          "Cert Source / Verify",
          (obs.leaf_cert_source || "-") +
            " / verify=" +
            (obs.cert_verify_ret === null || obs.cert_verify_ret === undefined
              ? "n/a"
              : String(obs.cert_verify_ret)),
        ],
        [
          "SC-081v3 Detail",
          row.sc081.label +
            (typeof obs.sc081_days === "number" ? " (" + obs.sc081_days + " days)" : ""),
        ]
      );
    } else {
      fields.push(["Scan Note", row.raw.note || "No outbound TLS client present"]);
    }

    for (const [k, v] of fields) {
      const card = document.createElement("div");
      card.className = "detail-item";
      const kEl = document.createElement("div");
      kEl.className = "detail-key";
      kEl.textContent = k;
      const vEl = document.createElement("div");
      vEl.className = "detail-val";
      vEl.textContent = String(v);
      card.append(kEl, vEl);
      grid.appendChild(card);
    }

    td.appendChild(grid);
    tr.appendChild(td);
    return tr;
  }

  function getFilteredRows() {
    const q = document.getElementById("filter-search").value.trim().toLowerCase();
    const cat = document.getElementById("filter-category").value;
    const scope = document.getElementById("filter-scope").value;
    const pqc = document.getElementById("filter-pqc").value;
    const anomaly = document.getElementById("filter-anomaly").value;
    const sc081 = document.getElementById("filter-sc081").value;

    const filtered = state.images.filter((r) => {
      if (q && !r.searchHaystack.includes(q)) return false;
      if (cat !== "all" && r.category !== cat) return false;
      if (scope !== "all" && r.probeScope !== scope) return false;
      if (pqc !== "all" && r.pqcStatus !== pqc) return false;
      if (anomaly === "downgrade" && !r.downgrade) return false;
      if (anomaly === "hrr" && !r.hrr) return false;
      if (anomaly === "either" && !(r.downgrade || r.hrr)) return false;
      if (sc081 !== "all" && r.sc081.kind !== sc081) return false;
      return true;
    });

    const dir = state.sortAsc ? 1 : -1;
    filtered.sort((a, b) => {
      let cmp = 0;
      switch (state.sortKey) {
        case "image":
          cmp = a.image.localeCompare(b.image);
          break;
        case "category":
          cmp = a.category.localeCompare(b.category);
          break;
        case "probe_scope":
          cmp = a.probeScope.localeCompare(b.probeScope);
          break;
        case "kex":
          cmp = a.negotiated.localeCompare(b.negotiated);
          break;
        case "pqc_status":
          cmp = pqcBadgeInfo(a.pqcStatus).rank - pqcBadgeInfo(b.pqcStatus).rank;
          break;
        case "anomaly":
          cmp = (a.downgrade ? 2 : 0) + (a.hrr ? 1 : 0) - ((b.downgrade ? 2 : 0) + (b.hrr ? 1 : 0));
          break;
        case "sc081":
          cmp = a.sc081.rank - b.sc081.rank;
          break;
        case "risk":
          cmp = riskBadgeInfo(a.risk).rank - riskBadgeInfo(b.risk).rank;
          break;
        default:
          cmp = a.image.localeCompare(b.image);
      }
      if (cmp !== 0) return cmp * dir;
      return a.image.localeCompare(b.image);
    });

    return filtered;
  }

  function renderTable() {
    const tbody = document.getElementById("scorecard-tbody");
    const rows = getFilteredRows();
    const frag = document.createDocumentFragment();

    document.getElementById("result-count").textContent =
      "Showing " + rows.length + " of " + state.images.length + " container images";

    if (rows.length === 0) {
      const emptyTr = document.createElement("tr");
      const emptyTd = document.createElement("td");
      emptyTd.colSpan = 8;
      emptyTd.textContent = "No container images match the current filter criteria.";
      emptyTr.appendChild(emptyTd);
      frag.appendChild(emptyTr);
      tbody.replaceChildren(frag);
      return;
    }

    for (const r of rows) {
      const tr = document.createElement("tr");
      tr.className = "summary-row";
      const isOpen = state.expanded.has(r.slug);

      const tdImg = document.createElement("td");
      tdImg.className = "img-cell";
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "img-toggle";
      toggleBtn.setAttribute("aria-expanded", String(isOpen));
      toggleBtn.textContent = (isOpen ? "[-] " : "[+] ") + r.image.replace("docker.io/library/", "");
      toggleBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        toggleRow(r.slug);
      });
      tdImg.appendChild(toggleBtn);

      const tdCat = document.createElement("td");
      tdCat.textContent = r.category;

      const tdScope = document.createElement("td");
      tdScope.appendChild(
        createBadge(
          r.probeScope === "component_runtime" ? "runtime" : "base-cli",
          r.probeScope === "component_runtime" ? "info" : "muted"
        )
      );

      const tdKex = document.createElement("td");
      tdKex.textContent = r.negotiated;

      const tdPqc = document.createElement("td");
      const pqcInfo = pqcBadgeInfo(r.pqcStatus);
      tdPqc.appendChild(createBadge(pqcInfo.label, pqcInfo.tone));

      const tdAnom = document.createElement("td");
      if (r.downgrade) {
        tdAnom.appendChild(createBadge("DOWNGRADE", "danger"));
      }
      if (r.hrr) {
        if (r.downgrade) {
          tdAnom.appendChild(document.createTextNode(" "));
        }
        tdAnom.appendChild(createBadge("HRR", "info"));
      }
      if (!r.downgrade && !r.hrr) {
        tdAnom.textContent = "-";
      }

      const tdSc = document.createElement("td");
      tdSc.appendChild(createBadge(r.sc081.label, r.sc081.tone));

      const tdRisk = document.createElement("td");
      const riskInfo = riskBadgeInfo(r.risk);
      tdRisk.appendChild(createBadge(riskInfo.label, riskInfo.tone));

      tr.append(tdImg, tdCat, tdScope, tdKex, tdPqc, tdAnom, tdSc, tdRisk);
      tr.addEventListener("click", () => toggleRow(r.slug));
      frag.appendChild(tr);

      if (isOpen) {
        frag.appendChild(createDetailRow(r));
      }
    }

    tbody.replaceChildren(frag);
  }

  function toggleRow(slug) {
    if (state.expanded.has(slug)) {
      state.expanded.delete(slug);
    } else {
      state.expanded.add(slug);
    }
    renderTable();
  }

  function populateFilterOptions(rows) {
    const catSelect = document.getElementById("filter-category");
    const scopeSelect = document.getElementById("filter-scope");

    const cats = Array.from(new Set(rows.map((r) => r.category))).sort();
    for (const c of cats) {
      const opt = document.createElement("option");
      opt.value = c;
      opt.textContent = c;
      catSelect.appendChild(opt);
    }

    const scopes = Array.from(new Set(rows.map((r) => r.probeScope))).sort();
    for (const s of scopes) {
      const opt = document.createElement("option");
      opt.value = s;
      opt.textContent = s;
      scopeSelect.appendChild(opt);
    }
  }

  function renderKpisAndMeta(meta, rows) {
    const s = computeSummary(rows);
    document.getElementById("kpi-total").textContent = String(s.total);
    document.getElementById("kpi-scanned").textContent = String(s.scanned);
    document.getElementById("kpi-pqc").textContent = String(s.pqcHybrid);
    document.getElementById("kpi-downgrade").textContent = String(s.downgrades);
    document.getElementById("kpi-hrr").textContent = String(s.hrrs);
    document.getElementById("kpi-sc081").textContent = String(s.sc081Risk);

    const pqcPct = s.scanned > 0 ? ((100 * s.pqcHybrid) / s.scanned).toFixed(1) : "0.0";
    document.getElementById("kpi-pqc-sub").textContent = pqcPct + "% of scanned images";
    document.getElementById("kpi-scanned-sub").textContent =
      s.total - s.scanned + " images without built-in TLS client";

    const metaParts = [];
    if (meta && meta.updated_utc) metaParts.push("Dataset: " + meta.updated_utc);
    if (meta && meta.kernel_release) metaParts.push("Kernel: " + meta.kernel_release);
    if (meta && meta.arch) metaParts.push("Arch: " + meta.arch);
    if (meta && meta.tls_xray_version) metaParts.push("Sensor: " + meta.tls_xray_version);
    document.getElementById("dataset-meta").textContent = metaParts.join("  |  ");
  }

  function renderCountdown() {
    const days = daysUntilSc081Milestone(Date.now());
    const el = document.getElementById("sc081-countdown");
    if (days > 0) {
      el.textContent = "SC-081v3 100d limit (2027-03-15): T-" + days + " days";
    } else {
      el.textContent = "SC-081v3 100d limit: ACTIVE";
    }
  }

  async function loadDataset() {
    const pathname =
      typeof window !== "undefined" && window.location ? window.location.pathname || "" : "";
    const candidates =
      pathname.includes("/docs/site/") || pathname.endsWith("/docs/site")
        ? ["../../reports/data/top50_results.json", "./data/top50_results.json"]
        : ["./data/top50_results.json", "../../reports/data/top50_results.json"];
    let lastErr = null;
    for (const url of candidates) {
      try {
        const res = await fetch(url, { cache: "no-store" });
        if (!res.ok) {
          lastErr = new Error("HTTP " + res.status + " loading " + url);
          continue;
        }
        const data = await res.json();
        return data;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("Unable to load top50_results.json");
  }

  function wireControls() {
    for (const id of [
      "filter-search",
      "filter-category",
      "filter-scope",
      "filter-pqc",
      "filter-anomaly",
      "filter-sc081",
    ]) {
      const el = document.getElementById(id);
      const evt = id === "filter-search" ? "input" : "change";
      el.addEventListener(evt, renderTable);
    }

    document.getElementById("reset-filters-btn").addEventListener("click", () => {
      document.getElementById("filter-search").value = "";
      document.getElementById("filter-category").value = "all";
      document.getElementById("filter-scope").value = "all";
      document.getElementById("filter-pqc").value = "all";
      document.getElementById("filter-anomaly").value = "all";
      document.getElementById("filter-sc081").value = "all";
      renderTable();
    });

    for (const btn of document.querySelectorAll(".sort-btn")) {
      btn.addEventListener("click", () => {
        const key = btn.getAttribute("data-sort");
        if (state.sortKey === key) {
          state.sortAsc = !state.sortAsc;
        } else {
          state.sortKey = key;
          state.sortAsc = true;
        }
        renderTable();
      });
    }

    const copyBtn = document.getElementById("copy-cmd-btn");
    const cmdEl = document.getElementById("quickstart-cmd");
    const QUICKSTART_COMMANDS = {
      docker: cmdEl.textContent || "",
      binary:
        "curl -fsSLO https://github.com/ionix-labs/tls-xray/releases/download/v0.5.0/tls-xray-v0.5.0-linux-x86_64.tar.gz && tar -xzf tls-xray-v0.5.0-linux-x86_64.tar.gz && sudo ./tls-xray-v0.5.0-linux-x86_64/tls-xray scan --duration 30s --cbom-spec 1.7 --cbom cbom.json",
    };

    for (const tab of document.querySelectorAll(".tab-btn")) {
      tab.addEventListener("click", () => {
        const mode = tab.getAttribute("data-mode");
        if (!mode || !Object.prototype.hasOwnProperty.call(QUICKSTART_COMMANDS, mode)) {
          return;
        }
        cmdEl.textContent = QUICKSTART_COMMANDS[mode];
        for (const other of document.querySelectorAll(".tab-btn")) {
          const active = other === tab;
          other.classList.toggle("is-active", active);
          other.setAttribute("aria-selected", String(active));
        }
      });
    }

    const downgradesCta = document.getElementById("filter-downgrades-cta");
    if (downgradesCta) {
      downgradesCta.addEventListener("click", () => {
        document.getElementById("filter-search").value = "";
        document.getElementById("filter-category").value = "all";
        document.getElementById("filter-scope").value = "all";
        document.getElementById("filter-pqc").value = "all";
        document.getElementById("filter-anomaly").value = "downgrade";
        document.getElementById("filter-sc081").value = "all";
        renderTable();
        const tableWrap = document.querySelector(".table-wrap");
        if (tableWrap && tableWrap.scrollIntoView) {
          tableWrap.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    }

    copyBtn.addEventListener("click", async () => {
      const cmd = cmdEl.textContent || "";
      const defaultLabel = "Copy 30s Audit Command";
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(cmd);
        } else {
          const tmp = document.createElement("textarea");
          tmp.value = cmd;
          tmp.setAttribute("readonly", "");
          tmp.style.position = "fixed";
          tmp.style.opacity = "0";
          document.body.appendChild(tmp);
          tmp.select();
          document.execCommand("copy");
          document.body.removeChild(tmp);
        }
        copyBtn.textContent = "Copied!";
        window.setTimeout(() => {
          copyBtn.textContent = defaultLabel;
        }, 1800);
      } catch (_) {
        copyBtn.textContent = "Copy Failed";
      }
    });
  }

  async function init() {
    renderCountdown();
    wireControls();
    try {
      const data = await loadDataset();
      const safeData = data && typeof data === "object" ? data : {};
      state.metadata = safeData.metadata || null;
      state.images = Array.isArray(safeData.images) ? safeData.images.map(normalizeRow) : [];
      populateFilterOptions(state.images);
      renderKpisAndMeta(state.metadata, state.images);
      renderTable();
    } catch (err) {
      const banner = document.getElementById("error-banner");
      banner.textContent = "Failed to load Top-50 dataset: " + String(err);
      banner.classList.remove("hidden");
      document.getElementById("result-count").textContent = "Dataset unavailable";
    }
  }

  if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", init);
  }
})();
