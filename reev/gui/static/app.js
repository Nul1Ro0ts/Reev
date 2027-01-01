(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtSize = (n) => {
    n = Number(n) || 0;
    if (n < 1024) return n + " B";
    const u = ["KB", "MB", "GB", "TB"];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(n >= 10 ? 1 : 2) + " " + u[i];
  };
  const fmtTime = (ts) => {
    if (!ts) return "—";
    const d = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    return d.toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  };
  const scoreClass = (s) => (s >= 60 ? "high" : s >= 35 ? "med" : "low");

  const state = {
    view: "analyze",
    status: null,
    upload: null,
    jobId: null,
    jobTimer: null,
    jobLastLogLen: 0,
    reports: [],
    activeReport: null,
    pollTimer: null,
    setupTimer: null,
    settings: null,
  };

  function toast(msg, kind = "") {
    const stack = $("toastStack");
    const el = document.createElement("div");
    el.className = "toast " + kind;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => { el.style.opacity = "0"; el.style.transform = "translateY(6px)"; el.style.transition = "all .25s"; }, 3600);
    setTimeout(() => el.remove(), 4000);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, opts);
    let data = null;
    const text = await res.text();
    try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
    if (!res.ok) {
      const msg = (data && (data.error || data.message)) || res.status + " " + res.statusText;
      throw new Error(msg);
    }
    return data;
  }

  const VIEW_META = {
    analyze: { eyebrow: "reev / analyze", title: "Analyze sample" },
    reports: { eyebrow: "reev / reports", title: "Reports" },
    agents: { eyebrow: "reev / agents", title: "Agents" },
    system: { eyebrow: "reev / system", title: "System" },
  };

  function setView(name, push = true) {
    if (!VIEW_META[name]) name = "analyze";
    state.view = name;
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
    $("viewEyebrow").textContent = VIEW_META[name].eyebrow;
    $("viewTitle").textContent = VIEW_META[name].title;
    if (push && location.hash !== "#" + name) history.replaceState(null, "", "#" + name);
    if (name === "reports") loadReports();
    if (name === "agents") loadAgents();
    if (name === "system") { loadStatus(); loadSettings(); }
  }

  async function loadStatus() {
    try {
      const st = await api("/api/status");
      state.status = st;
      renderStatus(st);
      return st;
    } catch (e) {
      $("engineTitle").textContent = "Console offline";
      $("engineSub").textContent = e.message;
      return null;
    }
  }

  function renderStatus(st) {
    const pill = $("enginePill");
    const docker = st.docker || {};
    const ghidra = st.ghidra || {};
    pill.classList.remove("ok", "warn", "err");
    let title, sub, cls;
    if (docker.ok && docker.image_exists) {
      cls = "ok"; title = "Docker sandbox ready"; sub = "isolated · network none";
    } else if (docker.ok && !docker.image_exists) {
      cls = "warn"; title = "Docker up · image missing"; sub = "auto-builds on first run";
    } else {
      cls = "warn"; title = "Local static-only mode"; sub = (docker.state || "docker unavailable").replace(/_/g, " ") + (ghidra.available ? " · ghidra" : "");
    }
    pill.classList.add(cls);
    $("engineTitle").textContent = title;
    $("engineSub").textContent = sub;
    $("versionText").textContent = st.version || "…";
    $("modeChip").textContent = "mode: " + ((st.config && st.config.mode) || "auto");
    $("navReportCount").textContent = (st.counts && st.counts.reports) || 0;
    const agentsInstalled = st.agents && st.agents.installed > 0;
    $("navAgentDot").classList.toggle("ok", !!agentsInstalled);
    $("reportsPath").textContent = (st.paths && st.paths.reports_dir) || "~/reports";
    $("sourcesPath").textContent = (st.paths && st.paths.source_dir) || "~/source_codes";
    $("sandboxMode").textContent = docker.ok && docker.image_exists ? "docker sandbox" : "local static-only";

    if (st.latest_report) {
      renderRecentReports(st.latest_report);
    } else {
      $("recentReports").innerHTML = '<div class="empty-mini">No analyses yet</div>';
    }

    const dot = (el, cls2) => { el.classList.remove("ok", "warn", "err"); if (cls2) el.classList.add(cls2); };
    if (docker.ok && docker.image_exists) {
      $("sysDockerState").textContent = "ready · server " + (docker.version || "?");
      $("sysDockerMsg").textContent = "Sandbox image built and daemon reachable.";
      $("sysDockerHint").textContent = "";
      $("sysDockerImage").textContent = docker.image || "—";
      dot($("sysDockerDot"), "ok");
    } else if (docker.ok) {
      $("sysDockerState").textContent = "daemon reachable · image not built";
      $("sysDockerMsg").textContent = "The image builds automatically on first analysis, or run Setup Docker.";
      $("sysDockerHint").textContent = "";
      $("sysDockerImage").textContent = (docker.image || "—") + " (missing)";
      dot($("sysDockerDot"), "warn");
    } else {
      $("sysDockerState").textContent = (docker.state || "unavailable").replace(/_/g, " ");
      $("sysDockerMsg").textContent = docker.message || "Docker is not reachable.";
      $("sysDockerHint").textContent = docker.hint || "";
      $("sysDockerImage").textContent = docker.image || "—";
      dot($("sysDockerDot"), docker.state === "no_cli" ? "err" : "warn");
    }
    if (ghidra.available) {
      $("sysGhidraState").textContent = "Ghidra available";
      $("sysGhidraMsg").textContent = "Headless decompilation is active for native binaries.";
      $("sysGhidraPath").textContent = ghidra.ghidra || "—";
      $("sysJavaPath").textContent = ghidra.java_home || "—";
      dot($("sysGhidraDot"), "ok");
    } else {
      $("sysGhidraState").textContent = "Ghidra not installed locally";
      $("sysGhidraMsg").textContent = "Docker sandbox supplies Ghidra. Locally, decompilation falls back to objdump + symbol map.";
      $("sysGhidraPath").textContent = "—";
      $("sysJavaPath").textContent = ghidra.java_home || "—";
      dot($("sysGhidraDot"), "warn");
    }
    $("sysReportsDir").textContent = (st.paths && st.paths.reports_dir) || "—";
    $("sysSourceDir").textContent = (st.paths && st.paths.source_dir) || "—";
    $("sysStateDir").textContent = (st.paths && st.paths.state_dir) || "—";
    $("sysYara").textContent = st.yara && st.yara.available ? st.yara.engine : "unavailable";
    $("sysPython").textContent = st.python + " · " + st.platform;
  }

  function renderRecentReports(latest) {
    const rows = state.reports.length ? state.reports.slice(0, 5) : [latest];
    $("recentReports").innerHTML = rows.map((r) => `
      <button class="recent-item" data-report="${esc(r.id)}">
        <span class="recent-score ${scoreClass(r.score || 0)}">${esc(r.score ?? 0)}</span>
        <span class="recent-meta">
          <span class="recent-name">${esc(r.name || r.id)}</span>
          <span class="recent-sub">${esc(r.format_label || r.format || "")} · ${esc(r.mode || "")} · ${esc(fmtTime(r.timestamp))}</span>
        </span>
      </button>`).join("");
    $$("#recentReports .recent-item").forEach((b) => b.addEventListener("click", () => {
      setView("reports");
      selectReport(b.dataset.report);
    }));
  }

  function setPendingFile(meta) {
    state.upload = meta;
    if (!meta) {
      $("pendingFile").hidden = true;
      return;
    }
    $("pendingFile").hidden = false;
    $("pendingName").textContent = meta.name;
    $("pendingSize").textContent = fmtSize(meta.size) + " · sha256 " + meta.sha256.slice(0, 16) + "…";
    $("targetHint").textContent = "file ready: " + meta.name;
  }

  function uploadFile(file) {
    if (!file) return;
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/upload");
    xhr.setRequestHeader("X-Filename", encodeURIComponent(file.name));
    xhr.setRequestHeader("Content-Type", "application/octet-stream");
    $("targetHint").textContent = "uploading " + file.name + "…";
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) $("targetHint").textContent = "uploading " + Math.round((e.loaded / e.total) * 100) + "%";
    };
    xhr.onload = () => {
      let data = null;
      try { data = JSON.parse(xhr.responseText); } catch {}
      if (xhr.status >= 200 && xhr.status < 300 && data && data.id) {
        setPendingFile(data);
        toast("Uploaded " + data.name + " (" + data.size_human + ")", "ok");
      } else {
        toast("Upload failed: " + ((data && data.error) || xhr.status), "err");
        $("targetHint").textContent = "upload failed";
      }
    };
    xhr.onerror = () => { toast("Upload failed (network error)", "err"); $("targetHint").textContent = "upload failed"; };
    const fd = new FormData();

    xhr.send(file);
  }

  const STAGE_PERCENT = [
    [/report:/i, 97], [/analysis complete/i, 96], [/capabilit|kill switch|behavior/i, 88],
    [/yara/i, 80], [/decompile|ghidra/i, 68], [/disassembly|disassembl/i, 54],
    [/source:/i, 44], [/archive|nested/i, 38], [/packing|unpack|upx/i, 28],
    [/strings/i, 16], [/format:|intake/i, 8],
  ];

  function inferProgress(job) {
    if (job.status === "done") return 100;
    if (job.status === "failed") return 100;
    if (job.status === "queued") return 3;
    const logs = job.logs || [];
    for (let i = logs.length - 1; i >= 0; i--) {
      for (const [re, pct] of STAGE_PERCENT) {
        if (re.test(logs[i])) return pct;
      }
    }
    return 6;
  }

  function stageFromLogs(job) {
    const logs = job.logs || [];
    for (let i = logs.length - 1; i >= 0; i--) {
      const m = logs[i].match(/\[reev\]\s+(?:\[\w+\]\s+)?([a-zA-Z_ ]{3,24}):/);
      if (m) return m[1].trim().toLowerCase();
    }
    return job.stage || job.status;
  }

  function logLineClass(line) {
    const l = line.toLowerCase();
    if (l.includes("error") || l.includes("failed")) return "ll-err";
    if (l.includes("warning") || l.includes("unavailable") || l.includes("skipped")) return "ll-warn";
    if (l.includes("complete") || l.includes("report:") || l.includes("source:") || l.includes("built") || l.includes("ready")) return "ll-ok";
    if (l.includes("sandbox") || l.includes("mode") || l.includes("score")) return "ll-key";
    if (l.startsWith("[reev]")) return "";
    return "ll-dim";
  }

  function showJob(job, kind) {
    $("jobCard").hidden = false;
    $("resultCard").hidden = true;
    $("jobTitle").textContent = kind === "decompile" ? "Decompiling sample" : "Analysis running";
    const pct = inferProgress(job);
    $("jobProgress").style.width = pct + "%";
    $("jobProgress").classList.toggle("indeterminate", job.status === "running" && pct < 8);
    $("jobStage").textContent = job.status === "done" ? "done" : job.status === "failed" ? "failed" : stageFromLogs(job);
    $("jobElapsed").textContent = (job.elapsed || 0).toFixed(1) + "s";
    const logs = job.logs || [];
    const pre = $("jobLog");
    pre.textContent = logs.join("\n");
    $("logLines").textContent = logs.length + " lines";
    if (logs.length !== state.jobLastLogLen) {
      state.jobLastLogLen = logs.length;
      pre.scrollTop = pre.scrollHeight;
    }
    const dot = $("jobDot");
    dot.classList.remove("done", "failed");
    if (job.status === "done") dot.classList.add("done");
    if (job.status === "failed") dot.classList.add("failed");
    $("jobSub").textContent = job.status === "failed"
      ? (job.error || "failed")
      : job.status === "done" ? "finished — building result view…" : (job.params && job.params.path ? "target: " + job.params.path : "preparing workspace…");
  }

  async function pollJob(jobId, kind) {
    clearInterval(state.jobTimer);
    const tick = async () => {
      let job;
      try {
        job = await api("/api/jobs/" + encodeURIComponent(jobId));
      } catch (e) {
        clearInterval(state.jobTimer);
        toast("Lost job: " + e.message, "err");
        return;
      }
      showJob(job, kind);
      if (job.status === "done") {
        clearInterval(state.jobTimer);
        state.jobId = null;
        if (kind === "decompile") renderDecompileResult(job.result || {});
        else renderAnalyzeResult(job.result || {});
        loadStatus();
        loadReports();
      } else if (job.status === "failed") {
        clearInterval(state.jobTimer);
        state.jobId = null;
        toast("Job failed: " + (job.error || "unknown error"), "err");
        loadStatus();
      }
    };
    await tick();
    state.jobTimer = setInterval(() => { if (!state.jobId) { clearInterval(state.jobTimer); return; } tick(); }, 800);
  }

  function startJob(kind) {
    if (state.jobId) { toast("A job is already running", "warn"); return; }
    const path = $("pathInput").value.trim();
    const payload = {
      mode: $("optMode").value,
      deep: $("optDeep").checked,
      decompile: $("optDecompile").checked,
      timeout: parseInt($("optTimeout").value || "900", 10),
      auto_setup: $("optAutoSetup").checked,
    };
    if (path) payload.path = path;
    else if (state.upload) payload.upload_id = state.upload.id;
    else { toast(kind === "decompile" ? "Drop a file or provide a path first" : "Drop a file or provide a path first", "warn"); return; }
    if (kind === "decompile") { delete payload.deep; delete payload.decompile; delete payload.auto_setup; }

    const btnA = $("runBtn"), btnD = $("decompileBtn");
    btnA.disabled = btnD.disabled = true;
    $("resultCard").hidden = true;
    $("jobCard").hidden = false;
    $("jobLog").textContent = "";
    $("jobProgress").style.width = "3%";
    $("jobProgress").classList.add("indeterminate");
    $("jobTitle").textContent = kind === "decompile" ? "Queued decompile" : "Queued analysis";
    $("jobSub").textContent = "submitting job…";
    $("jobStage").textContent = "queued";
    state.jobLastLogLen = -1;

    api(kind === "decompile" ? "/api/decompile" : "/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).then((job) => {
      state.jobId = job.id;
      return pollJob(job.id, kind);
    }).catch((e) => {
      toast(e.message, "err");
      $("jobSub").textContent = "failed to start: " + e.message;
      $("jobProgress").classList.remove("indeterminate");
      btnA.disabled = btnD.disabled = false;
    });
  }

  function renderAnalyzeResult(r) {
    $("runBtn").disabled = $("decompileBtn").disabled = false;
    $("resultCard").hidden = false;
    $("resultName").textContent = r.name || "analysis";
    $("resultMeta").textContent = [r.id, r.format_label || r.format, r.mode + " mode", fmtSize(r.size || 0), "sha256 " + (r.sha256 || "").slice(0, 24) + "…"].join("  ·  ");
    const sc = Number(r.score || 0);
    $("scoreNum").textContent = sc;
    const ring = $("scoreRing");
    ring.style.setProperty("--score", sc);
    ring.classList.remove("med", "high");
    if (scoreClass(sc) === "med") ring.classList.add("med");
    if (scoreClass(sc) === "high") ring.classList.add("high");

    const vp = $("resultVerdict");
    vp.textContent = r.verdict_label || r.verdict || "unknown";
    vp.className = "verdict-pill " + (scoreClass(sc) === "high" ? "high" : scoreClass(sc) === "med" ? "med" : "");
    $("resultKill").textContent = "kill switch: " + (r.kill_switch || "none");
    $("resultRansom").textContent = "ransomware: " + (r.ransomware || "none");
    $("resultPacked").textContent = "packed: " + (r.packed ? "yes" : "no");
    $("resultMode").textContent = "mode: " + (r.mode || "—");

    const findings = r.top_findings || [];
    $("resultFindings").innerHTML = findings.map((f) => {
      const title = typeof f === "string" ? f : (f.title || "");
      const sev = typeof f === "object" ? (f.severity || "") : (/ransom|kill|inject|packed|credential/i.test(title) ? "high" : "low");
      return `<div class="finding"><span class="finding-dot ${esc(sev)}"></span><div class="finding-body"><div class="finding-title">${esc(title)}</div></div></div>`;
    }).join("");

    const paths = [
      ["report", r.report_md],
      ["html", r.report_html],
      ["sources", r.source_dir],
    ].filter((p) => p[1]);
    $("resultPaths").innerHTML = paths.map(([k, v]) =>
      `<div class="result-path"><span class="label">${esc(k)}</span><span class="value" title="${esc(v)}">${esc(v)}</span></div>`).join("");

    $("openReportBtn").onclick = () => { setView("reports"); selectReport(r.id); };
    const htmlBtn = $("openHtmlBtn");
    htmlBtn.href = "/api/reports/" + encodeURIComponent(r.id) + "/view";
    htmlBtn.style.display = r.id ? "" : "none";
    $("copyReportPathBtn").onclick = () => copyText(r.report_md || "", "Report path copied");
    $("resultCard").scrollIntoView({ behavior: "smooth", block: "nearest" });
    toast("Analysis complete — score " + sc + "/100", sc >= 60 ? "err" : sc >= 35 ? "warn" : "ok");
  }

  function renderDecompileResult(r) {
    $("runBtn").disabled = $("decompileBtn").disabled = false;
    $("resultCard").hidden = false;
    $("resultName").textContent = r.name || "decompile";
    $("resultMeta").textContent = [r.id, r.mode + " mode", r.engine || "decompiler", "sha256 " + (r.sha256 || "").slice(0, 24) + "…"].join("  ·  ");
    $("scoreNum").textContent = "C";
    const ring = $("scoreRing");
    ring.style.setProperty("--score", 100);
    ring.classList.remove("med", "high");
    $("resultVerdict").textContent = r.status || "done";
    $("resultVerdict").className = "verdict-pill";
    $("resultKill").textContent = "functions: " + (r.functions_decompiled || 0) + "/" + (r.functions_total || 0);
    $("resultRansom").textContent = "engine: " + (r.engine || "—");
    $("resultPacked").style.display = "none";
    $("resultMode").textContent = "mode: " + (r.mode || "—");
    const notes = (r.notes || []).map((n) => `<div class="finding"><span class="finding-dot low"></span><div class="finding-body"><div class="finding-title">${esc(n)}</div></div></div>`).join("");
    $("resultFindings").innerHTML = notes;
    $("resultPaths").innerHTML = `
      <div class="result-path"><span class="label">source</span><span class="value" title="${esc(r.source_path || "")}">${esc(r.source_path || "—")}</span></div>
      <div class="result-path"><span class="label">folder</span><span class="value" title="${esc(r.source_dir || "")}">${esc(r.source_dir || "—")}</span></div>`;
    $("openReportBtn").onclick = () => toast("Decompile-only runs save source under " + (r.source_dir || "~/source_codes"), "");
    $("openHtmlBtn").style.display = "none";
    $("copyReportPathBtn").onclick = () => copyText(r.source_path || r.source_dir || "", "Source path copied");
    toast("Decompilation " + (r.status || "done"), "ok");
  }

  async function copyText(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(okMsg || "Copied", "ok");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy"); toast(okMsg || "Copied", "ok"); } catch { toast("Copy failed", "err"); }
      ta.remove();
    }
  }

  async function loadReports() {
    try {
      const data = await api("/api/reports");
      state.reports = data.reports || [];
      const st = state.status;
      if (st && st.latest_report) renderRecentReports(st.latest_report);
      renderReportList();
    } catch (e) {
      toast("Could not load reports: " + e.message, "err");
    }
  }

  function renderReportList() {
    const q = ($("reportSearch").value || "").toLowerCase().trim();
    const rows = state.reports.filter((r) => {
      if (!q) return true;
      return [r.name, r.id, r.format_label, r.verdict_label, r.sha256].some((v) => String(v || "").toLowerCase().includes(q));
    });
    $("reportCount").textContent = rows.length;
    if (!rows.length) {
      $("reportList").innerHTML = `<div class="empty-mini" style="padding:14px">${state.reports.length ? "No reports match the search." : "No analyses yet. Run one from the Analyze tab."}</div>`;
      return;
    }
    $("reportList").innerHTML = rows.map((r) => {
      const tags = [];
      if (r.kill_switch && r.kill_switch !== "none") tags.push(`<span class="ri-tag danger">kill switch: ${esc(r.kill_switch)}</span>`);
      if (r.ransomware && r.ransomware !== "none") tags.push(`<span class="ri-tag danger">ransomware</span>`);
      if (r.packed) tags.push(`<span class="ri-tag danger">packed</span>`);
      if (r.findings_count) tags.push(`<span class="ri-tag">${esc(r.findings_count)} findings</span>`);
      return `<button class="report-item ${state.activeReport === r.id ? "active" : ""}" data-id="${esc(r.id)}">
        <span class="ri-score ${scoreClass(r.score || 0)}">${esc(r.score ?? 0)}</span>
        <span class="ri-body">
          <span class="ri-name">${esc(r.name || r.id)}</span>
          <span class="ri-sub">${esc(r.format_label || r.format || "")} · ${esc(r.mode || "")} · ${esc(fmtTime(r.timestamp))}</span>
          ${tags.length ? `<span class="ri-tags">${tags.join("")}</span>` : ""}
        </span>
      </button>`;
    }).join("");
    $$("#reportList .report-item").forEach((b) => b.addEventListener("click", () => selectReport(b.dataset.id)));
  }

  async function selectReport(id) {
    if (!id) return;
    state.activeReport = id;
    renderReportList();
    try {
      const rec = await api("/api/reports/" + encodeURIComponent(id));
      $("reportEmpty").hidden = true;
      $("reportViewer").hidden = false;
      $("rvName").textContent = rec.name || rec.id;
      $("rvSub").textContent = [rec.id, rec.format_label || rec.format, rec.mode, fmtTime(rec.timestamp), "sha256 " + (rec.sha256 || "").slice(0, 16) + "…"].join("  ·  ");
      const sb = $("rvScore");
      sb.textContent = rec.score + "/100";
      sb.className = "score-badge " + scoreClass(rec.score || 0);
      $("rvOpenHtml").href = "/api/reports/" + encodeURIComponent(id) + "/view";
      $("rvDownloadMd").href = "/api/reports/" + encodeURIComponent(id) + "/file?root=report&path=report.md&download=1";
      $("rvCopyPath").onclick = () => copyText(rec.report_md || "", "Report path copied");
      const chips = [
        `<span class="chip ${scoreClass(rec.score || 0) === "high" ? "bad" : scoreClass(rec.score || 0) === "med" ? "warn" : "ok"}">${esc(rec.verdict_label || rec.verdict || "unknown")}</span>`,
        `<span class="chip">kill switch: ${esc(rec.kill_switch || "none")}</span>`,
        `<span class="chip">ransomware: ${esc(rec.ransomware || "none")}</span>`,
        `<span class="chip">packed: ${esc(rec.packed ? "yes" : "no")}</span>`,
        `<span class="chip">findings: ${esc(rec.findings_count || 0)}</span>`,
        `<span class="chip">${esc(rec.size_human || "")}</span>`,
        `<span class="chip">${esc(rec.duration_s ?? "—")}s</span>`,
      ];
      $("rvChips").innerHTML = chips.join("");
      $("reportFrame").src = "/api/reports/" + encodeURIComponent(id) + "/view";
    } catch (e) {
      toast("Could not open report: " + e.message, "err");
    }
  }

  async function loadAgents() {
    try {
      const data = await api("/api/agents");
      renderAgents(data.agents || []);
    } catch (e) {
      toast("Could not load agents: " + e.message, "err");
    }
  }

  function renderAgents(agents) {
    const glyph = (a) => (a.name || "?").split(/\s+/).map((w) => w[0]).join("").slice(0, 2).toUpperCase();
    $("agentGrid").innerHTML = agents.map((a) => {
      const detected = !!a.detected;
      const installed = !!a.installed;
      const status = !detected ? '<span class="chip">not present</span>'
        : installed ? '<span class="chip ok">installed</span>'
        : (a.mcp_installed || a.skill_installed) ? '<span class="chip warn">partial</span>'
        : '<span class="chip warn">not installed</span>';
      return `<div class="card agent-card">
        <div class="agent-top">
          <div class="agent-glyph ${detected ? "" : "absent"}">${esc(glyph(a))}</div>
          <div><div class="agent-name">${esc(a.name)}</div><div class="agent-dir">${esc(a.agent_dir)}</div></div>
          <div class="agent-status">${status}</div>
        </div>
        <div class="agent-flags">
          <span class="chip ${a.mcp_installed ? "ok" : ""}">MCP ${a.mcp_installed ? "wired" : "—"}</span>
          <span class="chip ${a.skill_installed ? "ok" : ""}">skill ${a.skill_installed ? "present" : "—"}</span>
        </div>
        <div class="agent-paths">
          <div class="agent-path"><span>config</span><code>${esc(a.config_path)}</code></div>
          <div class="agent-path"><span>skill</span><code>${esc(a.skill_path)}</code></div>
        </div>
      </div>`;
    }).join("");
  }

  async function doInstall(dryRun) {
    const btns = [$("installBtn"), $("dryRunBtn"), $("uninstallBtn")];
    btns.forEach((b) => (b.disabled = true));
    try {
      const res = await api("/api/install", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dry_run: !!dryRun }),
      });
      renderInstallResult(res, dryRun ? "Dry run" : "Install result");
      toast(dryRun ? "Dry run complete" : (res.ok ? "Installed for detected agents" : "No agents changed"), res.ok ? "ok" : "warn");
      loadAgents();
      loadStatus();
    } catch (e) {
      toast("Install failed: " + e.message, "err");
    } finally {
      btns.forEach((b) => (b.disabled = false));
    }
  }

  function renderInstallResult(res, title) {
    $("installResult").hidden = false;
    $("installTitle").textContent = title;
    $("installMessage").textContent = res.message || res.error || "";
    const rows = [];
    (res.agents || []).forEach((a) => {
      if (!a.detected) {
        rows.push(`<div class="change-row"><b>absent</b><span>${esc(a.name)} — ${esc(a.agent_dir)}</span></div>`);
        return;
      }
      (a.changes || []).forEach((ch) => {
        rows.push(`<div class="change-row"><b>${esc(ch.action)}</b><span>${esc(a.name)} · ${esc(ch.path)}${ch.backup ? " · backup " + esc(ch.backup) : ""}</span></div>`);
      });
      if (!(a.changes || []).length) rows.push(`<div class="change-row"><b>${esc(a.status || "ok")}</b><span>${esc(a.name)}</span></div>`);
    });
    (res.config_changes || []).forEach((ch) => rows.push(`<div class="change-row"><b>${esc(ch.action)}</b><span>${esc(ch.path)}</span></div>`));
    (res.skill_removals || []).forEach((ch) => rows.push(`<div class="change-row"><b>${esc(ch.action)}</b><span>${esc(ch.path)}</span></div>`));
    (res.warnings || []).forEach((w) => rows.push(`<div class="warn-box">${esc(w)}</div>`));
    $("installChanges").innerHTML = rows.join("") || '<div class="empty-mini">No changes.</div>';
  }

  async function doUninstall() {
    const btns = [$("installBtn"), $("dryRunBtn"), $("uninstallBtn")];
    btns.forEach((b) => (b.disabled = true));
    try {
      const res = await api("/api/uninstall", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
      });
      renderInstallResult(res, "Uninstall result");
      toast("Removed Reev entries from agents", "ok");
      loadAgents();
      loadStatus();
    } catch (e) {
      toast("Uninstall failed: " + e.message, "err");
    } finally {
      btns.forEach((b) => (b.disabled = false));
    }
  }

  function showSetup(snap) {
    $("setupLogCard").hidden = false;
    const kindLabel = snap.kind === "ghidra" ? "Ghidra local install" : "Docker setup";
    $("setupLogTitle").textContent = kindLabel;
    $("setupLogSub").textContent = snap.running ? "running…" : snap.done ? (snap.ok ? "done — success" : "done — see message") : "idle";
    $("setupLog").textContent = (snap.logs || []).join("\n") + (snap.message && !snap.running ? "\n" + snap.message : "");
    const pre = $("setupLog");
    pre.scrollTop = pre.scrollHeight;
    const dot = $("setupLogDot");
    dot.classList.remove("ok", "warn", "err");
    if (snap.running) dot.classList.add("warn");
    else if (snap.done) dot.classList.add(snap.ok ? "ok" : "err");
  }

  async function pollSetup() {
    clearInterval(state.setupTimer);
    const tick = async () => {
      try {
        const snap = await api("/api/setup/status");
        showSetup(snap);
        if (!snap.running) {
          clearInterval(state.setupTimer);
          state.setupTimer = null;
          $("setupDockerBtn").disabled = false;
          $("setupGhidraBtn").disabled = false;
          loadStatus();
        }
      } catch (e) {
        clearInterval(state.setupTimer);
        state.setupTimer = null;
      }
    };
    await tick();
    state.setupTimer = setInterval(tick, 1000);
  }

  async function startSetup(kind) {
    const url = kind === "ghidra" ? "/api/tools/setup-ghidra" : "/api/sandbox/setup";
    $("setupDockerBtn").disabled = true;
    $("setupGhidraBtn").disabled = true;
    try {
      const snap = await api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      showSetup(snap);
      pollSetup();
    } catch (e) {
      toast("Setup failed to start: " + e.message, "err");
      $("setupDockerBtn").disabled = false;
      $("setupGhidraBtn").disabled = false;
    }
  }

  async function loadSettings() {
    try {
      const data = await api("/api/settings");
      state.settings = data.config;
      const form = $("settingsForm");
      Object.entries(data.config).forEach(([k, v]) => {
        const el = form.elements.namedItem(k);
        if (el) el.value = v;
      });
    } catch (e) {
      toast("Could not load settings: " + e.message, "err");
    }
  }

  async function saveSettings(ev) {
    ev.preventDefault();
    const form = $("settingsForm");
    const config = {};
    ["mode", "timeout_seconds", "docker_image", "docker_memory", "docker_cpus", "reports_dir", "source_dir", "yara_rules_dir"].forEach((k) => {
      const el = form.elements.namedItem(k);
      if (el) config[k] = el.value;
    });
    try {
      const res = await api("/api/settings", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ config }),
      });
      state.settings = res.config;
      $("settingsHint").textContent = "saved";
      toast("Configuration saved", "ok");
      loadStatus();
      setTimeout(() => ($("settingsHint").textContent = ""), 2500);
    } catch (e) {
      toast("Save failed: " + e.message, "err");
    }
  }

  function wire() {
    $$(".nav-item").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
    $("refreshBtn").addEventListener("click", async () => {
      await loadStatus();
      if (state.view === "reports") loadReports();
      if (state.view === "agents") loadAgents();
      toast("Refreshed", "ok");
    });
    $("refreshSysBtn").addEventListener("click", loadStatus);

    const drop = $("dropCard");
    ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); drop.classList.add("dragover"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); e.stopPropagation(); drop.classList.remove("dragover"); }));
    drop.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) uploadFile(f);
    });

    const analyzeView = $("view-analyze");
    analyzeView.addEventListener("dragover", (e) => e.preventDefault());
    analyzeView.addEventListener("drop", (e) => {
      const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f && !drop.contains(e.target)) { e.preventDefault(); uploadFile(f); }
    });
    $("browseBtn").addEventListener("click", () => $("fileInput").click());
    $("fileInput").addEventListener("change", (e) => { if (e.target.files[0]) uploadFile(e.target.files[0]); });
    $("clearFileBtn").addEventListener("click", () => { setPendingFile(null); $("fileInput").value = ""; $("targetHint").textContent = "no target selected"; });
    $("pathInput").addEventListener("input", () => {
      const v = $("pathInput").value.trim();
      $("targetHint").textContent = v ? "path target: " + v : (state.upload ? "file ready: " + state.upload.name : "no target selected");
    });
    $("usePathBtn").addEventListener("click", () => {
      const v = $("pathInput").value.trim();
      if (!v) { toast("Enter a path first", "warn"); return; }
      setPendingFile(null);
      $("targetHint").textContent = "path target: " + v;
      toast("Path target set", "ok");
    });
    $("runBtn").addEventListener("click", () => startJob("analyze"));
    $("decompileBtn").addEventListener("click", () => startJob("decompile"));

    $("reportSearch").addEventListener("input", renderReportList);
    $("goReportsBtn").addEventListener("click", () => setView("reports"));

    $("installBtn").addEventListener("click", () => doInstall(false));
    $("dryRunBtn").addEventListener("click", () => doInstall(true));
    $("uninstallBtn").addEventListener("click", doUninstall);

    $("setupDockerBtn").addEventListener("click", () => startSetup("docker"));
    $("setupGhidraBtn").addEventListener("click", () => startSetup("ghidra"));
    $("settingsForm").addEventListener("submit", saveSettings);
    $$(".path-copy-row .icon-btn.copy").forEach((b) => b.addEventListener("click", () => {
      const el = $(b.dataset.copyTarget);
      if (el) copyText(el.textContent, "Path copied");
    }));

    document.addEventListener("keydown", (e) => {
      if (e.target && ["INPUT", "TEXTAREA", "SELECT"].includes(e.target.tagName)) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const map = { "1": "analyze", "2": "reports", "3": "agents", "4": "system" };
      if (map[e.key]) setView(map[e.key]);
    });
  }

  async function boot() {
    wire();
    const hash = (location.hash || "").replace("#", "");
    setView(VIEW_META[hash] ? hash : "analyze", false);
    await loadStatus();

    const st = state.status;
    if (st && st.setup && st.setup.running) { showSetup(st.setup); pollSetup(); }

    state.pollTimer = setInterval(() => {
      if (document.visibilityState === "visible" && !state.jobId) loadStatus();
    }, 20000);
    loadReports();
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
