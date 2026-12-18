(() => {
  "use strict";
  const $ = (selector) => document.querySelector(selector);
  const state = { latest: null, latestId: null, scans: [], findings: [], paths: [], polling: false };
  const severityOrder = ["critical", "high", "warning", "low", "info"];
  const severityColors = { critical: "#ff6f7d", high: "#e58b94", warning: "#f5bd63", low: "#4b9cff", info: "#27d6c4" };

  function toast(message) {
    const node = $("#toast");
    node.textContent = message;
    node.classList.add("show");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => node.classList.remove("show"), 3200);
  }
  function escapeText(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
  }
  function setView(name) {
    document.querySelectorAll(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
    document.querySelectorAll(".nav-link").forEach((link) => link.classList.toggle("active", link.dataset.view === name));
    const labels = { overview: "Overview", scans: "Scan repository", findings: "Security findings", attack: "Attack paths", reports: "Reports" };
    $("#page-name").textContent = labels[name] || "Overview";
    if (name === "findings") renderFindings();
    if (name === "attack") renderPaths();
  }
  document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
  document.querySelectorAll("[data-go]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.go)));
  function applyTheme(theme) {
    document.body.classList.toggle("light-theme", theme === "light");
    document.querySelector('meta[name="theme-color"]').setAttribute("content", theme === "light" ? "#f3f6fb" : "#080d18");
    $("#theme-toggle").innerHTML = theme === "light" ? '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/></svg>' : '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20.5 15.5A8.5 8.5 0 0 1 8.5 3.5 8.5 8.5 0 1 0 20.5 15.5Z"/></svg>';
    $("#theme-toggle").setAttribute("aria-label", theme === "light" ? "Switch to dark mode" : "Switch to light mode");
    $("#theme-toggle").title = theme === "light" ? "Switch to dark mode" : "Switch to light mode";
    try { localStorage.setItem("reposentinel-theme", theme); } catch { /* Storage may be disabled. */ }
  }
  let initialTheme = "dark";
  try {
    initialTheme = localStorage.getItem("reposentinel-theme")
      || (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  } catch { /* Keep the dark default when storage is unavailable. */ }
  applyTheme(initialTheme);
  $("#theme-toggle").addEventListener("click", () => {
    applyTheme(document.body.classList.contains("light-theme") ? "dark" : "light");
  });
  let sourceMode = "local";
  function setSource(mode) {
    sourceMode = mode;
    document.querySelectorAll(".source-tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.source === mode));
    $("#local-source").classList.toggle("hidden", mode !== "local");
    $("#github-source").classList.toggle("hidden", mode !== "github");
    $("#repo-path").required = mode === "local";
    $("#github-url").required = mode === "github";
  }
  document.querySelectorAll(".source-tab").forEach((tab) => tab.addEventListener("click", () => setSource(tab.dataset.source)));
  setSource("local");
  $("#clear-path").addEventListener("click", () => { $("#repo-path").value = ""; $("#repo-path").focus(); });
  $("#browse-path").addEventListener("click", async () => {
    try {
      const selected = await api("/api/select-folder", { method: "POST" });
      if (selected.path) $("#repo-path").value = selected.path;
    } catch (error) { toast(error.message); }
  });

  async function api(url, options) {
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
    return data;
  }
  async function checkHealth() {
    try {
      const health = await api("/api/health");
      $("#connection-label").textContent = "Connected · 127.0.0.1";
      const labels = {
        gitleaks: "Gitleaks",
        git: "Git history",
        semgrep: "Semgrep",
        pip_audit: "pip-audit",
        npm: "npm audit",
        osv_scanner: "OSV-Scanner",
        trivy: "Trivy"
      };
      $("#engine-availability").innerHTML = [
        '<div class="engine-chip available"><i></i> Built-in policies<b>Ready</b></div>',
        ...Object.entries(labels).map(([key, label]) =>
          `<div class="engine-chip ${health.engines?.[key] ? "available" : "missing"}"><i></i> ${label}<b>${health.engines?.[key] ? "Ready" : "Not installed"}</b></div>`
        )
      ].join("");
    } catch {
      $("#connection-label").textContent = "Engine unavailable";
      $("#engine-availability").textContent = "Could not check optional scanners.";
    }
  }
  function countBySeverity(findings) {
    const counts = Object.fromEntries(severityOrder.map((key) => [key, 0]));
    findings.forEach((finding) => {
      const key = String(finding.severity || "info").toLowerCase();
      counts[counts[key] === undefined ? "info" : key]++;
    });
    return counts;
  }
  function renderOverview() {
    const result = state.latest;
    const findings = state.findings;
    const count = findings.length;
    const risk = result?.observed_risk_index ?? null;
    $("#metric-risk").innerHTML = risk === null ? "—<small>/100</small>" : `${risk}<small>/100</small>`;
    const coverageState = result?.scan_coverage?.state || "unknown";
    $("#metric-rating").textContent = result
      ? coverageState === "complete"
        ? `Observed risk: ${result.observed_risk_rating}`
        : `Observed risk: ${result.observed_risk_rating} · ${coverageState}; inconclusive`
      : "Run a scan to calculate";
    $("#risk-bar").style.width = `${risk ?? 0}%`;
    $("#metric-total").textContent = count;
    $("#metric-actionable").textContent = result?.actionable_count ?? 0;
    $("#metric-paths").textContent = state.paths.length;
    $("#nav-findings").textContent = count;
    $("#severity-total").textContent = count;
    const counts = countBySeverity(findings);
    let offset = 0;
    const segments = severityOrder.filter((key) => counts[key] > 0).map((key) => {
      const start = offset;
      offset += counts[key] / Math.max(count, 1) * 100;
      return `${severityColors[key]} ${start}% ${offset}%`;
    });
    $("#severity-donut").style.background = segments.length ? `conic-gradient(${segments.join(",")})` : "conic-gradient(#30445b 0 100%)";
    $("#severity-legend").innerHTML = severityOrder.map((key) =>
      `<div class="legend-row"><i style="background:${severityColors[key]}"></i><span>${key[0].toUpperCase() + key.slice(1)}</span><b>${counts[key]}</b></div>`
    ).join("") || '<span class="empty-note">No scan data yet.</span>';
    const checks = result?.checks || {};
    const entries = Object.entries(checks);
    const skippedChecks = entries.filter(([, status]) => String(status).startsWith("skipped"));
    const partialChecks = entries.filter(([, status]) => String(status).startsWith("partial"));
    const failedChecks = entries.filter(([, status]) => {
      const value = String(status).toLowerCase();
      return value.includes("error") || value.includes("failed");
    });
    const alert = $("#coverage-alert");
    if (alert) {
      const coverage = result?.scan_coverage || {};
      const limited = skippedChecks.length + partialChecks.length + failedChecks.length;
      const coverageState = coverage.state || (limited ? "incomplete" : "unknown");
      const showCoverageWarning = coverageState !== "complete" || limited > 0;
      alert.classList.toggle("hidden", !showCoverageWarning);
      alert.innerHTML = showCoverageWarning
        ? `<strong>Scan coverage: ${escapeText(coverageState)}.</strong><span>${coverage.completed_percent ?? "—"}% of applicable checks completed · ${coverage.checks_completed ?? entries.filter(([, status]) => status === "completed").length} completed · ${coverage.checks_skipped ?? skippedChecks.length} skipped · ${coverage.checks_partial ?? partialChecks.length} partial · ${coverage.checks_failed ?? failedChecks.length} errors. Missing statuses: ${escapeText((coverage.checks_missing || []).join(", ") || "none")}. A zero-finding result must not be interpreted as a clean bill of health. Review the engine statuses below and install/repair missing scanners.</span>`
        : "";
    }
    const breakdown = result?.finding_breakdown || {};
    const breakdownEntries = Object.entries(breakdown);
    $("#scanner-breakdown").innerHTML = breakdownEntries.length
      ? breakdownEntries.map(([scanner, values]) => {
        const severityMix = Object.entries(values.by_severity || {})
          .sort(([left], [right]) => severityOrder.indexOf(left) - severityOrder.indexOf(right))
          .map(([severity, total]) => `${escapeText(severity)}: ${Number(total) || 0}`)
          .join(" · ");
        return `<tr><td class="repo-cell">${escapeText(scanner)}</td><td>${Number(values.total) || 0}</td><td>${Number(values.actionable) || 0}</td><td>${Number(values.suppressed) || 0}</td><td>${severityMix || "—"}</td></tr>`;
      }).join("")
      : '<tr><td colspan="5" class="empty-cell">No findings in the latest scan.</td></tr>';
    $("#check-list").innerHTML = entries.length ? entries.map(([name, status]) => {
      const value = String(status);
      const cls = value.startsWith("skipped") ? "skipped" : value.includes("error") ? "error" : "";
      return `<div class="check-row"><i class="check-dot"></i><span>${escapeText(name.replaceAll("-", " "))}</span><span class="check-status ${cls}">${escapeText(value)}</span></div>`;
    }).join("") : '<div class="empty-state compact">Complete your first scan to see check results.</div>';
    $("#recent-scans").innerHTML = state.scans.length ? state.scans.slice(0, 6).map((item) => {
      const summary = item.summary || {};
      return `<tr><td class="repo-cell">${escapeText(item.target || "Repository")}</td><td><span class="status-tag ${escapeText(item.status)}">${escapeText(item.status)}</span></td><td>${summary.finding_count ?? "—"}</td><td>${summary.observed_risk_index ?? "—"}</td><td>${escapeText(formatDate(item.finished_at || item.created_at))}</td></tr>`;
    }).join("") : '<tr><td colspan="5" class="empty-cell">No scans yet. Start by selecting a local repository.</td></tr>';
    $("#findings-count").textContent = `${count} findings`;
    $("#attack-count").textContent = `${state.paths.length} candidates`;
    $("#report-target").textContent = result ? result.target : "No completed scan available.";
  }
  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
  }
  function renderFindings() {
    const query = $("#finding-search").value.trim().toLowerCase();
    const severity = $("#severity-filter").value;
    const status = $("#state-filter").value;
    const items = state.findings.filter((item) => {
      const itemStatus = item.suppressed ? "suppressed" : item.baselined ? "baselined" : "active";
      const text = [item.title, item.message, item.path, item.check, item.rule_id].join(" ").toLowerCase();
      return (severity === "all" || item.severity.toLowerCase() === severity)
        && (status === "all" || itemStatus === status) && text.includes(query);
    });
    $("#findings-list").innerHTML = items.length ? items.map((item) => {
      const sev = escapeText(String(item.severity || "info").toLowerCase());
      const statusLabel = item.suppressed ? "Suppressed" : item.baselined ? "Baseline matched" : "Active";
      const location = item.path ? `${item.path}${item.line ? ":" + item.line : ""}` : "Repository-wide";
      return `<article class="finding-card"><div class="finding-top"><span class="severity-tag ${sev}">${sev}</span><span class="finding-state">${statusLabel}</span><span class="finding-state">· ${escapeText(item.check)}</span></div><h3>${escapeText(item.title)}</h3><div class="finding-location">${escapeText(location)} · ${escapeText(item.rule_id || "No rule ID")}</div><p>${escapeText(item.message)}</p>${item.triage_classification ? `<details><summary>Triage hint: ${escapeText(item.triage_classification)}</summary><p>${escapeText(item.triage_note || "Review the finding; no suppression was applied.")}</p></details>` : ""}${item.dependency_name ? `<details><summary>Dependency triage context</summary><p>${escapeText(item.dependency_ecosystem || "Unknown ecosystem")}: ${escapeText(item.dependency_name)}@${escapeText(item.dependency_version || "unknown")} · relationship: ${escapeText(item.dependency_relationship || "unknown")} · reachability: ${escapeText(item.reachability_status || "not-assessed")}</p><p>Advisory: ${escapeText(item.advisory_id || "unknown")} · aliases: ${escapeText((item.advisory_aliases || []).join(", ") || "none")} · fixed versions: ${escapeText((item.fixed_versions || []).join(", ") || "none listed")}</p></details>` : ""}${item.remediation ? `<details><summary>Remediation guidance</summary><p>${escapeText(item.remediation)}</p></details>` : ""}${item.suppression_reason ? `<details><summary>Suppression details</summary><p>${escapeText(item.suppression_reason)} · expires ${escapeText(item.suppression_expires || "not specified")}</p></details>` : ""}</article>`;
    }).join("") : state.findings.length
      ? '<div class="empty-state">No findings match the selected filters. Clear or broaden the filters to see all findings.</div>'
      : !state.latest
        ? '<div class="empty-state"><strong>No scan results yet.</strong><br>Run a repository scan to populate security findings.</div>'
        : (() => {
          const checks = state.latest.checks || {};
          const skipped = Object.entries(checks)
            .filter(([, value]) => String(value).toLowerCase().startsWith("skipped"))
            .map(([name, value]) => name.replaceAll("-", " ") + " (" + String(value) + ")");
          const coverage = state.latest.scan_coverage || {};
          const incomplete = coverage.state !== "complete";
          const skippedText = skipped.length
            ? "<p><strong>Unavailable checks:</strong> " + escapeText(skipped.join("; ")) + "</p>"
            : "";
          const coverageText = incomplete
            ? "<p><strong>Scan coverage is " + escapeText(coverage.state || "incomplete") + ":</strong> " + escapeText(coverage.completed_percent ?? "—") + "% of applicable checks completed. Install or repair missing scanners, then scan again.</p>"
            : "<p>All applicable checks completed. Review the scan scope and report before drawing conclusions.</p>";
          return '<div class="empty-state"><strong>No findings were reported by the checks that ran.</strong><p>This does not establish that the repository is secure.</p>' + coverageText + skippedText + '<p>See the Overview page for the full scanner status and coverage breakdown.</p><button class="button button-primary" type="button" data-go="scans">Run another scan</button></div>';
        })();
  }
  function renderPaths() {
    $("#candidate-list").innerHTML = state.paths.length ? state.paths.map((item) => {
      const triage = item.triage || {};
      const evidence = (item.evidence || []).map((entry) => `<li>${escapeText(entry.title)} <span class="finding-state">· ${escapeText(entry.severity)}</span></li>`).join("");
      return `<article class="candidate-card"><div class="candidate-top"><div><span class="severity-tag warning">${escapeText(triage.priority || "review")} priority</span><h3>${escapeText(item.title)}</h3><div class="finding-location">${escapeText(item.file)}</div></div><div class="candidate-score">${escapeText(triage.score ?? "—")}<small>TRIAGE SCORE / 100</small></div></div><div class="category-pills">${(item.categories || []).map((category) => `<span>${escapeText(category)}</span>`).join("")}</div><p>${escapeText(item.correlation_basis)} Confidence: ${escapeText(item.confidence)}.</p><details><summary>Evidence (${(item.evidence || []).length} findings)</summary><ul>${evidence}</ul></details></article>`;
    }).join("") : '<div class="panel empty-state">No candidate chains were identified by the current correlation rules. This is not proof that the repository is secure.</div>';
  }
  async function refreshHistory() {
    try {
      const data = await api("/api/scans");
      state.scans = data.scans || [];
      if (!state.latestId && state.scans.length) {
        const completed = state.scans.find((item) => item.status === "completed");
        if (completed) await loadScan(completed.id);
      }
      renderOverview();
    } catch (error) { toast(error.message); }
  }
  async function loadScan(id) {
    const job = await api(`/api/scans/${encodeURIComponent(id)}`);
    if (job.status !== "completed") return job;
    state.latestId = id;
    state.latest = job.result;
    state.findings = job.findings || job.result.findings || [];
    state.paths = job.result.attack_paths?.candidates || [];
    renderOverview();
    renderFindings();
    renderPaths();
    return job;
  }
  async function pollScan(id) {
    state.polling = true;
    $("#progress-panel").classList.remove("hidden");
    $("#progress-title").textContent = "Scanning repository…";
    $("#progress-detail").textContent = "RepoSentinel is analyzing the selected project.";
    $("#progress-status").textContent = "QUEUED";
    const start = Date.now();
    try {
      while (Date.now() - start < 15 * 60 * 1000) {
        const job = await api(`/api/scans/${encodeURIComponent(id)}`);
        $("#progress-status").textContent = String(job.status).toUpperCase();
        $("#progress-title").textContent = job.status === "downloading"
          ? "Downloading GitHub snapshot…"
          : job.status === "queued"
            ? "Waiting for another scan to finish…"
            : (job.stage || "Preparing security checks");
        $("#progress-detail").textContent = job.status === "downloading"
          ? "Retrieving the repository archive. Source files remain on this computer after download."
          : (job.downloaded_files
            ? `${job.downloaded_files.toLocaleString()} files downloaded · ${job.target}`
            : (job.target || "Analyzing repository files and security configuration."));
        $("#progress-elapsed").textContent = `${Math.floor((Date.now() - start) / 1000)} seconds`;
        if (job.status === "completed") {
          await loadScan(id);
          $("#progress-title").textContent = "Scan completed";
          $("#progress-detail").textContent = `${job.result.finding_count} findings detected. Review the results below.`;
          $("#progress-panel .spinner").style.display = "none";
          $("#progress-panel .progress-track span").style.animation = "none";
          $("#progress-panel .progress-track span").style.width = "100%";
          $("#start-scan").disabled = false;
          $("#start-scan").innerHTML = "<span>⌕</span> Start security scan";
          toast("Scan completed successfully.");
          setTimeout(() => $("#progress-panel").classList.add("hidden"), 6000);
          await refreshHistory();
          setView("overview");
          return;
        }
        if (job.status === "failed") throw new Error(job.error || "The scan failed.");
        await new Promise((resolve) => setTimeout(resolve, 1200));
      }
      throw new Error("The scan is taking longer than expected. Check the scan history shortly.");
    } catch (error) {
      $("#progress-title").textContent = "Scan could not complete";
      $("#progress-detail").textContent = error.message;
      $("#progress-status").textContent = "ERROR";
      $("#progress-panel .spinner").style.display = "none";
      $("#start-scan").disabled = false;
      $("#start-scan").innerHTML = "<span>⌕</span> Try again";
      toast(error.message);
    } finally { state.polling = false; }
  }
  $("#scan-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (state.polling) return;
    const button = $("#start-scan");
    button.disabled = true;
    button.textContent = "Starting scan…";
    $("#progress-panel").classList.remove("hidden");
    $("#progress-panel .spinner").style.display = "block";
    $("#progress-panel .progress-track span").style.animation = "";
    $("#progress-title").textContent = "Submitting scan";
    try {
      const job = await api("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...(sourceMode === "github"
            ? { github_url: $("#github-url").value.trim(), github_token: $("#github-token").value }
            : { path: $("#repo-path").value.trim() }),
          profile: $("#profile").value,
          local_only: $("#local-only").checked
        })
      });
      state.latestId = job.id;
      if (sourceMode === "github") $("#github-token").value = "";
      $("#progress-detail").textContent = job.target;
      await pollScan(job.id);
    } catch (error) {
      button.disabled = false;
      button.innerHTML = "<span>⌕</span> Start security scan";
      $("#progress-panel").classList.add("hidden");
      toast(error.message);
    }
  });
  $("#finding-search").addEventListener("input", renderFindings);
  $("#severity-filter").addEventListener("change", renderFindings);
  $("#state-filter").addEventListener("change", renderFindings);

  function download(filename, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    anchor.click();
    URL.revokeObjectURL(url);
  }
  $("#download-json").addEventListener("click", () => {
    if (!state.latest) return toast("Complete a scan before exporting a report.");
    download("reposentinel-report.json", JSON.stringify(state.latest, null, 2), "application/json");
  });
  $("#download-html").addEventListener("click", async () => {
    if (!state.latestId) return toast("Complete a scan before exporting a report.");
    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(state.latestId)}/report?format=html`);
      if (!response.ok) throw new Error("HTML report could not be generated.");
      download("reposentinel-report.html", await response.text(), "text/html");
    } catch (error) { toast(error.message); }
  });

  checkHealth();
  refreshHistory();
})();
