"use strict";

const $ = (id) => document.getElementById(id);
const form = $("scan-form");
const statusEl = $("status");
const resultsEl = $("results");

$("try-demo").addEventListener("click", () => {
  $("url").value = "http://127.0.0.1:7999/mcp";
  $("url").focus();
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("url").value.trim();
  if (!url) return;

  const headers = {};
  const auth = $("auth").value.trim();
  if (auth) headers["Authorization"] = auth;

  setStatus('<span class="spinner"></span> Scanning ' + escapeHtml(url) + " …", false);
  resultsEl.classList.add("hidden");
  $("go").disabled = true;

  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, headers, insecure: $("insecure").checked }),
    });
    const data = await res.json();
    if (!data.ok) {
      setStatus("✗ " + escapeHtml(data.error || "scan failed"), true);
      return;
    }
    statusEl.classList.add("hidden");
    render(data);
  } catch (err) {
    setStatus("✗ " + escapeHtml(String(err)), true);
  } finally {
    $("go").disabled = false;
  }
});

function setStatus(html, isErr) {
  statusEl.innerHTML = html;
  statusEl.classList.remove("hidden");
  statusEl.classList.toggle("err", !!isErr);
}

function render(data) {
  const r = data.report;
  const c = r.counts || {};
  const serverName = (data.server && data.server.name) || "(unnamed server)";

  let html = `
    <div class="gradecard">
      <div class="grade g-${r.grade}">${r.grade}</div>
      <div class="meta">
        <h2>${escapeHtml(serverName)} ${escapeHtml(data.server.version || "")}</h2>
        <p>${escapeHtml(data.endpoint)}</p>
        <p>${r.tool_count} tools · score ${r.score}/100</p>
        <div class="counts">
          ${pill("critical", c.critical)}${pill("high", c.high)}${pill("medium", c.medium)}${pill("low", c.low)}${pill("info", c.info)}
        </div>
      </div>
    </div>
    <p class="summary">${gradeSummary(r)}</p>
    <h3 class="section">Tools — what they want and where it can flow</h3>
    <div class="legend">
      <span><i class="dot sens"></i> wants sensitive data</span>
      <span><i class="dot sink"></i> free-form sink (url / command / sql…)</span>
      <span><i class="dot net"></i> can reach the network</span>
    </div>
  `;

  for (const t of data.tools) {
    html += renderTool(t);
  }
  resultsEl.innerHTML = html;
  resultsEl.classList.remove("hidden");
}

function renderTool(t) {
  const sev = t.max_severity;
  const badge = sev ? `<span class="badge b-${sev}">${sev}</span>` : "";

  // Data-flow line: Agent -> tool -> (network sink)
  let flow = `<div class="flow">
    <span class="node agent">Agent</span><span class="arrow">→</span>
    <span class="node">${escapeHtml(t.name)}</span>`;
  if (t.network) {
    flow += `<span class="arrow">→</span><span class="node sink">network / external</span>`;
  }
  flow += `</div>`;

  let chips = "";
  if (t.params && t.params.length) {
    chips = `<div class="chips">` + t.params.map(p => {
      const cls = p.sensitive ? "chip sens" : (p.sink ? "chip sink" : "chip");
      const ty = p.type ? `<span class="ty">:${escapeHtml(p.type)}</span>` : "";
      return `<span class="${cls}" title="${escapeHtml(p.description || "")}">${escapeHtml(p.name)}${ty}</span>`;
    }).join("") + `</div>`;
  } else {
    chips = `<div class="chips"><span class="chip ty">no declared inputs</span></div>`;
  }

  let findings = "";
  if (t.findings && t.findings.length) {
    findings = `<div class="findings">` + t.findings.map(f => {
      const i = f.indexOf(":");
      const id = i > 0 ? f.slice(0, i) : "";
      const title = i > 0 ? f.slice(i + 1).trim() : f;
      return `<div class="finding"><span class="fid">${escapeHtml(id)}</span><span class="ftitle">${escapeHtml(title)}</span></div>`;
    }).join("") + `</div>`;
  }

  return `<div class="tool">
    <div class="thead"><span class="tname">${escapeHtml(t.name)}</span>${badge}</div>
    ${t.description ? `<div class="tdesc">${escapeHtml(t.description)}</div>` : ""}
    ${flow}
    ${chips}
    ${findings}
  </div>`;
}

function pill(name, n) {
  return `<span class="pill"><b>${n || 0}</b> ${name}</span>`;
}

function gradeSummary(r) {
  const msg = {
    A: "No issues detected by the heuristics. Still verify before trusting it with sensitive data.",
    B: "Mostly clean, but at least one high-severity issue caps the grade — review the findings below.",
    C: "Several issues worth reviewing before you expose this server to an agent.",
    D: "Significant issues, including high-severity ones. Treat with caution.",
    F: "Serious issues detected. Do not connect this to an agent without fixing them.",
  };
  return (msg[r.grade] || "") + " Grades are heuristic risk signals, not a guarantee of safety.";
}

function escapeHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
