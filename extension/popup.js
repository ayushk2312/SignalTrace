"use strict";
const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const LOCAL_DASHBOARD = "http://127.0.0.1:5000";
const $ = (id) => document.getElementById(id);
const safeLevel = (level) => ["High", "Medium", "Low"].includes(level) ? level : "Low";
let connected = false;

chrome.storage.local.get(["apiBase", "extensionToken"], ({ apiBase, extensionToken }) => {
  $("api-base").value = apiBase || LOCAL_DASHBOARD;
  connected = Boolean(extensionToken);
  if (extensionToken) $("extension-key").placeholder = "Connected key saved · paste to replace";
});
$("connect").onclick = async () => {
  const apiBase = $("api-base").value.trim().replace(/\/$/, "");
  const token = $("extension-key").value.trim();
  const status = $("status");
  try {
    if (!/^https?:\/\//i.test(apiBase) || !token) throw new Error("Enter the website address and the extension key.");
    const parsed = new URL(apiBase);
    if (parsed.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(parsed.hostname)) throw new Error("Use HTTPS for a public server. HTTP is allowed only on this computer.");
    await chrome.storage.local.set({ apiBase });
    chrome.runtime.sendMessage({ type: "CHECK_TOKEN", token }, async (response) => {
      if (!response || !response.ok) { status.className = "offline"; status.textContent = response?.error || "Could not validate key."; return; }
      await chrome.storage.local.set({ extensionToken: token });
      connected = true;
      $("extension-key").value = "";
      status.className = "online";
      status.textContent = `Connected as ${response.data.email}`;
    });
  } catch (error) { status.className = "offline"; status.textContent = error.message; }
};
$("disconnect").onclick = async () => {
  await chrome.storage.local.remove(["extensionToken", "lastResult"]);
  connected = false;
  $("extension-key").value = "";
  $("extension-key").placeholder = "Paste key from website Settings";
  $("status").className = "offline";
  $("status").textContent = "Disconnected · revoke the key in website Settings to invalidate it";
  $("result").innerHTML = `<div class="empty"><strong>Extension disconnected</strong><p>This browser no longer has the key or saved result summary.</p></div>`;
};

$("dash").onclick = () => chrome.storage.local.get(["lastResult", "apiBase"], ({ lastResult: r, apiBase }) =>
  chrome.tabs.create({ url: (apiBase || LOCAL_DASHBOARD) + (r && r.db_id ? "/#/case/" + encodeURIComponent(r.db_id) : "/#/analyze") }));
$("overview").onclick = () => chrome.storage.local.get("apiBase", ({ apiBase }) => chrome.tabs.create({ url: (apiBase || LOCAL_DASHBOARD) + "/#/overview" }));

chrome.runtime.sendMessage({ type: "HEALTH" }, (resp) => {
  const status = $("status");
  if (resp && resp.ok) {
    status.className = "online";
    if (!status.textContent.startsWith("Connected as") && !status.textContent.startsWith("Disconnected")) status.textContent = !connected ? "Service reachable · connect your extension key" : resp.data.ai?.configured ? "Connected · local generative AI ready" : "Connected · start local Ollama model";
  } else {
    status.className = "offline";
    status.textContent = "Analysis service offline · start python api.py";
  }
});

chrome.storage.local.get("lastResult", ({ lastResult: r }) => {
  const box = $("result");
  if (!r) {
    box.innerHTML = `<div class="empty"><div class="empty-icon" aria-hidden="true">⌕</div><strong>No email checked yet</strong><p>Open an email in Gmail or Outlook, then choose <b>Scan this email</b>. The extension will wait for your click before sending message data.</p></div>`;
    $("dash").textContent = "Open analysis workspace";
    return;
  }
  const level = safeLevel(r.level);
  const ai = r.ai && Number.isFinite(Number(r.ai.risk_score)) ? String(r.ai.risk_score) + "/100" : "n/a";
  const forensicScore = r.forensic && Number.isFinite(Number(r.forensic.rule_score)) ? r.forensic.rule_score : "n/a";
  const indicatorCount = r.forensic && Array.isArray(r.forensic.indicators) ? r.forensic.indicators.length : 0;
  const reasons = (r.reasons || []).slice(0, 3).map((x) => `<li>${esc(x)}</li>`).join("");
  const recommendations = (r.recommendations || []).slice(0, 2).map((x) => `<li>${esc(x)}</li>`).join("");
  const color = level === "High" ? "#c83d52" : level === "Medium" ? "#c67b1c" : "#23856a";
  box.innerHTML = `
    <p class="email-subject">${esc(r.subject || "(no subject)")}</p>
    <section class="score-row"><div><div class="score-caption">FINAL RISK SCORE</div><div class="score">${esc(r.score)}<small>/100</small></div></div><span class="pill ${level}">${esc(r.label || level)}</span></section>
    <div class="bar" aria-label="Risk score ${esc(r.score)} out of 100"><i style="width:${Math.max(0, Math.min(100, Number(r.score) || 0))}%;background:${color}"></i></div>
    <section class="metrics" aria-label="Analysis signals"><div class="metric"><b>${esc(ai)}</b><small>Local AI risk</small></div><div class="metric"><b>${esc(forensicScore)}</b><small>Forensic score</small></div><div class="metric"><b>${indicatorCount}</b><small>Recorded findings</small></div></section>
    ${r.ai && r.ai.summary ? `<p class="muted">${esc(r.ai.summary)}</p>` : ""}
    <div class="section-title">Why this was flagged</div>${reasons ? `<ul>${reasons}</ul>` : `<p class="muted">No high-priority reasons were returned.</p>`}
    <div class="section-title">Suggested next step</div>${recommendations ? `<ul>${recommendations}</ul>` : `<p class="muted">Review the email details in the dashboard.</p>`}
    <div class="case-id"><span>${esc(r.case_id || "Case pending")}</span><span>${esc(r.threat_type || "Email analysis")}</span></div>`;
  $("dash").textContent = "Open case investigation";
});
