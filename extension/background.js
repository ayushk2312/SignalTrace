// background.js - talks to the Flask API (content scripts cannot call localhost directly)
const DEFAULT_API = "http://127.0.0.1:5000";

async function settings() {
  const stored = await chrome.storage.local.get(["apiBase", "extensionToken"]);
  return { apiBase: (stored.apiBase || DEFAULT_API).replace(/\/$/, ""), extensionToken: stored.extensionToken || "" };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "ANALYZE") {
    settings().then(({ apiBase, extensionToken }) => {
      if (!extensionToken) throw new Error("Connect the extension with a key from website Settings.");
      return fetch(`${apiBase}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${extensionToken}` },
      body: JSON.stringify(msg.payload)
      });
    })
      .then(async (r) => { if (!r.ok) { const error = await r.json().catch(() => ({})); if (r.status === 401) await chrome.storage.local.remove("extensionToken"); throw new Error(error.error || `Analysis failed (${r.status}).`); } return r.json(); })
      .then((data) => {
        const savedSummary = {
          db_id: data.db_id, case_id: data.case_id, subject: data.subject,
          level: data.level, label: data.label, score: data.score, threat_type: data.threat_type,
          ai: { provider: data.ai && data.ai.provider, model: data.ai && data.ai.model, risk_score: data.ai && data.ai.risk_score, summary: data.ai && data.ai.summary },
          forensic: { rule_score: data.forensic && data.forensic.rule_score, indicators: (data.forensic && data.forensic.indicators || []).slice(0, 20).map((item) => ({ title: String(item.title || "").slice(0, 160) })) },
          reasons: (data.reasons || []).slice(0, 5), recommendations: (data.recommendations || []).slice(0, 5)
        };
        chrome.storage.local.set({ lastResult: savedSummary });
        sendResponse({ ok: true, data });
      })
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true; // keep the channel open for the async response
  }
  if (msg.type === "CHECK_TOKEN") {
    settings().then(({ apiBase }) => fetch(`${apiBase}/api/auth/extension/check`, {
      headers: { Authorization: `Bearer ${msg.token || ""}` }
    })).then(async (r) => {
      const data = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(data.error || "Key was rejected.");
      sendResponse({ ok: true, data });
    }).catch((err) => sendResponse({ ok: false, error: String(err.message || err) }));
    return true;
  }
  if (msg.type === "HEALTH") {
    settings().then(({ apiBase }) => fetch(`${apiBase}/health`))
      .then((r) => r.json())
      .then((data) => sendResponse({ ok: true, data }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
});
