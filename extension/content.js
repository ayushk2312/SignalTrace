// content.js - asks before sending any email content for analysis.
const LOCAL_DASHBOARD = "http://127.0.0.1:5000";
const IS_GMAIL = location.hostname.includes("mail.google.com");
let lastSignature = "";
let lastResult = null;
let timer = null;

// Email content is untrusted: always escape before putting it into the page.
function esc(t) {
  return String(t).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function unwrap(href) {
  try {
    const u = new URL(href);
    if (u.hostname.endsWith("google.com") && u.pathname === "/url") {
      return u.searchParams.get("q") || u.searchParams.get("url") || href;
    }
  } catch (e) {}
  return href;
}

function collectLinks(el) {
  return [...el.querySelectorAll("a[href]")]
    .map((a) => ({ text: (a.innerText || "").trim(), href: unwrap(a.href) }))
    .filter((l) => l.href.startsWith("http"))
    .slice(0, 40);
}

function extractGmail() {
  const bodies = document.querySelectorAll("div.a3s.aiL, div.a3s");
  if (!bodies.length) return null;
  const bodyEl = bodies[bodies.length - 1];            // newest opened message in the thread
  const senders = document.querySelectorAll("span.gD");
  const s = senders.length ? senders[senders.length - 1] : null;
  const subject = (document.querySelector("h2.hP") || {}).innerText || document.title;
  return {
    bodyEl,
    payload: {
      client: "gmail",
      sender_name: s ? s.getAttribute("name") || s.innerText : "",
      sender_email: s ? s.getAttribute("email") || "" : "",
      subject,
      body: bodyEl.innerText.slice(0, 20000),
      links: collectLinks(bodyEl),
      ai_consent: true
    }
  };
}

function extractOutlook() {
  const bodyEl =
    document.querySelector("#UniqueMessageBody") ||
    document.querySelector("div[aria-label='Message body']") ||
    document.querySelector("div[role='document']");
  if (!bodyEl || bodyEl.innerText.trim().length < 5) return null;
  const subjEl = document.querySelector("div[role='heading'][aria-level='2']") ||
                 document.querySelector("span.JdFsz");
  const fromEl = document.querySelector("[aria-label^='From:']") ||
                 document.querySelector("span[title*='@']");
  const fromText = fromEl ? (fromEl.getAttribute("title") || fromEl.innerText || "") : "";
  const emailMatch = fromText.match(/[\w.+-]+@[\w-]+\.[\w.-]+/);
  return {
    bodyEl,
    payload: {
      client: "outlook",
      sender_name: fromText.replace(/<.*>/, "").replace("From:", "").trim(),
      sender_email: emailMatch ? emailMatch[0] : "",
      subject: subjEl ? subjEl.innerText : document.title,
      body: bodyEl.innerText.slice(0, 20000),
      links: collectLinks(bodyEl),
      ai_consent: true
    }
  };
}

function showBanner(bodyEl, cls, html) {
  let b = document.getElementById("pg-banner");
  if (!b) {
    b = document.createElement("div");
    b.id = "pg-banner";
  }
  b.className = cls;
  b.innerHTML = html;
  if (bodyEl.parentElement && b.nextSibling !== bodyEl) {
    bodyEl.parentElement.insertBefore(b, bodyEl);
  }
  const btn = b.querySelector("#pg-open");
  if (btn) btn.onclick = () => chrome.storage.local.get("apiBase", ({ apiBase }) => window.open((apiBase || LOCAL_DASHBOARD) + (lastResult && lastResult.db_id ? "/#/case/" + lastResult.db_id : ""), "_blank", "noopener"));
}

function renderResult(bodyEl, r) {
  const cls = { High: "pg-high", Medium: "pg-medium", Low: "pg-low" }[r.level];
  const icon = { High: "🚨", Medium: "⚠️", Low: "✅" }[r.level];
  const reasons = (r.reasons || []).slice(0, 4).map((x) => `<li>${esc(x)}</li>`).join("");
  showBanner(bodyEl, cls, `
    <div class="pg-title">${icon} ${esc(r.label)} — risk ${esc(r.score)}/100 · ${esc(r.threat_type)}</div>
    ${reasons ? `<ul>${reasons}</ul>` : ""}
    <div>Case ${esc(r.case_id)} <button id="pg-open">Open forensic dashboard</button></div>`);
}

async function scan() {
  const found = IS_GMAIL ? extractGmail() : extractOutlook();
  if (!found) return;
  const { bodyEl, payload } = found;
  const signature = payload.subject + "|" + payload.sender_email + "|" + payload.body.length + "|" + payload.body.slice(0, 120);

  if (signature === lastSignature) {                       // same email: just restore banner if Gmail removed it
    if (lastResult && !document.getElementById("pg-banner")) renderResult(bodyEl, lastResult);
    return;
  }
  lastSignature = signature;
  lastSignature = signature;
  lastResult = null;
  showBanner(bodyEl, "pg-wait", "<div class='pg-title'>SignalTrace is ready</div><div>Clicking sends the sender, subject, visible message text, and links to your SignalTrace server for local Ollama AI analysis and saves the result in your account.</div><button id='pg-scan'>Scan this email</button>");
  const button = document.querySelector("#pg-banner #pg-scan");
  if (button) button.onclick = () => {
    button.disabled = true;
    showBanner(bodyEl, "pg-wait", "<div class='pg-title'>🔎 Analysing after your request…</div>");
    chrome.runtime.sendMessage({ type: "ANALYZE", payload }, (resp) => {
      if (chrome.runtime.lastError || !resp || !resp.ok) {
        showBanner(bodyEl, "pg-wait", `<div class='pg-title'>Analysis could not finish</div><div>${esc(resp && resp.error || "Extension background service unavailable")}</div><button id='pg-retry'>Try again</button>`);
        lastSignature = "";
        const retry = document.querySelector("#pg-banner #pg-retry");
        if (retry) retry.onclick = scan;
        return;
      }
      lastResult = resp.data;
      renderResult(bodyEl, resp.data);
    });
  };
}

// Gmail/Outlook are single-page apps: detect an opened message, but wait for a click to transmit it.
new MutationObserver(() => {
  clearTimeout(timer);
  timer = setTimeout(scan, 1200);
}).observe(document.body, { childList: true, subtree: true });
