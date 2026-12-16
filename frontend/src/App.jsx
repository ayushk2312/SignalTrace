import React, { useCallback, useEffect, useState } from 'react';

const navItems = [
  ['overview', 'Overview', '▦'], ['analyze', 'Analyze email', '⌕'],
  ['cases', 'Investigations', '◷'], ['settings', 'Settings', '⚙'], ['downloads', 'Downloads', '⇩'],
];
const levels = { High: 'High risk', Medium: 'Suspicious', Low: 'Lower risk', Info: 'Needs review' };

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (options.body && !(options.body instanceof FormData) && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  const method = String(options.method || 'GET').toUpperCase();
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
    const csrfResponse = await fetch('/api/csrf', { credentials: 'same-origin', cache: 'no-store' });
    if (!csrfResponse.ok) throw new Error('Your session expired. Sign in again.');
    headers.set('X-CSRF-Token', (await csrfResponse.json()).csrf_token);
  }
  const response = await fetch(path, { ...options, headers, credentials: 'same-origin', cache: 'no-store' });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || body.message || `Request failed (${response.status}).`);
  return body;
}
const send = (path, body, method = 'POST') => api(path, { method, body: JSON.stringify(body) });
const prettyDate = value => value ? new Date(String(value).replace(' ', 'T') + (String(value).endsWith('Z') ? '' : 'Z')).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }) : 'Just now';
const riskClass = level => `risk-${String(level || 'Info').toLowerCase()}`;
const shortName = user => user?.display_name || user?.email?.split('@')[0] || 'Analyst';
function pageFromLocation() {
  const route = location.hash.replace(/^#\/?/, '');
  if (route.startsWith('case/')) return 'case';
  const page = route.split('/')[0];
  if (['overview', 'analyze', 'cases', 'settings', 'downloads', 'privacy', 'terms'].includes(page)) return page;
  if (location.pathname === '/privacy') return 'privacy';
  if (location.pathname === '/terms') return 'terms';
  return 'overview';
}

export default function App() {
  const [user, setUser] = useState(null);
  const [page, setPage] = useState(pageFromLocation);
  const [theme, setTheme] = useState(() => localStorage.getItem('signaltrace-theme') || 'light');
  const [toast, setToast] = useState('');
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem('signaltrace-theme', theme); }, [theme]);
  useEffect(() => {
    const onHash = () => setPage(pageFromLocation());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);
  useEffect(() => {
    let alive = true;
    api('/api/auth/me').then(result => { if (alive) setUser(result); }).catch(() => { if (alive) setUser(null); });
    return () => { alive = false; };
  }, []);
  const notify = useCallback((message, error = false) => {
    setToast({ message, error }); window.clearTimeout(notify.timer);
    notify.timer = window.setTimeout(() => setToast(''), 3600);
  }, []);
  const navigate = view => { location.hash = `#/${view}`; setPage(view); };
  const signedIn = result => { setUser(result); navigate('overview'); setRefreshKey(n => n + 1); };
  const logout = async () => { try { await send('/api/auth/logout', {}); setUser(null); setPage('overview'); location.hash = ''; } catch (error) { notify(error.message, true); } };

  if (!user && ['privacy', 'terms'].includes(page)) return <div className="auth-form-wrap"><LegalPage kind={page}/></div>;
  if (!user) return <Auth onSignedIn={signedIn} notify={notify} />;
  return <div className="shell">
    <aside className="sidebar">
      <a className="brand" href="#/overview" onClick={() => navigate('overview')}><span className="brand-mark">S</span><span>SignalTrace<small>EMAIL SECURITY OPERATIONS</small></span></a>
      <div className="workspace-tag">WORKSPACE <span className="connection-dot"/> LOCAL / PRIVATE</div>
      <nav aria-label="Main navigation">{navItems.map(([key, title, icon]) => <button key={key} aria-label={title} title={title} className={`nav-item ${page === key || (page === 'case' && key === 'cases') ? 'active' : ''}`} onClick={() => navigate(key)}><span>{icon}</span>{title}</button>)}</nav>
      <div className="sidebar-bottom"><div className="sidebar-note"><span className="eyebrow">ANALYST FIRST</span><p>AI assists triage. You verify the evidence and make the decision.</p></div><div className="user-row"><Avatar name={shortName(user)}/><div><b>{shortName(user)}</b><small>{user.email}</small></div></div></div>
    </aside>
    <main className="main-area">
      <header className="topbar"><div><span className="breadcrumb">SignalTrace <i>/</i> {page === 'case' ? 'Investigation' : navItems.find(item => item[0] === page)?.[1] || 'Overview'}</span><h1>{page === 'case' ? 'Investigation details' : navItems.find(item => item[0] === page)?.[1] || 'Overview'}</h1></div><div className="topbar-actions"><span className="service-pill"><i className="connection-dot"/> Secure workspace</span><button className="icon-button" aria-label="Switch theme" onClick={() => setTheme(theme === 'light' ? 'dark' : 'light')}>{theme === 'light' ? '◐' : '☼'}</button><button className="button button-quiet" onClick={logout}>Sign out</button></div></header>
      <div className="page-wrap">
        {page === 'overview' && <Overview key={refreshKey} user={user} notify={notify} onAnalyze={() => navigate('analyze')} onOpen={id => { window.location.hash = `#/case/${id}`; setPage('case'); }} />}
        {page === 'analyze' && <Analyze notify={notify} onComplete={result => { setRefreshKey(n => n + 1); window.location.hash = `#/case/${result.db_id}`; setPage('case'); }} />}
        {page === 'cases' && <Cases onOpen={id => { window.location.hash = `#/case/${id}`; setPage('case'); }} />}
        {page === 'case' && <CaseDetail id={location.hash.split('/')[2]} notify={notify} />}
        {['settings','downloads'].includes(page) && <Settings downloads={page === 'downloads'} user={user} onUser={setUser} notify={notify} />}
        {page === 'privacy' && <LegalPage kind="privacy" />}
        {page === 'terms' && <LegalPage kind="terms" />}
      </div>
      <footer className="footer"><span>SignalTrace</span><span>Evidence-led email security · Human review required</span><span><a href="#/privacy">Privacy</a> · <a href="#/terms">Terms</a> · <a href="mailto:ayushkumar2312x@gmail.com?subject=SignalTrace%20Support">Support</a></span></footer>
    </main>
    {toast && <div className={`toast ${toast.error ? 'toast-error' : ''}`} role="status">{toast.message}</div>}
  </div>;
}

function Avatar({ name }) { return <span className="avatar">{String(name || 'A').split(/[\s@._-]/).filter(Boolean).slice(0, 2).map(x => x[0]).join('').toUpperCase()}</span>; }

function Auth({ onSignedIn, notify }) {
  const [mode, setMode] = useState('login'), [busy, setBusy] = useState(false), [error, setError] = useState('');
  async function submit(event) {
    event.preventDefault(); setBusy(true); setError('');
    const data = new FormData(event.currentTarget);
    if (mode === 'register' && data.get('password') !== data.get('confirm_password')) { setError('The passwords do not match.'); setBusy(false); return; }
    const payload = { email: data.get('email'), password: data.get('password') };
    if (mode === 'register') payload.display_name = data.get('display_name');
    try {
      const result = await send(mode === 'register' ? '/api/auth/register' : '/api/auth/login', payload);
      if (result.user) { onSignedIn(result.user); return; }
      setMode('login'); notify(result.message || 'If verification is required, check your email.');
    } catch (issue) { setError(issue.message); } finally { setBusy(false); }
  }
  return <div className="auth-screen"><section className="auth-story"><a className="brand brand-inverse" href="#/"><span className="brand-mark">S</span><span>SignalTrace<small>EMAIL SECURITY OPERATIONS</small></span></a><div className="auth-story-content"><span className="eyebrow">AI-POWERED EMAIL THREAT TRIAGE</span><h1>Investigate the message.<br/><em>Understand the evidence.</em></h1><p>Bring generative AI analysis and email forensics into one clear case workspace.</p><div className="auth-feature"><b>01</b><span><strong>Generative analysis</strong><small>Structured triage summary with evidence and suggested review actions.</small></span></div><div className="auth-feature"><b>02</b><span><strong>Forensic context</strong><small>Inspect sender, authentication claims, links, routing, and attachments.</small></span></div><div className="auth-feature"><b>03</b><span><strong>Human-led response</strong><small>Review every finding; AI output is a starting point, not a verdict.</small></span></div><p><a href="/downloads">Download the browser extension →</a></p></div><div className="auth-footnote">Private case workspace · User-initiated analysis</div></section><section className="auth-form-wrap"><form className="auth-card" onSubmit={submit}><div className="eyebrow">SIGNALTRACE ACCOUNT</div><h2>{mode === 'register' ? 'Create your workspace' : 'Welcome back'}</h2><p className="muted">{mode === 'register' ? 'Set up your analyst profile to begin.' : 'Sign in to continue your investigations.'}</p><div className="auth-switch"><button type="button" className={mode === 'login' ? 'selected' : ''} onClick={() => { setMode('login'); setError(''); }}>Sign in</button><button type="button" className={mode === 'register' ? 'selected' : ''} onClick={() => { setMode('register'); setError(''); }}>Create account</button></div>
    {mode === 'register' && <Field label="Your name" name="display_name" autoComplete="name" required minLength={2} maxLength={60} />}
    <Field label="Email address" name="email" type="email" autoComplete="username" required maxLength={254}/><Field label="Password" name="password" type="password" autoComplete={mode === 'login' ? 'current-password' : 'new-password'} required minLength={mode === 'register' ? 12 : undefined} maxLength={128}/>
    {mode === 'register' && <Field label="Confirm password" name="confirm_password" type="password" autoComplete="new-password" required minLength={12} maxLength={128}/>}<small className="field-note">Use at least 12 characters and do not reuse another password.</small>
    {error && <div className="inline-error" role="alert">{error}</div>}<button className="button button-primary full-button" disabled={busy}>{busy ? 'Please wait…' : mode === 'register' ? 'Create account' : 'Sign in'} <span>→</span></button><p className="auth-legal">By continuing, use only email content you are authorized to analyse. <a href="#/privacy">Privacy details</a></p></form></section></div>;
}

function Field({ label, name, ...props }) { return <label className="form-field"><span>{label}</span><input name={name} {...props}/></label>; }

function Overview({ user, notify, onAnalyze, onOpen }) {
  const [stats, setStats] = useState(null), [ai, setAi] = useState(null), [error, setError] = useState('');
  useEffect(() => { Promise.all([api('/api/stats'), api('/api/ai/status')]).then(([s, a]) => { setStats(s); setAi(a); }).catch(issue => setError(issue.message)); }, []);
  if (error) return <ErrorCard message={error}/>;
  if (!stats) return <Loading />;
  const k = stats.kpis || {};
  const hour = new Date().getHours(), greeting = hour < 12 ? 'Good morning' : hour < 17 ? 'Good afternoon' : 'Good evening';
  const records = stats.recent || [];
  const flagged = Number(k.high || 0) + Number(k.medium || 0);
  return <>
    <section className="welcome"><div><span className="eyebrow">YOUR SECURITY WORKSPACE · {new Date().toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric' })}</span><h2>{greeting}, {user.display_name || user.email.split('@')[0]}.</h2><p>Here is the current investigation picture for your account.</p></div><button className="button button-primary" onClick={onAnalyze}>＋ New analysis</button></section>
    <div className="stat-grid"><Stat label="Emails analysed" value={k.total || 0} detail="Saved investigations" icon="⌕"/><Stat label="Needs review" value={flagged} detail={`${k.open_cases || 0} open cases`} icon="⚑" tone="amber"/><Stat label="High risk" value={k.high || 0} detail="Review evidence before acting" icon="!" tone="red"/><Stat label="Average risk" value={`${Math.round(k.avg_score || 0)}`} detail="Score out of 100" icon="◉" tone="green"/></div>
    <div className="overview-grid"><section className="panel ai-panel"><div className="panel-heading"><div><span className="eyebrow">GENERATIVE AI SERVICE</span><h3>{ai?.configured ? 'Ready for analyst-led triage' : 'Local model setup required'}</h3></div><span className={`status-badge ${ai?.configured ? 'status-good' : 'status-warn'}`}><i/>{ai?.configured ? 'Connected' : 'Not connected'}</span></div><p>{ai?.configured ? `Configured provider: ${ai.provider} · ${ai.model}. Each email is analysed only after the user confirms.` : ai?.message || 'Start local Ollama and install the configured model to activate generative email analysis.'}</p><div className="ai-actions"><button className="button button-primary" onClick={onAnalyze}>Analyse an email <span>→</span></button><button className="button button-quiet" onClick={() => location.hash = '#/settings'}>Review setup</button></div><small>AI-generated content may be incorrect. Compare every statement with the original email and forensic observations.</small></section>
      <section className="panel"><div className="panel-heading"><div><span className="eyebrow">CASE DISTRIBUTION</span><h3>At a glance</h3></div><span className="subtle">{k.total || 0} total</span></div><RiskSplit kpis={k}/><div className="legend-list"><span><i className="dot dot-red"/>High risk <b>{k.high || 0}</b></span><span><i className="dot dot-amber"/>Suspicious <b>{k.medium || 0}</b></span><span><i className="dot dot-green"/>Lower risk <b>{k.low || 0}</b></span></div><div className="callout">Scores help prioritise review. They do not prove an email is safe or malicious.</div></section></div>
    <section className="panel recent-panel"><div className="panel-heading"><div><span className="eyebrow">ANALYST QUEUE</span><h3>Recent investigations</h3></div><button className="text-link" onClick={() => location.hash = '#/cases'}>View all →</button></div>{records.length ? <div className="case-list">{records.slice(0, 6).map(row => <button className="case-row" key={row.id} onClick={() => onOpen(row.id)}><span className={`case-score ${riskClass(row.level)}`}>{row.score}</span><span className="case-main"><b>{row.subject || '(No subject)'}</b><small>{row.sender || 'Unknown sender'} · {row.threat_type}</small></span><span className={`risk-tag ${riskClass(row.level)}`}>{levels[row.level] || row.level}</span><time>{prettyDate(row.timestamp)}</time><span className="row-arrow">↗</span></button>)}</div> : <Empty title="No investigations yet" body="Analyse a synthetic sample or paste an email you are authorised to review." action="Analyse an email" onAction={onAnalyze}/>}</section>
  </>;
}

function RiskSplit({ kpis }) { const total = Number(kpis.total) || 0; return <div className="risk-split" role="img" aria-label="Risk levels across saved cases">{[['high','red'],['medium','amber'],['low','green']].map(([key,tone]) => <i key={key} className={`split-${tone}`} style={{ width: `${total ? Math.max(0, Number(kpis[key] || 0) / total * 100) : 0}%` }}/>)}</div>; }
function Stat({ label, value, detail, icon, tone = 'blue' }) { return <article className="stat-card"><div className="stat-card-top"><span>{label}</span><i className={`stat-icon ${tone}`}>{icon}</i></div><strong>{value}</strong><small>{detail}</small></article>; }

function Analyze({ notify, onComplete }) {
  const [provider, setProvider] = useState(null), [busy, setBusy] = useState(false), [result, setResult] = useState(null), [error, setError] = useState('');
  const [mode, setMode] = useState('paste');
  useEffect(() => { api('/api/ai/status').then(setProvider).catch(() => setProvider({ configured: false, provider: 'Not configured' })); }, []);
  async function submit(event) {
    event.preventDefault(); setBusy(true); setError(''); setResult(null);
    const form = new FormData(event.currentTarget);
    const payload = { sender_name: form.get('sender_name'), sender_email: form.get('sender_email'), subject: form.get('subject'), body: form.get('body'), links: String(form.get('links') || '').split(/\n+/).map(href => href.trim()).filter(Boolean), source: 'dashboard', ai_consent: form.get('ai_consent') === 'on' };
    try { const report = await send('/api/analyze/text', payload); setResult(report); notify('Investigation saved. Review the AI assessment and evidence.'); }
    catch (issue) { setError(issue.message); }
    finally { setBusy(false); }
  }
  async function submitEml(event) {
    event.preventDefault(); setBusy(true); setError(''); setResult(null);
    try {
      const report = await api('/api/analyze/eml', { method: 'POST', body: new FormData(event.currentTarget) });
      setResult(report); notify('Email file analysed. Review the available evidence and coverage.');
    } catch (issue) { setError(issue.message); }
    finally { setBusy(false); }
  }
  return <div className="analyze-layout"><section className="panel"><div className="page-intro"><span className="eyebrow">NEW INVESTIGATION</span><h2>Analyse an email</h2><p>Paste message details, or upload the original .eml file to include available headers and attachment metadata.</p></div>
    <div className="analysis-mode-tabs" role="tablist" aria-label="Choose email input"><button type="button" role="tab" aria-selected={mode === 'paste'} className={mode === 'paste' ? 'active' : ''} onClick={() => { setMode('paste'); setError(''); }}>Paste details</button><button type="button" role="tab" aria-selected={mode === 'eml'} className={mode === 'eml' ? 'active' : ''} onClick={() => { setMode('eml'); setError(''); }}>Upload .eml</button></div>
    {mode === 'paste' ? <form onSubmit={submit} className="analysis-form"><div className="coverage-hint"><b>What this input contains</b><span>We can inspect pasted text and links. Full mail headers and attachment files are not included in this mode.</span></div><div className="form-grid"><Field label="Sender name" name="sender_name" maxLength={250}/><Field label="Sender email" name="sender_email" type="email" maxLength={320}/></div><Field label="Subject" name="subject" maxLength={500} required/><label className="form-field"><span>Email body</span><textarea name="body" rows="9" maxLength={12000} required placeholder="Paste the message text here…"/></label><label className="form-field"><span>Links (one per line)</span><textarea name="links" rows="3" placeholder="https://example.com"/></label>
      <label className="consent-box"><input name="ai_consent" type="checkbox" required/><span><b>Confirm local AI processing</b><small>The sender, subject, message text, links, and forensic observations are processed by Ollama on this SignalTrace server. Continue only if you are authorised to analyse the email. <a href="#/privacy">Read privacy details</a>.</small></span></label>
      {error && <div className="inline-error" role="alert">{error}</div>}<button className="button button-primary" disabled={busy || !provider?.configured}>{busy ? <><Spinner/> Analysing…</> : 'Run AI analysis →'}</button>{!provider?.configured && <p className="field-note">The AI provider is not configured yet. Visit Settings or contact the site administrator.</p>}
    </form> : <form onSubmit={submitEml} className="analysis-form"><div className="coverage-hint"><b>Richer source data</b><span>An .eml file can include headers, original link targets, and attachment names/hashes. Attachments are not opened or executed.</span></div><label className="form-field"><span>Choose an email file (.eml)</span><input name="file" type="file" accept=".eml,message/rfc822" required/><small className="field-note">One .eml file, up to 10 MB.</small></label><label className="consent-box"><input name="ai_consent" type="checkbox" required/><span><b>Confirm local AI processing</b><small>Email contents and extracted data will be sent to this SignalTrace server and processed by its local Ollama model. The case will be saved to your account.</small></span></label>{error && <div className="inline-error" role="alert">{error}</div>}<button className="button button-primary" disabled={busy || !provider?.configured}>{busy ? <><Spinner/> Analysing…</> : 'Analyse .eml file →'}</button></form>}
    </section><aside className="panel side-help"><span className="side-icon">✦</span><span className="eyebrow">WHAT HAPPENS NEXT</span><h3>AI assessment + forensic evidence</h3><ol><li><b>1</b><span>The AI model prepares a structured triage summary.</span></li><li><b>2</b><span>Forensic checks inspect only data present in your input. Missing data is marked clearly.</span></li><li><b>3</b><span>Review each finding and record your analyst decision.</span></li></ol><div className="callout">The model does not open links, execute attachments, or contact senders.</div></aside>
    {result && <section className="panel result-card"><Result report={result}/><div className="result-controls"><a className="button button-quiet" href={`/api/scan/${result.db_id}/report.pdf`}>Download PDF</a><button className="button button-primary" onClick={() => onComplete(result)}>Open case →</button></div></section>}
  </div>;
}

function Result({ report }) {
  const ai = report.ai || {}, forensic = report.forensic || {};
  const score = Number(report.score) || 0;
  const aiScore = Number(ai.risk_score);
  const ruleScore = Number(forensic.rule_score) || 0;
  const bodyAvailable = forensic.body_present ?? Boolean(report.body_preview);
  const hasHighAttachment = (forensic.indicators || []).some(item => item.category === 'Attachment' && item.severity === 'High');
  const isEmlSource = forensic.source_type === 'eml' || forensic.has_headers === true || String(report.source || '').toLowerCase().includes('.eml');
  const sourceName = String(report.source || '').toLowerCase();
  const fieldBasedSource = sourceName === 'dashboard' ? 'Pasted fields; original .eml not supplied' : /gmail|outlook|extension/.test(sourceName) ? 'Browser extension fields; original .eml not supplied' : 'Field-based input; original .eml not supplied';
  const overrides = report.score_breakdown?.overrides || [
    ...(ruleScore >= 70 ? ['High forensic rule score applies an 80-point minimum.'] : []),
    ...(hasHighAttachment ? ['A high-severity attachment indicator applies a 78-point minimum.'] : []),
  ];
  const scoreGap = Number.isFinite(aiScore) && Math.abs(aiScore - score) >= 20;
  const wordingConflict = Number.isFinite(aiScore) && aiScore < 40 && /\b(suspicious|phishing|malicious|unsafe)\b/i.test(ai.summary || '');
  const aiMentionsAttachment = /\battachments?\b/i.test([ai.summary, ...(ai.rationale || [])].join(' '));
  const attachmentClaimUnverified = aiMentionsAttachment && (!isEmlSource || !(forensic.attachments || []).length);
  const context = report.level === 'High'
    ? 'The combined AI and forensic signals indicate high risk. Verify the evidence before taking action.'
    : report.level === 'Medium'
      ? 'The combined signals need analyst review. The AI observations below are one input alongside the forensic evidence.'
      : 'The combined signals indicate lower risk. The AI may still mention reasons to be cautious; those observations do not mean the message was classified as a confirmed threat.';
  return <>
    <div className="result-head"><div><span className="eyebrow">FINAL PLATFORM SCORE</span><h2>{report.subject || 'Email assessment'}</h2><p>{report.case_id} · {prettyDate(report.timestamp)}</p><small className="score-order-note">This combined result appears first; the component scores and evidence below show how it was reached.</small></div><div className={`result-risk ${riskClass(report.level)}`}><strong>{score}</strong><span>/ 100 · {levels[report.level]}</span></div></div>
    <div className="result-scorebar"><i style={{ width: `${Math.min(100, Math.max(0, score))}%` }}/></div>
    <div className="assessment-context"><div><span className="eyebrow">WHAT THE FINAL SCORE MEANS</span><p>{context}</p><small>A score is a triage aid, not a probability, accuracy percentage, or proof that a message is safe.</small></div></div>
    <section className="case-review">
      <div className="score-components">
        <article><span>AI assessment · 45% <b>{ai.risk_score ?? '—'}/100</b></span><p>Message context and model observations</p></article>
        <article><span>Forensic rules · 55% <b>{forensic.rule_score ?? '—'}/100</b></span><p>Recorded matches in the supplied evidence</p></article>
      </div>
      {overrides.map(reason => <p key={reason}>{reason}</p>)}
      <h3>{report.threat_type === 'Legitimate / Low Risk' ? 'Authenticity unconfirmed' : report.threat_type}</h3>
      <p>{report.review?.summary}</p>
      {report.review && <div className="coverage-hint"><b>First action</b>{report.review.action}</div>}
      <h3>Forensic findings · {forensic.indicators?.length || 0}</h3>
      {(report.review?.items || forensic.indicators || []).map((item,index) =>
        <details key={index} open={index === 0}>
          <summary><span className={riskClass(item.severity)}>{item.severity} · {item.category}</span> {item.title}</summary>
          <p><strong>Observed evidence</strong>{item.evidence || item.detail}</p>
          {item.why && <p><strong>Why it matters</strong>{item.why}</p>}
          {item.action && <p><strong>Next check</strong>{item.action}</p>}
        </details>)}
      {!forensic.indicators?.length && <p>No scored indicators in the supplied evidence.</p>}
      <details><summary>Risk bands and interpretation</summary><p>0–39 Lower risk · 40–69 Suspicious · 70–100 High risk. Severity describes one finding. The final label uses the combined score after any minimum thresholds.</p></details>
    </section>
    {wordingConflict && <div className="consistency-note" role="status"><b>AI wording needs review</b><span>The model gave a low numeric estimate ({ai.risk_score}/100) but used stronger threat wording in its explanation. Treat that wording as uncertain; the overall platform result is based on the combined score and forensic evidence.</span></div>}
    {scoreGap && <div className="signal-gap-note" role="status"><b>AI and combined scores differ</b><span>The AI-only score is {aiScore}/100, while the final platform score is {score}/100. Read the AI rationale beside the rule indicators. A difference can happen when the model reacts to message wording but explicit technical indicators are limited.</span></div>}
    {attachmentClaimUnverified && <div className="consistency-note" role="status"><b>AI attachment claim could not be confirmed</b><span>{isEmlSource ? 'The parsed .eml contained no attachment to inspect, although the AI text mentions one.' : 'Attachment data was not included in this input, so the AI statement about an attachment cannot be verified here.'} Treat that AI statement as unverified and check the original message.</span></div>}
    <div className="result-summary"><span className="eyebrow">AI OBSERVATIONS</span><p>{ai.summary || 'No AI summary was returned.'}</p><small>Provider: {ai.provider || 'Not available'} · Model: {ai.model || 'Not available'} · This model note is not the final platform verdict.</small></div>
    <section className="coverage-panel"><div><span className="eyebrow">DATA COVERAGE</span><h3>What the analysis could check</h3><p>“Not supplied” means the analyzer could not examine that evidence; it does not mean the message passed that check.</p></div><div className="coverage-grid"><CoverageItem label="Message body" value={bodyAvailable ? 'Available and analysed' : 'Not available'} good={bodyAvailable}/><CoverageItem label="Original email file" value={isEmlSource ? 'An .eml file was parsed; header completeness is not verified' : fieldBasedSource} good={isEmlSource}/><CoverageItem label="Links" value={`${forensic.urls?.length || 0} URL(s) extracted from available text and checked`} good={bodyAvailable}/><CoverageItem label="Attachments" value={isEmlSource ? (forensic.attachments?.length ? `${forensic.attachments.length} file(s) inspected by name and hash` : 'Checked in the .eml; none found') : 'Not included in field-based input'} good={isEmlSource}/><CoverageItem label="SPF / DKIM / DMARC" value={isEmlSource ? `${forensic.auth?.spf || 'Not reported'} / ${forensic.auth?.dkim || 'Not reported'} / ${forensic.auth?.dmarc || 'Not reported'}` : 'Not checked; original headers unavailable'} good={isEmlSource}/><CoverageItem label="Mail routing" value={isEmlSource ? `${forensic.routing?.hop_count || 0} Received hop(s) found` : 'Not checked; original headers unavailable'} good={isEmlSource}/></div></section>
    <div className="result-columns"><section><h3>AI reasoning</h3><ul>{(ai.rationale || []).map((item, index) => <li key={index}>{item}</li>)}</ul><h3>Suggested review actions</h3><ul>{(ai.recommended_actions || []).map((item, index) => <li key={index}>{item}</li>)}</ul></section><section><h3>Evidence inventory</h3>{forensic.urls?.map((u,i)=><div className="evidence-item" key={i}><b>{u.host}</b><small>{u.flags.map(f=>f[1]).join(' · ') || 'No URL flags'}</small></div>)}{forensic.attachments?.map((f,i)=><div className="evidence-item" key={i}><b>{f.filename}</b><small>{f.verdict}</small></div>)}<p className="muted">See the PDF for routing details and recorded hashes.</p></section></div>
    <p className="disclaimer">AI analysis is generated from supplied content and may be wrong. Confirm each claim against the original message.</p>
  </>;
}

function CoverageItem({ label, value, good }) { return <div className="coverage-item"><span className={`coverage-state ${good ? 'present' : 'missing'}`}>{good ? 'Available' : 'Limited'}</span><b>{label}</b><small>{value}</small></div>; }

function Cases({ onOpen }) { const [rows, setRows] = useState(null), [q, setQ] = useState(''), [level, setLevel] = useState(''); const [error, setError] = useState('');
  useEffect(() => { const params = new URLSearchParams({ q, level }); api('/api/scans?' + params).then(setRows).catch(issue => setError(issue.message)); }, [q, level]);
  return <section className="panel"><div className="page-intro"><span className="eyebrow">CASE MANAGEMENT</span><h2>Investigations</h2><p>Search, review, and document email analyses saved to your account.</p></div><div className="filters"><input type="search" value={q} onChange={e => setQ(e.target.value)} placeholder="Search subject, sender, or case ID"/><select value={level} onChange={e => setLevel(e.target.value)}><option value="">All risk levels</option><option value="High">High risk</option><option value="Medium">Suspicious</option><option value="Low">Lower risk</option></select><a className="button button-quiet" href="/api/iocs.csv">Export indicators</a></div>{error && <ErrorCard message={error}/ >}{rows ? rows.length ? <div className="case-list case-list-table">{rows.map(row => <button className="case-row" key={row.id} onClick={() => onOpen(row.id)}><span className={`case-score ${riskClass(row.level)}`}>{row.score}</span><span className="case-main"><b>{row.subject || '(No subject)'}</b><small>{row.sender} · {row.case_id}</small></span><span className={`risk-tag ${riskClass(row.level)}`}>{levels[row.level] || row.level}</span><span className="status-label">{row.status}</span><time>{prettyDate(row.timestamp)}</time><span className="row-arrow">↗</span></button>)}</div> : <Empty title="No matching cases" body="Try another search or start a new analysis."/> : <Loading/>}</section>;
}

function CaseDetail({ id, notify }) { const [item, setItem] = useState(null), [error, setError] = useState(''); useEffect(() => { api(`/api/scan/${encodeURIComponent(id)}`).then(setItem).catch(issue => setError(issue.message)); }, [id]);
  async function save() { try { await send(`/api/scan/${item.db_id}/update`, { status: document.getElementById('case-status').value, notes: document.getElementById('case-notes').value }); notify('Case notes saved.'); } catch (issue) { notify(issue.message, true); } }
  if (error) return <ErrorCard message={error}/>; if (!item) return <Loading/>;
  return <><div className="page-intro"><button className="text-link" onClick={() => location.hash = '#/cases'}>← Back to investigations</button><span className="eyebrow">{item.sender?.address || 'Unknown sender'}</span></div><section className="panel"><Result report={item}/><div className="result-controls"><a className="button button-primary" href={`/api/scan/${item.db_id}/report.pdf`}>Download forensic report</a><a className="button button-quiet" href={`/api/scan/${item.db_id}/evidence.json`}>Evidence JSON</a></div></section><section className="panel case-workflow"><div><span className="eyebrow">ANALYST WORKFLOW</span><h3>Document your review</h3></div><label className="form-field"><span>Case status</span><select id="case-status" defaultValue={item.status}>{['New','Investigating','Confirmed threat','False positive','Resolved'].map(value => <option key={value}>{value}</option>)}</select></label><label className="form-field"><span>Analyst notes</span><textarea id="case-notes" defaultValue={item.notes || ''} rows="4" maxLength={2000}/></label><button className="button button-primary" onClick={save}>Save review notes</button></section></>;
}

function CopyField({value, label, secret=false}) {
  const [message, setMessage] = useState('');
  const field = React.useRef(null);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setMessage('Copied');
    } catch {
      field.current.focus();
      field.current.select();
      setMessage('Selected — press ⌘C or Ctrl+C');
    }
  }
  return <div className="copy-field">
    <div><input aria-label={label} readOnly ref={field} value={value} type={secret ? 'password' : 'text'} onFocus={e=>e.target.select()}/>
    <button className="button button-quiet" onClick={copy}>Copy {label}</button></div>
    <small role="status">{message}</small>
  </div>;
}

function Downloads({controls}) {
  const [browser,setBrowser] = useState('Chrome');
  const address = browser === 'Chrome' ? 'chrome://extensions' : 'edge://extensions';
  return <div className="download-center">
    <section className="panel download-banner">
      <div><span className="eyebrow">DESKTOP BROWSER EXTENSION</span>
        <h2>SignalTrace for Gmail and Outlook</h2>
        <p>Scan an open message and review the evidence in your workspace.</p>
      </div>
      <a className="button button-primary" href="/downloads/signaltrace-extension.zip" download>↓ Download extension (.zip)</a>
    </section>
    <div className="settings-grid">
      <section className="panel">
        <span className="eyebrow">01 / INSTALL</span><h2>Load the extension</h2>
        <div className="analysis-mode-tabs">{['Chrome','Edge'].map(name=><button key={name} aria-pressed={browser===name} className={browser===name?'active':''} onClick={()=>setBrowser(name)}>{name}</button>)}</div>
        <p>Extract the ZIP. Keep the <b>signaltrace-extension</b> folder in a permanent location.</p>
        <p>Copy this address into a new {browser} tab and press Enter.</p>
        <CopyField key={browser} value={address} label="address"/>
        <p>Turn on <b>Developer mode</b>, choose <b>Load unpacked</b> and select the folder containing <b>manifest.json</b>.</p>
        <p>Open the Extensions menu and pin SignalTrace to your toolbar.</p>
      </section>
      <section className="panel">
        <span className="eyebrow">02 / CONNECT</span><h2>Connect your account</h2>
        <p>Open SignalTrace in your browser toolbar. Paste this into <b>SignalTrace website address</b>.</p>
        <CopyField value={window.location.origin} label="website address"/>
        <p>Create a key below. Copy it into <b>Extension key</b> in the popup and click <b>Connect</b>.</p>
        {controls}
      </section>
    </div>
    <section className="panel">
      <span className="eyebrow">03 / FIRST SCAN</span><h2>Review an email</h2>
      <p>Keep the local server running. Refresh Gmail or Outlook, open a message and select <b>Scan this email</b>. In the extension, select <b>Open case investigation</b> to see the report.</p>
      <p>Scanning sends the visible sender, subject, message text and links to SignalTrace. For headers and attachment metadata, upload the original email in <a href="#/analyze">Analyze email</a>.</p>
      <details><summary>Having trouble connecting?</summary><p>Check the website address and confirm the key is still active in <a href="#/settings">Settings</a>. If you update the extension files, click Reload on the extensions page and refresh your mailbox.</p></details>
    </section>
  </div>;
}

function Settings({ user, onUser, notify, downloads }) { const [ai, setAi] = useState(null), [keys, setKeys] = useState([]), [created, setCreated] = useState(''), [busy, setBusy] = useState(false); const [name, setName] = useState(user.display_name || '');
  const reload = useCallback(() => Promise.all([api('/api/ai/status'), api('/api/auth/extension-token')]).then(([status, tokenList]) => { setAi(status); setKeys(tokenList); }).catch(issue => notify(issue.message, true)), [notify]);
  useEffect(() => { reload(); }, [reload]);
  async function saveName(event) { event.preventDefault(); try { const result = await api('/api/auth/profile', { method: 'PATCH', body: JSON.stringify({ display_name: name }) }); onUser(result); notify('Profile updated.'); } catch (issue) { notify(issue.message, true); } }
  async function createKey() { setBusy(true); try { const result = await send('/api/auth/extension-token', {}); setCreated(result.token); await reload(); } catch (issue) { notify(issue.message, true); } finally { setBusy(false); } }
  async function revoke(id) { try { await api(`/api/auth/extension-token/${id}`, { method: 'DELETE' }); await reload(); notify('Extension key revoked.'); } catch (issue) { notify(issue.message, true); } }
  const controls = <>
    {created ? <div className="key-reveal">
      <b>Private key ready</b>
      <span>Copy it now. After you hide it, you cannot view it again.</span>
      <CopyField value={created} label="key" secret/>
      <button className="text-link" onClick={()=>setCreated('')}>Done · hide key</button>
    </div> : <button className="button button-primary" onClick={createKey} disabled={busy || keys.length>=5}>{busy?'Creating…':'Create extension key'}</button>}
    <p>{keys.length} of 5 keys active. Keys allow email scans only. {keys.length>=5 && 'Revoke an unused key in Settings to create another.'}</p>
  </>;
  if (downloads) return <Downloads controls={controls}/>;
  return <div className="settings-grid"><section className="panel"><span className="eyebrow">PROFILE</span><h2>Account preferences</h2><form onSubmit={saveName} className="profile-form"><Field label="Display name" name="display_name" value={name} onChange={e => setName(e.target.value)} minLength={2} maxLength={60} required/><label className="form-field"><span>Email address</span><input value={user.email} readOnly/></label><button className="button button-primary">Save profile</button></form><p className="muted">Account created {prettyDate(user.created_at)}</p></section>
    <section className="panel"><span className="eyebrow">GENERATIVE AI</span><h2>Local AI service</h2><div className={`provider-status ${ai?.configured ? 'ready' : 'pending'}`}><i/>{ai?.configured ? `${ai.provider} · ${ai.model}` : ai?.message || 'Local AI not ready'}</div><p className="muted">SignalTrace sends the submitted email fields and forensic observations to Ollama on the same server. It will not connect to a public AI API.</p><ul className="setup-list"><li>Case storage · PostgreSQL</li><li>{ai?.configured ? 'Local model ready' : 'Start Ollama and install the model'}</li><li>Browser → SignalTrace server → local Ollama</li></ul></section>
    <section className="panel extension-settings"><span className="eyebrow">BROWSER EXTENSION</span><h2>Extension access</h2><p>Manage keys for your browsers. Revoking a key stops new scans with that key.</p><a className="setup-link" href="#/downloads">Download and install the extension →</a>{controls}<div className="key-list">{keys.map(key => <div className="key-row" key={key.id}><span><b>{key.prefix}…</b><small>Created {prettyDate(key.created_at)}</small></span><button className="button button-quiet" onClick={() => revoke(key.id)}>Revoke</button></div>)}</div></section>
    <section className="panel"><span className="eyebrow">YOUR DATA</span><h2>Export or delete data</h2><p>Download your account and saved investigations. Deleting all cases permanently removes the investigation history from this account.</p><div className="button-row"><a className="button button-quiet" href="/api/auth/export">Export account data</a><button className="button button-danger" onClick={async () => { if (!confirm('Delete all saved investigation cases from this account?')) return; try { await send('/api/clear', {}); notify('Cases deleted.'); } catch (issue) { notify(issue.message, true); } }}>Delete all cases</button></div></section></div>;
}

function LegalPage({ kind }) { return <section className="panel legal-copy"><button className="text-link" onClick={() => location.hash = '#/overview'}>← Return to workspace</button><span className="eyebrow">{kind === 'privacy' ? 'PRIVACY & DATA HANDLING' : 'TERMS OF USE'}</span><h2>{kind === 'privacy' ? 'Know what SignalTrace processes.' : 'Use SignalTrace responsibly.'}</h2><p>This project policy needs operator review before public use. Confirm the data-retention period, backup handling, hosting location, and applicable privacy obligations before inviting public users.</p><h3>Local AI processing</h3><p>After the user confirms analysis, the SignalTrace server processes sender, subject, message text, links, and extracted forensic observations using Ollama running on that same server. Do not submit content you are not authorised to analyse. The operator must document who can access stored case data and how long it is retained.</p><h3>Limits</h3><p>AI output and heuristic findings can be incorrect. They are for analyst triage and must not be used as the sole basis for consequential decisions.</p><h3>Contact and support</h3><p>For account, privacy, or technical support, email <a href="mailto:ayushkumar2312x@gmail.com?subject=SignalTrace%20Support">ayushkumar2312x@gmail.com</a>. Do not send passwords, extension keys, or sensitive email contents in a support request.</p></section>; }
function Empty({ title, body, action, onAction }) { return <div className="empty-state"><span>⌕</span><h3>{title}</h3><p>{body}</p>{action && <button className="button button-quiet" onClick={onAction}>{action}</button>}</div>; }
function Loading() { return <div className="loading-card"><Spinner/> Loading your workspace…</div>; }
function Spinner() { return <i className="spinner" aria-hidden="true"/>; }
function ErrorCard({ message }) { return <div className="panel error-card"><b>We could not load this section.</b><p>{message}</p></div>; }
