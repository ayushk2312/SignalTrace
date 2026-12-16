<div align="center">

# SignalTrace

**Email threat detection and forensic investigation**

Review an email in Gmail or Outlook, trace the warning signs and export a case report.

![Python](https://img.shields.io/badge/Python-28567B?style=flat-square)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square)
![HTML](https://img.shields.io/badge/HTML-E34F26?style=flat-square)
![CSS](https://img.shields.io/badge/CSS-3156AD?style=flat-square)
![SQL](https://img.shields.io/badge/SQL-336791?style=flat-square)

[Overview](#project-overview) · [Languages](#languages-in-the-project) · [Setup](#run-on-macos) · [Browser extension](#connect-the-browser-extension) · [Case study](#present-a-case) · [Source map](#where-the-code-lives)

</div>

---

## What is email authentication?

Anyone can type “Campus IT” into an email display name. How can you tell whether the message actually came through a system authorised by the university? Email authentication gives the receiving mail service ways to check the domains behind the message.

| Check | What it tells you | What to look for |
| --- | --- | --- |
| **SPF** · Sender Policy Framework | Whether the sending server is authorised for the envelope sender’s domain, which can differ from the From address you see. | Forwarding can affect SPF. Check which domain was evaluated. |
| **DKIM** · DomainKeys Identified Mail | Whether a domain’s digital signature verifies for the signed headers and body content. | Check the signing domain. A valid signature can belong to a different domain. |
| **DMARC** · Domain-based Message Authentication, Reporting and Conformance | Whether a passing SPF or DKIM check aligns with the domain in the visible From address. | A lookalike domain can pass its own checks. Compare the exact spelling with the expected domain. |

**SignalTrace reads results recorded in the supplied headers.** It does not independently verify signatures or rerun the receiving server’s checks. Header claims can be forged. For a real investigation, compare them with results from a trusted receiving service.

A message can pass authentication and still contain a fraudulent request. Conversely, an unavailable result simply means the evidence was missing. A useful review combines sender information with the request, links and surrounding context.

## Project overview

SignalTrace is a student project built around Smart India Hackathon problem statement **26106**, covering email threat detection, geolocation and forensic intelligence. It helps an analyst investigate a suspicious email, explain the warning signs and document a decision.

For example, a message might ask a student to sign in immediately to avoid losing access. The analyst can see which phrases triggered a rule, whether a link points to an unexpected domain, what evidence was unavailable and which checks to perform before acting.

### Choose the right input

| Input | What SignalTrace can inspect | Main limitation |
| --- | --- | --- |
| **Paste details** | Sender, subject, body and supplied links | Original headers and files are absent. |
| **Gmail or Outlook extension** | Visible fields and links from the open message after you choose to scan | The browser view can omit headers and attachments. |
| **Upload .eml** | Original message structure, available authentication results, relay headers, links, attachment names and hashes | Coverage depends on the exported file. Attachment checks do not establish whether a file contains malware. |

### How an investigation works

1. **Collect the message.** The user submits an authorised email through the dashboard or browser extension.
2. **Extract evidence.** Python parses the available fields. Rules examine sender mismatches, link structure, pressure language, authentication claims and attachment types.
3. **Review context.** The local Qwen model receives selected message details and forensic observations through Ollama. It returns an estimate, summary, reasons and suggested actions.
4. **Assign a risk level.** The scoring module combines the model estimate and rule score. The two inputs can overlap because the model sees forensic observations.
5. **Save and review.** PostgreSQL stores the case for the signed-in account. An analyst can inspect findings, record notes, update the status and export a PDF or evidence JSON.

## Languages in the project

| Language | What the team built | Start reading |
| --- | --- | --- |
| Python | Email parsing, Flask routes, local AI integration and PDF generation | [Analysis engine](backend/engine.py) |
| JavaScript and JSX | React views, scan controls and browser messaging | [Dashboard](frontend/src/App.jsx) · [Extension](extension/content.js) |
| HTML | Browser popup and page structure | [Popup](extension/popup.html) |
| CSS | Responsive layouts, dark mode and in-mail warnings | [Dashboard styles](frontend/src/app.css) · [Banner](extension/banner.css) |
| SQL | PostgreSQL tables and queries embedded in Python | [Database operations](database/db.py) |

### Tools and technologies

| Component | Tools | Purpose |
| --- | --- | --- |
| Dashboard | React, JavaScript, CSS, Vite | Interactive pages, forms, case review, light and dark themes |
| Server | Python, Flask, Flask-Limiter | API routes, sessions, request limits and access checks |
| Email processing | Python email parser, tldextract, hashlib | Read messages, compare domains and calculate file fingerprints |
| Generative AI | Ollama with Qwen2.5 3B | Run a pretrained language model locally. This project does not train or fine-tune it. |
| Database | PostgreSQL and Psycopg | Store accounts, cases, review notes and extension key records |
| Browser extension | JavaScript, HTML, CSS, Manifest V3 | User-initiated scans in desktop Gmail and Outlook |
| Reports | fpdf2 | Generate a downloadable forensic report from saved evidence |

## Run on macOS

The included launcher is designed for a local presentation on a Mac. It starts the website on the same computer. GitHub stores the source code. Cloning the repository does not publish a live website.

### 1. Prepare the computer

Install Git, Python 3.10 or newer, Node.js with npm, PostgreSQL 16 command-line tools and Ollama. Use a recent Node.js LTS release. Open Ollama. The launcher looks for PostgreSQL tools on PATH and in Apple Silicon Homebrew installation folders.

Check the tools in Terminal.

```bash
git --version
python3 --version
node --version
npm --version
ollama --version
```

### 2. Open the project

If you already have the working folder, run only this command.

```bash
cd ~/Downloads/SignalTrace
```

For a **fresh installation**, use a directory that does not already contain SignalTrace. Your GitHub account needs access to this private repository.

```bash
cd ~/Downloads
git clone https://github.com/ayushk2312/SignalTrace.git
cd SignalTrace
```

### 3. Prepare Python and configuration

```bash
cp -n .env.example .env
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The copy command preserves an existing .env. For a fresh copy, generate a unique secret with the command below and paste the output into the SECRET_KEY field in your local .env. Keep this value private.

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 4. Build the React website

```bash
npm --prefix frontend ci
npm --prefix frontend run build
```

Flask serves the generated files from frontend/web/build. Repeat the build after editing React or CSS.

### 5. Prepare local AI

```bash
ollama list
```

If qwen2.5:3b is missing, download it once.

```bash
ollama pull qwen2.5:3b
```

### 6. Start SignalTrace

```bash
.venv/bin/python start_showcase.py
```

Keep Terminal open. Visit [SignalTrace on this Mac](http://127.0.0.1:5000), create a local account and sign in. Check **Settings → Local AI service**. The [readiness page](http://127.0.0.1:5000/health/ready) reports database connectivity and AI availability.

The first launch creates a password-protected PostgreSQL cluster under data/ on port 55433. The launcher supplies its own database connection and disables email verification for this local demonstration. Existing accounts and cases belong to the database in that project folder.

### Start again later

```bash
cd ~/Downloads/SignalTrace
.venv/bin/python start_showcase.py
```

Press **Control+C** in the running Terminal to stop. Keep the data folder and its password file together.

## Connect the browser extension

1. Sign in and open **Downloads** in the sidebar.
2. Download the extension ZIP and extract it. You can also use the repository’s [extension](extension/) folder directly for local use.
3. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge. Enable **Developer mode** and choose **Load unpacked**.
4. Select the folder containing manifest.json. Pin SignalTrace to the toolbar.
5. In **Downloads**, copy the website address and create an extension key. The full key is displayed once. Keep it private.
6. Open the extension popup, paste the address and key, then select **Connect**.
7. Refresh Gmail or Outlook, open an authorised message and choose **Scan this email**. Select **Open case investigation** to review it in your signed-in dashboard.

The extension key permits analysis submission. Revoke unused keys under **Settings**. Disconnecting the popup clears its local connection. The local address works on the computer running SignalTrace.

### How the extension works

```mermaid
sequenceDiagram
    actor Analyst
    participant Mail as Gmail or Outlook
    participant Ext as Extension
    participant API as SignalTrace server
    participant AI as Local Ollama
    participant DB as PostgreSQL
    Analyst->>Ext: Enter website address and extension key
    Ext->>API: Validate key
    API-->>Ext: Confirm account
    Analyst->>Mail: Open the demonstration email
    Mail->>Ext: Open message becomes visible
    Ext-->>Analyst: Show scan button
    Analyst->>Ext: Click Scan this email
    Ext->>API: Submit visible fields using the extension key
    API->>API: Check sender, links and wording
    API->>AI: Request a contextual assessment
    AI-->>API: Return estimate and reasons
    API->>DB: Save combined result
    API-->>Ext: Return case ID and findings
    Ext-->>Analyst: Show verdict and link to investigation
    Analyst->>API: Open the case and request the forensic report
    API-->>Analyst: Download PDF
```

| Extension file | What happens inside |
| --- | --- |
| [manifest.json](extension/manifest.json) | Declares the supported mail sites, storage access, background worker and popup. |
| [content.js](extension/content.js) | Finds the open message and prepares visible fields locally. It submits them only after the user clicks **Scan this email**. |
| [banner.css](extension/banner.css) | Styles the scan button, progress message and result inside the mailbox. |
| [background.js](extension/background.js) | Sends the request to the server and stores a summary of the latest result in the browser. |
| [popup.html](extension/popup.html) and [popup.js](extension/popup.js) | Validate the connection, manage the key and open the latest saved investigation. |

**What leaves the mailbox?** The extension submits the displayed sender, subject, up to 20,000 characters of visible message text and up to 40 extracted links. The server checks up to 30 distinct URLs. For original headers or attachment evidence, use the .eml upload.

## Understand the verdict

| Assessment | Weight | Meaning |
| --- | --- | --- |
| AI assessment | 45% | Model estimate based on message context and supplied observations |
| Forensic rules | 55% | Sum of matched rule points, capped at 100 |

SignalTrace gives slightly more weight to explicit findings so analysts can trace the result back to evidence. These weights are project design choices. Their predictive accuracy has not been independently established.

**Worked example.** An AI score of 70 and a rule score of 60 produce a weighted score of 64.5. The current code rounds this to **65/100 · Suspicious**. A rule score of at least 70 sets a minimum final score of 80. A high-severity attachment finding sets a minimum of 78. The higher applicable minimum wins.

| Final score | Label | Suggested response |
| --- | --- | --- |
| 0–39 | Lower risk | Verify unexpected requests, especially when evidence is missing. |
| 40–69 | Suspicious | Pause and compare the findings with the original message. |
| 70–100 | High risk | Avoid interacting with the message and escalate for review. |

A score of 65 does not mean a 65% probability of fraud. A large difference between the AI and final scores calls for closer review. For instance, a model may mention a contract attachment even when the extension supplied only visible text. Treat the attachment claim as unverified.

## Present a case

### Case study — an urgent sign-in request

An email with an attendance-related subject asked the reader to verify an account within 24 hours. The question for the analyst was whether to follow the sign-in link. This summary omits the sender address and live destination.

| Evidence in the saved scan | Why it matters | What to verify |
| --- | --- | --- |
| A lookalike domain used the digit 1 in place of a letter | A familiar-looking address can lead to a different site. | Compare the registered domain with the official service. |
| “Verify your account” and “login” | The request could lead to credential collection. | Check the official app for the same alert. |
| “Immediately” and “within 24 hours” | Time pressure discourages verification. | Confirm the deadline independently. |
| “Suspended” | Fear of losing access can encourage a rushed decision. | Check account status through a known channel. |
| “Dear customer” | A generic greeting offers little identity evidence. | Treat it as a weak clue alongside the other findings. |

**Recorded outcome** · AI 70/100 · Forensic rules 60/100 · Saved verdict **64/100, Suspicious**.

The original version rounded 64.5 to the nearest even number. The current version rounds the same inputs to **65/100**. Both fall in the suspicious band. The suspected pattern was credential phishing. The scan had no original authentication headers, so sender identity remained unverified.

**Recommended response** — Leave the link unopened, check the account through the official app and document the result. This case illustrates the review process. Measuring detection accuracy requires independently labelled examples.

### Live demonstration with the browser extension

**1. Connect the extension first**

Sign in to SignalTrace. Open **Downloads** and follow the [installation guide](#connect-the-browser-extension). Copy the website address and create an extension key. Click the pinned SignalTrace icon, paste both values into the popup and select **Connect**. Wait for **Connected as** and check the account. Keep the key off the presentation screen.

**2. Open the message in Gmail or Outlook**

Refresh the mailbox and open a fictional message prepared in advance. For example, use a message with the subject *Mailbox access reminder* and the text below.

> Dear customer, please verify your account immediately. Your mailbox will be suspended within 24 hours.

Look for the **SignalTrace is ready** banner inside the message. Opening the email alone does not submit it for analysis.

**3. Run the scan**

Click **Scan this email** in the banner. After processing, the banner shows the result and case ID. Click the pinned extension icon to see the latest scan summary, including the AI and forensic scores.

**4. Investigate the result**

Select **Open case investigation** in the popup or **Open forensic dashboard** in the message banner. Confirm the subject and case ID. Expand a finding to show the matched wording, why it matters and what to verify next. For example, “within 24 hours” creates time pressure. That phrase alone cannot establish fraud.

**5. Compile and download the forensic report**

Enter analyst notes and select **Save review notes**. Click **Download forensic report** to generate the PDF from the saved case. Show the verdict, supporting evidence and coverage limits. The extension uses visible message fields, so the example cannot establish sender authentication.

## Evidence, privacy and limitations

- Use synthetic or authorised messages. Case records can include a body preview, header excerpts, links and attachment metadata. Treat exported reports as sensitive.
- The model runs locally. The optional IP lookup sends a public IP address to ipwho.is. A relay’s approximate location cannot identify the sender or establish their physical location.
- URL checks examine address patterns without visiting destinations. The current scanner examines up to 30 distinct URLs.
- For an uploaded .eml, SHA-256 covers the source bytes. For field-based scans it covers sender address, subject and body. A matching hash alone cannot prove sender identity.
- Keep .env, data/, private keys, generated reports and real mailbox exports out of Git. A fresh clone contains no saved accounts, cases or model weights.
- The showcase runs in local development mode. Public hosting requires a separate deployment and security review.

## Where the code lives

| File or folder | Responsibility |
| --- | --- |
| [start_showcase.py](start_showcase.py) | Start PostgreSQL, check Ollama and launch Flask |
| [backend/api.py](backend/api.py) | Website routes, account management, extension access and downloads |
| [backend/engine.py](backend/engine.py) | Coordinate a scan and assemble the case record |
| [backend/forensics.py](backend/forensics.py) | Parse emails and identify rule matches |
| [backend/ai_service.py](backend/ai_service.py) | Prepare the prompt and read structured model output |
| [backend/scoring.py](backend/scoring.py) | Combine scores and assign risk levels |
| [backend/findings.py](backend/findings.py) | Explain observations, limitations and next checks |
| [backend/report.py](backend/report.py) | Format forensic PDF reports |
| [database/db.py](database/db.py) | Define PostgreSQL tables and handle data operations |
| [frontend/src](frontend/src/) | React pages, navigation, forms and styles |
| [extension](extension/) | Mailbox integration, background requests and popup |
| [.env.example](.env.example) and [requirements.txt](requirements.txt) | Configuration template and Python dependencies |

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Website address already in use | Stop the previous SignalTrace Terminal with Control+C. Check port 5000 before restarting. |
| PostgreSQL fails to start | Inspect data/showcase-postgres.log and check port 55433. Preserve the existing data directory. |
| AI unavailable | Open Ollama, run `ollama list` and confirm the configured model is installed. |
| Dashboard missing or outdated | Rebuild the frontend from step 4, then refresh the browser. |
| Extension cannot connect | Verify the local website address, active key and running server. Reload the extension and refresh the mailbox. |
| Python reports a missing module | Run `.venv/bin/python -m pip install -r requirements.txt` from the project root. |
