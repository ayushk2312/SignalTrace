"""
forensics.py  -  the "detective" part of the platform.

It takes an email (raw .eml file OR fields captured by the browser extension)
and collects evidence:
  * sender checks      (spoofing, look-alike domains, reply-to mismatch)
  * authentication     (SPF / DKIM / DMARC results)
  * routing            (Received hops, originating IP)
  * URL analysis       (shorteners, IP links, fake brand domains, deceptive links)
  * content analysis   (urgency, credential, financial, threat language)
  * attachment checks  (dangerous extensions, double extensions, SHA-256 hashes)

Every finding becomes an "indicator" with a severity and points.
The points add up to a rule score (0-100) used by scoring.py.
"""
import re
import html as htmllib
import hashlib
import ipaddress
from email import policy, message_from_bytes
from email.utils import parseaddr
from urllib.parse import urlparse, parse_qs

try:  # tldextract is nicer, but we keep a fallback so nothing crashes
    import tldextract
    _TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
except Exception:  # pragma: no cover
    _TLD = None

# ----------------------------------------------------------------- constants
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly"}
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work",
                   "support", "zip", "mov", "icu", "buzz", "country", "rest", "cam", "monster"}
FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "live.com",
             "rediffmail.com", "proton.me", "protonmail.com", "aol.com", "mail.com",
             "icloud.com", "gmx.com", "yandex.com"}
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.in", "amazonaws.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "office365.com", "windows.com"},
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com"},
    "apple": {"apple.com", "icloud.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "facebookmail.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "hdfc": {"hdfcbank.com", "hdfcbank.net"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbicard.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "paytm": {"paytm.com"},
    "flipkart": {"flipkart.com"},
    "whatsapp": {"whatsapp.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
}
OFFICIAL = set().union(*BRAND_DOMAINS.values())
BAIT_WORDS = ["secure", "login", "verify", "support", "account", "update", "billing", "help",
              "service", "alert", "auth", "signin", "security", "online", "confirm"]
PATH_WORDS = ["login", "signin", "verify", "secure", "update", "account", "confirm",
              "password", "banking", "webscr", "validate"]

RISKY_EXT = {"exe", "scr", "bat", "cmd", "js", "vbs", "jar", "msi", "ps1", "hta", "lnk",
             "iso", "img", "dll", "com", "pif", "wsf"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar"}
HTML_EXT = {"html", "htm", "shtml"}

KEYWORDS = {
    "urgency": ["urgent", "immediately", "within 24 hours", "act now", "final notice",
                "last warning", "expires", "expire", "limited time", "asap", "verify now",
                "immediate action", "right away", "as soon as possible", "deadline"],
    "credential": ["password", "verify your account", "confirm your identity", "login",
                   "log in", "sign in", "credentials", "otp", "pin", "cvv", "security code",
                   "update your payment", "billing information", "verify your identity",
                   "confirm your account", "account details"],
    "financial": ["wire transfer", "bank account", "invoice", "payment", "refund", "lottery",
                  "prize", "winner", "claim", "bitcoin", "gift card", "gift cards", "crypto",
                  "inheritance", "transfer", "overdue", "unpaid"],
    "threat": ["account will be", "legal action", "suspended", "suspend", "terminated",
               "blocked", "locked", "unauthorized", "suspicious activity", "arrest",
               "permanently closed", "deactivated"],
    "generic_greeting": ["dear customer", "dear user", "dear account holder", "valued customer",
                         "dear sir/madam", "dear member", "dear client"],
}

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.I)
ANCHOR_RE = re.compile(r"<a\s[^>]*?href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)


# ------------------------------------------------------------------- helpers
def _split_domain(host):
    """Return (subdomain, domain, suffix) for a hostname."""
    host = (host or "").lower().strip(".")
    if _TLD is not None:
        e = _TLD(host)
        return e.subdomain, e.domain, e.suffix
    parts = host.split(".")  # fallback: handles common 2-part suffixes
    two = {"co.in", "co.uk", "com.au", "ac.in", "edu.in", "org.in", "gov.in", "net.in", "com.br"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two:
        return ".".join(parts[:-3]), parts[-3], ".".join(parts[-2:])
    if len(parts) >= 2:
        return ".".join(parts[:-2]), parts[-2], parts[-1]
    return "", host, ""


def reg_domain(host):
    """example.co.in  ->  example.co.in ;  mail.google.com -> google.com"""
    _, dom, suf = _split_domain(host)
    return ".".join(p for p in (dom, suf) if p)


def _is_ip(host):
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def levenshtein(a, b):
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_check(host):
    """Does this host pretend to be a famous brand? Returns (brand, how) or None."""
    reg = reg_domain(host)
    if not reg or reg in OFFICIAL or _is_ip(host):
        return None
    sub, dom, _ = _split_domain(host)
    norm = dom.translate(str.maketrans("013458", "oliesb")).replace("rn", "m")
    parts = [p for p in re.split(r"[-_.]", norm) if p]
    for brand, official in BRAND_DOMAINS.items():
        # paypal.com.evil.xyz  -> brand's real domain hidden inside a subdomain
        if any(d in (host or "") for d in official):
            return brand, "uses the real brand domain inside a fake subdomain"
        if brand in parts and dom != norm:
            return brand, "uses look-alike characters (e.g. 1 for l, 0 for o)"
        if brand in parts:
            return brand, "has the brand name inside the domain"
        if brand in norm and any(k in norm for k in BAIT_WORDS):
            return brand, "mixes the brand name with words like 'secure/login'"
        for p in parts:
            if len(p) >= 5 and p != brand and levenshtein(p, brand) <= 1:
                return brand, "is a typo / look-alike of the brand name"
    return None


def html_to_text(html):
    html = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", html)
    html = re.sub(r"(?s)<[^>]+>", " ", html)
    return re.sub(r"\s+", " ", htmllib.unescape(html)).strip()


def _unwrap(url):
    """Remove google redirect wrappers: google.com/url?q=REAL"""
    try:
        p = urlparse(url)
        if p.hostname and p.hostname.endswith("google.com") and p.path == "/url":
            q = parse_qs(p.query).get("q") or parse_qs(p.query).get("url")
            if q:
                return q[0]
    except Exception:
        pass
    return url


def sha256(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------- parsing
def parse_eml(raw: bytes) -> dict:
    """Parse a raw .eml file into a plain dictionary."""
    msg = message_from_bytes(raw, policy=policy.default)

    def hdr(name):
        try:
            return str(msg.get(name, "") or "")
        except Exception:
            return ""

    from_name, from_addr = parseaddr(hdr("From"))
    _, reply_to = parseaddr(hdr("Reply-To"))
    _, return_path = parseaddr(hdr("Return-Path"))

    body_text, body_html, atts = "", "", []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename()
        disp = part.get_content_disposition()
        if fname or disp == "attachment":
            data = part.get_payload(decode=True) or b""
            atts.append({"filename": fname or "(no name)", "content_type": part.get_content_type(),
                         "size": len(data), "sha256": sha256(data),
                         "md5": hashlib.md5(data).hexdigest()})
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except Exception:
                content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
            if ctype == "text/plain":
                body_text += content
            else:
                body_html += content
    if not body_text and body_html:
        body_text = html_to_text(body_html)

    # routing hops (oldest first)
    hops = []
    for h in (msg.get_all("Received") or []):
        h = str(h)
        ips = IPV4.findall(h)
        pub = [i for i in ips if is_public_ip(i)]
        frm = re.search(r"from\s+(\S+)", h)
        by = re.search(r"by\s+(\S+)", h)
        hops.append({"from": frm.group(1).strip(";,") if frm else "", "by": by.group(1).strip(";,") if by else "",
                     "ip": pub[0] if pub else (ips[0] if ips else ""),
                     "public": bool(pub),
                     "time": h.split(";")[-1].strip() if ";" in h else ""})
    hops.reverse()

    ar = " ".join(str(h) for h in (msg.get_all("Authentication-Results") or []))

    def pick(name):
        m = re.search(rf"\b{name}=(\w+)", ar, re.I)
        return m.group(1).lower() if m else None

    spf = pick("spf")
    if not spf and hdr("Received-SPF"):
        spf = hdr("Received-SPF").split()[0].lower()

    anchors = [(html_to_text(t), h.strip()) for h, t in ANCHOR_RE.findall(body_html)]
    return _finalize({
        "source_type": "eml", "has_headers": True,
        "from_name": from_name, "from_addr": from_addr.lower(),
        "reply_to": reply_to.lower(), "return_path": return_path.lower(),
        "subject": hdr("Subject"), "date": hdr("Date"), "message_id": hdr("Message-ID"),
        "body_text": body_text, "body_html": body_html, "anchors": anchors,
        "attachments": atts, "hops": hops,
        "auth": {"spf": spf, "dkim": pick("dkim"), "dmarc": pick("dmarc")},
        "raw_headers": [(k, str(v)[:300]) for k, v in msg.items()],
    })


def parse_fields(sender_name="", sender_email="", subject="", body="", links=None) -> dict:
    """Build the same dictionary from fields captured by the browser extension / manual form."""
    if sender_email == "" and "@" in sender_name:
        sender_name, sender_email = parseaddr(sender_name)
    anchors = []
    for l in (links or []):
        if isinstance(l, dict):
            anchors.append((l.get("text", ""), _unwrap(l.get("href", ""))))
        else:
            anchors.append(("", _unwrap(str(l))))
    return _finalize({
        "source_type": "fields", "has_headers": False,
        "from_name": sender_name, "from_addr": sender_email.lower(),
        "reply_to": "", "return_path": "", "subject": subject, "date": "", "message_id": "",
        "body_text": body, "body_html": "", "anchors": anchors, "attachments": [], "hops": [],
        "auth": {"spf": None, "dkim": None, "dmarc": None}, "raw_headers": [],
    })


def _finalize(p):
    urls = []
    for _, href in p["anchors"]:
        if href.lower().startswith(("http", "www")):
            urls.append(href)
    urls += [_unwrap(u) for u in URL_RE.findall(p["body_text"])]
    p["urls"] = list(dict.fromkeys(u.rstrip(".,;") for u in urls))
    return p


# ----------------------------------------------------------------- URL check
def analyze_url(url, display_text=""):
    flags = []  # (code, text, severity, points)
    p = urlparse(url if "://" in url else "http://" + url)
    host = (p.hostname or "").lower()
    reg = reg_domain(host)
    sub, dom, suf = _split_domain(host)

    if _is_ip(host):
        flags.append(("IP_URL", "uses a raw IP address instead of a domain", "High", 15))
    if host in SHORTENERS or reg in SHORTENERS:
        flags.append(("SHORT", "is a shortened link (hides the real destination)", "Medium", 15))
    if p.scheme == "http":
        flags.append(("HTTP", "does not use HTTPS", "Low", 4))
    if suf.split(".")[-1] in SUSPICIOUS_TLDS:
        flags.append(("TLD", f"uses a risky top-level domain (.{suf})", "Medium", 10))
    if p.username:
        flags.append(("AT", "contains '@' to hide the real host", "High", 15))
    if "xn--" in host:
        flags.append(("PUNY", "uses punycode (possible look-alike characters)", "High", 15))
    if sub and sub.count(".") >= 2:
        flags.append(("SUBS", "has many sub-domains", "Medium", 8))
    if host.count("-") >= 3:
        flags.append(("HYPH", "has many hyphens in the domain", "Low", 5))
    if len(url) > 100:
        flags.append(("LONG", "is unusually long", "Low", 4))
    if p.port and p.port not in (80, 443):
        flags.append(("PORT", f"uses a non-standard port ({p.port})", "Low", 5))
    bc = brand_check(host)
    if bc:
        flags.append(("BRAND", f"imitates '{bc[0]}' ({bc[1]})", "High", 22))
    if reg not in OFFICIAL and any(w in (p.path or "").lower() for w in PATH_WORDS):
        flags.append(("PATHKW", "path contains login/verify style words", "Low", 5))
    # deceptive anchor: text shows one site, link goes to another
    m = URL_RE.search(display_text or "") or re.search(r"\b[\w-]+\.(?:com|in|org|net|co)\b", display_text or "")
    if m:
        shown = urlparse(m.group(0) if "://" in m.group(0) else "http://" + m.group(0)).hostname or ""
        if shown and reg_domain(shown) != reg:
            flags.append(("DECEIVE", f"link text shows '{reg_domain(shown)}' but goes to '{reg}'", "High", 22))
    return {"url": url, "host": host, "registered_domain": reg,
            "flags": flags, "risk": min(100, sum(f[3] for f in flags))}


# ---------------------------------------------------------------- main logic
def analyze(p: dict) -> dict:
    ind = []

    def add(code, cat, title, detail, sev, pts):
        ind.append({"code": code, "category": cat, "title": title, "detail": detail,
                    "severity": sev, "points": pts})

    good = []
    fd = p["from_addr"].split("@")[-1] if "@" in p["from_addr"] else ""
    fr = reg_domain(fd) if fd else ""

    # ---------------- sender
    name_tokens = re.findall(r"[a-z0-9]+", (p["from_name"] or "").lower())
    if fr:
        for brand, official in BRAND_DOMAINS.items():
            if brand in name_tokens and fr not in official:
                add("DISPLAY_SPOOF", "Sender", f"Display name impersonates '{brand}'",
                    f"Shown name is '{p['from_name']}' but the real address is {p['from_addr']}.",
                    "High", 25)
                break
        bc = brand_check(fd)
        if bc:
            add("LOOKALIKE_SENDER", "Sender", f"Sender domain '{fr}' imitates '{bc[0]}'",
                f"The domain {bc[1]}.", "High", 22)
        if fr.split(".")[-1] in SUSPICIOUS_TLDS:
            add("SENDER_TLD", "Sender", f"Sender uses risky domain ending '.{fr.split('.')[-1]}'",
                "These cheap domain endings are common in phishing campaigns.", "Medium", 8)
        local = p["from_addr"].split("@")[0]
        official_words = ("support", "security", "admin", "accounts", "billing", "helpdesk", "service", "ceo", "hr")
        if fr in FREE_MAIL and any(w in (local + " " + p["from_name"]).lower() for w in official_words):
            add("FREEMAIL_OFFICIAL", "Sender", "Official-looking sender uses a free email service",
                f"{p['from_addr']} is a free mailbox but the name suggests an organisation.", "Medium", 10)
    if p["reply_to"] and "@" in p["reply_to"]:
        rr = reg_domain(p["reply_to"].split("@")[-1])
        if fr and rr != fr:
            sev, pts = ("High", 15) if rr in FREE_MAIL and fr not in FREE_MAIL else ("Medium", 12)
            add("REPLY_MISMATCH", "Sender", "Reply-To address differs from sender",
                f"Replies would go to {p['reply_to']} instead of {p['from_addr']}.", sev, pts)
        elif fr:
            good.append("Reply-To matches the sender domain")
    if p["return_path"] and "@" in p["return_path"]:
        rp = reg_domain(p["return_path"].split("@")[-1])
        if fr and rp != fr:
            add("RETURN_MISMATCH", "Header", "Return-Path domain differs from sender domain",
                f"Bounce address {p['return_path']} does not match {p['from_addr']}.", "Low", 6)

    # ---------------- authentication
    if p["has_headers"]:
        a = p["auth"]
        if not any(a.values()):
            add("NO_AUTH", "Authentication", "No SPF/DKIM/DMARC results in headers",
                "The email carries no proof that the sending server is authorised.", "Low", 4)
        for k, pts in (("spf", 15), ("dkim", 15), ("dmarc", 18)):
            v = a.get(k)
            if v in ("fail", "permerror"):
                add(f"{k.upper()}_FAIL", "Authentication", f"{k.upper()} check FAILED",
                    f"{k.upper()} result = {v}. The sender is likely forged.", "High", pts)
            elif v in ("softfail", "temperror"):
                add(f"{k.upper()}_SOFT", "Authentication", f"{k.upper()} soft-fail",
                    f"{k.upper()} result = {v}.", "Medium", 8)
            elif v in ("none", "neutral"):
                add(f"{k.upper()}_NONE", "Authentication", f"{k.upper()} not configured",
                    f"{k.upper()} result = {v}.", "Low", 3)
            elif v == "pass":
                good.append(f"{k.upper()} passed")
        if not p["message_id"]:
            add("NO_MSGID", "Header", "Missing Message-ID header",
                "Genuine mail servers always add one.", "Low", 4)
    hops = p["hops"]
    origin_ip = next((h["ip"] for h in hops if h["public"]), "")
    if len(hops) > 7:
        add("MANY_HOPS", "Header", "Unusually long relay chain",
            f"{len(hops)} relay servers touched this email.", "Low", 3)

    # ---------------- URLs
    anchor_text = {}
    for t, h in p["anchors"]:
        anchor_text.setdefault(h, t)
    url_results = [analyze_url(u, anchor_text.get(u, "")) for u in p["urls"][:30]]
    url_pts_used = 0
    for r in sorted(url_results, key=lambda x: -x["risk"]):
        if r["risk"] >= 15 and url_pts_used < 40:
            pts = min(25, int(r["risk"] * 0.8), 40 - url_pts_used)
            url_pts_used += pts
            add("BAD_URL", "URL", f"Suspicious link to {r['host'] or r['url'][:30]}",
                "; ".join(f[1] for f in r["flags"]), "High" if r["risk"] >= 30 else "Medium", pts)
    if url_results and not any(r["risk"] >= 15 for r in url_results):
        good.append("No suspicious links found")

    # ---------------- content
    text = ((p["subject"] or "") + " " + (p["body_text"] or "")).lower()
    hits = {k: [w for w in words if re.search(r"(?<![a-z])" + re.escape(w) + r"(?![a-z])", text)]
            for k, words in KEYWORDS.items()}
    if len(hits["urgency"]) >= 2:
        add("URGENCY", "Content", "Pressure / urgency language", ", ".join(hits["urgency"][:6]), "Medium", 10)
    elif hits["urgency"]:
        add("URGENCY", "Content", "Mild urgency language", ", ".join(hits["urgency"]), "Low", 4)
    if hits["credential"]:
        add("CREDENTIAL", "Content", "Asks for login / personal / payment details",
            ", ".join(hits["credential"][:6]), "Medium", 12)
    if len(hits["financial"]) >= 2:
        add("FINANCIAL", "Content", "Money-related bait", ", ".join(hits["financial"][:6]), "Medium", 10)
    if hits["threat"]:
        add("THREAT", "Content", "Threatens account closure / legal action",
            ", ".join(hits["threat"][:6]), "Medium", 8)
    if hits["generic_greeting"]:
        add("GREETING", "Content", "Generic greeting instead of your name",
            ", ".join(hits["generic_greeting"]), "Low", 5)
    words = re.findall(r"[A-Za-z]{2,}", (p["subject"] or "") + " " + (p["body_text"] or ""))
    caps = sum(1 for w in words if w.isupper() and len(w) > 2) / max(1, len(words))
    excl = text.count("!")
    if excl >= 3 or (caps > 0.2 and len(words) > 20):
        add("SHOUTING", "Content", "Excessive capitals / exclamation marks",
            f"{excl} exclamation marks, {caps:.0%} capital words.", "Low", 3)
    if p["urls"] and len(words) < 15:
        add("SHORT_LINK_MAIL", "Content", "Very short message that mainly pushes a link",
            f"Only {len(words)} words of text.", "Low", 4)

    # ---------------- attachments
    att_results = []
    for a in p["attachments"]:
        name = a["filename"].lower()
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        verdict = "Looks normal"
        if re.search(r"\.\w{2,4}\.(exe|scr|js|bat|vbs|cmd|com|pif|jar|lnk)$", name):
            verdict = "Double extension (disguised program)"
            add("ATT_DOUBLE", "Attachment", f"Disguised executable: {a['filename']}",
                "File pretends to be a document but is actually a program.", "High", 30)
        elif ext in RISKY_EXT:
            verdict = "Executable / script file"
            add("ATT_EXEC", "Attachment", f"Dangerous attachment type: {a['filename']}",
                f".{ext} files can run code on your computer.", "High", 30)
        elif ext in MACRO_EXT:
            verdict = "Macro-enabled Office file"
            add("ATT_MACRO", "Attachment", f"Macro-enabled document: {a['filename']}",
                "Macros are a common malware delivery method.", "High", 20)
        elif ext in HTML_EXT:
            verdict = "HTML attachment (credential-harvest risk)"
            add("ATT_HTML", "Attachment", f"HTML attachment: {a['filename']}",
                "Local HTML pages are often fake login forms.", "Medium", 12)
        elif ext in ARCHIVE_EXT:
            verdict = "Archive (can hide malware)"
            add("ATT_ARCHIVE", "Attachment", f"Archive attachment: {a['filename']}",
                "Compressed files can hide dangerous content from scanners.", "Medium", 10)
        att_results.append({**a, "extension": ext, "verdict": verdict})
    if p["attachments"] and not any(i["category"] == "Attachment" for i in ind):
        good.append("Attachments look like normal document types")

    ind.sort(key=lambda i: -i["points"])
    cat_counts = {}
    for i in ind:
        cat_counts[i["category"]] = cat_counts.get(i["category"], 0) + i["points"]

    return {
        "indicators": ind, "positives": good, "urls": url_results, "attachments": att_results,
        "content_hits": hits, "auth": p["auth"],
        "source_type": p.get("source_type", "unknown"),
        "body_present": bool(p.get("body_text")),
        "sender": {"name": p["from_name"], "address": p["from_addr"], "domain": fr,
                   "reply_to": p["reply_to"], "return_path": p["return_path"]},
        "routing": {"hops": hops, "origin_ip": origin_ip, "hop_count": len(hops)},
        "rule_score": min(100, sum(i["points"] for i in ind)),
        "category_points": cat_counts,
        "has_headers": p["has_headers"],
    }
