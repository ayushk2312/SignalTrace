"""Build a SignalTrace case report from the saved investigation."""
from datetime import datetime, timezone, timedelta
import re
from .findings import review
from fpdf import FPDF

NAVY = (19, 39, 66)
TEAL = (0, 106, 108)
MUTED = (65, 85, 110)
BANDS = {"High": (158, 45, 54), "Medium": (142, 76, 8), "Low": TEAL}


def clean(value):
    text = " ".join(str(value).split())
    return text.translate(str.maketrans("’“”–—", "'\"\"--")).encode("latin1", "replace").decode("latin1")


class Report(FPDF):
    def header(self):
        self.set_fill_color(*NAVY)
        self.rect(0, 0, 210, 23, "F")
        self.set_y(7)
        self.set_text_color(255)
        self.set_font("Helvetica", "B", 11)
        self.cell(136, 9, "EMAIL THREAT DETECTION   /   FORENSIC REPORT")
        self.set_font("Helvetica", "B", 16)
        self.cell(0, 9, "SignalTrace", align="R")
        self.set_y(30)

    def footer(self):
        self.set_y(-15)
        self.set_draw_color(205, 217, 228)
        self.line(15, self.y, 195, self.y)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*MUTED)
        self.cell(135, 9, clean(self.case) + "    /    Confidential")
        self.cell(0, 9, f"Page {self.page_no()} of {{nb}}", align="R")

    def room(self, height):
        if self.will_page_break(height):
            self.add_page()

    def line_text(self, text, size=10, bold=False, color=NAVY, height=5.2):
        self.set_font("Helvetica", "B" if bold else "", size)
        self.set_text_color(*color)
        self.multi_cell(0, height, clean(text), align="L", new_x="LMARGIN", new_y="NEXT")

    def section(self, title):
        self.room(28)
        self.ln(4)
        self.line_text(title, 13, True, TEAL, 8)
        self.ln(1)

    def row(self, title, value):
        self.room(12)
        self.set_font("Helvetica", "B", 9)
        self.set_text_color(*MUTED)
        self.cell(44, 5.2, clean(title))
        self.line_text(value or "Not available")
        self.ln(1.4)


def build_pdf(r):
    pdf = Report()
    pdf.case = r["case_id"]
    pdf.set_margins(15, 30, 15)
    pdf.set_auto_page_break(True, 20)
    pdf.set_title("SignalTrace | " + pdf.case)
    pdf.add_page()
    row, section = pdf.row, pdf.section
    fx, ai = r["forensic"], r.get("ai") or {}
    original = fx.get("source_type") == "eml" or fx.get("has_headers")
    sender = r["sender"]
    details = r.get("score_breakdown") or {}
    model = ai.get("risk_score")
    rules = fx.get("rule_score")
    findings = fx.get("indicators", [])
    files = fx.get("attachments", [])
    urls = fx.get("urls", [])
    route = fx.get("routing", {})
    pdf.line_text("Forensic analysis report", 22, True, NAVY, 11)
    pdf.line_text(r.get("subject") or "(No subject)", 12, True, MUTED, 7)
    pdf.ln(4)
    row("Case ID", pdf.case)
    stamp = r["timestamp"]
    try:
        instant = datetime.fromisoformat(stamp)
        if not instant.tzinfo:
            instant = instant.replace(tzinfo=timezone.utc)
        local = instant.astimezone(timezone(timedelta(hours=5, minutes=30)))
        stamp = local.strftime("%d %b %Y, %H:%M:%S IST") + instant.astimezone(timezone.utc).strftime("   /   %d %b %Y, %H:%M:%S UTC")
    except ValueError:
        pass
    row("Analysed", stamp)
    row("Source", r["source"])
    row("From", f"{sender['name']} <{sender['address']}>" if sender.get("address") else sender.get("name"))
    row("Message date", r.get("date_header"))
    pdf.room(32)
    pdf.ln(3)
    pdf.set_fill_color(*BANDS.get(r["level"], NAVY))
    pdf.set_text_color(255)
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 14, clean(f"   {r['score']}/100    |    {r['label']}"), fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)
    analysis = review(r)
    row("Suspected pattern", r["threat_type"] if r["level"] != "Low" or r["threat_type"] != "Legitimate / Low Risk" else "Lower risk - authenticity unconfirmed")
    row("Assessment", analysis["summary"])
    row("First action", analysis["action"])
    row("Coverage", "Email source supplied. See section 04 for available header results." if original else "Visible fields only. Authentication, routing and attachment checks were unavailable.")
    section("01   Risk assessment")
    for name, value, weight in [("AI assessment", model, details.get("ai_weight_percent", 45)), ("Forensic rules", rules, details.get("forensic_weight_percent", 55))]:
        row(name, f"{value}/100    |    {weight}% weight" if value is not None else "Not recorded")
    pdf.line_text("The model reviews wording and context. Rules flag specific evidence. SignalTrace combines both scores and applies any minimum risk thresholds before rounding.", color=MUTED)
    for reason in details.get("overrides", []):
        row("Minimum score", reason)
    row("Risk bands", "0-39 Lower risk    /    40-69 Suspicious    /    70-100 High risk")
    if model is not None and abs(model - r["score"]) >= 20:
        row("Review needed", "AI and final scores differ by at least 20. Compare the model's claims with the recorded findings.")
    pdf.add_page()
    section("02   Forensic findings")
    pdf.line_text(f"{len(findings)} recorded indicators, grouped by severity. Severity applies to each finding. The overall rating combines all available signals.", color=MUTED)
    for n, item in enumerate(analysis["items"], 1):
        pdf.room(58)
        pdf.ln(3)
        pdf.set_fill_color(237, 242, 248)
        pdf.set_text_color(*BANDS.get(item["severity"], NAVY))
        pdf.set_font("Helvetica","B",10)
        title = f"{n:02}   /   {item['severity']}   /   {item['category']}    -    {item['title']}"
        pdf.multi_cell(0, 8, clean(title), fill=True, align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        row("Observed evidence", item["evidence"])
        row("Why it matters", item["why"])
        row("Next check", item["action"])
    if not findings:
        pdf.line_text("No scored indicators. Individual URL observations may still appear in section 05.")
    pdf.room(46)
    section("03   Model observations")
    row("Provider and model", " / ".join(str(ai.get(k) or "Unknown") for k in ("provider", "model")))
    row("Summary", ai.get("summary"))
    for note in ai.get("rationale", []):
        row("Model observation", note)
    if not files and re.search(r"\battachments?\b", str(ai.get("summary")) + str(ai.get("rationale")), re.I):
        row("Unverified reference", "The model mentions an attachment. No attachment was available to inspect.")
    section("04   Sender and evidence coverage")
    row("Reply-To", sender.get("reply_to"))
    row("Return-Path", sender.get("return_path"))
    row("Input", "Email source parsed. Header completeness unknown." if original else "Visible fields only. Original headers and attachments were unavailable.")
    row("Message text", "Available" if fx.get("body_present", bool(r.get("body_preview"))) else "Unavailable")
    row("SPF / DKIM / DMARC", " / ".join(fx.get("auth", {}).get(k) or "Unavailable" for k in ("spf","dkim","dmarc")))
    if original:
        pdf.line_text("Authentication results are claims in the supplied headers. SignalTrace did not independently verify them.", color=MUTED)
    row("First public relay IP", route.get("origin_ip"))
    row("Routing", f"{len(route['hops'])} recorded hops" if route.get("hops") else "No routing evidence available")
    for n, hop in enumerate(route.get("hops", []), 1):
        row(f"Hop {n}", f"{hop['from']} to {hop['by']}   {hop['ip']}   {hop['time']}")
    for note in fx.get("positives", []):
        row("Other observation", "No link reached the URL alert threshold." if note == "No suspicious links found" else note)
    section("05   Links and attachments")
    if urls:
        pdf.line_text("Up to 30 distinct URLs are inspected. Link flags describe address patterns. Only links meeting the rule threshold can contribute to the score, subject to a shared cap. Destinations were not opened.", color=MUTED)
    if not urls:
        pdf.line_text("No links extracted from the supplied fields.")
    for n, link in enumerate(urls, 1):
        pdf.room(16)
        row(f"Link {n}", link["url"].replace("://", "[://]"))
        row("Link observations", " / ".join(flag[1] for flag in link["flags"]) or "No URL flags recorded")
    if not files:
        pdf.line_text("No attachments extracted." if original else "Attachments were not checked. This scan received message fields only.")
    for file in files:
        row("File", f"{file['filename']} ({file['size']} bytes) - {file['verdict']}")
        row("SHA-256", file["sha256"])
        row("MD5", file["md5"])
    section("06   Recommended actions and review")
    for action in r.get("recommendations", []):
        pdf.line_text("- " + action)
    for action in ai.get("recommended_actions", []):
        row("Model suggestion", action)
    row("Case status", r.get("status"))
    row("Analyst notes", r.get("notes") or "No notes recorded")
    row("SHA-256 scope", "Original message bytes" if original else "Sender address, subject and message body only")
    row("SHA-256", r["email_sha256"])
    row("Report generated", datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M:%S UTC"))
    pdf.line_text("Scores help prioritise review. They do not measure probability or prove authenticity. Verify findings against the original message.", 9, False, MUTED)
    return bytes(pdf.output())
