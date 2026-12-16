"""
demo_seed.py  -  fills the dashboard with ~48 SYNTHETIC scans spread over the last 14 days
so the charts look alive while you practise your presentation.

* Every record is labelled source = "demo data" and shown with a DEMO tag in the dashboard.
* Remove them any time: Settings -> "Remove demo data".
* Say clearly in your presentation that this is simulated history.
"""
import random
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from database import db
from . import engine

BRANDS = ["PayPal", "Amazon", "Microsoft", "Netflix", "HDFC Bank", "SBI", "Apple", "Google", "Paytm", "DHL"]
TLDS = ["xyz", "top", "click", "work", "tk", "info", "support"]
KEYS = ["secure", "verify", "login", "account", "update", "support", "billing"]
IPS = ["185.220.101.", "45.141.84.", "91.215.85.", "103.75.190.", "194.26.29.", "5.188.62.", "77.91.68."]
PHISH = [
    "Dear customer, your {b} account has been suspended due to suspicious activity. Verify your account "
    "within 24 hours or it will be permanently closed. Login: {u}",
    "URGENT: unusual sign-in detected on your {b} account. Confirm your identity immediately to avoid "
    "closure. Click here: {u}",
    "Your {b} payment failed. Update your billing information and password now or your account will be "
    "locked. {u}",
    "Final notice: your {b} password expires today. Verify now to keep your account active. {u}",
    "Congratulations! You are the winner of a {b} lottery prize. Claim your reward now and send your bank "
    "account details. {u}",
]
BEC = [
    "I am in a meeting and cannot talk. I need you to buy gift cards right away and send me the codes. "
    "Do this as soon as possible and keep it confidential. I will refund you later.",
    "Please process an urgent wire transfer to the bank account below today. This is confidential, "
    "do not discuss it with anyone. I will explain later.",
]
SAFE = [
    ("Mini project review rescheduled", "Hi team, the review is moved to Friday 10:30 AM in Lab 3. Please bring your report draft."),
    ("Lecture notes unit 3", "Thanks for your email. I have attached the lecture notes for unit 3. Let me know if you have doubts."),
    ("Assignment deadline reminder", "Reminder: the assignment submission deadline is next Monday. Submit it through the college portal."),
    ("Minutes of department meeting", "Please find the minutes of the department meeting. We agreed to start model training this week."),
    ("Seminar slides", "Could you share the slides from the seminar? I would like to go through them before the exam."),
    ("Library closed on Saturday", "The library will remain closed on Saturday for maintenance. Books can be returned on Monday."),
]
SAFE_SENDERS = [("Prof. Anita Rao", "anita.rao@svit.edu.in"), ("Exam Cell", "examcell@svit.edu.in"),
                ("Rahul Sharma", "rahul.sharma@svit.edu.in"), ("HOD CSE", "hod.cse@svit.edu.in"),
                ("Library", "library@svit.edu.in")]
ATTACH = ["Invoice_{n}.pdf.exe", "Payment_Advice_{n}.docm", "Shipment_Documents_{n}.zip", "Statement_{n}.html",
          "Scan_{n}.scr"]


def _typo(brand):
    b = brand.lower().replace(" ", "")
    return random.choice([b.replace("l", "1", 1), b.replace("o", "0", 1), b + "-" + random.choice(KEYS),
                          random.choice(KEYS) + "-" + b])


def _mail(kind):
    m = EmailMessage()
    n = random.randint(1000, 9999)
    m["Message-ID"] = f"<{n}{random.randint(10, 99)}@mail.example>"
    m["To"] = "student@svit.edu.in"
    if kind == "phish":
        b = random.choice(BRANDS)
        dom = f"{_typo(b)}.{random.choice(TLDS)}"
        url = f"http://{dom}/{random.choice(KEYS)}?id={n}"
        m["From"] = f"{b} Security <support@{dom}>"
        m["Subject"] = random.choice([f"URGENT: Your {b} account is suspended", f"Action required: verify your {b} account",
                                      f"{b} payment failed - update now"])
        if random.random() < 0.6:
            m["Reply-To"] = f"{b.lower().replace(' ', '')}.help{random.randint(1, 99)}@gmail.com"
        m["Received"] = f"from mail.{dom} (unknown [{random.choice(IPS)}{random.randint(2, 250)}]) by mx.google.com; now"
        m["Authentication-Results"] = "mx.google.com; " + random.choice(
            ["spf=fail; dkim=none; dmarc=fail", "spf=softfail; dkim=fail; dmarc=fail", "spf=fail; dkim=fail; dmarc=fail"])
        body = random.choice(PHISH).format(b=b, u=url)
        m.set_content(body)
        if random.random() < 0.5:
            m.add_alternative(f'<html><body><p>{body.split("http")[0]}</p><p><a href="{url}">https://www.{b.lower().replace(" ", "")}.com/secure</a></p></body></html>',
                              subtype="html")
    elif kind == "malware":
        dom = f"{random.choice(['invoice', 'billing', 'docs', 'payments'])}-{random.choice(['center', 'desk', 'portal'])}.{random.choice(TLDS)}"
        m["From"] = f"Accounts Department <accounts@{dom}>"
        m["Subject"] = random.choice(["Overdue invoice - open attached document", "Payment advice attached", "Shipment documents"])
        m["Received"] = f"from smtp.{dom} ([{random.choice(IPS)}{random.randint(2, 250)}]) by mx.google.com; now"
        m["Authentication-Results"] = "mx.google.com; spf=softfail; dkim=none; dmarc=none"
        link = random.choice(["http://bit.ly/3x%d" % n, "http://tinyurl.com/p%d" % n, ""])
        m.set_content(f"Hello, please find the document attached. Payment is overdue, open it now. {link}")
        m.add_attachment(random.randbytes(300), maintype="application", subtype="octet-stream",
                         filename=random.choice(ATTACH).format(n=n))
    elif kind == "bec":
        name = random.choice(["Rajesh Mehta", "Sanjay Verma", "Neha Kapoor"])
        m["From"] = f"{name} CEO <{name.lower().replace(' ', '.')}.office@gmail.com>"
        m["Reply-To"] = f"{name.split()[0].lower()}.payments@yahoo.com"
        m["Subject"] = random.choice(["Urgent request - confidential", "Quick favour needed", "Are you available?"])
        m["Received"] = "from mail-ed1-f46.google.com ([209.85.208.46]) by mx.example.com; now"
        m["Authentication-Results"] = "mx.example.com; spf=pass; dkim=pass; dmarc=pass"
        m.set_content(random.choice(BEC))
    else:
        name, addr = random.choice(SAFE_SENDERS)
        subj, body = random.choice(SAFE)
        m["From"] = f"{name} <{addr}>"
        m["Subject"] = subj
        m["Received"] = f"from mail.svit.edu.in ([203.0.113.{random.randint(5, 90)}]) by mx.google.com; now"
        m["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
        m.set_content(body)
    return bytes(m)


def seed(n_total=48, seed_value=7, user_id=None):
    if user_id is None:
        raise ValueError("Demo history must be attached to a signed-in user.")
    random.seed(seed_value)
    kinds = ["phish"] * 17 + ["malware"] * 7 + ["bec"] * 5 + ["safe"] * 19
    now = datetime.now(timezone.utc)
    added = 0
    for i in range(n_total):
        kind = kinds[i % len(kinds)] if i < len(kinds) else random.choice(kinds)
        r = engine.analyze_eml_bytes(_mail(kind), "demo data", ai_consent=True)
        ts = now - timedelta(days=random.choice([0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 8, 10, 12, 13]),
                             hours=random.randint(0, 11), minutes=random.randint(0, 59))
        r["timestamp"] = ts.strftime("%Y-%m-%d %H:%M:%S")
        r["case_id"] = f"FP-{ts:%y%m%d%H%M%S}-{r['email_sha256'][:4].upper()}"
        rid = db.save_result(r, user_id)
        if r["level"] != "Low":
            db.update_case(rid, user_id, status=random.choice(["New", "New", "Investigating", "Confirmed threat",
                                                       "Confirmed threat", "Resolved", "False positive"]))
        added += 1
    return added
