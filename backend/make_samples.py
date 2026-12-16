"""
make_samples.py  -  creates 4 demo emails in the samples/ folder
(1 safe + 3 attacks) so you can demo the platform without real phishing mail.

Run:  python -m backend.make_samples
"""
import os
from email.message import EmailMessage

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
os.makedirs(OUT, exist_ok=True)


def save(name, msg):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(bytes(msg))
    print("created samples/" + name)


# 1) Credential phishing (fake PayPal)
m = EmailMessage()
m["From"] = "PayPal Security <support@paypa1-secure-login.xyz>"
m["To"] = "student@example.com"
m["Reply-To"] = "paypal.recovery.team@gmail.com"
m["Return-Path"] = "<bounce@mailer-xj9.top>"
m["Subject"] = "URGENT: Your PayPal account has been suspended"
m["Date"] = "Mon, 30 Nov 2026 09:14:02 +0000"
m["Message-ID"] = "<a1b2c3@paypa1-secure-login.xyz>"
m["Received"] = ("from mail.paypa1-secure-login.xyz (unknown [185.220.101.45]) by mx.google.com "
                 "with ESMTP; Mon, 30 Nov 2026 09:14:05 +0000")
m["Received"] = "from localhost (127.0.0.1) by mail.paypa1-secure-login.xyz; Mon, 30 Nov 2026 09:14:01 +0000"
m["Authentication-Results"] = "mx.google.com; spf=fail smtp.mailfrom=mailer-xj9.top; dkim=none; dmarc=fail"
m.set_content("Dear Customer, your account has been suspended due to suspicious activity. "
              "Verify your account within 24 hours or it will be permanently closed. "
              "Login here: http://paypa1-secure-login.xyz/verify?id=88213")
m.add_alternative(
    '<html><body><p>Dear Customer,</p><p>Your account has been <b>suspended</b> due to suspicious '
    'activity. Verify your account <b>immediately</b> or it will be permanently closed.</p>'
    '<p><a href="http://paypa1-secure-login.xyz/verify?id=88213">https://www.paypal.com/verify</a></p>'
    '</body></html>', subtype="html")
save("1_phishing_paypal.eml", m)

# 2) Malware attachment
m = EmailMessage()
m["From"] = "Accounts Department <accounts@invoice-center.top>"
m["To"] = "student@example.com"
m["Subject"] = "Overdue invoice - open attached document"
m["Date"] = "Tue, 01 Dec 2026 11:20:00 +0000"
m["Message-ID"] = "<inv-7781@invoice-center.top>"
m["Received"] = "from smtp.invoice-center.top ([91.215.85.17]) by mx.google.com; Tue, 01 Dec 2026 11:20:03 +0000"
m["Authentication-Results"] = "mx.google.com; spf=softfail; dkim=none; dmarc=none"
m.set_content("Hello, please find the overdue invoice attached. Payment is pending. "
              "Open it now. Details: http://bit.ly/3xInv0ice")
m.add_attachment(b"MZ\x90\x00 fake program bytes for demo only", maintype="application",
                 subtype="octet-stream", filename="Invoice_2026_Dec.pdf.exe")
save("2_malware_invoice.eml", m)

# 3) CEO fraud / BEC
m = EmailMessage()
m["From"] = "Rajesh Mehta CEO <rajesh.ceo.office@gmail.com>"
m["To"] = "accounts@example.com"
m["Subject"] = "Urgent request - confidential"
m["Date"] = "Wed, 02 Dec 2026 07:45:00 +0000"
m["Message-ID"] = "<ceo-991@gmail.com>"
m["Received"] = "from mail-ed1-f46.google.com ([209.85.208.46]) by mx.example.com; Wed, 02 Dec 2026 07:45:03 +0000"
m["Authentication-Results"] = "mx.example.com; spf=pass; dkim=pass; dmarc=pass"
m["Reply-To"] = "rajesh.payments@yahoo.com"
m.set_content("I am in a meeting and cannot talk. I need you to buy 5 gift cards of 10000 each "
              "right away and send me the codes. Do this as soon as possible and keep it confidential. "
              "I will refund you later.")
save("3_ceo_fraud.eml", m)

# 4) Legitimate email
m = EmailMessage()
m["From"] = "Prof. Anita Rao <anita.rao@svit.edu.in>"
m["To"] = "student@svit.edu.in"
m["Subject"] = "Mini project review rescheduled to Friday"
m["Date"] = "Thu, 03 Dec 2026 15:02:00 +0530"
m["Message-ID"] = "<rev-221@svit.edu.in>"
m["Received"] = "from mail.svit.edu.in ([203.0.113.10]) by mx.google.com; Thu, 03 Dec 2026 15:02:04 +0530"
m["Authentication-Results"] = "mx.google.com; spf=pass; dkim=pass; dmarc=pass"
m.set_content("Hi team, the mini project review is moved to Friday 10:30 AM in Lab 3. "
              "Please bring your report draft and be ready to demonstrate the working model. "
              "Regards, Prof. Rao")
save("4_safe_review.eml", m)
