"""
engine.py  -  one function call = full analysis of an email.
Used by the Flask API (extension) and the Streamlit dashboard.
"""
import hashlib
from datetime import datetime, timezone

from . import forensics
from . import scoring
from . import ai_service


def _build(parsed, email_hash, source, ai_consent=False):
    fx = forensics.analyze(parsed)
    if not ai_consent:
        raise PermissionError("Confirm local AI processing before submitting email content.")
    ai = ai_service.analyze(parsed, fx)
    final = scoring.combine(ai, fx)
    now = datetime.now(timezone.utc)
    return {
        "case_id": f"FP-{now:%y%m%d%H%M%S}-{email_hash[:4].upper()}",
        "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
        "source": source,
        "email_sha256": email_hash,
        "subject": parsed["subject"],
        "date_header": parsed["date"],
        "sender": fx["sender"],
        "body_preview": (parsed["body_text"] or "")[:4000],
        "headers": parsed["raw_headers"][:80],
        "ai": ai,
        "forensic": fx,
        **final,
    }


def analyze_eml_bytes(raw: bytes, source="upload", ai_consent=False):
    return _build(forensics.parse_eml(raw), hashlib.sha256(raw).hexdigest(), source, ai_consent)


def analyze_fields(sender_name="", sender_email="", subject="", body="", links=None, source="extension", ai_consent=False):
    parsed = forensics.parse_fields(sender_name, sender_email, subject, body, links)
    h = hashlib.sha256(f"{sender_email}|{subject}|{body}".encode("utf-8", "ignore")).hexdigest()
    return _build(parsed, h, source, ai_consent)
