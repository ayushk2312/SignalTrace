"""
scoring.py  -  combines the AI opinion and the forensic evidence into
one risk score (0-100), a threat type, and advice for the user.
"""

RECOMMENDATIONS = {
    "Credential Phishing": [
        "Do NOT click any link or enter your password.",
        "Go to the real website by typing its address yourself.",
        "If you already entered a password, change it immediately and enable 2-factor authentication.",
        "Report the email as phishing and delete it."],
    "Malware / Malicious Attachment": [
        "Do NOT open or download the attachment.",
        "Delete the email and run an antivirus scan if it was opened.",
        "Share the attachment's SHA-256 hash with your IT/security team."],
    "Business Email Compromise (Impersonation)": [
        "Verify the request by calling the real person on a known number.",
        "Never transfer money or buy gift cards based on an email alone.",
        "Report to your finance / IT security team."],
    "Financial Scam / Lottery Fraud": [
        "Ignore the message - genuine prizes never ask for fees or bank details.",
        "Do not reply or share personal information.",
        "Report and delete the email."],
    "Generic Phishing / Suspicious": [
        "Treat the email with caution and avoid clicking links.",
        "Verify the sender through another channel.",
        "Report it if you are unsure."],
    "Legitimate / Low Risk": [
        "No strong threat indicators found.",
        "Still stay alert for unexpected requests for money or passwords."],
}


def threat_type(indicators, score):
    codes = {i["code"] for i in indicators}
    auth_fail = bool(codes & {"SPF_FAIL", "DKIM_FAIL", "DMARC_FAIL"})
    if codes & {"ATT_EXEC", "ATT_DOUBLE", "ATT_MACRO"}:
        return "Malware / Malicious Attachment"
    if "CREDENTIAL" in codes and (codes & {"BAD_URL", "LOOKALIKE_SENDER", "DISPLAY_SPOOF"} or auth_fail):
        return "Credential Phishing"
    if codes & {"DISPLAY_SPOOF", "FREEMAIL_OFFICIAL", "REPLY_MISMATCH"} and codes & {"FINANCIAL", "URGENCY"}:
        return "Business Email Compromise (Impersonation)"
    if "FINANCIAL" in codes and score >= 40:
        return "Financial Scam / Lottery Fraud"
    if score >= 40:
        return "Generic Phishing / Suspicious"
    return "Legitimate / Low Risk"


def explain_score(ai, forensic):
    """Return the component math and any safety floors used for the final score."""
    ai_score = max(0, min(100, int(ai["risk_score"])))
    rule_score = max(0, min(100, int(forensic["rule_score"])))
    ai_weight, rule_weight = 0.45, 0.55
    ai_contribution = ai_score * ai_weight
    rule_contribution = rule_score * rule_weight
    weighted_base = ai_contribution + rule_contribution
    adjusted = weighted_base
    overrides = []
    if rule_score >= 70:
        adjusted = max(adjusted, 80)
        overrides.append("High forensic rule score (70 or above) applies an 80-point minimum.")
    if any(i["category"] == "Attachment" and i["severity"] == "High"
           for i in forensic["indicators"]):
        adjusted = max(adjusted, 78)
        overrides.append("A high-severity attachment indicator applies a 78-point minimum.")
    # Scores are non-negative; conventional half-up rounding is easier to
    # explain than Python's ties-to-even behavior (e.g. 64.5 becoming 64).
    final_score = min(100, int(adjusted + 0.5))
    return {
        "ai_score": ai_score,
        "ai_weight_percent": 45,
        "ai_contribution": round(ai_contribution, 2),
        "forensic_rule_score": rule_score,
        "forensic_weight_percent": 55,
        "forensic_contribution": round(rule_contribution, 2),
        "weighted_base_score": round(weighted_base, 2),
        "rounding_method": "half_up",
        "overrides": overrides,
        "final_score": final_score,
    }


def combine(ai, forensic):
    breakdown = explain_score(ai, forensic)
    score = breakdown["final_score"]

    level = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
    label = {"High": "High risk", "Medium": "Suspicious", "Low": "Lower risk"}[level]
    ttype = threat_type(forensic["indicators"], score)
    reasons = [i["title"] for i in forensic["indicators"][:5]]
    reasons.insert(0, f"Local generative model risk assessment: {ai['risk_score']}/100")
    return {"score": score, "score_breakdown": breakdown, "level": level, "label": label, "threat_type": ttype,
            "reasons": reasons[:6], "recommendations": RECOMMENDATIONS[ttype]}
