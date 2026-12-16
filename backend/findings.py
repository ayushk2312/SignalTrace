"""Explain recorded evidence without modifying the saved assessment."""
GUIDE = {
    "BAD_URL": ("Suspicious link characteristics", "A misleading address can take a reader to an unrelated sign-in page. The scanner checks URL structure and does not visit the destination.", "Open the service through its known app and check for the same request."),
    "CREDENTIAL": ("Account or payment language", "The subject or body contains a sensitive term. A mention alone cannot show that the sender is collecting credentials.", "Check whether the message asks for a password, code or card details. Do not share them."),
    "URGENCY": ("Time pressure", "A deadline can pressure a reader into skipping verification. Genuine reminders also use deadlines.", "Check the deadline in the official account before acting."),
    "THREAT": ("Warning or penalty language", "A warning may create fear of losing access. The words alone cannot establish that the account is affected.", "Check account status independently through the official app."),
    "GREETING": ("Generic greeting", "A bulk greeting provides little identity information. Legitimate newsletters often use one.", "Give more weight to sender identity and the requested action."),
    "FINANCIAL": ("Financial terms", "Multiple money-related terms matched. A genuine invoice may use the same words.", "Confirm the amount and beneficiary through a known finance contact."),
    "SHOUTING": ("Emphatic formatting", "Repeated punctuation or capitals can amplify pressure. Formatting is weak evidence alone.", "Check whether the message demands immediate action."),
    "SHORT_LINK_MAIL": ("Short message containing a link", "There is little context for judging the destination.", "Confirm the sender intended to share the link."),
    "DISPLAY_SPOOF": ("Brand and sender domain differ", "The displayed brand does not match the project's known domains. A legitimate contractor may send on its behalf.", "Compare the sender domain with the organisation's published contact details."),
    "LOOKALIKE_SENDER": ("Possible sender imitation", "Similar spelling can hide a different domain. Similarity cannot establish ownership.", "Compare the complete domain with a known official address."),
    "SENDER_TLD": ("Domain suffix on watchlist", "This suffix appears in the local rule list. It is a weak signal by itself.", "Check the full domain and the sender's relationship to the organisation."),
    "FREEMAIL_OFFICIAL": ("Official role on personal mail service", "A role name is easy to claim. Small organisations may also use personal mail.", "Verify the role using a trusted directory."),
    "REPLY_MISMATCH": ("Different reply domain", "Replies may reach a different organisation. Help desks sometimes route replies this way.", "Confirm the reply address before sharing information."),
    "RETURN_MISMATCH": ("Different bounce domain", "Mail delivery services often handle bounces separately. This alone does not establish spoofing.", "Review domain alignment in the receiving service's authentication results."),
    "NO_AUTH": ("Authentication results missing", "The supplied headers do not show a usable result.", "Obtain the original message from the receiving mailbox."),
    "NO_MSGID": ("Missing Message-ID", "The message is harder to correlate across mail logs. An export may omit this field.", "Compare the original source with the exported copy."),
    "MANY_HOPS": ("Extended mail route", "Forwarding and filtering can add legitimate relay hops.", "Review timestamps and identify the recipient's trusted mail gateway."),
}


def review(case):
    fx = case["forensic"]
    rows = []
    for item in fx["indicators"]:
        code = item.get("code", "")
        title, why, action = GUIDE.get(code, (item["title"], "This check matched supplied evidence.", "Compare the finding with the original message."))
        evidence = item["detail"]
        key = code.split("_")[0]
        if key in ("SPF", "DKIM", "DMARC"):
            value = fx["auth"].get(key.lower()) or "unavailable"
            title = key + " header result"
            evidence = f"The supplied header reports {key} = {value}."
            why = {"SPF":"SPF concerns the sending server's authorisation for the envelope domain.", "DKIM":"DKIM concerns the signature on selected message content.", "DMARC":"DMARC concerns alignment of the visible sender domain with SPF or DKIM."}[key] + " This recorded result alone cannot prove forgery."
            action = "Confirm the receiving gateway's result in the original message."
        elif code.startswith("ATT_"):
            why = "The filename or extension matched a risk rule. File contents were not executed or scanned for malware."
            action = "Keep the file closed and request a security review using the recorded SHA-256 hash."
        elif code == "NO_MSGID":
            evidence = "No Message-ID was parsed."
        elif code == "NO_AUTH":
            evidence = "No SPF, DKIM or DMARC result was extracted."
        elif code == "SENDER_TLD":
            evidence = fx["sender"]["domain"]
        elif item["category"] == "Content":
            evidence = "Subject or body match - " + evidence
        rows.append(dict(title=title, evidence=evidence, why=why, action=action, severity=item["severity"], category=item["category"]))
    rows.sort(key=lambda x: {"High":0,"Medium":1}.get(x["severity"],2))
    codes = {i.get("code") for i in fx["indicators"]}
    if {"BAD_URL", "CREDENTIAL"} <= codes:
        summary = "A flagged link appears alongside account or payment language. Following it could expose credentials if the destination asks for a sign-in."
        if codes & {"URGENCY","THREAT"}:
            summary += " Pressure or warning language gives the reader a reason to act quickly."
    elif rows:
        summary = rows[0]["title"] + ". " + rows[0]["why"]
    else:
        summary = "No scored rule matched the available evidence. Review the model's concerns against the original message."
    return {"summary":summary, "items":rows, "action":rows[0]["action"] if rows else "Verify unexpected requests through a known contact."}
