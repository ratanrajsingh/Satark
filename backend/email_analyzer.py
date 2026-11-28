"""Email phishing & sender-spoofing analyzer for Satark."""

from __future__ import annotations

import re
from typing import Any

from backend.explanations import format_reason
from backend.rules_engine import TRUSTED_BRANDS

FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "yahoo.co.in",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "rediffmail.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
}

RISKY_ATTACHMENT_EXTS = (".apk", ".exe", ".scr", ".bat", ".vbs", ".js", ".zip", ".rar", ".html", ".htm", ".iso")


def _extract_email_address(header_val: str) -> tuple[str, str]:
    """Return (display_name, email_address) from a header like 'SBI Alert <x@gmail.com>'."""
    val = header_val.strip()
    match = re.search(r"<([^<>@\s]+@[^<>@\s]+)>", val)
    if match:
        addr = match.group(1).lower()
        display = val[: match.start()].strip().strip("\"'")
        return display, addr
    addr_match = re.search(r"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", val)
    if addr_match:
        return "", addr_match.group(1).lower()
    return val, ""


def analyze_email_headers_and_lures(
    sender: str,
    subject: str,
    body: str,
    reply_to: str = "",
) -> dict[str, Any]:
    """Run email-specific spoofing, reply-to mismatch, and attachment lure checks."""
    score = 0
    reasons: list[dict[str, Any]] = []
    matched_tokens: list[str] = []

    display_name, sender_addr = _extract_email_address(sender)
    sender_domain = sender_addr.split("@")[-1] if "@" in sender_addr else ""

    _, reply_addr = _extract_email_address(reply_to)
    reply_domain = reply_addr.split("@")[-1] if "@" in reply_addr else ""

    # 1. Display name claims a trusted brand while sender domain is unofficial
    display_lower = display_name.lower()
    if display_lower and sender_domain:
        for official, keywords in TRUSTED_BRANDS.items():
            if any(re.search(rf"\b{re.escape(kw)}\b", display_lower) for kw in keywords):
                is_official_sender = sender_domain == official or sender_domain.endswith(f".{official}")
                if not is_official_sender:
                    score += 38
                    reasons.append(format_reason("email_display_spoof", official))
                    matched_tokens.append(sender_addr or display_name)
                    break

    # 2. Sender vs Reply-To domain mismatch
    if sender_domain and reply_domain and sender_domain != reply_domain:
        score += 32
        reasons.append(format_reason("email_reply_mismatch", reply_domain))
        matched_tokens.append(reply_addr)

    # 3. Free webmail used for official/urgent banking/govt/job communication
    combined_text = f"{subject} {body}".lower()
    official_context_words = ("kyc", "account", "bank", "invoice", "refund", "tax", "aadhaar", "pan", "hr", "offer letter")
    if sender_domain in FREE_WEBMAIL_DOMAINS and any(w in combined_text for w in official_context_words):
        score += 24
        reasons.append(format_reason("email_free_webmail_impersonation", sender_domain))
        matched_tokens.append(sender_addr)

    # 4. Dangerous attachment mentions
    ext_hits = [ext for ext in RISKY_ATTACHMENT_EXTS if re.search(rf"\b[\w-]+\{ext}\b", combined_text)]
    if ext_hits:
        score += 28
        reasons.append(format_reason("email_risky_attachment", ", ".join(ext_hits[:3])))
        matched_tokens.extend(ext_hits[:3])

    return {
        "score": min(score, 100),
        "reasons": reasons,
        "matched_tokens": list(dict.fromkeys(matched_tokens)),
    }
