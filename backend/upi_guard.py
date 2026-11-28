"""UPI Deep-Link Decoder & Precision Message Guard engine for Satark."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from backend.email_analyzer import analyze_email_headers_and_lures
from backend.explanations import RISK_LABELS, VERDICT_SUMMARIES, format_reason, get_action_advice
from backend.ml_classifier import predict_text_scam_probability, predict_url_phishing_probability
from backend.rules_engine import (
    analyze_message_rules,
    analyze_url_rules,
    detect_message_brand_mismatch,
    extract_urls,
)

UPI_URI_REGEX = re.compile(
    r"(?:upi|tez|phonepe|paytmmp)://(?:pay|collect|mandate)\?[^\s<>'\"\)\]]+",
    re.IGNORECASE,
)

UPI_VPA_REGEX = re.compile(
    r"\b([a-zA-Z0-9.\-_]{2,40}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl|sbi|icici|hdfcbank|kotak|fbl|indus|airtel|jio|slice))\b",
    re.IGNORECASE,
)

APK_FILE_REGEX = re.compile(r"\b[\w.-]{2,45}\.apk\b", re.IGNORECASE)

REMOTE_ACCESS_APPS = (
    "anydesk",
    "teamviewer",
    "quicksupport",
    "rustdesk",
    "airdroid",
    "screen share",
    "screenshare",
)

DIGITAL_ARREST_PHRASES = (
    "digital arrest",
    "cbi officer",
    "ed notice",
    "narcotics",
    "drugs parcel",
    "mumbai police",
    "crime branch",
    "trai disconnection",
    "sim will be blocked",
    "stay on video call",
    "arrest warrant",
)

BRAND_IMPERSONATION_VPA_WORDS = (
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "pnb",
    "rbi",
    "npci",
    "paytm",
    "phonepe",
    "gpay",
    "amazon",
    "flipkart",
    "kyc",
    "refund",
    "cashback",
    "reward",
    "prize",
    "lottery",
    "support",
    "helpline",
    "customercare",
    "electricity",
    "challan",
    "uidai",
    "aadhaar",
)

REWARD_OR_REFUND_LURES = (
    "cashback",
    "refund",
    "prize",
    "reward",
    "won",
    "winner",
    "lottery",
    "credit",
    "receive",
    "claim",
    "bonus",
    "gift",
)

CONSUMER_UPI_HANDLES = {
    "okaxis",
    "okicici",
    "okhdfcbank",
    "oksbi",
    "ybl",
    "ibl",
    "axl",
    "paytm",
    "upi",
    "apl",
    "airtel",
    "jio",
}

FREE_HOSTING_PHISH_DOMAINS = (
    ".web.app",
    ".firebaseapp.com",
    ".blogspot.com",
    ".workers.dev",
    ".pages.dev",
    ".netlify.app",
    "sites.google.com",
)

# Stage-1 gate: messages without any financial/scam/link/app signal stay Green Tick (0 false positives)
FINANCIAL_OR_SCAM_KEYWORDS = (
    "upi",
    "bank",
    "kyc",
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "pnb",
    "paytm",
    "phonepe",
    "gpay",
    "bhim",
    "otp",
    "pin",
    "cvv",
    "pan",
    "aadhaar",
    "account",
    "blocked",
    "suspend",
    "deactivat",
    "refund",
    "cashback",
    "reward",
    "prize",
    "lottery",
    "won",
    "winner",
    "claim",
    "parcel",
    "customs",
    "courier",
    "india post",
    "electricity",
    "power cut",
    "challan",
    "job",
    "earn",
    "income",
    "telegram",
    "loan",
    "credit card",
    "debit card",
    "verify",
    "urgent",
    "apk",
    "anydesk",
    "teamviewer",
    "quicksupport",
    "digital arrest",
    "police",
    "cbi",
    "trai",
    "warrant",
    "rs.",
    "rs ",
    "inr",
    "₹",
)

# Legitimate informational alert check (e.g. bank debit SMS with no URL, no UPI link, no action lure)
SCAM_ACTION_TRIGGERS = (
    "click",
    "tap",
    "open",
    "visit",
    "update",
    "verify",
    "download",
    "install",
    "share otp",
    "send otp",
    "enter pin",
    "upi pin",
    "scan qr",
    "claim",
    "pay rs",
    "pay now",
    "blocked",
    "suspended",
    "call immediately",
    "reply with",
)


def parse_upi_links(text: str) -> list[dict[str, str]]:
    """Extract and decode upi://pay deep-links into structured fields."""
    decoded: list[dict[str, str]] = []
    for match in UPI_URI_REGEX.finditer(text):
        raw_uri = match.group(0)
        parsed = urlparse(raw_uri)
        qs = parse_qs(parsed.query)
        decoded.append(
            {
                "raw_uri": raw_uri,
                "scheme": parsed.scheme.lower(),
                "action": parsed.netloc.lower() or "pay",
                "pa": unquote((qs.get("pa") or [""])[0]).strip(),
                "pn": unquote((qs.get("pn") or [""])[0]).strip(),
                "am": unquote((qs.get("am") or [""])[0]).strip(),
                "tn": unquote((qs.get("tn") or [""])[0]).strip(),
                "cu": unquote((qs.get("cu") or ["INR"])[0]).strip(),
                "mc": unquote((qs.get("mc") or [""])[0]).strip(),
            }
        )
    return decoded


def analyze_upi_and_payloads(text: str) -> dict[str, Any]:
    """Inspect UPI deep-links, VPA handles, APKs, remote apps, and digital arrest scripts."""
    lowered = text.lower()
    score = 0
    reasons: list[dict[str, Any]] = []
    matched_tokens: list[str] = []

    upi_links = parse_upi_links(text)
    vpas = list(dict.fromkeys(UPI_VPA_REGEX.findall(text)))

    has_reward_lure = any(w in lowered for w in REWARD_OR_REFUND_LURES)

    for item in upi_links:
        pa = item["pa"]
        pn = item["pn"]
        am = item["am"]
        tn = item["tn"]
        label = pa or pn or item["raw_uri"][:40]
        matched_tokens.append(item["raw_uri"])

        note_blob = f"{pn} {tn}".lower()
        is_mandate = item["action"] in {"mandate", "collect"} or "mandate" in item["raw_uri"].lower()
        is_trap = has_reward_lure or any(w in note_blob for w in REWARD_OR_REFUND_LURES)
        if is_mandate:
            score += 62
            detail = f"{pa or 'unknown VPA'}" + (f", Rs {am}" if am else "")
            reasons.append(format_reason("upi_mandate_trap", detail))
        elif is_trap:
            score += 58
            detail = f"{pa or 'unknown VPA'}" + (f", Rs {am}" if am else "")
            reasons.append(format_reason("upi_cashback_trap", detail))
        else:
            score += 28
            detail = f"{pa or 'unknown VPA'}" + (f" ({pn})" if pn else "") + (f", Rs {am}" if am else "")
            reasons.append(format_reason("upi_pay_link_detected", detail))

        if pa and "@" in pa:
            prefix, handle = pa.lower().split("@", 1)
            if handle in CONSUMER_UPI_HANDLES and any(bw in prefix for bw in BRAND_IMPERSONATION_VPA_WORDS):
                score += 30
                reasons.append(format_reason("upi_brand_vpa_spoof", pa))
                matched_tokens.append(pa)

    # Standalone VPAs mentioned in text (outside upi:// URI)
    for vpa in vpas:
        if any(vpa.lower() == u["pa"].lower() for u in upi_links):
            continue
        prefix, handle = vpa.lower().split("@", 1)
        if handle in CONSUMER_UPI_HANDLES and any(bw in prefix for bw in BRAND_IMPERSONATION_VPA_WORDS):
            score += 36
            reasons.append(format_reason("upi_brand_vpa_spoof", vpa))
            matched_tokens.append(vpa)

    # Cashback/QR/UPI PIN scam without explicit upi:// link
    if not upi_links and has_reward_lure and any(k in lowered for k in ("upi pin", "enter pin", "scan qr", "collect request", "approve request")):
        score += 52
        reasons.append(format_reason("upi_cashback_trap", "QR / UPI PIN / Collect Request"))

    # Malicious Android APK lures
    apk_hits = APK_FILE_REGEX.findall(text)
    if apk_hits or "download apk" in lowered or ".apk" in lowered:
        score += 48
        apk_detail = ", ".join(apk_hits[:2]) if apk_hits else ".apk installer"
        reasons.append(format_reason("apk_scam_lure", apk_detail))
        matched_tokens.extend(apk_hits[:2] or [".apk"])

    # Remote screen-sharing scams
    remote_hits = [app for app in REMOTE_ACCESS_APPS if app in lowered]
    if remote_hits:
        score += 46
        reasons.append(format_reason("remote_access_scam", ", ".join(remote_hits[:2])))
        matched_tokens.extend(remote_hits[:2])

    # Digital Arrest scam script
    da_hits = [phrase for phrase in DIGITAL_ARREST_PHRASES if phrase in lowered]
    if da_hits:
        score += 48
        reasons.append(format_reason("digital_arrest_scam", ", ".join(da_hits[:2])))
        matched_tokens.extend(da_hits[:2])

    # Free hosting links combined with bank/KYC/UPI/prize lures
    free_host_hit = next((d for d in FREE_HOSTING_PHISH_DOMAINS if d in lowered), None)
    if free_host_hit and any(w in lowered for w in ("kyc", "sbi", "hdfc", "icici", "upi", "bank", "pan", "challan", "fastag", "prize", "refund", "reward", "verify", "blocked")):
        score += 44
        reasons.append(format_reason("free_hosting_scam_lure", free_host_hit))
        matched_tokens.append(free_host_hit)

    return {
        "score": min(score, 100),
        "reasons": reasons,
        "matched_tokens": list(dict.fromkeys(matched_tokens)),
        "upi_links": upi_links,
        "vpas": vpas,
        "apk_files": apk_hits,
    }


def _needs_deep_guard_scan(text: str, urls: list[str], upi_report: dict[str, Any], channel: str, sender: str, subject: str) -> bool:
    """Stage-1 precision gate: keep everyday non-financial chats safely Green Tick."""
    if urls or upi_report["score"] > 0 or upi_report["upi_links"] or upi_report["vpas"]:
        return True
    blob = f"{sender} {subject} {text}".lower()
    if any(kw in blob for kw in FINANCIAL_OR_SCAM_KEYWORDS):
        return True
    if channel == "gmail" and ("@" in sender and any(ext in blob for ext in (".zip", ".exe", ".html", ".htm"))):
        return True
    return False


def evaluate_message_guard(
    text: str,
    sender: str = "",
    subject: str = "",
    reply_to: str = "",
    channel: str = "google_messages",
    embedded_links: list[str] | None = None,
) -> dict[str, Any]:
    """
    Precision pre-open scanner for Google Messages, Gmail, and UPI deep-links.

    Guarantees zero false positives on ordinary personal chats: non-financial
    messages without risky links/UPI payloads immediately receive `green_tick`.
    """
    cleaned = text.strip()
    extra_links_blob = " ".join(link.strip() for link in (embedded_links or []) if link and link.strip())
    combined_for_urls = "\n".join(part for part in (subject, cleaned, extra_links_blob) if part).strip()
    urls = extract_urls(combined_for_urls)
    for link in embedded_links or []:
        clean_l = link.strip()
        if clean_l and not clean_l.lower().startswith(("upi://", "tez://", "phonepe://", "paytmmp://", "mailto:", "tel:")) and clean_l not in urls:
            urls.append(clean_l)
    upi_report = analyze_upi_and_payloads(combined_for_urls)

    # Stage 1: Non-financial casual chat -> guaranteed Green Tick
    if not _needs_deep_guard_scan(cleaned, urls, upi_report, channel, sender, subject):
        safe_reason = format_reason("guard_non_financial_safe")
        return {
            "guard_badge": "green_tick",
            "badge_label": {"en": "Safe Message", "hi": "सुरक्षित संदेश"},
            "action_hint": {
                "en": "Normal message — safe to read.",
                "hi": "सामान्य संदेश — पढ़ना सुरक्षित है।",
            },
            "is_financial_or_scam_related": False,
            "risk_score": 0,
            "risk_level": "Safe",
            "risk_labels": RISK_LABELS["Safe"],
            "summary": VERDICT_SUMMARIES["Safe"],
            "category": "Normal Chat",
            "upi_details": {"upi_links": [], "vpas": [], "apk_files": []},
            "extracted_urls": [],
            "reasons": [safe_reason],
            "highlight_tokens": [],
            "advice": get_action_advice("Safe"),
            "ml_score": 0,
            "rule_score": 0,
        }

    # Stage 2: Deep scan (URL rules + Message rules + UPI/APK + Email headers + ML)
    url_reports = [analyze_url_rules(u) for u in urls]
    max_url_rule_score = max((r["score"] for r in url_reports), default=0)
    all_official_urls = bool(url_reports) and all(r["is_official"] and r["score"] == 0 for r in url_reports)

    msg_report = analyze_message_rules(combined_for_urls)
    mismatch_report = detect_message_brand_mismatch(combined_for_urls, url_reports)

    email_report = (
        analyze_email_headers_and_lures(sender=sender, subject=subject, body=cleaned, reply_to=reply_to)
        if (channel == "gmail" or "@" in sender)
        else {"score": 0, "reasons": [], "matched_tokens": []}
    )

    combined_msg_score = min(100, msg_report["score"] + mismatch_report["score"])
    base_rule_score = max(max_url_rule_score, combined_msg_score, upi_report["score"], email_report["score"])
    synergy_bonus = 0
    if max_url_rule_score >= 25 and (combined_msg_score >= 20 or upi_report["score"] >= 25):
        synergy_bonus += 15
    if upi_report["score"] >= 28 and combined_msg_score >= 20:
        synergy_bonus += 15
    if email_report["score"] >= 24 and (max_url_rule_score >= 20 or combined_msg_score >= 20):
        synergy_bonus += 15
    rule_score = min(100, base_rule_score + synergy_bonus)

    # ML probabilities
    max_url_ml = max((predict_url_phishing_probability(u) for u in urls), default=0)
    text_ml = predict_text_scam_probability(combined_for_urls)
    ml_score = max(max_url_ml, text_ml)

    # Check if this is purely a benign bank/OTP notification with NO scam triggers
    lowered_blob = combined_for_urls.lower()
    has_scam_action = any(t in lowered_blob for t in SCAM_ACTION_TRIGGERS)
    is_benign_alert = (
        rule_score == 0
        and upi_report["score"] == 0
        and email_report["score"] == 0
        and (not urls or all_official_urls)
        and not has_scam_action
        and any(w in lowered_blob for w in ("debited", "credited", "otp", "one time password", "delivered", "balance", "txn"))
    )

    if is_benign_alert:
        final_score = min(14, int(round(0.15 * ml_score)))
    elif all_official_urls and combined_msg_score == 0 and upi_report["score"] == 0 and email_report["score"] == 0:
        final_score = min(18, int(round(0.25 * ml_score)))
    else:
        final_score = int(round(0.68 * rule_score + 0.32 * ml_score))
        if rule_score >= 60:
            final_score = max(final_score, rule_score)
        elif upi_report["score"] >= 45:
            final_score = max(final_score, upi_report["score"] + 12)
        elif ml_score >= 86 and rule_score == 0 and has_scam_action:
            final_score = max(final_score, 46)

    final_score = max(0, min(100, final_score))
    risk_level = "Dangerous" if final_score >= 65 else ("Suspicious" if final_score >= 30 else "Safe")

    # Binary guard decision: Red Dot for genuine fraud/UPI/phishing risk, Green Tick otherwise
    is_red_dot = final_score >= 35 or risk_level == "Dangerous" or (
        upi_report["score"] >= 40
    )
    guard_badge = "red_dot" if is_red_dot else "green_tick"

    # Combine deduplicated reasons
    combined_reasons: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    all_raw_reasons = (
        upi_report["reasons"]
        + email_report["reasons"]
        + [r for ur in url_reports for r in ur["reasons"] if r["code"] != "unverified_domain"]
        + msg_report["reasons"]
        + mismatch_report["reasons"]
    )
    for r in all_raw_reasons:
        k = (r["code"], r["en"])
        if k not in seen_keys:
            seen_keys.add(k)
            combined_reasons.append(r)

    if text_ml >= 72 and is_red_dot:
        combined_reasons.append(format_reason("ml_text_scam", str(text_ml)))
    if max_url_ml >= 72 and not all_official_urls and is_red_dot:
        combined_reasons.append(format_reason("ml_url_phishing", str(max_url_ml)))

    if not combined_reasons:
        combined_reasons.append(
            {
                "code": "clean_scan",
                "en": "No phishing URLs, UPI payment traps, or fraud triggers detected.",
                "hi": "इसमें कोई फ़िशिंग लिंक, UPI जाल या धोखाधड़ी के संकेत नहीं मिले।",
            }
        )

    safe_urls = {ur["url"] for ur in url_reports if ur["score"] == 0 and ur["is_official"]}
    raw_tokens = (
        upi_report["matched_tokens"]
        + email_report["matched_tokens"]
        + [t for ur in url_reports for t in ur["matched_tokens"]]
        + msg_report["matched_tokens"]
        + mismatch_report["matched_tokens"]
        + [u for u in urls if u not in safe_urls]
    )
    highlight_tokens = list(dict.fromkeys(raw_tokens))

    # Category tag for Guard UI
    if upi_report["upi_links"] or "upi" in lowered_blob or "qr" in lowered_blob:
        category = "UPI / Payment"
    elif upi_report["apk_files"] or ".apk" in lowered_blob:
        category = "APK Malware"
    elif any(phrase in lowered_blob for phrase in DIGITAL_ARREST_PHRASES):
        category = "Digital Arrest"
    elif channel == "gmail":
        category = "Email Security"
    elif any(k in lowered_blob for k in ("kyc", "sbi", "hdfc", "icici", "bank", "pan")):
        category = "Bank / KYC"
    elif urls:
        category = "Web Link"
    else:
        category = "SMS Guard"

    return {
        "guard_badge": guard_badge,
        "badge_label": (
            {"en": "Fraud / Scam Risk — Do Not Open", "hi": "धोखाधड़ी का खतरा — न खोलें"}
            if guard_badge == "red_dot"
            else {"en": "Safe / Verified", "hi": "सुरक्षित संदेश"}
        ),
        "action_hint": (
            {
                "en": "Delete without opening or tapping any link / UPI request.",
                "hi": "बिना खोले या किसी लिंक/UPI पर क्लिक किए तुरंत डिलीट करें।",
            }
            if guard_badge == "red_dot"
            else {
                "en": "No fraud or UPI scam pattern found.",
                "hi": "कोई धोखाधड़ी या UPI स्कैम संकेत नहीं मिला।",
            }
        ),
        "is_financial_or_scam_related": True,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_labels": RISK_LABELS[risk_level],
        "summary": VERDICT_SUMMARIES[risk_level],
        "category": category,
        "upi_details": {
            "upi_links": upi_report["upi_links"],
            "vpas": upi_report["vpas"],
            "apk_files": upi_report["apk_files"],
        },
        "extracted_urls": url_reports,
        "reasons": combined_reasons,
        "highlight_tokens": highlight_tokens,
        "advice": get_action_advice(risk_level),
        "ml_score": ml_score,
        "rule_score": rule_score,
    }
