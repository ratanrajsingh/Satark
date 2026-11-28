"""FastAPI backend for Satark (SW-16 Phishing Link & Scam Message Checker)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.aws_service import analyze_with_aws_optional
from backend.database import (
    clear_guard_feed,
    clear_reports,
    clear_sanity_lock_feed,
    delete_guard_item,
    get_guard_feed,
    get_recent_reports,
    get_sanity_lock_feed,
    get_stats,
    init_db,
    save_guard_event,
    save_report,
    save_sanity_lock_event,
)
from backend.email_analyzer import analyze_email_headers_and_lures
from backend.explanations import RISK_LABELS, VERDICT_SUMMARIES, format_reason, get_action_advice
from backend.media_scanner import extract_text_from_image_bytes
from backend.ml_classifier import (
    get_model_metrics,
    predict_text_scam_probability,
    predict_url_phishing_probability,
)
from backend.rules_engine import (
    analyze_message_rules,
    analyze_url_rules,
    detect_message_brand_mismatch,
    extract_urls,
)
from backend.upi_guard import evaluate_message_guard
from backend.safe_mirror import inspect_url_in_safe_mirror

ROOT_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT_DIR / "frontend"

app = FastAPI(
    title="Satark — Phishing Link & Scam Message Checker",
    description="Hybrid Rule + ML Phishing & Scam Detector (SW-16 — Team Zero Gravity)",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="URL or scam message text to inspect.")
    source: str = Field(default="web", description="Origin of request: web, extension, or api.")


class EmailAnalyzeRequest(BaseModel):
    sender: str = Field(default="", max_length=300, description="Sender header, e.g. 'SBI Support <alert@gmail.com>'.")
    reply_to: str = Field(default="", max_length=300, description="Optional Reply-To header.")
    subject: str = Field(default="", max_length=400, description="Email subject line.")
    body: str = Field(..., min_length=1, max_length=8000, description="Email body text.")


DEMO_PRESETS = [
    {
        "id": "kyc_sbi",
        "title_en": "Fake SBI KYC Block SMS",
        "title_hi": "नकली SBI KYC ब्लॉक SMS",
        "category": "KYC Scam",
        "text": "URGENT: Dear customer your SBI YONO account will be blocked in 24 hours. Update PAN & KYC immediately at http://sbi-kyc-update.xyz/verify",
    },
    {
        "id": "parcel_post",
        "title_en": "Fake India Post Parcel SMS",
        "title_hi": "नकली इंडिया पोस्ट पार्सल SMS",
        "category": "Parcel Scam",
        "text": "India Post: Your undelivered parcel is on hold due to incomplete address. Update address and pay Rs 25 redelivery fee at https://indiapost-parcel-track.click/pay",
    },
    {
        "id": "job_telegram",
        "title_en": "Fake Part-Time Job Offer",
        "title_hi": "नकली पार्ट-टाइम जॉब ऑफर",
        "category": "Job Scam",
        "text": "Part-time work from home job! Earn Rs 3,000-6,000 daily income by liking YouTube videos. No experience needed. Join Telegram task: https://bit.ly/daily-task-hr",
    },
    {
        "id": "prize_qr",
        "title_en": "Fake Cashback / QR Scam",
        "title_hi": "नकली कैशबैक / QR स्कैम",
        "category": "Prize Scam",
        "text": "Congratulations! You have won Rs 15,000 PhonePe cashback! Enter your UPI PIN and scan QR code to receive money at http://192.168.45.12/claim-prize",
    },
    {
        "id": "safe_amazon",
        "title_en": "Real Safe Amazon Link",
        "title_hi": "असली सुरक्षित Amazon लिंक",
        "category": "Safe Example",
        "text": "Your Amazon order has been shipped! Track inside the official website: https://www.amazon.in/gp/css/order-history",
    },
]

SCAM_TIPS = [
    {
        "category": "KYC & Bank Scams",
        "category_hi": "KYC और बैंक स्कैम",
        "icon": "landmark",
        "red_flags_en": [
            "Threatens your bank account, SIM, or PAN will be blocked in 24 hours.",
            "Uses look-alike URLs like sbi-kyc-update.xyz instead of official .sbi or .co.in domains.",
        ],
        "red_flags_hi": [
            "धमकी देता है कि 24 घंटे में आपका बैंक खाता, सिम या पैन बंद हो जाएगा।",
            "आधिकारिक .sbi या .co.in की जगह sbi-kyc-update.xyz जैसे नकली लिंक भेजता है।",
        ],
        "rule_en": "Banks NEVER ask you to update KYC via SMS links or download .apk files.",
        "rule_hi": "बैंक कभी भी SMS लिंक या APK फाइल के ज़रिए KYC अपडेट करने को नहीं कहते।",
    },
    {
        "category": "Parcel & Customs Scams",
        "category_hi": "पार्सल और कस्टम स्कैम",
        "icon": "package",
        "red_flags_en": [
            "Claims a courier/India Post parcel is stuck due to 'incomplete address'.",
            "Asks for a tiny Rs 15-50 redelivery fee on an unofficial link to steal your card details.",
        ],
        "red_flags_hi": [
            "दावा करता है कि गलत पते के कारण आपका पार्सल अटका हुआ है।",
            "कार्ड डिटेल चुराने के लिए अनजान वेबसाइट पर ₹15-₹50 फीस भरने को कहता है।",
        ],
        "rule_en": "Always track parcels directly on the official courier website or app.",
        "rule_hi": "पार्सल हमेशा आधिकारिक कूरियर वेबसाइट या ऐप पर ही ट्रैक करें।",
    },
    {
        "category": "Work-From-Home Job Scams",
        "category_hi": "पार्ट-टाइम जॉब स्कैम",
        "icon": "briefcase",
        "red_flags_en": [
            "Promises Rs 3,000-8,000 daily income for liking YouTube videos or Google Maps reviews.",
            "Moves you to Telegram and demands 'prepaid task deposits' or registration fees.",
        ],
        "red_flags_hi": [
            "यूट्यूब वीडियो लाइक करने जैसे आसान काम के बदले रोज़ाना ₹3,000-₹8,000 देने का वादा करता है।",
            "टेलीग्राम पर ले जाकर रजिस्ट्रेशन फीस या 'प्रीपेड टास्क' के नाम पर पैसे मांगता है।",
        ],
        "rule_en": "Real employers pay YOU — they never ask for money before giving work.",
        "rule_hi": "असली कंपनियां काम के पैसे देती हैं — काम देने से पहले पैसे कभी नहीं मांगतीं।",
    },
    {
        "category": "Prize, Lottery & UPI QR Scams",
        "category_hi": "इनाम, लॉटरी और UPI QR स्कैम",
        "icon": "gift",
        "red_flags_en": [
            "Says you won a lottery or cashback you never entered.",
            "Asks you to enter your UPI PIN or scan a QR code to 'receive' money.",
        ],
        "red_flags_hi": [
            "कहता है कि आपने लॉटरी या कैशबैक जीता है जिसमें आपने कभी भाग ही नहीं लिया।",
            "पैसे 'पाने' के लिए UPI PIN डालने या QR कोड स्कैन करने को कहता है।",
        ],
        "rule_en": "You NEVER need to enter a UPI PIN to RECEIVE money — PIN is only for SENDING.",
        "rule_hi": "पैसे लेने के लिए कभी UPI PIN नहीं डालना पड़ता — PIN सिर्फ पैसे भेजने के लिए होता है।",
    },
]


def _classify_risk_level(score: int) -> str:
    """Map numeric 0-100 risk score to Safe, Suspicious, or Dangerous."""
    if score >= 65:
        return "Dangerous"
    if score >= 30:
        return "Suspicious"
    return "Safe"


def run_hybrid_analysis(raw_input: str, source: str = "web") -> dict[str, Any]:
    """Combine rule-based analysis, ML classification, and optional AWS enrichment."""
    cleaned = raw_input.strip()
    urls = extract_urls(cleaned)

    # Determine if user pasted mainly a URL or a message (possibly containing URLs)
    is_pure_url = len(urls) == 1 and cleaned.lower() == urls[0].lower()
    input_type = "url" if is_pure_url else ("message_with_url" if urls else "message")

    url_reports = [analyze_url_rules(u) for u in urls]
    max_url_rule_score = max((r["score"] for r in url_reports), default=0)
    all_official_urls = bool(url_reports) and all(r["is_official"] and r["score"] == 0 for r in url_reports)

    msg_report = analyze_message_rules(cleaned) if not is_pure_url else {"score": 0, "reasons": [], "matched_tokens": []}
    mismatch_report = detect_message_brand_mismatch(cleaned, url_reports) if not is_pure_url else {"score": 0, "reasons": [], "matched_tokens": []}
    combined_msg_score = min(100, msg_report["score"] + mismatch_report["score"])
    rule_score = min(100, max(max_url_rule_score, combined_msg_score) + (15 if max_url_rule_score >= 25 and combined_msg_score >= 20 else 0))

    # ML probabilities
    url_ml_probs = [predict_url_phishing_probability(u) for u in urls]
    max_url_ml = max(url_ml_probs, default=0)
    text_ml = predict_text_scam_probability(cleaned) if not is_pure_url else 0

    ml_score = max(max_url_ml, text_ml)

    # Hybrid scoring: deterministic rules + ML signal, while protecting verified official & clean HTTPS sites
    if all_official_urls and combined_msg_score == 0:
        final_score = min(18, int(round(0.25 * ml_score)))
    elif is_pure_url and rule_score == 0:
        # Pure HTTPS URL with zero structural phishing signals stays Safe (never spike on unfamiliar domains)
        final_score = min(24, int(round(0.28 * ml_score)))
    else:
        final_score = int(round(0.65 * rule_score + 0.35 * ml_score))
        # High-confidence deterministic rule floor so blatant phishing never gets diluted
        if rule_score >= 65:
            final_score = max(final_score, rule_score)
        elif not is_pure_url and text_ml >= 86 and rule_score == 0:
            final_score = max(final_score, 46)
    final_score = max(0, min(100, final_score))

    risk_level = _classify_risk_level(final_score)

    # Deduplicate reasons while preserving order
    combined_reasons: list[dict[str, Any]] = []
    seen_codes: set[tuple[str, str]] = set()
    for r in [reason for ur in url_reports for reason in ur["reasons"]] + msg_report["reasons"] + mismatch_report["reasons"]:
        key = (r["code"], r["en"])
        if key not in seen_codes:
            seen_codes.add(key)
            combined_reasons.append(r)

    if text_ml >= 65 and not is_pure_url:
        combined_reasons.append(format_reason("ml_text_scam", str(text_ml)))
    if max_url_ml >= 65 and not all_official_urls:
        combined_reasons.append(format_reason("ml_url_phishing", str(max_url_ml)))

    if not combined_reasons:
        combined_reasons.append(
            {
                "code": "clean_scan",
                "en": "No known phishing URL structures or scam trigger phrases were detected.",
                "hi": "इसमें कोई ज्ञात फ़िशिंग लिंक बनावट या स्कैम शब्द नहीं मिले।",
            }
        )

    matched_tokens = list(
        dict.fromkeys(
            [tok for ur in url_reports for tok in ur["matched_tokens"]]
            + msg_report["matched_tokens"]
            + mismatch_report["matched_tokens"]
            + urls
        )
    )
    # Only highlight URLs as suspicious tokens if the URL actually scored > 0
    safe_urls = {ur["url"] for ur in url_reports if ur["score"] == 0 and ur["is_official"]}
    highlight_tokens = [tok for tok in matched_tokens if tok not in safe_urls]

    aws_info = analyze_with_aws_optional(cleaned, risk_level, final_score, combined_reasons)

    report_id = save_report(
        input_type=input_type,
        raw_input=cleaned,
        extracted_urls=urls,
        risk_score=final_score,
        risk_level=risk_level,
        ml_score=ml_score,
        rule_score=rule_score,
        reasons=combined_reasons,
        source=source,
    )

    return {
        "report_id": report_id,
        "input_type": input_type,
        "risk_score": final_score,
        "risk_level": risk_level,
        "risk_labels": RISK_LABELS[risk_level],
        "summary": VERDICT_SUMMARIES[risk_level],
        "breakdown": {
            "rule_score": rule_score,
            "ml_score": ml_score,
            "ml_text_probability": text_ml,
            "ml_url_probability": max_url_ml,
        },
        "extracted_urls": url_reports,
        "reasons": combined_reasons,
        "highlight_tokens": highlight_tokens,
        "advice": get_action_advice(risk_level),
        "aws": aws_info,
    }


@app.on_event("startup")
def on_startup() -> None:
    """Initialize SQLite database and warm up ML models on boot."""
    init_db()
    get_model_metrics()


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "service": "satark-api"}


@app.post("/api/analyze")
def analyze_endpoint(payload: AnalyzeRequest) -> dict[str, Any]:
    """Analyze a URL or scam message text and return bilingual verdict."""
    if not payload.text.strip():
        raise HTTPException(status_code=400, detail="Input text cannot be empty.")
    return run_hybrid_analysis(payload.text, source=payload.source)


@app.post("/api/analyze-email")
def analyze_email_endpoint(payload: EmailAnalyzeRequest) -> dict[str, Any]:
    """Analyze email sender headers, reply-to spoofing, and body for phishing."""
    combined = f"From: {payload.sender}\nSubject: {payload.subject}\n\n{payload.body}".strip()
    base = run_hybrid_analysis(f"{payload.subject}\n{payload.body}".strip(), source="email")
    email_rules = analyze_email_headers_and_lures(
        sender=payload.sender,
        subject=payload.subject,
        body=payload.body,
        reply_to=payload.reply_to,
    )

    if email_rules["score"] > 0:
        merged_score = min(100, max(base["risk_score"], email_rules["score"]) + (15 if base["risk_score"] >= 20 else 0))
        risk_level = _classify_risk_level(merged_score)
        base["risk_score"] = merged_score
        base["risk_level"] = risk_level
        base["risk_labels"] = RISK_LABELS[risk_level]
        base["summary"] = VERDICT_SUMMARIES[risk_level]
        base["reasons"] = email_rules["reasons"] + [r for r in base["reasons"] if r["code"] != "clean_scan"]
        base["highlight_tokens"] = list(dict.fromkeys(base["highlight_tokens"] + email_rules["matched_tokens"]))
        base["advice"] = get_action_advice(risk_level)

    base["input_type"] = "email"
    base["checked_preview"] = combined
    return base


@app.post("/api/analyze-image")
async def analyze_image_endpoint(file: UploadFile = File(...)) -> dict[str, Any]:
    """Extract text/links from an uploaded screenshot or image and analyze for scams."""
    content = await file.read()
    if not content or len(content) > 6 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Image must be non-empty and under 6 MB.")

    suffix = Path(file.filename or "upload.png").suffix.lower() or ".png"
    extracted_text = extract_text_from_image_bytes(content, suffix=suffix)
    if not extracted_text:
        return {
            "report_id": 0,
            "input_type": "image",
            "extracted_text": "",
            "risk_score": 0,
            "risk_level": "Safe",
            "risk_labels": RISK_LABELS["Safe"],
            "summary": {
                "en": "No readable text or links were found inside this image.",
                "hi": "इस इमेज के अंदर कोई पढ़ने योग्य टेक्स्ट या लिंक नहीं मिला।",
            },
            "reasons": [
                {
                    "code": "no_text_in_image",
                    "en": "No text or hidden URL was detected in the uploaded image.",
                    "hi": "अपलोड की गई इमेज में कोई टेक्स्ट या छिपा हुआ लिंक नहीं मिला।",
                }
            ],
            "highlight_tokens": [],
            "advice": get_action_advice("Safe"),
        }

    result = run_hybrid_analysis(extracted_text, source="image-ocr")
    result["input_type"] = "image"
    result["extracted_text"] = extracted_text
    return result


@app.get("/api/history")
def history_endpoint(
    limit: int = Query(default=25, ge=1, le=100),
    risk_level: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return recent check reports and aggregate counts."""
    return {
        "stats": get_stats(),
        "items": get_recent_reports(limit=limit, risk_filter=risk_level),
    }


@app.delete("/api/history")
def delete_history_endpoint() -> dict[str, str]:
    """Clear stored check history."""
    clear_reports()
    return {"status": "cleared"}


class BulkAnalyzeRequest(BaseModel):
    texts: list[str] = Field(..., min_length=1, max_length=10, description="Up to 10 URLs or messages to check at once.")
    source: str = Field(default="bulk", description="Origin of request.")


@app.post("/api/bulk-check")
def bulk_check_endpoint(payload: BulkAnalyzeRequest) -> dict[str, Any]:
    """Analyze up to 10 URLs / messages in one shot (e.g. from a WhatsApp forward with multiple links)."""
    results = []
    for text in payload.texts[:10]:
        text = text.strip()
        if not text:
            continue
        result = run_hybrid_analysis(text, source=payload.source)
        results.append({
            "input": text,
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "risk_labels": result["risk_labels"],
            "summary_en": result["summary"].get("en", ""),
            "top_reason": result["reasons"][0]["en"] if result["reasons"] else "",
        })
    max_risk = max((r["risk_score"] for r in results), default=0)
    overall_level = _classify_risk_level(max_risk)
    return {
        "overall_risk_level": overall_level,
        "overall_risk_score": max_risk,
        "results": results,
        "total": len(results),
    }


@app.get("/api/live-stats")
def live_stats_endpoint() -> dict[str, Any]:
    """Return live threat counter for the homepage dashboard."""
    stats = get_stats()
    threats_blocked = (stats.get("Dangerous", 0) or 0) + (stats.get("Suspicious", 0) or 0)
    return {
        "total_checked": stats.get("total", 0) or 0,
        "threats_blocked": threats_blocked,
        "dangerous": stats.get("Dangerous", 0) or 0,
        "suspicious": stats.get("Suspicious", 0) or 0,
        "safe": stats.get("Safe", 0) or 0,
    }


@app.get("/api/model-info")
def model_info_endpoint() -> dict[str, Any]:
    """Return ML model training metadata and accuracy."""
    return get_model_metrics()


@app.get("/api/presets")
def presets_endpoint() -> list[dict[str, str]]:
    """Return realistic Indian scam & safe demo examples."""
    return DEMO_PRESETS


@app.get("/api/tips")
def tips_endpoint() -> list[dict[str, Any]]:
    """Return scam recognition tips for students and parents."""
    return SCAM_TIPS


class GuardScanRequest(BaseModel):
    channel: str = Field(default="google_messages", description="google_messages, gmail, or manual_upi")
    sender: str = Field(default="", max_length=240)
    subject: str = Field(default="", max_length=320)
    text: str = Field(..., min_length=1, max_length=6000)
    reply_to: str = Field(default="", max_length=240)
    embedded_links: list[str] = Field(default_factory=list, description="Links integrated inside message/email HTML.")
    save: bool = Field(default=True)


@app.post("/api/guard/scan")
def guard_scan_endpoint(payload: GuardScanRequest) -> dict[str, Any]:
    """Scan incoming Google Messages, Gmail, or UPI deep-link and assign red_dot / green_tick."""
    cleaned = payload.text.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Message text cannot be empty.")

    verdict = evaluate_message_guard(
        text=cleaned,
        sender=payload.sender,
        subject=payload.subject,
        reply_to=payload.reply_to,
        channel=payload.channel,
        embedded_links=payload.embedded_links,
    )
    preview = (f"{payload.subject} — {cleaned}" if payload.subject else cleaned).replace("\n", " ")[:220]

    event_id = 0
    if payload.save:
        event_id = save_guard_event(
            channel=payload.channel,
            sender=payload.sender or "Unknown Sender",
            subject=payload.subject,
            preview=preview,
            full_text=cleaned,
            guard_badge=verdict["guard_badge"],
            risk_score=verdict["risk_score"],
            risk_level=verdict["risk_level"],
            category=verdict["category"],
            upi_details=verdict["upi_details"],
            reasons=verdict["reasons"],
            action_hint=verdict["action_hint"],
        )

    verdict["id"] = event_id
    verdict["channel"] = payload.channel
    verdict["sender"] = payload.sender or "Unknown Sender"
    verdict["subject"] = payload.subject
    verdict["preview"] = preview
    return verdict


@app.get("/api/guard/feed")
def guard_feed_endpoint(
    limit: int = Query(default=50, ge=1, le=150),
    channel: str | None = Query(default=None),
    badge: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return live guarded messages & emails plus red/green counters."""
    return get_guard_feed(limit=limit, channel=channel, badge=badge)


@app.delete("/api/guard/item/{item_id}")
def delete_guard_item_endpoint(item_id: int) -> dict[str, str]:
    """Delete a specific guarded message (e.g. a red-dot scam) from the Guard inbox."""
    if not delete_guard_item(item_id):
        raise HTTPException(status_code=404, detail="Guard item not found.")
    return {"status": "deleted"}


@app.delete("/api/guard/clear")
def clear_guard_feed_endpoint() -> dict[str, str]:
    """Clear the Message & Gmail Guard feed."""
    clear_guard_feed()
    return {"status": "cleared"}


class SafeMirrorRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2000, description="URL to safely inspect inside Zero-Risk Safe Mirror.")
    html_override: str | None = Field(default=None, max_length=180000, description="Optional captured HTML source for offline inspection.")


@app.post("/api/mirror/inspect")
def safe_mirror_inspect_endpoint(payload: SafeMirrorRequest) -> dict[str, Any]:
    """Safely trace redirects, verify TLS, detect stealer scripts/forms, and render stripped preview."""
    if not payload.url.strip():
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    return inspect_url_in_safe_mirror(payload.url, html_override=payload.html_override)


class SanityLockEventRequest(BaseModel):
    untrusted_host: str = Field(..., min_length=2, max_length=180)
    page_url: str = Field(default="", max_length=500)
    claimed_brand: str = Field(..., min_length=2, max_length=80)
    official_domain: str = Field(..., min_length=3, max_length=120)
    field_type: str = Field(default="OTP / Password / UPI PIN", max_length=80)
    action_taken: str = Field(default="locked_submit", max_length=60)
    source: str = Field(default="extension", max_length=40)


@app.post("/api/sanity-lock/event")
def sanity_lock_event_endpoint(payload: SanityLockEventRequest) -> dict[str, Any]:
    """Record a Digital Escrow / 20-Second Sanity Lock browser freeze intervention."""
    event_id = save_sanity_lock_event(
        untrusted_host=payload.untrusted_host,
        page_url=payload.page_url,
        claimed_brand=payload.claimed_brand,
        official_domain=payload.official_domain,
        field_type=payload.field_type,
        action_taken=payload.action_taken,
        source=payload.source,
    )
    return {
        "id": event_id,
        "status": "locked",
        "warning_en": f"STOP — You are typing {payload.field_type} onto {payload.untrusted_host}, NOT {payload.official_domain}!",
        "warning_hi": f"रुकें — आप अपना {payload.field_type} असली {payload.official_domain} पर नहीं, बल्कि नकली {payload.untrusted_host} पर लिख रहे हैं!",
    }


@app.get("/api/sanity-lock/feed")
def sanity_lock_feed_endpoint(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
    """Return recent 20-Second Sanity Lock interventions and stats."""
    return get_sanity_lock_feed(limit=limit)


@app.delete("/api/sanity-lock/clear")
def clear_sanity_lock_endpoint() -> dict[str, str]:
    """Clear stored Sanity Lock logs."""
    clear_sanity_lock_feed()
    return {"status": "cleared"}


# Serve frontend assets when running locally with no-cache so UI updates appear immediately
@app.middleware("http")
async def add_no_cache_for_static(request, call_next):
    response = await call_next(request)
    if request.url.path in {"/", "/guard", "/mirror", "/sanity-lock"} or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/sanity-lock")
def serve_sanity_lock() -> FileResponse:
    """Serve the standalone Digital Escrow / 20-Second Sanity Lock web app (opens in a new tab)."""
    sl_path = FRONTEND_DIR / "sanity_lock.html"
    if not sl_path.exists():
        raise HTTPException(status_code=404, detail="Sanity Lock frontend not found.")
    return FileResponse(sl_path)


@app.get("/mirror")
def serve_mirror() -> FileResponse:
    """Serve the standalone Zero-Risk Safe Mirror web app (opens in a new tab)."""
    mirror_path = FRONTEND_DIR / "mirror.html"
    if not mirror_path.exists():
        raise HTTPException(status_code=404, detail="Safe Mirror frontend not found.")
    return FileResponse(mirror_path)


@app.get("/guard")
def serve_guard() -> FileResponse:
    """Serve the standalone Message, Gmail & UPI Guard web app (opens in a new tab)."""
    guard_path = FRONTEND_DIR / "guard.html"
    if not guard_path.exists():
        raise HTTPException(status_code=404, detail="Guard frontend not found.")
    return FileResponse(guard_path)


@app.get("/")
def serve_home() -> FileResponse:
    """Serve the Satark web dashboard."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend not found.")
    return FileResponse(index_path)
