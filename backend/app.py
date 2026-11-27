"""FastAPI backend for Satark (SW-16 Phishing Link & Scam Message Checker)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.aws_service import analyze_with_aws_optional
from backend.database import clear_reports, get_recent_reports, get_stats, init_db, save_report
from backend.explanations import RISK_LABELS, VERDICT_SUMMARIES, format_reason, get_action_advice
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

    # Hybrid scoring: deterministic rules + ML signal, while protecting verified official URLs with 0 rule flags
    if all_official_urls and combined_msg_score == 0:
        final_score = min(18, int(round(0.25 * ml_score)))
    else:
        final_score = int(round(0.65 * rule_score + 0.35 * ml_score))
        # High-confidence deterministic rule floor so blatant phishing never gets diluted
        if rule_score >= 65:
            final_score = max(final_score, rule_score)
        elif ml_score >= 82 and rule_score == 0:
            final_score = max(final_score, 48)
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


# Serve frontend assets when running locally
if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


@app.get("/")
def serve_home() -> FileResponse:
    """Serve the Satark web dashboard."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend not found.")
    return FileResponse(index_path)
