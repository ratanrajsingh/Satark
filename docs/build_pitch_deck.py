"""Generate the upgraded 10-slide PowerPoint presentation for Satark (OVERCLOCK 26').

Run:
    python docs/build_pitch_deck.py
"""

from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.util import Inches, Pt

OUTPUT_PATH = Path(__file__).resolve().parent / "Satark_Overclock26_Pitch.pptx"

# Satark Apple-Dark Cybersecurity Palette
BG_DARK = RGBColor(5, 7, 13)
CARD_BG = RGBColor(16, 22, 36)
CARD_ALT = RGBColor(12, 16, 28)
ACCENT = RGBColor(79, 141, 255)
CYAN = RGBColor(34, 211, 238)
INDIGO = RGBColor(139, 92, 246)
GREEN = RGBColor(52, 211, 153)
AMBER = RGBColor(251, 191, 36)
RED = RGBColor(248, 113, 113)
WHITE = RGBColor(244, 247, 255)
MUTED = RGBColor(148, 163, 184)


def _style_bg(slide) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = BG_DARK


def _add_header(slide, title: str, subtitle: str, tag_text: str = "SATARK • सतर्क") -> None:
    tag_box = slide.shapes.add_textbox(Inches(0.65), Inches(0.24), Inches(12.0), Inches(0.3))
    ttf = tag_box.text_frame
    tp = ttf.paragraphs[0]
    tp.text = tag_text
    tp.font.size = Pt(11)
    tp.font.bold = True
    tp.font.color.rgb = CYAN

    title_box = slide.shapes.add_textbox(Inches(0.65), Inches(0.52), Inches(12.0), Inches(0.65))
    tf = title_box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(28)
    p.font.bold = True
    p.font.color.rgb = WHITE

    sub_box = slide.shapes.add_textbox(Inches(0.65), Inches(1.12), Inches(12.0), Inches(0.4))
    stf = sub_box.text_frame
    sp = stf.paragraphs[0]
    sp.text = subtitle
    sp.font.size = Pt(14)
    sp.font.color.rgb = ACCENT


def _add_footer(slide, slide_num: int, total: int = 10) -> None:
    fbox = slide.shapes.add_textbox(Inches(0.65), Inches(7.05), Inches(12.0), Inches(0.3))
    fp = fbox.text_frame.paragraphs[0]
    fp.text = f"OVERCLOCK 26' (AWS)  |  SW-16  |  Team Zero Gravity  •  Slide {slide_num}/{total}"
    fp.font.size = Pt(10)
    fp.font.color.rgb = MUTED


def _add_card(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    heading: str,
    bullets: list[str],
    border_color=ACCENT,
    font_size: float = 13.0,
) -> None:
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shape.fill.solid()
    shape.fill.fore_color.rgb = CARD_BG
    shape.line.color.rgb = border_color
    shape.line.width = Pt(1.5)

    tf = shape.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.24)
    tf.margin_right = Inches(0.22)
    tf.margin_top = Inches(0.18)

    p0 = tf.paragraphs[0]
    p0.text = heading
    p0.font.size = Pt(16.5)
    p0.font.bold = True
    p0.font.color.rgb = border_color
    p0.space_after = Pt(8)

    for b in bullets:
        p = tf.add_paragraph()
        p.text = f"•  {b}"
        p.font.size = Pt(font_size)
        p.font.color.rgb = WHITE
        p.space_after = Pt(5.5)


def _add_kpi(slide, left: float, top: float, width: float, height: float, value: str, label: str, color=CYAN) -> None:
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shape.fill.solid()
    shape.fill.fore_color.rgb = CARD_ALT
    shape.line.color.rgb = color
    shape.line.width = Pt(1.25)

    tf = shape.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.18)
    tf.margin_right = Inches(0.18)
    tf.margin_top = Inches(0.16)

    p0 = tf.paragraphs[0]
    p0.text = value
    p0.font.size = Pt(28)
    p0.font.bold = True
    p0.font.color.rgb = color
    p0.space_after = Pt(4)

    p1 = tf.add_paragraph()
    p1.text = label
    p1.font.size = Pt(11.5)
    p1.font.color.rgb = MUTED


def build_deck() -> Path:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # ── SLIDE 1: COVER ──────────────────────────────────────────────────────────
    s1 = prs.slides.add_slide(blank)
    _style_bg(s1)

    tag = s1.shapes.add_textbox(Inches(0.8), Inches(0.85), Inches(11.5), Inches(0.45))
    tp = tag.text_frame.paragraphs[0]
    tp.text = "OVERCLOCK 26' (AWS SBG RIT)  •  PROBLEM STATEMENT SW-16  •  SOFTWARE TRACK"
    tp.font.size = Pt(14)
    tp.font.bold = True
    tp.font.color.rgb = CYAN

    hero = s1.shapes.add_textbox(Inches(0.8), Inches(1.4), Inches(11.7), Inches(1.8))
    htf = hero.text_frame
    htf.word_wrap = True
    hp = htf.paragraphs[0]
    hp.text = "SATARK  •  सतर्क"
    hp.font.size = Pt(54)
    hp.font.bold = True
    hp.font.color.rgb = WHITE

    hp2 = htf.add_paragraph()
    hp2.text = "AI + Rule Hybrid Phishing Link, UPI Fraud & Live Google Messages / Gmail Pre-Open Guard"
    hp2.font.size = Pt(22)
    hp2.font.color.rgb = ACCENT

    _add_kpi(s1, 0.8, 3.45, 2.7, 1.15, "97.6%", "ML Validation Accuracy", GREEN)
    _add_kpi(s1, 3.75, 3.45, 2.7, 1.15, "100%", "ML Precision (0 False Alarms)", CYAN)
    _add_kpi(s1, 6.7, 3.45, 2.7, 1.15, "6,018", "Trained SMS & Scam Samples", ACCENT)
    _add_kpi(s1, 9.65, 3.45, 2.85, 1.15, "EN + हिंदी", "Bilingual Parent-First UX", INDIGO)

    _add_card(
        s1,
        0.8,
        4.85,
        11.7,
        2.0,
        "Team Zero Gravity (B.Tech CSE — 1st Year)",
        [
            "Ratan Raj Singh (Leader) — System Architecture, UPI/Message Guard & AWS Integration",
            "Piyush Rajput — Deterministic Rule Engine, Typosquatting & Homoglyph Detection",
            "Mohit — Custom Dependency-Free ML Training Pipeline & SQLite Persistence",
            "Gaurika Goyal — Bilingual Apple-Dark Web UI (EN / हिंदी), OCR & Chrome MV3 Extension",
        ],
        ACCENT,
        font_size=12.5,
    )

    # ── SLIDE 2: REAL-WORLD PROBLEM ─────────────────────────────────────────────
    s2 = prs.slides.add_slide(blank)
    _style_bg(s2)
    _add_header(s2, "The Real-World Problem in India", "Scams drain money inside messages before victims even realize it")
    _add_card(
        s2,
        0.65,
        1.65,
        5.85,
        2.6,
        "Today's Deadliest Messaging Scams",
        [
            "One-Tap UPI Traps: 'Claim Rs 5,000 Cashback' links (upi://pay / AutoPay mandates)",
            "Malicious .APK Lures: Wedding_Card.apk / SBI_KYC.apk / RTO_Challan.apk steal OTPs",
            "Spoofed Bank & Gmail Alerts: Display name says SBI/HDFC while Reply-To is .xyz",
            "Digital Arrest & Electricity Cut Threats: Psychological urgency targeting parents",
        ],
        RED,
    )
    _add_card(
        s2,
        6.8,
        1.65,
        5.85,
        2.6,
        "Why Traditional Security Tools Fail",
        [
            "Desktop antivirus scans executables — NOT WhatsApp/SMS text or UPI intent strings",
            "Global blocklists miss fresh 24-hour throwaway Indian domains (.xyz, .click, .web.app)",
            "Users tap dangerous links BEFORE knowing what the message actually leads to",
            "Technical English alerts confuse parents; no bilingual Hindi action steps + 1930 guide",
        ],
        AMBER,
    )
    _add_card(
        s2,
        0.65,
        4.55,
        12.0,
        2.25,
        "Satark's Core Mission",
        [
            "Stop the click BEFORE opening: Stamp a 🔴 Red Dot on fraudulent SMS/Emails/UPI traps & ✓ Green Tick on normal chats.",
            "Decode hidden links, QR/screenshots (OCR), and UPI payment intents — then explain WHY in plain English or हिंदी.",
        ],
        GREEN,
    )
    _add_footer(s2, 2)

    # ── SLIDE 3: WHY NOT BASIC AI OR ANTIVIRUS ──────────────────────────────────
    s3 = prs.slides.add_slide(blank)
    _style_bg(s3)
    _add_header(s3, "Why Satark Is NOT 'Just Basic AI or Antivirus'", "Direct answer to technical & product differentiation")
    _add_card(
        s3,
        0.65,
        1.65,
        3.85,
        5.15,
        "Standard Antivirus",
        [
            "Built for OS files & malware binaries, not Indian SMS/UPI social engineering",
            "Does NOT sit inside Google Messages Web or Gmail inbox lists pre-open",
            "Does NOT decode upi://pay or upi://mandate debit-vs-cashback traps",
            "Flags generic sites harshly or gives cryptic warnings parents ignore",
        ],
        MUTED,
        font_size=12.5,
    )
    _add_card(
        s3,
        4.75,
        1.65,
        3.85,
        5.15,
        "Generic AI Chatbot",
        [
            "Requires manual copy-paste into a chat window — zero browser/inbox guard",
            "No deterministic Levenshtein / Punycode / Unicode homoglyph URL analyzer",
            "No offline extension fallback when internet/API fails",
            "Can hallucinate or flag normal links inconsistently without rule explainability",
        ],
        AMBER,
        font_size=12.5,
    )
    _add_card(
        s3,
        8.85,
        1.65,
        3.8,
        5.15,
        "Satark (Unique USP)",
        [
            "Real-time Chrome Guard on Google Messages Web & Gmail (🔴 / ✓ pre-open)",
            "Blocks integrated hidden <a href> links inside opened emails & chats",
            "Custom Indian UPI/APK/KYC Rules + ML trained on 6,018 real samples",
            "Zero false positives on verified & normal casual chats + full EN/हिंदी UX",
        ],
        CYAN,
        font_size=12.5,
    )
    _add_footer(s3, 3)

    # ── SLIDE 4: FLAGSHIP GUARD (GOOGLE MESSAGES + GMAIL + UPI) ────────────────
    s4 = prs.slides.add_slide(blank)
    _style_bg(s4)
    _add_header(s4, "Flagship USP: Live Messages, Gmail & UPI Guard (/guard)", "100% real Chrome DOM guard — zero fake cloud SMS simulation")
    _add_card(
        s4,
        0.65,
        1.65,
        5.85,
        5.1,
        "How It Protects Before You Open",
        [
            "Runs directly on messages.google.com/web (paired via Google account/QR) and mail.google.com",
            "MutationObserver reads unread previews + hidden hrefs BEFORE you click",
            "🔴 Red Dot + DANGER Shield on UPI/KYC/APK scams -> prompts 'Delete without opening'",
            "✓ Small Green Tick on everyday personal chats & clean debit alerts (0 false alarms)",
            "Inside opened messages/emails: strikes through risky links with ⛔ SATARK BLOCKED",
        ],
        RED,
    )
    _add_card(
        s4,
        6.8,
        1.65,
        5.85,
        5.1,
        "Zero-Risk Safe Mirror & UPI Decoder (/mirror)",
        [
            "Peek inside untrusted links WITHOUT opening them in your browser",
            "JS disabled, cookies stripped, SSRF protected, & .apk auto-downloads aborted",
            "Attacker Code X-Ray exposes Telegram Bot / Discord / PHP stealer scripts",
            "Live TLS certificate check + multi-hop HTTP redirect chain trace",
            "Parses upi://pay & upi://mandate AutoPay traps with 0 false alarms on safe chats",
        ],
        GREEN,
    )
    _add_footer(s4, 4)

    # ── SLIDE 5: HYBRID ARCHITECTURE ────────────────────────────────────────────
    s5 = prs.slides.add_slide(blank)
    _style_bg(s5)
    _add_header(s5, "Hybrid Detection Engine Architecture", "Deterministic Transparency + Machine Learning Generalization")
    _add_card(
        s5,
        0.65,
        1.65,
        3.85,
        5.1,
        "1. Deterministic Rules",
        [
            "Levenshtein typosquatting vs 42 trusted Indian/global domains",
            "Punycode (xn--) & Cyrillic Unicode homoglyph detection",
            "Brand-vs-link mismatch & free-hosting (.web.app, .blogspot) lures",
            "Raw IP URLs, missing HTTPS, shorteners & high-risk TLDs",
            "No penalty on normal unverified .com/.org sites (e.g. chrisleverseo.com = Safe)",
        ],
        ACCENT,
        font_size=12.3,
    )
    _add_card(
        s5,
        4.75,
        1.65,
        3.85,
        5.1,
        "2. Custom ML Classifiers",
        [
            "Text Scam Model: TF-IDF (1–2 grams) + Multinomial Naive Bayes (alpha=0.35)",
            "URL Model: 15 lexical URL features + Standardized Logistic Regression",
            "Pure Python implementation: zero blocked SciPy/NumPy DLL issues",
            "Runs in <10ms locally and deploys cleanly inside AWS Lambda",
        ],
        INDIGO,
        font_size=12.5,
    )
    _add_card(
        s5,
        8.85,
        1.65,
        3.8,
        5.1,
        "3. Bilingual Output & UX",
        [
            "0–100 Risk Score -> Safe / Suspicious / Dangerous",
            "Highlights exact dangerous URLs & phrases inside inspected text",
            "Instant EN / हिंदी toggle on Web Dashboard, /guard, & Extension",
            "Direct 1930 Cyber Helpline & cybercrime.gov.in guidance",
        ],
        GREEN,
        font_size=12.5,
    )
    _add_footer(s5, 5)

    # ── SLIDE 6: ML TRAINING & BENCHMARKS ───────────────────────────────────────
    s6 = prs.slides.add_slide(blank)
    _style_bg(s6)
    _add_header(s6, "Real-Life Dataset Training & Verified Benchmarks", "Continuously trained on Indian scams + tested end-to-end")
    _add_kpi(s6, 0.65, 1.65, 2.8, 1.25, "97.6%", "Text Validation Accuracy", GREEN)
    _add_kpi(s6, 3.7, 1.65, 2.8, 1.25, "100.0%", "Text Precision (0 False Alerts)", CYAN)
    _add_kpi(s6, 6.75, 1.65, 2.8, 1.25, "92.0%", "F1-Score (85.2% Recall)", ACCENT)
    _add_kpi(s6, 9.8, 1.65, 2.85, 1.25, "100.0%", "URL Classifier Accuracy (114 URLs)", INDIGO)

    _add_card(
        s6,
        0.65,
        3.15,
        6.0,
        3.6,
        "Training Corpus (6,018 Total Samples)",
        [
            "5,574 public SMS messages from UCI SMS Spam Collection",
            "148 curated Indian real-life scam & safe messages (weighted 3x)",
            "Covers: UPI cashback/AutoPay, SBI/HDFC KYC, AePS, .APK invites, RTO e-Challan, AnyDesk, Digital Arrest & casual Hinglish",
            "Live automated model hot-reload when retrained via train_model.py",
        ],
        ACCENT,
        font_size=12.5,
    )
    _add_card(
        s6,
        6.9,
        3.15,
        5.75,
        3.6,
        "Verified Reliability (9/9 Automated Tests)",
        [
            "KYC/APK/UPI scams consistently score 65–100 (Dangerous / Red Dot)",
            "Official domains (amazon.in, sbi.co.in) protected via allowlist",
            "Normal SEO/tool sites (chrisleverseo.com) verified Safe (0 rule score)",
            "Live FastAPI HTTP round-trip tests pass on /, /guard, /api/analyze & /api/guard/scan",
        ],
        GREEN,
        font_size=12.5,
    )
    _add_footer(s6, 6)

    # ── SLIDE 7: COMPLETE FEATURE SUITE ─────────────────────────────────────────
    s7 = prs.slides.add_slide(blank)
    _style_bg(s7)
    _add_header(s7, "Full Satark Ecosystem (All Built & Working Live)", "Multi-channel defense across Web, Inbox, Images & Browser")
    _add_card(
        s7,
        0.65,
        1.65,
        5.85,
        2.45,
        "1. Security Terminal Checker (/)",
        [
            "Link / SMS Inspector with highlighted risky tokens",
            "Bulk Checker (up to 5 WhatsApp forward links in one shot)",
            "Live Threat Counter + SQLite History & Scam Tips Hub",
        ],
        ACCENT,
    )
    _add_card(
        s7,
        6.8,
        1.65,
        5.85,
        2.45,
        "2. Email & Screenshot OCR Scanners",
        [
            "Email Fraud Analyzer: Display-name spoof, Reply-To mismatch, free webmail & .apk/.exe attachments",
            "Screenshot OCR (Windows WinRT): Extracts hidden text/links inside WhatsApp images",
        ],
        INDIGO,
    )
    _add_card(
        s7,
        0.65,
        4.35,
        5.85,
        2.4,
        "3. Standalone Guard App (/guard)",
        [
            "Dedicated new-tab UI showing live synced Messages & Gmail items",
            "Interactive UPI Deep-Link Decoder & 1-click scam Delete button",
        ],
        RED,
    )
    _add_card(
        s7,
        6.8,
        4.35,
        5.85,
        2.4,
        "4. Chrome Extension (Manifest V3)",
        [
            "Live tab badge (OK / score / ! / BAD) + Google Messages & Gmail inline Red Dot shield",
            "Digital Escrow '20-Second Sanity Lock': blurs form & freezes Submit when typing OTP/PIN on lookalikes",
        ],
        GREEN,
    )
    _add_footer(s7, 7)

    # ── SLIDE 8: LIVE JUDGE DEMO FLOW ───────────────────────────────────────────
    s8 = prs.slides.add_slide(blank)
    _style_bg(s8)
    _add_header(s8, "3-Minute Live Judge Demo Flow", "What we demonstrate step by step")
    _add_card(
        s8,
        0.65,
        1.65,
        12.0,
        5.1,
        "Live Verification Steps",
        [
            "Step 1 (Web App /): Run 'Fake SBI KYC Block SMS' -> Show Dangerous verdict, highlighted URL/phrases, & EN->हिंदी toggle.",
            "Step 2 (Zero False Positives): Check amazon.in & chrisleverseo.com -> Both verified Safe (only real risk signals trigger alerts).",
            "Step 3 (Multi-Channel): Show Email Fraud (spoofed SBI header + Reply-To .xyz) & Screenshot OCR extraction.",
            "Step 4 (Flagship /guard Tab): Open Messages & UPI Guard -> Test Rs 5,000 UPI cashback trap (🔴 Red Dot + decoded VPA) vs normal chat (✓ Green Tick).",
            "Step 5 (Live Chrome Extension): Show extension badge + Google Messages / Gmail inline Red Dot & Green Tick protection.",
        ],
        CYAN,
        font_size=13.5,
    )
    _add_footer(s8, 8)

    # ── SLIDE 9: AWS CLOUD ARCHITECTURE ─────────────────────────────────────────
    s9 = prs.slides.add_slide(blank)
    _style_bg(s9)
    _add_header(s9, "AWS Serverless Architecture (OVERCLOCK 26')", "Cloud-ready deployment with resilient local-first speed")
    _add_card(
        s9,
        0.65,
        1.65,
        5.85,
        5.0,
        "AWS Stack (aws/template.yaml)",
        [
            "Amazon API Gateway + AWS Lambda (FastAPI wrapped with Mangum)",
            "Amazon Comprehend: Sentiment & urgency signal enrichment",
            "Amazon Bedrock (Claude Haiku): Optional natural-language summary layer",
            "IAM least-privilege roles & environment-driven toggle (SATARK_ENABLE_AWS)",
        ],
        ACCENT,
    )
    _add_card(
        s9,
        6.8,
        1.65,
        5.85,
        5.0,
        "Why Hybrid Local + AWS Works Best",
        [
            "Pure-Python ML weights (~JSON) cold-start fast inside AWS Lambda",
            "<50ms local inference keeps Google Messages/Gmail extension lag-free",
            "Graceful fallback ensures zero crashes if cloud credentials or Wi-Fi drop",
            "Minimal cost / Free-Tier friendly for nationwide student & family scale",
        ],
        GREEN,
    )
    _add_footer(s9, 9)

    # ── SLIDE 10: IMPACT & THANK YOU ────────────────────────────────────────────
    s10 = prs.slides.add_slide(blank)
    _style_bg(s10)
    _add_header(s10, "Impact, Roadmap & Q&A", "Protecting 800M+ Indian messaging users before the click")
    _add_card(
        s10,
        0.65,
        1.65,
        5.85,
        4.95,
        "Next Milestones",
        [
            "Deploy production SAM stack on AWS API Gateway + Lambda",
            "Android NotificationListener companion app for on-phone SMS/WhatsApp alerts",
            "QR-code image decoder inside Screenshot OCR scanner",
            "Expand regional Indian languages (Marathi, Tamil, Bengali, Telugu)",
        ],
        ACCENT,
    )
    _add_card(
        s10,
        6.8,
        1.65,
        5.85,
        4.95,
        "Thank You! Ready for Cross-Questions",
        [
            "Project: Satark (सतर्क) — SW-16",
            "Team Zero Gravity: Ratan Raj Singh, Piyush Rajput, Mohit, Gaurika Goyal",
            "Live App: http://127.0.0.1:8000  |  Guard: /guard",
            "Tests Passing: 9/9 Unit + Live HTTP Server Tests",
        ],
        GREEN,
    )
    _add_footer(s10, 10)

    prs.save(OUTPUT_PATH)
    return OUTPUT_PATH


if __name__ == "__main__":
    path = build_deck()
    print(f"Generated PowerPoint deck: {path}")
