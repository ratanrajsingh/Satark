"""Generate a clean 8-slide PowerPoint presentation for Satark (OVERCLOCK 26').

Run:
    python docs/build_pitch_deck.py
"""

from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.util import Inches, Pt

OUTPUT_PATH = Path(__file__).resolve().parent / "Satark_Overclock26_Pitch.pptx"

BG_DARK = RGBColor(10, 15, 30)
CARD_BG = RGBColor(20, 30, 54)
ACCENT = RGBColor(56, 189, 248)
INDIGO = RGBColor(129, 140, 248)
GREEN = RGBColor(16, 185, 129)
AMBER = RGBColor(245, 158, 11)
RED = RGBColor(239, 68, 68)
WHITE = RGBColor(248, 250, 252)
MUTED = RGBColor(148, 163, 184)


def _style_bg(slide) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = BG_DARK


def _add_header(slide, title: str, subtitle: str) -> None:
    title_box = slide.shapes.add_textbox(Inches(0.65), Inches(0.4), Inches(12.0), Inches(0.75))
    tf = title_box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(30)
    p.font.bold = True
    p.font.color.rgb = WHITE

    sub_box = slide.shapes.add_textbox(Inches(0.65), Inches(1.05), Inches(12.0), Inches(0.45))
    stf = sub_box.text_frame
    sp = stf.paragraphs[0]
    sp.text = subtitle
    sp.font.size = Pt(15)
    sp.font.color.rgb = ACCENT


def _add_card(slide, left: float, top: float, width: float, height: float, heading: str, bullets: list[str], border_color=ACCENT) -> None:
    shape = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
    shape.fill.solid()
    shape.fill.fore_color.rgb = CARD_BG
    shape.line.color.rgb = border_color
    shape.line.width = Pt(1.5)

    tf = shape.text_frame
    tf.word_wrap = True
    tf.margin_left = Inches(0.22)
    tf.margin_right = Inches(0.22)
    tf.margin_top = Inches(0.18)

    p0 = tf.paragraphs[0]
    p0.text = heading
    p0.font.size = Pt(17)
    p0.font.bold = True
    p0.font.color.rgb = border_color
    p0.space_after = Pt(8)

    for b in bullets:
        p = tf.add_paragraph()
        p.text = f"• {b}"
        p.font.size = Pt(13.5)
        p.font.color.rgb = WHITE
        p.space_after = Pt(6)


def build_deck() -> Path:
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # Slide 1: Cover
    s1 = prs.slides.add_slide(blank)
    _style_bg(s1)
    tag = s1.shapes.add_textbox(Inches(0.8), Inches(1.1), Inches(11.5), Inches(0.5))
    tp = tag.text_frame.paragraphs[0]
    tp.text = "OVERCLOCK 26' (AWS SBG RIT) • SW-16 • SOFTWARE TRACK"
    tp.font.size = Pt(15)
    tp.font.bold = True
    tp.font.color.rgb = ACCENT

    hero = s1.shapes.add_textbox(Inches(0.8), Inches(1.75), Inches(11.5), Inches(1.6))
    htf = hero.text_frame
    htf.word_wrap = True
    hp = htf.paragraphs[0]
    hp.text = "SATARK (सतर्क)"
    hp.font.size = Pt(54)
    hp.font.bold = True
    hp.font.color.rgb = WHITE
    hp2 = htf.add_paragraph()
    hp2.text = "Phishing Link & Scam Message Checker for Students and Parents"
    hp2.font.size = Pt(24)
    hp2.font.color.rgb = INDIGO

    _add_card(
        s1,
        0.8,
        4.2,
        11.7,
        2.1,
        "Team Zero Gravity (B.Tech CSE — 1st Semester)",
        [
            "Ratan Raj Singh (Team Leader) — System Architecture, AWS Integration & Pitch",
            "Piyush Rajput — Rule-Based Phishing & Typosquatting Detection Engine",
            "Mohit — Trained ML Classifiers & SQLite Report History",
            "Gaurika Goyal — Bilingual Web UI (English / हिंदी), Scam Tips & Chrome Extension",
        ],
        ACCENT,
    )

    # Slide 2: Problem & Real-World Context
    s2 = prs.slides.add_slide(blank)
    _style_bg(s2)
    _add_header(s2, "The Problem We Are Solving", "Why students and parents fall victim to everyday digital scams")
    _add_card(
        s2,
        0.65,
        1.75,
        5.8,
        2.45,
        "Everyday Scam Targets",
        [
            "Fake KYC & Bank Block SMS ('SBI YONO blocked in 24 hrs')",
            "Parcel / India Post redelivery fee links",
            "Telegram/WhatsApp part-time job offers",
            "Lottery prizes & UPI QR 'scan to receive money' traps",
        ],
        RED,
    )
    _add_card(
        s2,
        6.85,
        1.75,
        5.8,
        2.45,
        "Why Existing Tools Fail Families",
        [
            "Security warnings are too technical for parents",
            "URL shorteners and look-alike domains (arnazon, sbi-kyc.xyz) fool the eye",
            "Most checkers only inspect URLs, ignoring manipulative SMS/WhatsApp text",
            "No plain-language Hindi explanations for Indian households",
        ],
        AMBER,
    )
    _add_card(
        s2,
        0.65,
        4.5,
        12.0,
        2.15,
        "Our Solution: Satark",
        [
            "Paste ANY link or message -> Get a 0–100 Risk Score (Safe / Suspicious / Dangerous) in <100ms.",
            "Highlights exact dangerous phrases & links and explains WHY in plain English or हिंदी.",
        ],
        GREEN,
    )

    # Slide 3: How Satark Works (Hybrid Engine)
    s3 = prs.slides.add_slide(blank)
    _style_bg(s3)
    _add_header(s3, "How Satark Detects Scams", "Two-layer Hybrid Detection = Explainable + High Accuracy")
    _add_card(
        s3,
        0.65,
        1.75,
        3.8,
        4.8,
        "1. Rule-Based Engine",
        [
            "Brand impersonation & typosquatting (Levenshtein + homoglyphs)",
            "URL shorteners (bit.ly, tinyurl, cutt.ly)",
            "Raw IP links & missing HTTPS",
            "High-risk TLDs (.xyz, .top, .click, .tk)",
            "Urgency, KYC, parcel, job & OTP triggers",
        ],
        ACCENT,
    )
    _add_card(
        s3,
        4.75,
        1.75,
        3.8,
        4.8,
        "2. ML Classifiers",
        [
            "Text Scam Model: TF-IDF (1-2 grams) + Multinomial Naive Bayes",
            "URL Phishing Model: 15 lexical URL features + Standardized Logistic Regression",
            "Trained on curated Indian scam SMS + phishing URL dataset",
            "Catches unseen scam wording beyond static rules",
        ],
        INDIGO,
    )
    _add_card(
        s3,
        8.85,
        1.75,
        3.8,
        4.8,
        "3. Plain-Language Output",
        [
            "Hybrid 0–100 Risk Score + Safe / Suspicious / Dangerous badge",
            "Highlights exact risky tokens inside the pasted message",
            "Instant English / हिंदी (Hindi) explanation toggle",
            "Actionable safety steps + 1930 Cyber Helpline guidance",
        ],
        GREEN,
    )

    # Slide 4: Features Built (Basic + All Bonus Goals)
    s4 = prs.slides.add_slide(blank)
    _style_bg(s4)
    _add_header(s4, "Complete Feature Coverage (Basic + All Advanced Goals)", "Everything working live today")
    _add_card(
        s4,
        0.65,
        1.75,
        5.85,
        4.8,
        "Core & Usability Features",
        [
            "Unified analyzer for raw URLs, full SMS/WhatsApp text, or combined messages",
            "Automatic URL extraction inside pasted messages",
            "Verified official domain protection (e.g., amazon.in, sbi.co.in)",
            "Interactive Scam Awareness Hub (KYC, Parcel, Job, Prize/QR tips)",
            "1-Click realistic Indian scam demo presets for fast testing",
        ],
        ACCENT,
    )
    _add_card(
        s4,
        6.8,
        1.75,
        5.85,
        4.8,
        "Advanced Bonus Features Built",
        [
            "Trained Text & URL ML Classifiers with live validation accuracy",
            "Chrome / Edge Browser Extension (Manifest V3) with pre-open warning shield",
            "Full English + हिंदी (Hindi) UI & plain-language scam explanations",
            "SQLite Report History with filtering (Dangerous / Suspicious / Safe)",
        ],
        GREEN,
    )

    # Slide 5: Chrome Extension Shield
    s5 = prs.slides.add_slide(blank)
    _style_bg(s5)
    _add_header(s5, "Proactive Protection: Chrome Browser Extension", "Stops users BEFORE a dangerous phishing page loads")
    _add_card(
        s5,
        0.65,
        1.85,
        5.8,
        4.5,
        "3 Ways It Protects Users",
        [
            "1. Pre-Navigation Guard: Intercepts risky URLs before the phishing site opens",
            "2. Popup Scanner: Check the current tab or paste any message in 1 click",
            "3. Right-Click Menu: Highlight any text/link on WhatsApp Web or Gmail -> 'Check with Satark'",
        ],
        RED,
    )
    _add_card(
        s5,
        6.85,
        1.85,
        5.8,
        4.5,
        "Parent-Friendly Warning Screen",
        [
            "Clear red/amber shield explaining why the page was blocked",
            "English / हिंदी switch right inside the warning page",
            "Safe 'Go Back' default button + optional manual override",
        ],
        AMBER,
    )

    # Slide 6: AWS Serverless & AI Architecture
    s6 = prs.slides.add_slide(blank)
    _style_bg(s6)
    _add_header(s6, "AWS Cloud Architecture (Overclock 26')", "Serverless, scalable, and resilient with local-first fallback")
    _add_card(
        s6,
        0.65,
        1.8,
        5.85,
        4.6,
        "AWS Services Used",
        [
            "Amazon API Gateway + AWS Lambda (FastAPI via Mangum + SAM template.yaml)",
            "Amazon Comprehend: Sentiment & urgency signal enrichment",
            "Amazon Bedrock (Claude Haiku): Optional natural-language parent explanation",
            "IAM least-privilege & zero hardcoded secrets (.env / AWS CLI)",
        ],
        ACCENT,
    )
    _add_card(
        s6,
        6.8,
        1.8,
        5.85,
        4.6,
        "Why Hybrid Local + AWS Wins",
        [
            "Low latency (<50ms) locally even if venue Wi-Fi fluctuates",
            "Seamless automatic fallback: zero live-demo crashes",
            "Free-Tier friendly design for student builders",
        ],
        INDIGO,
    )

    # Slide 7: Live Demo Flow (For Judges at Table)
    s7 = prs.slides.add_slide(blank)
    _style_bg(s7)
    _add_header(s7, "Live Table Demo Flow (2 Minutes)", "What we will show right now on our screen")
    _add_card(
        s7,
        0.65,
        1.8,
        12.0,
        4.7,
        "Step-by-Step Judge Walkthrough",
        [
            "Step 1: Click 'Fake SBI KYC Block SMS' -> Show 80+ Dangerous score, highlighted URL/phrases, & plain reasons.",
            "Step 2: Click 'हिंदी में देखें' -> Instantly translate full report and advice into Hindi for parents.",
            "Step 3: Click 'Real Safe Amazon Link' -> Show Safe verdict (official domain verification, no false alarm).",
            "Step 4: Open Chrome Extension -> Scan tab & show pre-open phishing warning shield.",
            "Step 5: Scroll to Report History & ML/AWS Card -> Show SQLite logs, ML validation accuracy, & SAM template.",
        ],
        GREEN,
    )

    # Slide 8: Future Scope & Thank You
    s8 = prs.slides.add_slide(blank)
    _style_bg(s8)
    _add_header(s8, "Roadmap & Impact", "Built in 36 hours by Team Zero Gravity — ready to scale")
    _add_card(
        s8,
        0.65,
        1.8,
        5.85,
        4.5,
        "Next 24 Hours & Post-Hackathon",
        [
            "Deploy live API Gateway + Lambda endpoint on AWS",
            "Expand dataset with regional language Hinglish/Marathi/Tamil scams",
            "Add WhatsApp Bot & QR-code phishing image scanner",
        ],
        ACCENT,
    )
    _add_card(
        s8,
        6.8,
        1.8,
        5.85,
        4.5,
        "Thank You! Questions?",
        [
            "Problem Statement: SW-16 (Phishing Link & Scam Message Checker)",
            "Team Zero Gravity: Ratan, Piyush, Mohit, Gaurika",
            "Event: OVERCLOCK 26' — AWS SBG RIT",
        ],
        GREEN,
    )

    prs.save(OUTPUT_PATH)
    return OUTPUT_PATH


if __name__ == "__main__":
    path = build_deck()
    print(f"Generated PowerPoint deck: {path}")
