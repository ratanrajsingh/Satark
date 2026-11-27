# Satark (सतर्क) — Phishing Link & Scam Message Checker

**Event:** OVERCLOCK 26' (AWS SBG RIT) • **Problem Statement:** SW-16  
**Team Zero Gravity:** Ratan Raj Singh (Leader), Piyush Rajput, Mohit, Gaurika Goyal

Satark helps students and parents instantly check suspicious URLs, SMS, and WhatsApp messages (KYC updates, fake parcels, part-time jobs, lottery/QR traps) and explains why they may be dangerous in **plain English and हिंदी (Hindi)**.

---

## Features Implemented
- **Rule-Based Detection Engine:** Detects brand impersonation & typosquatting (SBI, HDFC, ICICI, Paytm, PhonePe, India Post, Amazon, IRCTC, DigiLocker, etc.), URL shorteners, raw IP links, missing HTTPS, punycode (`xn--`), risky TLDs, and urgency/scam triggers.
- **Machine Learning Classifiers:**
  - Scam Text Classifier (`TF-IDF` 1–2 grams + `Multinomial Naive Bayes`)
  - Phishing URL Classifier (15 lexical URL features + `Standardized Logistic Regression`)
- **Bilingual Web App (English & हिंदी):** Risk score gauge (`0–100`), Safe / Suspicious / Dangerous verdict, highlighted red flags, Scam Tips Hub, and 1-Click Indian scam demo presets.
- **Report History (`SQLite`):** Persistent scan history with verdict filtering and live summary stats.
- **Chrome Browser Extension (Manifest V3):** Scan current tab, right-click *"Check with Satark"*, and automatic pre-navigation warning shield before risky links open.
- **AWS Serverless Ready:** Includes `aws/lambda_handler.py`, `aws/template.yaml` (API Gateway + AWS Lambda via Mangum), and optional `boto3` integration for Amazon Comprehend & Amazon Bedrock with local fallback.

---

## Quick Start

### Windows
```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python -m backend.train_model
.\.venv\Scripts\python -m uvicorn backend.app:app --reload
```

### macOS / Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m backend.train_model
python3 -m uvicorn backend.app:app --reload
```

Open **http://127.0.0.1:8000** in your browser.

---

## Loading the Chrome Extension
1. Open `chrome://extensions` in Chrome or Edge.
2. Enable **Developer mode**.
3. Click **Load unpacked** and choose the `extension/` folder.
4. Ensure the Satark server is running at `http://127.0.0.1:8000`.
