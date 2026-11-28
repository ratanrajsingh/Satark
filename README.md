# Satark (सतर्क) — Phishing Link, UPI & Live Inbox Protection

**Event:** OVERCLOCK 26' (AWS SBG RIT) • **Problem Statement:** SW-16  
**Team Zero Gravity:** Ratan Raj Singh (Leader), Piyush Rajput, Mohit, Gaurika Goyal

Satark protects students and families from Indian phishing links, UPI payment traps, malicious `.apk` lures, spoofed emails, and lookalike banking sites — explaining every risk in **plain English and हिंदी (Hindi)**.

---

## Core & Standout Features

### 1. Hybrid Link, SMS, Email & Screenshot Analyzer (`/`)
- **Rule + ML Hybrid Engine:** Detects brand impersonation & typosquatting (SBI, HDFC, ICICI, Paytm, PhonePe, India Post, Amazon, IRCTC, DigiLocker), Cyrillic Unicode homoglyphs, Punycode (`xn--`), URL shorteners, raw IP links, and missing HTTPS.
- **RBI & Govt Domain Accuracy:** Recognizes official restricted Indian banking/government domains (`.bank.in`, `.gov.in`, `.nic.in`, `.sbi`, `.ac.in`, `.edu.in`) such as `yonoretail.sbi.bank.in` with zero false alarms on normal websites.
- **Email Fraud Analyzer:** Catches display-name spoofing, `Reply-To` domain mismatches, free-webmail bank/KYC lures, and risky attachments (`.apk`, `.exe`, `.zip`, `.iso`).
- **Screenshot / Image OCR (`Windows WinRT`):** Extracts hidden text and scam URLs inside uploaded WhatsApp/SMS screenshots.
- **Bulk Link Checker & Bilingual Reports (`EN / हिंदी`):** Check up to 5 forwarded links at once, review SQLite scan history, and view India Cyber Helpline `1930` steps.

### 2. Google Messages, Gmail & UPI Pre-Open Guard (`/guard` + Chrome Extension)
- Runs directly on **`messages.google.com/web`** and **`mail.google.com`** via DOM `MutationObserver`, scanning unread message/email previews and hidden links **before you open**.
- Stamps a **🔴 Red Dot** on UPI cashback/AutoPay (`upi://pay`, `upi://mandate`), `.apk`, Digital Arrest, and KYC scams, and a **✓ Green Tick** on normal everyday chats (zero false positives).
- Also blocks dangerous integrated links inside opened messages/emails.

### 3. Zero-Risk Safe Mirror (`/mirror`)
- Safely fetches untrusted URLs in an isolated, cookie-free, JavaScript-disabled server probe (blocking private-network SSRF and aborting binary `.apk` downloads).
- Traces redirect chains, inspects live TLS/SSL certificates, detects hidden Telegram Bot / Discord / external PHP credential stealers, and renders a stripped wireframe preview before your browser touches the site.

### 4. Digital Escrow / 20-Second Sanity Lock (`/sanity-lock` + Chrome Extension)
- Monitors sensitive keyboard input (`Password`, `OTP`, `Card CVV`, `UPI PIN`) on untrusted domains impersonating banks or shopping portals.
- Immediately blurs the form, disables every Submit button, and enforces a **20-second sanity cooling-off overlay** comparing the fake host against the real official domain.

---

## ML Training & Verified Accuracy (`backend/train_model.py`)
- **Text Scam Classifier:** TF-IDF (1–2 grams) + Multinomial Naive Bayes trained on **6,018 samples** (5,574 public UCI SMS + 148 curated Indian UPI/KYC/APK scam & safe samples): **`97.6%` validation accuracy**, **`100.0%` precision**, **`85.2%` recall**, **`92.0%` F1-score**.
- **URL Phishing Classifier:** 15-feature lexical extractor + Standardized Logistic Regression (**146 URLs**): **`100.0%` validation accuracy**.
- **Automated Test Suite:** **11 / 11 tests passing** (`python -m unittest tests/test_satark.py -v`).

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

Open:
- Main Dashboard: **http://127.0.0.1:8000**
- Messages & UPI Guard: **http://127.0.0.1:8000/guard**
- Safe Mirror: **http://127.0.0.1:8000/mirror**
- 20-Second Sanity Lock: **http://127.0.0.1:8000/sanity-lock**

---

## Loading the Chrome Extension
1. Open `chrome://extensions` in Chrome or Edge.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select the `extension/` folder (or click **↻ Reload** after pulls).
4. Keep the backend running at `http://127.0.0.1:8000`.
