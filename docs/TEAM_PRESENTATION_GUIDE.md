# Satark (SW-16) — Team Presentation & Judge Prep Guide

**Event:** OVERCLOCK 26' (AWS SBG RIT)  
**Team:** Zero Gravity (Ratan Raj Singh [Leader], Piyush Rajput, Mohit, Gaurika Goyal)  
**Deck File:** `docs/Satark_Overclock26_Pitch.pptx` (Open in PowerPoint, WPS, or Google Slides!)

---

## 1. 3-Minute Table Pitch Script (When Judges Come to Your Table)

### Part 1 — Intro & Problem (30 sec) — **Ratan**
> "Hello Judges! We are **Team Zero Gravity** presenting **Satark (सतर्क)** for **SW-16: Phishing Link & Scam Message Checker**.  
> Every day, students and parents receive fake SMS or WhatsApp messages about **SBI KYC blocks, India Post parcels, part-time YouTube jobs, or lottery prizes**. Most people can't spot subtle look-alike links like `sbi-kyc-update.xyz` or `arnazon.in`, and security tools only show technical errors.  
> **Satark** lets anyone paste a link or message and instantly get a **0–100 risk score** with **plain-language reasons in English and Hindi**."

### Part 2 — Live Demo (60 sec) — **Ratan + Gaurika**
1. Click **"Fake SBI KYC Block SMS"** preset -> Point out:
   - Risk Gauge turns **Red (Dangerous)**.
   - Exact dangerous parts (`http://sbi-kyc-update.xyz`, `blocked`, `24 hours`, `KYC`) are **highlighted** inside the text.
   - Plain-language bullet points explain *why* it's fake.
2. Click **"हिंदी में देखें"** -> Show the entire verdict, reasons, and `1930` helpline advice switch to **Hindi** for parents.
3. Click **"Real Safe Amazon Link"** -> Show **Safe (Green)** so judges see it doesn't falsely flag real websites.
4. Show **Report History** at the bottom (stored in SQLite) and **Scam Tips Hub**.

### Part 3 — Technical Depth & Chrome Extension (45 sec) — **Piyush + Mohit**
- **Piyush (Rule Engine):** "Our deterministic engine checks look-alike/typosquatted domains using Levenshtein edit distance against major Indian banks & govt sites, URL shorteners, raw IPs, missing HTTPS, risky TLDs, and urgency/scam patterns."
- **Mohit (ML Classifier):** "On top of rules, we trained two lightweight ML classifiers—a TF-IDF + Multinomial Naive Bayes model for scam text and a 15-feature Standardized Logistic Regression model for phishing URLs—combining both into a hybrid score."
- **Gaurika (Chrome Extension):** "We also built a Chrome Manifest V3 extension that scans the current tab, adds a right-click checker, and **blocks risky links with a warning page before they even open**."

### Part 4 — AWS Architecture & Closing (25 sec) — **Ratan**
> "For cloud scalability, our FastAPI backend is packaged for **Amazon API Gateway + AWS Lambda** (`aws/template.yaml` + Mangum), with optional **Amazon Comprehend** and **Amazon Bedrock** hooks and a safe local fallback so the tool works reliably even offline. Thank you—we'd love your questions!"

---

## 2. Likely Judge Questions & Winning Answers

1. **Q: Why use both Rules AND Machine Learning instead of only ML?**
   - **A:** Rules give 100% transparent, instant catches for known tricks (like raw IP links, missing HTTPS, `sbi-kyc.xyz`), while ML catches new scam wording we didn't hardcode. Combining both gives high accuracy *and* plain-language explainability.
2. **Q: How do you prevent false positives on real websites like `amazon.in` or `sbi.co.in`?**
   - **A:** We verify exact official domains and their subdomains against a trusted Indian & global brand allowlist before running typosquatting checks.
3. **Q: What happens if a link is inside a WhatsApp message?**
   - **A:** Our regex extractor automatically pulls every URL out of the message text, analyzes both the URL(s) and the psychological text separately, and combines their scores.
4. **Q: How are you using AWS?**
   - **A:** We structured the backend with `Mangum` and an AWS SAM `template.yaml` for **API Gateway + AWS Lambda**, plus `boto3` integration for **Amazon Comprehend** (sentiment/urgency) and **Amazon Bedrock** (plain-language summaries) with graceful fallback.
5. **Q: Since you're in 1st semester, how did your team split the work?**
   - **A:** Clear ownership across 4 modules: Ratan (Architecture/AWS/Integration), Piyush (Rules Engine), Mohit (ML & SQLite History), and Gaurika (Bilingual UI & Chrome Extension).

---

## 3. Quick Setup for Your Teammate's MacBook Air M5 & Your GitHub Repo

### Push to GitHub (First Time)
1. Go to https://github.com/new and create a repository named **`satark`** (keep it Public or Private as instructed by organizers).
2. If `git` isn't installed on Windows yet, either install Git (`winget install Git.Git`) or upload the folder files (excluding `.venv/` and `*.db`).
3. With Git installed:
   ```bash
   git init
   git add .
   git commit -m "Initial Satark MVP for Overclock 26 First Evaluation"
   git branch -M main
   git remote add origin https://github.com/<YOUR-USERNAME>/satark.git
   git push -u origin main
   ```

### Run on Windows (ASUS Vivobook 16)
```powershell
.\.venv\Scripts\python.exe -m backend.train_model
.\.venv\Scripts\python.exe -m uvicorn backend.app:app --reload
```
Open: **http://127.0.0.1:8000**

### Run on Mac (Teammate's MacBook Air M5)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 -m backend.train_model
python3 -m uvicorn backend.app:app --reload
```

### Load Chrome Browser Extension (30 Seconds)
1. Open Chrome and go to `chrome://extensions`
2. Turn ON **Developer mode** (top right)
3. Click **Load unpacked** -> Select the `satark/extension` folder!
4. Keep the Python server running on `127.0.0.1:8000` and test clicking the extension icon or right-clicking any link!
