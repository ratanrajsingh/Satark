"""Generate a clean, print-ready Judge Explanation & Cross-Question PDF Guide for Satark.

Builds docs/Satark_Judge_QA_Guide.html and converts it to
docs/Satark_Judge_QA_and_Explanation_Guide.pdf using Edge/Chrome headless.

Run:
    python docs/build_judge_pdf.py
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

DOCS_DIR = Path(__file__).resolve().parent
HTML_PATH = DOCS_DIR / "Satark_Judge_QA_Guide.html"
PDF_PATH = DOCS_DIR / "Satark_Judge_QA_and_Explanation_Guide.pdf"

HTML_CONTENT = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>Satark (SW-16) — Judge Presentation & Cross-Question Playbook</title>
<style>
  @page { size: A4; margin: 14mm 14mm 15mm 14mm; }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: "Segoe UI", Arial, sans-serif;
    color: #0f172a;
    background: #ffffff;
    font-size: 10.2pt;
    line-height: 1.48;
  }
  .cover-banner {
    background: linear-gradient(135deg, #070d1f 0%, #102046 100%);
    color: #f8fafc;
    padding: 18px 22px;
    border-radius: 12px;
    margin-bottom: 14px;
    border-left: 6px solid #38bdf8;
  }
  .cover-tag {
    font-size: 8.5pt; font-weight: 700; letter-spacing: 0.1em;
    color: #38bdf8; text-transform: uppercase; margin-bottom: 4px;
  }
  .cover-title { font-size: 20pt; font-weight: 800; margin-bottom: 4px; }
  .cover-sub { font-size: 10pt; color: #cbd5e1; }

  .meta-grid {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 14px;
  }
  .kpi {
    background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px;
    padding: 8px 10px; text-align: center;
  }
  .kpi strong { display: block; font-size: 13pt; color: #1d4ed8; }
  .kpi span { font-size: 8pt; color: #475569; font-weight: 600; }

  h2 {
    font-size: 12.5pt; color: #0f172a; margin: 14px 0 8px;
    padding-bottom: 4px; border-bottom: 2px solid #2563eb;
    page-break-after: avoid;
  }
  h3 { font-size: 10.5pt; color: #1e3a8a; margin: 8px 0 4px; page-break-after: avoid; }

  .script-card {
    background: #f8fafc; border: 1px solid #cbd5e1; border-left: 4px solid #2563eb;
    border-radius: 8px; padding: 9px 12px; margin-bottom: 8px;
    page-break-inside: avoid;
  }
  .role-tag {
    display: inline-block; background: #dbeafe; color: #1e40af;
    font-size: 8pt; font-weight: 700; padding: 2px 7px; border-radius: 999px; margin-bottom: 4px;
  }

  .qa-card {
    border: 1px solid #cbd5e1; border-radius: 9px; padding: 10px 12px;
    margin-bottom: 9px; background: #ffffff; page-break-inside: avoid;
  }
  .qa-q {
    font-weight: 800; color: #991b1b; font-size: 10.2pt; margin-bottom: 4px;
  }
  .qa-a { color: #0f172a; margin-bottom: 5px; }
  .qa-cross {
    background: #fffbeb; border-left: 3px solid #d97706;
    padding: 6px 9px; border-radius: 5px; font-size: 9.4pt; color: #78350f;
  }
  .qa-cross strong { color: #92400e; }

  table {
    width: 100%; border-collapse: collapse; margin-top: 6px; font-size: 9.2pt;
    page-break-inside: avoid;
  }
  th, td {
    border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top;
  }
  th { background: #0f172a; color: #f8fafc; font-weight: 700; }
  tr:nth-child(even) td { background: #f8fafc; }

  .badge-red {
    display: inline-block; padding: 1px 6px; border-radius: 999px;
    background: #fee2e2; color: #b91c1c; font-weight: 700; font-size: 8pt;
  }
  .badge-green {
    display: inline-block; padding: 1px 6px; border-radius: 999px;
    background: #dcfce7; color: #15803d; font-weight: 700; font-size: 8pt;
  }
  code {
    font-family: Consolas, monospace; font-size: 8.8pt;
    background: #f1f5f9; padding: 1px 4px; border-radius: 4px;
  }
  .page-break { page-break-before: always; }
  .checklist {
    background: #f0fdf4; border: 1px solid #86efac; border-radius: 8px;
    padding: 9px 12px; margin-top: 10px; page-break-inside: avoid;
  }
  .checklist ul { padding-left: 18px; }
</style>
</head>
<body>

<div class="cover-banner">
  <div class="cover-tag">OVERCLOCK 26' (AWS SBG RIT) • Problem Statement SW-16 • Team Zero Gravity</div>
  <div class="cover-title">SATARK (सतर्क) — Judge Presentation &amp; Cross-Question Playbook</div>
  <div class="cover-sub">
    Team: Ratan Raj Singh (Leader), Piyush Rajput, Mohit, Gaurika Goyal &nbsp;|&nbsp;
    Complete Pitch Script, Technical Deep-Dive, Hard Cross-Questions &amp; Live Judge Test Cases
  </div>
</div>

<div class="meta-grid">
  <div class="kpi"><strong>97.6%</strong><span>ML Validation Accuracy</span></div>
  <div class="kpi"><strong>100.0%</strong><span>ML Precision (0 False Positives)</span></div>
  <div class="kpi"><strong>6,018</strong><span>Trained SMS/Scam Samples</span></div>
  <div class="kpi"><strong>9 / 9</strong><span>Automated Tests Passing</span></div>
</div>

<h2>1. What to Explain — 3-Minute Final Round Pitch Script</h2>

<div class="script-card">
  <span class="role-tag">0:00 – 0:40 • Ratan (Problem + Core Hook)</span>
  <p>
    "Good morning Judges! We are <strong>Team Zero Gravity</strong> presenting <strong>Satark (सतर्क)</strong> for SW-16.
    In India today, cyber fraud doesn't happen through infected desktop .exe files — it happens inside <strong>WhatsApp, Google Messages, Gmail, and one-tap UPI payment traps</strong>.
    People click a fake cashback link or download a wedding/KYC <code>.apk</code> and lose money within seconds, while global security tools only show confusing English warnings.
    <strong>Satark stops scams BEFORE the user opens the message or taps a single link, and explains everything in plain English and हिंदी.</strong>"
  </p>
</div>

<div class="script-card">
  <span class="role-tag">0:40 – 1:40 • Ratan + Gaurika (Live Flagship Guard + Web Demo)</span>
  <p>
    "First, let us show our flagship <strong>Messages, Gmail &amp; UPI Guard</strong> (<code>/guard</code> + Chrome Extension):
    When you open <strong>Google Messages Web</strong> or <strong>Gmail</strong>, Satark automatically scans unread message previews and hidden links BEFORE you open them.
    Any UPI cashback/AutoPay trap, KYC spoof, or <code>.apk</code> gets a glowing <span class="badge-red">🔴 Red Dot</span> so you delete it safely without opening — while normal everyday chats get a quiet <span class="badge-green">✓ Green Tick</span> with zero false alarms.
    Inside our main dashboard (<code>/</code>), you can also inspect URLs/SMS, spoofed emails, WhatsApp screenshots via OCR, or up to 5 forwarded links in Bulk mode — and switch the entire analysis into <strong>हिंदी</strong> with 1930 Cyber Helpline guidance."
  </p>
</div>

<div class="script-card">
  <span class="role-tag">1:40 – 2:25 • Piyush + Mohit (Technical Depth: Rules + Custom ML)</span>
  <p>
    "Under the hood, Satark uses a <strong>Hybrid Engine</strong>:
    <strong>Piyush:</strong> Our deterministic rules catch Levenshtein typosquatting against 42 official brands, Cyrillic Unicode homoglyphs (like fake <code>аmazon.in</code>), Punycode (<code>xn--</code>), Reply-To spoofing, free-hosting phishing lures (<code>.web.app</code>, <code>.blogspot.com</code>), and decoded <code>upi://pay</code> / <code>upi://mandate</code> payment traps.
    <strong>Mohit:</strong> Alongside rules, we trained two custom dependency-free Python ML models — a TF-IDF + Multinomial Naive Bayes classifier on <strong>6,018 samples</strong> (5,574 UCI SMS + 148 Indian UPI/KYC/APK samples) achieving <strong>97.6% validation accuracy &amp; 100% precision</strong>, and a 15-feature Logistic Regression URL model achieving <strong>100% validation accuracy</strong>."
  </p>
</div>

<div class="script-card">
  <span class="role-tag">2:25 – 3:00 • Ratan (AWS Architecture + Closing)</span>
  <p>
    "For scale, our FastAPI backend packages cleanly via <code>Mangum</code> and AWS SAM (<code>aws/template.yaml</code>) onto <strong>Amazon API Gateway + AWS Lambda</strong>, with optional hooks for <strong>Amazon Comprehend</strong> and <strong>Amazon Bedrock</strong> and a resilient local fallback so Chrome protection keeps working even offline. Thank you — please throw any link, SMS, or cross-question at us to test live!"
  </p>
</div>

<div class="page-break"></div>

<h2>2. Judge Questions &amp; Cross-Questions (Exact Winning Answers)</h2>

<div class="qa-card">
  <div class="qa-q">Q1. "Isn't this just basic AI (ChatGPT wrapper) or something any normal antivirus already does?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> No. Desktop antivirus scans local executables after download; it does NOT monitor Google Messages Web or Gmail DOM previews, decode Indian <code>upi://pay</code> / <code>upi://mandate</code> payment intents, or explain KYC/UPI traps in Hindi. And unlike a ChatGPT wrapper, Satark makes zero external LLM calls for detection — it runs deterministic cybersecurity rules + our own trained 6,018-sample ML weights locally in under 50ms, works inside Chrome proactively, and even has an offline heuristic shield.
  </div>
  <div class="qa-cross">
    <strong>Cross-Question: "If I just paste a suspicious link into ChatGPT, won't it tell me?"</strong><br/>
    <strong>Reply:</strong> Users have to remember to copy-paste every SMS into a chatbot manually, and a chatbot cannot inspect hidden <code>&lt;a href&gt;</code> targets inside Gmail/Google Messages before opening or intercept accidental clicks on an embedded link. Satark prevents the click automatically inside the browser.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q2. "How does your Google Messages Guard actually read real messages? Are you faking it?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> Zero faking. Google provides <strong>no public cloud API</strong> for SMS/Google Messages (for Android OS privacy). Anyone claiming a website login pulls phone SMS from Google's cloud is faking it. Instead, Satark uses Google's official <strong>Google Messages for Web</strong> (<code>messages.google.com/web</code>, where users pair their phone via Google Account/QR) and <strong>Gmail Web</strong> (<code>mail.google.com</code>). Our Chrome Extension (<code>extension/guard_inject.js</code>) uses a DOM <code>MutationObserver</code> to read unread previews and hidden links in the browser, calls <code>POST /api/guard/scan</code>, and injects <span class="badge-red">🔴 Red Dot</span> / <span class="badge-green">✓ Green Tick</span> directly on the real inbox rows.
  </div>
  <div class="qa-cross">
    <strong>Cross-Question: "What if the user already opened the message/email and clicks a link inside?"</strong><br/>
    <strong>Reply:</strong> Our extension also scans every link integrated inside the opened message/email body (<code>guardIntegratedLinksInsideBody</code>), strikes through dangerous links with a <code>⛔ SATARK BLOCKED</code> badge, and intercepts clicks with a confirmation shield.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q3. "How do you prevent false alarms on normal chats or normal unknown websites (like chrisleverseo.com)?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> We use a <strong>Two-Stage Precision Filter</strong> in <code>backend/upi_guard.py</code> and strict non-penalizing domain rules in <code>backend/rules_engine.py</code>. Stage 1 checks if a message contains links, UPI intents, <code>.apk</code>/remote-access apps, or financial/scam triggers — normal chats (e.g., <em>"Bro class is at 10:30"</em>) immediately receive <span class="badge-green">✓ Green Tick (0/100)</span>. Clean bank debit alerts with no URL/action lure also stay Green Tick. And normal unverified HTTPS websites with zero phishing signals (like <code>chrisleverseo.com</code>) stay <strong>0/100 Safe</strong>.
  </div>
  <div class="qa-cross">
    <strong>Cross-Question: "Wait — if you don't flag unknown sites, what if a scammer registers a brand-new .com?"</strong><br/>
    <strong>Reply:</strong> Even on a brand-new <code>.com</code>, scammers use brand-impersonation keywords, look-alike typosquatting, URL path lures (<code>/kyc</code>, <code>/verify</code>), brand-vs-link mismatch in the SMS text, or ML-detected scam wording — all of which trigger our detector without spamming users on millions of legitimate blogs or tools.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q4. "How can a message transfer money just by clicking/opening, and how does Satark catch UPI scams?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> In India, scammers embed <code>upi://pay?...</code>, <code>upi://mandate?...</code> (AutoPay), or hidden Android <code>.apk</code> links disguised as cashback, refunds, or wedding cards. When victims tap them or approve a PIN prompt thinking they will <em>receive</em> money, funds are debited immediately. Satark's <code>parse_upi_links()</code> extracts Payee VPA (<code>pa</code>), Name (<code>pn</code>), Amount (<code>am</code>), and Note (<code>tn</code>), flags cashback/refund/AutoPay lures + spoofed consumer VPAs (e.g. <code>reward.claim@okaxis</code>), and flags <code>.apk</code> / AnyDesk / TeamViewer lures as <strong>Dangerous (Red Dot)</strong>.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q5. "Which ML model did you train, why pure Python instead of scikit-learn, and what are the metrics?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> We built a dependency-free Python pipeline (<code>backend/train_model.py</code>): <strong>TF-IDF (1–2 grams) + Multinomial Naive Bayes</strong> (<code>alpha=0.35</code>) for messages/SMS, and a <strong>15-feature Lexical Extractor + Standardized Logistic Regression</strong> (gradient descent) for URLs. Trained on <strong>6,018 samples</strong> (5,574 UCI SMS + 148 Indian UPI/KYC/APK scam &amp; safe samples weighted 3x) plus 114 URLs. Verified metrics: <strong>97.6% Text Accuracy, 100.0% Precision, 85.2% Recall, 92.0% F1</strong>, and <strong>100.0% URL Accuracy</strong>. Writing it in pure Python avoids Windows App Control DLL blocks on SciPy and keeps AWS Lambda bundles tiny and fast.
  </div>
  <div class="qa-cross">
    <strong>Cross-Question: "Isn't 100% precision overfitting? Prove it works on unseen text."</strong><br/>
    <strong>Reply:</strong> Those metrics are on a 25% stratified held-out validation split (<code>_stratified_split</code>), not training accuracy. Notice recall is 85.2% (not 100%) — because we deliberately tuned smoothing to avoid false alarms on safe texts while deterministic rules cover the remaining strict structural threats.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q6. "How does your Image / Screenshot scanner detect scams hidden inside pictures?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> Many WhatsApp scammers send screenshots of fake notices so keyword filters miss them. Our <code>backend/media_scanner.py</code> streams uploaded PNG/JPG/WEBP bytes into Windows WinRT OCR (<code>System.IO.File::OpenRead</code>), extracts every line and embedded URL from the image, and feeds that text directly into our Hybrid Rule + ML + UPI analysis pipeline.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q7. "How is Email Fraud different from your Link Checker?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> <code>backend/email_analyzer.py</code> inspects email metadata that URL scanners miss: (1) Display-name impersonation (<code>SBI Support &lt;alert@gmail.com&gt;</code>), (2) Sender vs <code>Reply-To</code> domain mismatch, (3) Free webmail addresses sending urgent KYC/tax/HR notices, and (4) Dangerous attachments (<code>.apk</code>, <code>.exe</code>, <code>.scr</code>, <code>.zip</code>, <code>.iso</code>).
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q8. "How is AWS actually integrated? Is it deployable?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> Yes. <code>aws/lambda_handler.py</code> wraps FastAPI using <code>Mangum</code>, and <code>aws/template.yaml</code> defines an AWS SAM stack for <strong>API Gateway + AWS Lambda</strong>. <code>backend/aws_service.py</code> also integrates <code>boto3</code> hooks for <strong>Amazon Comprehend</strong> (urgency/sentiment) and <strong>Amazon Bedrock</strong> (parent-friendly summaries), controlled via <code>SATARK_ENABLE_AWS</code> with safe local fallback.
  </div>
</div>

<div class="qa-card">
  <div class="qa-q">Q9. "What makes Satark truly extraordinary compared to Gmail/Messages spam badges?"</div>
  <div class="qa-a">
    <strong>Answer:</strong> Two innovations zero messaging/antivirus apps have: (1) <strong>Zero-Risk Safe Mirror (/mirror)</strong> lets users peek inside any untrusted link without visiting it (cookies off, JS stripped, <code>.apk</code> aborted, TLS checked, and Telegram Bot / external PHP stealer scripts exposed). (2) <strong>Digital Escrow 20-Second Sanity Lock (/sanity-lock + Extension)</strong> watches keyboard input on untrusted brand lookalikes — if someone starts typing an OTP, Password, Card CVV, or UPI PIN onto <code>random-site.xyz</code> instead of official <code>sbi.co.in</code>, Satark blurs the form, physically disables Submit, and forces a 20-second sanity lock!
  </div>
</div>

<div class="page-break"></div>

<h2>3. Live Judge Cross-Check Test Sheet (Copy-Paste Ready)</h2>
<p style="margin-bottom:8px;color:#475569;">Use these exact inputs when a judge says <em>"Show me live"</em> or tries to cross-check false positives:</p>

<table>
  <thead>
    <tr>
      <th style="width:18%;">What Judge Asks</th>
      <th style="width:48%;">Exact Input to Test</th>
      <th style="width:14%;">Where</th>
      <th style="width:20%;">Expected Result</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>1. UPI Cashback Trap</strong></td>
      <td><code>Congrats! Won Rs 5000 cashback: upi://pay?pa=reward.claim@okaxis&amp;pn=Cashback&amp;am=5000&amp;tn=Claim</code></td>
      <td><code>/guard</code></td>
      <td><span class="badge-red">🔴 Red Dot</span> Dangerous + decoded VPA/amount</td>
    </tr>
    <tr>
      <td><strong>2. UPI AutoPay Mandate</strong></td>
      <td><code>Approve cancellation at upi://mandate?pa=cancel.autopay@ybl&amp;am=9999&amp;tn=Cancel</code></td>
      <td><code>/guard</code></td>
      <td><span class="badge-red">🔴 Red Dot</span> <code>upi_mandate_trap</code></td>
    </tr>
    <tr>
      <td><strong>3. Fake .APK / KYC SMS</strong></td>
      <td><code>URGENT: SBI YONO blocked tonight. Download SBI_KYC_Update.apk at http://sbi-kyc-update.xyz</code></td>
      <td><code>/</code> or <code>/guard</code></td>
      <td><span class="badge-red">🔴 Dangerous (80+)</span> + Hindi toggle</td>
    </tr>
    <tr>
      <td><strong>4. Unicode Homoglyph</strong></td>
      <td><code>https://аmazon.in/login</code> (uses Cyrillic <code>а</code>)</td>
      <td><code>/</code> (Link/SMS)</td>
      <td>Suspicious/Dangerous (<code>unicode_homoglyph</code>)</td>
    </tr>
    <tr>
      <td><strong>5. Spoofed Gmail</strong></td>
      <td>From: <code>SBI Support &lt;sbi-alert@gmail.com&gt;</code> | Reply-To: <code>verify@evil.xyz</code></td>
      <td><code>/</code> (Email) or <code>/guard</code></td>
      <td><span class="badge-red">🔴 Dangerous</span> (Display spoof + Reply-To mismatch)</td>
    </tr>
    <tr>
      <td><strong>6. Normal Legit Site (No False Alarm)</strong></td>
      <td><code>https://chrisleverseo.com/tools/random-url-generator/</code> or <code>https://amazon.in</code></td>
      <td><code>/</code> &amp; Extension</td>
      <td><span class="badge-green">Safe (0/100)</span> · Extension badge <code>OK</code></td>
    </tr>
    <tr>
      <td><strong>7. Normal Friend Chat</strong></td>
      <td><code>Bro class is in lab 3 at 10:30 AM today, bring your laptop charger.</code></td>
      <td><code>/guard</code></td>
      <td><span class="badge-green">✓ Green Tick (0/100)</span> Safe</td>
    </tr>
    <tr>
      <td><strong>8. Legit Bank Debit SMS</strong></td>
      <td><code>Rs 250.00 debited from A/c XX4321 on 28-Nov-26 via UPI Ref 6312098123.</code></td>
      <td><code>/guard</code></td>
      <td><span class="badge-green">✓ Green Tick</span> (Zero false alarm)</td>
    </tr>
  </tbody>
</table>

<div class="checklist">
  <h3>Pre-Judging 30-Second Checklist</h3>
  <ul>
    <li>Start backend: <code>.\.venv\Scripts\python.exe -m uvicorn backend.app:app --reload</code></li>
    <li>Open <code>chrome://extensions</code> &rarr; click <strong>Reload</strong> on Satark extension.</li>
    <li>Keep 3 browser tabs ready: <strong>Tab 1:</strong> <code>http://127.0.0.1:8000</code>, <strong>Tab 2:</strong> <code>http://127.0.0.1:8000/guard</code>, <strong>Tab 3:</strong> Gmail or Google Messages Web (<code>messages.google.com/web</code>).</li>
    <li>Keep PowerPoint open: <code>docs/Satark_Overclock26_Pitch.pptx</code>.</li>
  </ul>
</div>

</body>
</html>
"""


def _find_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if Path(path).exists():
            return path
    return shutil.which("msedge") or shutil.which("chrome")


def build_pdf() -> Path:
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    HTML_PATH.write_text(HTML_CONTENT, encoding="utf-8")

    browser = _find_browser()
    if not browser:
        raise RuntimeError("Neither Microsoft Edge nor Google Chrome found for PDF conversion.")

    file_uri = HTML_PATH.resolve().as_uri()
    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        f"--print-to-pdf={PDF_PATH}",
        "--no-pdf-header-footer",
        file_uri,
    ]
    subprocess.run(cmd, check=True, timeout=30)
    if not PDF_PATH.exists() or PDF_PATH.stat().st_size == 0:
        raise RuntimeError("PDF export completed without creating a valid PDF file.")
    return PDF_PATH


if __name__ == "__main__":
    out = build_pdf()
    print(f"Generated Judge Q&A PDF: {out} ({out.stat().st_size} bytes)")
