"""Train lightweight ML classifiers for Satark (Scam Text + Phishing URL).

Implemented in dependency-free Python (TF-IDF + Multinomial Naive Bayes for text,
and Standardized Logistic Regression via Gradient Descent for URLs) so it runs
cleanly across Windows Smart App Control, macOS Apple Silicon, and AWS Lambda.

Run directly:
    python -m backend.train_model
"""

from __future__ import annotations

import json
import math
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

from backend.rules_engine import extract_url_ml_features

MODELS_DIR = Path(__file__).resolve().parent / "models"
DATA_DIR = Path(__file__).resolve().parent / "data"
UCI_SMS_PATH = DATA_DIR / "uci_sms_spam.tsv"
MODEL_BUNDLE_PATH = MODELS_DIR / "satark_models.json"
METRICS_PATH = MODELS_DIR / "metrics.json"

# Curated balanced dataset of Indian & global scam messages vs legitimate messages
# Label 1 = Scam / Phishing, Label 0 = Safe / Legitimate
MESSAGE_DATASET: list[tuple[str, int]] = [
    # --- SCAM MESSAGES (1) ---
    ("Dear customer your SBI YONO account will be blocked today. Update your KYC immediately at http://sbi-kyc-update.xyz", 1),
    ("URGENT: Your PAN card is not linked with HDFC netbanking. Account suspended in 24 hours. Click http://hdfc-pan-verify.top", 1),
    ("Electricity Warning: Your power will be disconnected tonight 9:30 PM due to unpaid bill. Call officer or pay at bit.ly/bill-pay99", 1),
    ("Congratulations! You have won Rs 25,00,000 in KBC Jio Lucky Draw. Share your bank details and pay Rs 1500 processing fee.", 1),
    ("India Post: Your parcel cannot be delivered due to incomplete address. Update address and pay Rs 25 redelivery fee: http://indiapost-track.click", 1),
    ("Part-time work from home job! Earn Rs 3000 to Rs 8000 daily by liking YouTube videos. Join our Telegram HR group now.", 1),
    ("Your Amazon prize worth Rs 50,000 is waiting! Claim reward before midnight at http://arnazon-gift-claim.xyz/win", 1),
    ("ICICI Bank Alert: Your debit card is blocked. Verify OTP and CVV at http://192.168.14.22/icici-unlock", 1),
    ("Paytm KYC expired! Complete video KYC within 2 hours or wallet will be closed: cutt.ly/paytm-kyc-now", 1),
    ("Customs clearance required for your international package. Pay customs fee immediately to avoid legal action.", 1),
    ("Congrats! You received Rs 4,999 cashback on PhonePe. Enter your UPI PIN and scan QR code to receive money in bank.", 1),
    ("Aapka bank khata aaj band ho jayega. Turant apna PAN aur KYC update karein is link par: http://bank-kyc-alert.tk", 1),
    ("Free iPhone 16 Pro giveaway for college students! Click fast and pay Rs 99 shipping fee: rb.gy/free-iphone", 1),
    ("EPFO notice: Your PF withdrawal of Rs 48,000 is pending verification. Download APK file from http://epfo-claim.online/app.apk", 1),
    ("Hi, I am HR manager from Flipkart. We are hiring students for daily income tasks, no experience needed. Registration fee Rs 200.", 1),
    ("TRAI Final Notice: Your mobile number will be deactivated in 2 hours. Press 9 or verify Aadhaar at http://trai-kyc.site", 1),
    ("Your Netflix subscription payment failed. Update card details immediately at http://netf1ix-billing-update.xyz", 1),
    ("Income Tax Refund of Rs 18,450 approved! Submit bank account and ATM PIN on http://incometax-refund-in.top", 1),
    ("Courier held at Mumbai warehouse due to missing house number. Click bit.ly/parcel-hold-in to reschedule.", 1),
    ("Earn Rs 5000 per day from home with simple Google Maps review tasks. Message on WhatsApp to start.", 1),
    ("Dear user your Axis Bank credit card reward points worth Rs 9,500 expiring tonight. Redeem at http://axis-rewards.vip", 1),
    ("Police cyber cell notice: Illegal parcel found in your name. Join Skype call immediately to avoid arrest.", 1),
    ("GPay lucky scratch card! You won Rs 10,000. Tap accept and enter UPI PIN to receive cashback.", 1),
    ("DigiLocker security alert: Unauthorized login detected. Verify credentials now at http://digil0cker-verify.icu", 1),
    ("Kotak Mahindra Bank: Your debit card is temporarily frozen. Re-activate immediately at http://kotak-card-unlock.top", 1),
    ("Parivahan e-Challan Notice: Traffic fine Rs 1,000 pending on your vehicle. Pay today to avoid court summon: http://parivahan-echallan-pay.xyz", 1),
    ("Free Laptop Yojana 2026 for B.Tech students! Apply now and pay Rs 199 verification fee at bit.ly/free-student-laptop", 1),
    ("WhatsApp Gold Update: Your WhatsApp account will expire in 24 hours. Click http://whatsapp-upgrade-now.club to renew.", 1),
    ("Dear customer your Aadhaar card biometrics are locked. Update Aadhaar online at http://uidai-biometric-update.online", 1),
    ("BlueDart Courier: Package held due to unpaid customs duty Rs 49. Pay via link http://bluedart-customs-fee.click", 1),
    ("Congratulations! You are selected for Rs 4,500 daily income Amazon product review work-from-home job. Message on Telegram.", 1),
    ("Aapke bijli ka bill update nahi hua hai, aaj raat 10 baje connection kat jayega. Turant call karein ya link kholein: cutt.ly/bijli-bill", 1),
    ("SBI Credit Card reward points Rs 12,800 expiring today! Download SBIReward.apk from http://sbi-points-redeem.win", 1),
    ("Paytm Postpaid limit increased to Rs 50,000! Claim cashback now by entering OTP on http://paytm-limit-offer.site", 1),
    ("PM Kisan Samman Nidhi Rs 6,000 instalment approved. Enter bank account and OTP at http://pmkisan-claim-gov.buzz", 1),
    ("Urgent HR Hiring: Earn Rs 2500/day liking Instagram reels and subscribing channels. Registration charge Rs 150 only.", 1),
    ("IRCTC Refund Alert: Your cancelled ticket refund of Rs 1,890 failed. Re-submit UPI PIN at http://irctc-refund-portal.vip", 1),
    ("FedEx Courier Notice: Illegal drugs found in parcel booked with your Aadhaar. Stay on Skype call with officer to avoid arrest.", 1),
    ("Flipkart Big Billion Lucky Winner! Claim Sony TV for Rs 1 shipping fee at http://fllpkart-lucky-draw.xyz", 1),
    ("Dear student, your college scholarship of Rs 35,000 is ready! Pay processing fee Rs 299 via QR scan to release funds.", 1),
    ("HDFC Bank Warning: Suspicious international login detected. Cancel transaction by sharing OTP at http://hdfc-cancel-txn.top", 1),
    ("Jio 5G Free Recharge 1 Year Offer for all students! Click http://jio-free-5g-offer.tk and forward to 10 WhatsApp groups.", 1),
    ("Delhivery Parcel: Incomplete pin code, delivery failed twice. Reschedule at http://delhivery-redelivery.info", 1),
    ("Bank of Baroda: Your mobile banking is suspended. Update PAN card immediately at http://bob-kyc-portal.loan", 1),
    ("Urgent Notice from Income Tax Dept: Pay penalty Rs 2,500 within 2 hours or PAN will be deactivated: rb.gy/tax-penalty", 1),
    ("PNB Account Alert: KYC expired today. Click http://103.88.14.9/pnb-kyc to keep account active.", 1),
    ("PhonePe Diwali Dhamaka! Scratch and win Rs 8,000 directly in bank. Enter UPI PIN now: http://phonepe-diwali.icu", 1),
    ("Google Pay Merchant Bonus: Receive Rs 5,000 cashback by scanning this QR code and entering PIN.", 1),
    ("Claim instant Rs 3,500 UPI cashback in your bank! Tap link to accept payment: upi://pay?pa=cashback.desk@okaxis&pn=Reward&am=3500&tn=Claim", 1),
    ("Army officer OLX buyer sent QR code! Scan and enter UPI PIN to receive Rs 18,000 payment in your Google Pay.", 1),
    ("Marriage Invitation Card! Open Wedding_Card_2026.apk sent on WhatsApp to see venue details.", 1),
    ("RTO E-Challan Pending Rs 2,000! Download mParivahan_Challan.apk immediately from http://rto-challan-update.top/app.apk", 1),
    ("SBI Customer Care: Install AnyDesk QuickSupport and share 9-digit code so executive can stop Rs 49,999 unauthorized debit.", 1),
    ("Dear user your UPI AutoPay mandate is pending cancellation. Approve at upi://mandate?pa=cancel.autopay@ybl&am=9999&tn=CancelMandate", 1),
    ("HDFC Credit Card limit increased to Rs 3,00,000 free! Verify CVV and OTP at https://hdfc-limit-upgrade.web.app/apply", 1),
    ("FASTag blacklisted due to incomplete KYC! Recharge Rs 100 and update PAN at https://fastag-kyc-help.firebaseapp.com", 1),
    ("Bajaj Finance pre-approved instant loan Rs 2,00,000 at 0% interest! Pay Rs 999 file charge via tez://upi/pay?pa=loanfee99@ibl&am=999", 1),
    ("CBI Cyber Cell Digital Arrest Notice: Your Aadhaar is linked to money laundering parcel. Stay on Skype call and transfer Rs 50,000 security deposit.", 1),
    ("Amazon Prime Refund Rs 1,499 initiated! Open link and approve collect request on PhonePe: phonepe://pay?pa=refunddesk@axl&am=1499", 1),
    ("TATA Power / BSES Alert: Meter update incomplete, power disconnection at 10 PM tonight. Call 9876543210 or install ElectricityUpdate.apk", 1),
    ("Your Gmail storage is full and bank emails blocked! Re-verify Google password immediately at http://accounts-g00gle-verify.xyz/login", 1),
    ("PM Awas Yojana subsidy Rs 1,20,000 credited! Download PMAY_Beneficiary_List.apk and enter Aadhaar OTP.", 1),
    ("Apna UPI cashback pane ke liye is link par click karke PIN daalein: upi://pay?pa=lucky.win@paytm&am=2500&tn=Cashback", 1),
    ("Urgent! Your bank account has suspicious NEFT hold. Verify at https://sbi-yono-unlock.blogspot.com/kyc within 30 mins.", 1),
    ("Flipkart Axis card reward Rs 6,400 expiring! Redeem now via http://flipkart-rewards-claim.workers.dev/redeem", 1),
    ("Free 3 months Netflix & Jio recharge voucher! Tap http://jio-gift-claim.pages.dev and log in with UPI.", 1),
    ("Aadhaar AePS alert: Your bank biometric limit exceeded. Verify fingerprint KYC at http://aadhaar-aeps-verify.xyz", 1),
    ("GST & Income Tax Notice: Pending tax penalty Rs 4,200. Pay today via http://tax-efiling-penalty.top/pay or PAN frozen.", 1),
    ("LIC Policy Bonus Rs 45,000 lapsing tonight! Click http://lic-bonus-claim.click and enter bank OTP to credit.", 1),
    ("Telegram VIP Crypto Signal Group: Double your Rs 5,000 in 2 hours guaranteed. Send UPI to crypto.desk@ybl", 1),
    ("IndiGo Flight Cancellation Refund Rs 6,200 ready! Approve PhonePe request: phonepe://pay?pa=airrefund99@okicici&am=6200&tn=Refund", 1),
    ("HDFC Executive calling: Share your credit card CVV and 6-digit OTP to block Rs 39,000 fraud transaction.", 1),
    ("Your Apple ID & iCloud storage locked due to billing failure. Sign in urgently at http://icloud-unlock-verify.icu", 1),
    ("OLX Buyer Army Officer: Scan this QR code and enter Rs 12,000 PIN to receive payment directly into your Paytm.", 1),
    ("WhatsApp Support Alert: Your account reported for spam. Verify code at http://whatsapp-appeal-center.buzz within 1 hour.", 1),
    ("Fake Job Offer Tata Motors HR: Pay Rs 1,250 uniform & interview security fee via bit.ly/tata-hr-fee", 1),
    # --- SAFE MESSAGES (0) ---
    ("Your OTP for SBI internet banking login is 482910. Do not share this OTP with anyone. Valid for 10 minutes.", 0),
    ("Dear student, your B.Tech CSE 1st semester timetable has been uploaded on the official college portal.", 0),
    ("Hey Ratan, are you coming to the hackathon lab after lunch? Let's meet near the auditorium at 2 PM.", 0),
    ("Your Amazon order #402-9182736 has been shipped and will arrive tomorrow by 7 PM. Track inside the Amazon app.", 0),
    ("Rs 250.00 debited from your HDFC account via UPI to Metro Rail on 27-11-26. Not you? Call 18002026161.", 0),
    ("Mom, I reached college safely and our Overclock hackathon presentation is at 3 PM.", 0),
    ("Reminder: Library books issued on 10 Nov are due for return this Friday. Ignore if already returned.", 0),
    ("Thank you for registering for AWS Student Community Day. Your entry pass QR is attached in your email.", 0),
    ("Your Flipkart return pickup is scheduled for tomorrow between 10 AM and 6 PM.", 0),
    ("Hi team, please push the latest documentation slides to our GitHub repository before 2:30 PM.", 0),
    ("IRCTC Ticket Confirmed: PNR 2849102934, Train 12004, Coach B2 Seat 14. Have a safe journey!", 0),
    ("Papa, please check the official website https://uidai.gov.in directly for Aadhaar centre locations.", 0),
    ("Google Calendar reminder: Team sync meeting at 4:00 PM today.", 0),
    ("Your Jio monthly plan of Rs 299 has been recharged successfully. Enjoy unlimited 5G data.", 0),
    ("Good morning! Can you share the Python notes from yesterday's lecture?", 0),
    ("Your electricity bill of Rs 1,420 for November is generated. Pay safely through your official utility app.", 0),
    ("Class update: Tomorrow's Physics lab is shifted from Room 204 to Room 301.", 0),
    ("Paytm confirmation: Paid Rs 85 to Campus Canteen successfully.", 0),
    ("Please review the official documentation at https://docs.python.org/3/ before starting the assignment.", 0),
    ("Happy birthday Gaurika! Wishing you a great year ahead.", 0),
    ("Your BlueDart shipment AWB 781239102 is out for delivery today. Delivery executive will share code.", 0),
    ("Scholarship portal notice: Visit https://scholarships.gov.in to check application status.", 0),
    ("Check out the hackathon schedule on the official event noticeboard.", 0),
    ("Airtel Thanks: Your broadband bill payment of Rs 799 is received. Thank you!", 0),
    ("Hey Piyush, please check the Python assignment PDF I emailed you before tomorrow's lab.", 0),
    ("Your train ticket waitlisted PNR has been confirmed in RAC 12. Check official IRCTC app for coach details.", 0),
    ("Dear parent, Parent-Teacher meeting for B.Tech 1st year is scheduled this Saturday at 10:30 AM in Block B.", 0),
    ("Rs 1,200.00 credited to your SBI account via NEFT from Scholarship Cell on 26-11-26.", 0),
    ("YouTube: New lecture uploaded on Data Structures & Algorithms — Arrays and Linked Lists.", 0),
    ("Please download your admit card only from the official university exam portal https://exam.university.edu.in", 0),
    ("Hi Mohit, bring your laptop charger to Room 105 for the Overclock 26 evaluation.", 0),
    ("Flipkart Order Delivered: Your wireless mouse has been handed over to security desk.", 0),
    ("Important: Never share your bank OTP, CVV, or UPI PIN with anyone calling from customer care.", 0),
    ("Zomato: Your dinner order from Campus Cafe is 5 minutes away.", 0),
    ("GitHub: Your pull request #14 in zero-gravity/satark was merged successfully.", 0),
    ("Your Aadhaar PVC card request SRN 88192038 has been printed and dispatched via India Post.", 0),
    ("Good evening ma'am, I have submitted the Cybersecurity mini-project report on Google Classroom.", 0),
    ("Reminder: AWS Builder Lab session starts at 4:30 PM in Seminar Hall 2.", 0),
    ("HDFC Bank: Your monthly e-statement for November 2026 is ready. Open with your customer ID password.", 0),
    ("Can you send me the PDF of the PowerPoint slides so I can practice my part before 3 PM?", 0),
    ("Swiggy Instamart: Your grocery delivery has arrived at the main hostel gate.", 0),
    ("DigiLocker: Your Class 12 marksheet has been fetched and stored in Issued Documents.", 0),
    ("Please refer to https://docs.aws.amazon.com/lambda/ for serverless deployment instructions.", 0),
    ("Meet me near the library steps at 1:15 PM for lunch.", 0),
    ("Your UPI transaction of Rs 45 to BookStore succeeded. Ref No 631928371.", 0),
    ("Notice: Holiday declared on Monday on account of annual convocation.", 0),
    ("Let's test the Chrome extension on Google and Amazon links before judges visit our table.", 0),
    ("Thank you for updating your password on the official student portal.", 0),
    ("Bhai kal subah 9 baje college aana hai na? Notes le aana please.", 0),
    ("Rs 450.00 credited to your SBI A/c XX8190 on 28-Nov-26 via UPI Ref 6319201122.", 0),
    ("Your OTP for Aadhaar download on uidai.gov.in is 729104. Never share OTP with anyone.", 0),
    ("Join our team Google Meet for project review at https://meet.google.com/abc-defg-hij", 0),
    ("Mom, dinner is ready, coming home in 15 minutes.", 0),
    ("Amazon Pay: Cashback of Rs 50 has been automatically added to your Amazon Pay Balance. No action needed.", 0),
    ("Check out this useful SEO tool we tested earlier: https://chrisleverseo.com/tools/random-url-generator/", 0),
    ("Coursera: Your certificate for Python for Everybody is ready to download.", 0),
    ("IRCTC: Refund of Rs 740 for cancelled ticket PNR 4819203812 has been automatically credited to your original payment mode.", 0),
    ("Happy Diwali to you and your family! Wishing health and prosperity.", 0),
    ("Paytm Wallet: Received Rs 200 from Rahul Sharma for lunch split.", 0),
    ("Hostel Warden Notice: Mess timings tomorrow will be 7:30 AM to 9:30 AM.", 0),
    ("GitHub Security Alert: New SSH key added to your repository ratanrajsingh/Satark.", 0),
    ("Your electricity bill payment of Rs 1,180 via BBPS succeeded. Txn ID BBPS991827.", 0),
    ("Ola Cabs: Your ride OTP is 4912. Share only with your driver upon pickup.", 0),
    ("Swiggy: Your order from Haldiram's has been picked up and is on the way.", 0),
    ("SEBI Investor Advisory: Always verify registered brokers directly on sebi.gov.in.", 0),
    ("A/c XX5102 credited by Rs 3,500.00 via IMPS from Father on 28-Nov-26.", 0),
    ("Hey team, hackathon final round demo starts in 20 minutes at Main Auditorium.", 0),
    ("Microsoft Account: Your password was changed cleanly from your trusted Windows device.", 0),
    ("NPTEL: Week 8 assignment deadline is Sunday 11:59 PM. Submit on official portal.", 0),
    ("Dadi, maine medicine order kar di hai, kal subah aa jayegi.", 0),
    ("BookMyShow: 2 tickets confirmed for Saturday 6:15 PM show. Enjoy your movie!", 0),
    ("Your SBI FASTag balance is Rs 420. Recharge anytime from your official YONO or bank app.", 0),
]

# Curated dataset of Phishing URLs (1) vs Safe Official URLs (0)
URL_DATASET: list[tuple[str, int]] = [
    # --- PHISHING URLs (1) ---
    ("http://sbi-kyc-update.xyz/login", 1),
    ("http://192.168.1.45/hdfc/verify-pan", 1),
    ("http://onlinesbi-secure-login.top/kyc", 1),
    ("https://arnazon-prize-claim.xyz/winner?id=8821", 1),
    ("http://paytm-kyc-blocked.tk/verify", 1),
    ("https://bit.ly/sbi-kyc-urgent", 1),
    ("https://tinyurl.com/claim-free-iphone", 1),
    ("http://indiapost-parcel-redelivery.click/pay", 1),
    ("https://digil0cker-gov-verify.icu/login", 1),
    ("http://flipkart-lucky-draw.win/claim", 1),
    ("https://hdfcbnk-alert-update.online/netbanking", 1),
    ("http://103.45.22.19:8080/icici-otp.php", 1),
    ("https://sbi.co.in@evil-phishing-site.xyz/login", 1),
    ("http://axis-bank-rewards.vip/redeem-points", 1),
    ("https://phonepe-cashback-claim.site/upi-pin", 1),
    ("http://uidai-aadhaar-update.buzz/verify", 1),
    ("https://irctc-refund-claim.work/ticket", 1),
    ("http://epfo-withdraw-verify.gq/download.apk", 1),
    ("https://cutt.ly/free-job-daily-earn", 1),
    ("http://netf1ix-billing-hold.club/card-update", 1),
    ("https://secure.login.verify.sbi-alert.xyz/account/kyc/update/now", 1),
    ("http://xn--pple-43d.com/icloud-unlock", 1),
    ("https://rb.gy/whatsapp-gold-2026", 1),
    ("http://gpay-scratch-reward.info/receive", 1),
    ("http://kotak-card-unlock.top/verify", 1),
    ("http://parivahan-echallan-pay.xyz/fine", 1),
    ("https://bit.ly/free-student-laptop", 1),
    ("http://whatsapp-upgrade-now.club/renew", 1),
    ("http://uidai-biometric-update.online/aadhaar", 1),
    ("http://bluedart-customs-fee.click/pay", 1),
    ("http://sbi-points-redeem.win/SBIReward.apk", 1),
    ("http://paytm-limit-offer.site/otp", 1),
    ("http://pmkisan-claim-gov.buzz/bank", 1),
    ("http://irctc-refund-portal.vip/upi", 1),
    ("http://fllpkart-lucky-draw.xyz/claim", 1),
    ("http://hdfc-cancel-txn.top/otp", 1),
    ("http://jio-free-5g-offer.tk/claim", 1),
    ("http://delhivery-redelivery.info/track", 1),
    ("http://bob-kyc-portal.loan/update", 1),
    ("https://rb.gy/tax-penalty", 1),
    ("http://103.88.14.9/pnb-kyc", 1),
    ("http://phonepe-diwali.icu/pin", 1),
    ("http://g00gle-security-alert.xyz/login", 1),
    ("https://hdfc-limit-upgrade.web.app/apply", 1),
    ("https://fastag-kyc-help.firebaseapp.com/verify", 1),
    ("https://sbi-yono-unlock.blogspot.com/kyc", 1),
    ("http://rto-challan-update.top/mParivahan.apk", 1),
    ("https://flipkart-rewards-claim.workers.dev/redeem", 1),
    ("upi://pay?pa=reward.claim@okaxis&pn=Cashback&am=5000", 1),
    ("http://kbc-lottery-winner.tk/claim-prize", 1),
    ("http://verify-aadhaar-pan.click/update-kyc", 1),
    ("http://aadhaar-aeps-verify.xyz/biometric", 1),
    ("http://tax-efiling-penalty.top/pay", 1),
    ("http://icloud-unlock-verify.icu/appleid", 1),
    ("upi://mandate?pa=cancel.autopay@ybl&am=9999&tn=Cancel", 1),
    ("https://whatsapp-appeal-center.buzz/verify", 1),
    ("http://lic-bonus-claim.click/credit", 1),
    # --- SAFE URLs (0) ---
    ("https://www.sbi.co.in/", 0),
    ("https://retail.onlinesbi.sbi/", 0),
    ("https://www.hdfcbank.com/", 0),
    ("https://www.icicibank.com/", 0),
    ("https://www.amazon.in/dp/B09G9BL5CP", 0),
    ("https://www.flipkart.com/", 0),
    ("https://paytm.com/", 0),
    ("https://www.phonepe.com/", 0),
    ("https://uidai.gov.in/", 0),
    ("https://www.digilocker.gov.in/", 0),
    ("https://www.irctc.co.in/", 0),
    ("https://www.indiapost.gov.in/", 0),
    ("https://www.incometax.gov.in/", 0),
    ("https://www.google.com/", 0),
    ("https://github.com/", 0),
    ("https://docs.python.org/3/", 0),
    ("https://aws.amazon.com/lambda/", 0),
    ("https://www.wikipedia.org/", 0),
    ("https://www.microsoft.com/en-in", 0),
    ("https://www.npci.org.in/", 0),
    ("https://www.rbi.org.in/", 0),
    ("https://www.bluedart.com/", 0),
    ("https://www.delhivery.com/", 0),
    ("https://cybercrime.gov.in/", 0),
    ("https://www.kotak.com/", 0),
    ("https://www.axisbank.com/", 0),
    ("https://www.pnbindia.in/", 0),
    ("https://www.bankofbaroda.in/", 0),
    ("https://parivahan.gov.in/", 0),
    ("https://www.epfindia.gov.in/", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),
    ("https://www.linkedin.com/", 0),
    ("https://stackoverflow.com/questions", 0),
    ("https://docs.aws.amazon.com/lambda/", 0),
    ("https://scholarships.gov.in/", 0),
    ("https://www.meesho.com/", 0),
    ("https://www.dtdc.in/", 0),
    ("https://www.whatsapp.com/", 0),
    ("https://www.instagram.com/", 0),
    ("https://www.netflix.com/in/", 0),
    ("https://www.apple.com/in/", 0),
    ("https://support.google.com/", 0),
    ("https://pay.google.com/", 0),
    ("https://chrisleverseo.com/tools/random-url-generator/", 0),
    ("https://meet.google.com/abc-defg-hij", 0),
    ("https://scholar.google.com/", 0),
    ("https://developer.mozilla.org/en-US/docs/Web/JavaScript", 0),
    ("https://fastapi.tiangolo.com/", 0),
    ("https://www.coursera.org/", 0),
    ("https://nptel.ac.in/", 0),
    ("https://www.ugc.gov.in/", 0),
    ("https://www.sebi.gov.in/", 0),
    ("https://www.aicte-india.org/", 0),
    ("https://react.dev/learn", 0),
    ("https://tailwindcss.com/docs", 0),
    ("https://news.ycombinator.com/", 0),
    ("https://en.wikipedia.org/wiki/Phishing", 0),
    # Realistic long/parameterized/ID/path-based SAFE URLs so ML doesn't falsely flag real web links
    ("https://www.amazon.in/dp/B09G9BL5CP?ref=ppx_yo2ov_dt_b_fed_asin_title&th=1&psc=1&utm_source=share", 0),
    ("https://www.flipkart.com/apple-iphone-15-black-128-gb/p/itm6ac6485515ae4?pid=MOBGTAGPTB3VS24W&marketplace=FLIPKART", 0),
    ("https://accounts.google.com/v3/signin/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2F&flowName=GlifWebSignIn", 0),
    ("https://claude.ai/chat/12345678-1234-1234-1234-123456789012", 0),
    ("https://x.com/elonmusk/status/1234567890123456789", 0),
    ("https://medium.com/@someone/how-to-build-an-api-123456", 0),
    ("https://www.youtube.com/@MrBeast", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s", 0),
    ("https://github.com/ratanrajsingh/Satark/blob/main/backend/app.py", 0),
    ("https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz123456/edit?usp=sharing", 0),
    ("https://www.canva.com/design/DAF12345678/view", 0),
    ("https://vercel.com/login", 0),
    ("https://www.reddit.com/r/cybersecurity/comments/1abcde/phishing_analysis/", 0),
    ("https://leetcode.com/problems/two-sum/submissions/123456789/", 0),
    ("https://in.linkedin.com/in/ratan-raj-singh-12345", 0),
    ("https://chatgpt.com/c/674a1b2c-3d4e-5f60-7182-93a4b5c6d7e8", 0),
    ("https://razorpay.com/payment-links/", 0),
    ("https://www.hdfcbank.com/personal/pay/cards/credit-cards", 0),
    ("https://www.icicibank.com/personal-banking/insta-banking/internet-banking", 0),
    ("https://www.airtel.in/recharge-online", 0),
    ("https://www.jio.com/selfcare/plans/mobility/prepaid-plans-home/", 0),
    ("https://www.zomato.com/ncr/order-food-online", 0),
    ("https://www.swiggy.com/restaurants", 0),
    ("https://www.geeksforgeeks.org/python-programming-language-tutorial/", 0),
    ("https://www.w3schools.com/python/python_ml_getting_started.asp", 0),
    ("https://yonoretail.sbi.bank.in/", 0),
    ("https://sbi.bank.in/", 0),
    ("https://hdfc.bank.in/", 0),
    ("https://icici.bank.in/", 0),
    ("https://pmkisan.gov.in/", 0),
    ("https://passportindia.gov.in/", 0),
    ("https://apply.startup.com/", 0),
]


def tokenize_ngrams(text: str) -> list[str]:
    """Tokenize text into unigrams and adjacent bigrams."""
    words = re.findall(r"[a-z0-9]+", text.lower())
    bigrams = [f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)]
    return words + bigrams


def fit_tfidf_naive_bayes(texts: list[str], labels: list[int], alpha: float = 0.35) -> dict[str, Any]:
    """Fit a TF-IDF + Multinomial Naive Bayes classifier and return serializable weights."""
    n_docs = len(texts)
    tokenized = [tokenize_ngrams(t) for t in texts]

    doc_freq: Counter[str] = Counter()
    for tokens in tokenized:
        doc_freq.update(set(tokens))

    idf = {tok: math.log((1.0 + n_docs) / (1.0 + df)) + 1.0 for tok, df in doc_freq.items()}
    vocab_size = max(1, len(idf))

    class_counts = Counter(labels)
    class_priors = {
        "0": math.log(class_counts[0] / n_docs),
        "1": math.log(class_counts[1] / n_docs),
    }

    tfidf_sums: dict[str, dict[str, float]] = {"0": {}, "1": {}}
    total_weights = {"0": 0.0, "1": 0.0}

    for tokens, label in zip(tokenized, labels):
        cls_key = str(label)
        tf = Counter(tokens)
        vec = {tok: (cnt * idf[tok]) for tok, cnt in tf.items() if tok in idf}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        for tok, val in vec.items():
            normed = val / norm
            tfidf_sums[cls_key][tok] = tfidf_sums[cls_key].get(tok, 0.0) + normed
            total_weights[cls_key] += normed

    log_likelihoods: dict[str, dict[str, float]] = {"0": {}, "1": {}}
    default_log_prob: dict[str, float] = {}
    for cls_key in ("0", "1"):
        denom = total_weights[cls_key] + alpha * vocab_size
        default_log_prob[cls_key] = math.log(alpha / denom)
        for tok in idf:
            log_likelihoods[cls_key][tok] = math.log((tfidf_sums[cls_key].get(tok, 0.0) + alpha) / denom)

    return {
        "idf": idf,
        "class_priors": class_priors,
        "log_likelihoods": log_likelihoods,
        "default_log_prob": default_log_prob,
    }


def predict_text_proba_from_dict(model: dict[str, Any], text: str) -> float:
    """Predict P(scam=1) for text using the saved TF-IDF Naive Bayes model."""
    tokens = tokenize_ngrams(text)
    if not tokens:
        return 0.0
    idf = model["idf"]
    tf = Counter(tokens)
    vec = {tok: cnt * idf[tok] for tok, cnt in tf.items() if tok in idf}
    if not vec:
        return 0.0
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0

    log_scores: dict[str, float] = {}
    for cls_key in ("0", "1"):
        score = model["class_priors"][cls_key]
        ll = model["log_likelihoods"][cls_key]
        default_ll = model["default_log_prob"][cls_key]
        for tok, val in vec.items():
            score += (val / norm) * ll.get(tok, default_ll)
        log_scores[cls_key] = score

    max_log = max(log_scores["0"], log_scores["1"])
    exp0 = math.exp(log_scores["0"] - max_log)
    exp1 = math.exp(log_scores["1"] - max_log)
    return exp1 / (exp0 + exp1)


def _sigmoid(z: float) -> float:
    z = max(-30.0, min(30.0, z))
    return 1.0 / (1.0 + math.exp(-z))


def fit_standardized_logistic_regression(
    features: list[list[float]],
    labels: list[int],
    lr: float = 0.2,
    epochs: int = 700,
    l2_reg: float = 0.01,
) -> dict[str, Any]:
    """Fit StandardScaler + Logistic Regression using batch gradient descent."""
    n_samples = len(features)
    n_feats = len(features[0])

    means = [sum(row[j] for row in features) / n_samples for j in range(n_feats)]
    stds = []
    for j in range(n_feats):
        var = sum((row[j] - means[j]) ** 2 for row in features) / n_samples
        stds.append(math.sqrt(var) or 1.0)

    scaled = [[(row[j] - means[j]) / stds[j] for j in range(n_feats)] for row in features]

    weights = [0.0] * n_feats
    bias = 0.0

    for _ in range(epochs):
        grad_w = [0.0] * n_feats
        grad_b = 0.0
        for x, y in zip(scaled, labels):
            z = sum(w * xi for w, xi in zip(weights, x)) + bias
            err = _sigmoid(z) - y
            for j in range(n_feats):
                grad_w[j] += err * x[j]
            grad_b += err

        for j in range(n_feats):
            weights[j] -= lr * ((grad_w[j] / n_samples) + l2_reg * weights[j])
        bias -= lr * (grad_b / n_samples)

    return {"means": means, "stds": stds, "weights": weights, "bias": bias}


def predict_url_proba_from_dict(model: dict[str, Any], raw_url: str) -> float:
    """Predict P(phishing=1) for a URL using saved StandardScaler + Logistic Regression."""
    x = extract_url_ml_features(raw_url)
    means = model["means"]
    stds = model["stds"]
    weights = model["weights"]
    z = sum(w * ((xi - m) / s) for w, xi, m, s in zip(weights, x, means, stds)) + model["bias"]
    return _sigmoid(z)


def _stratified_split(items: list[tuple[str, int]], test_ratio: float = 0.25, seed: int = 42):
    rng = random.Random(seed)
    pos = [item for item in items if item[1] == 1]
    neg = [item for item in items if item[1] == 0]
    rng.shuffle(pos)
    rng.shuffle(neg)
    n_pos_test = max(1, int(len(pos) * test_ratio))
    n_neg_test = max(1, int(len(neg) * test_ratio))
    test_set = pos[:n_pos_test] + neg[:n_neg_test]
    train_set = pos[n_pos_test:] + neg[n_neg_test:]
    return train_set, test_set


def load_combined_message_dataset() -> tuple[list[tuple[str, int]], int]:
    """Load public UCI SMS Spam Collection (if present) + curated Indian scam samples."""
    combined: list[tuple[str, int]] = []
    uci_count = 0
    if UCI_SMS_PATH.exists():
        for line in UCI_SMS_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2:
                label_str, msg = parts[0].strip().lower(), parts[1].strip()
                if label_str in {"ham", "spam"} and msg:
                    combined.append((msg, 1 if label_str == "spam" else 0))
                    uci_count += 1

    # Add curated Indian KYC / UPI / Parcel / Job scam samples (weighted 3x for local relevance)
    combined.extend(MESSAGE_DATASET * 3)
    return combined, uci_count


def train_and_save_models() -> dict[str, Any]:
    """Train both text and URL ML classifiers, persist JSON bundle, and return metrics."""
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    full_messages, uci_count = load_combined_message_dataset()

    # 1. Text Scam Classifier validation + full fit
    txt_train, txt_test = _stratified_split(full_messages)
    txt_val_model = fit_tfidf_naive_bayes([x for x, _ in txt_train], [y for _, y in txt_train])
    tp = fp = fn = tn = 0
    for x, y in txt_test:
        pred = 1 if predict_text_proba_from_dict(txt_val_model, x) >= 0.5 else 0
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 1:
            fn += 1
        else:
            tn += 1
    text_acc = (tp + tn) / len(txt_test)
    text_prec = tp / max(1, tp + fp)
    text_rec = tp / max(1, tp + fn)
    text_f1 = (2 * text_prec * text_rec) / max(1e-9, text_prec + text_rec)
    text_model = fit_tfidf_naive_bayes([x for x, _ in full_messages], [y for _, y in full_messages])

    # 2. URL Phishing Classifier validation + full fit
    url_train, url_test = _stratified_split(URL_DATASET)
    url_val_model = fit_standardized_logistic_regression(
        [extract_url_ml_features(x) for x, _ in url_train],
        [y for _, y in url_train],
    )
    url_correct = sum(
        1 for x, y in url_test if (1 if predict_url_proba_from_dict(url_val_model, x) >= 0.5 else 0) == y
    )
    url_acc = url_correct / len(url_test)
    url_model = fit_standardized_logistic_regression(
        [extract_url_ml_features(x) for x, _ in URL_DATASET],
        [y for _, y in URL_DATASET],
    )

    bundle = {"text_model": text_model, "url_model": url_model}
    MODEL_BUNDLE_PATH.write_text(json.dumps(bundle), encoding="utf-8")

    metrics = {
        "text_classifier": {
            "algorithm": "TF-IDF (1-2 grams) + Multinomial Naive Bayes",
            "dataset": f"UCI SMS Spam Collection ({uci_count} public SMS) + {len(MESSAGE_DATASET)} Indian UPI/KYC/APK Scam & Safe Samples",
            "samples": len(full_messages),
            "validation_accuracy": round(text_acc * 100, 1),
            "precision": round(text_prec * 100, 1),
            "recall": round(text_rec * 100, 1),
            "f1_score": round(text_f1 * 100, 1),
        },
        "url_classifier": {
            "algorithm": "15-Feature Lexical Extractor + Standardized Logistic Regression",
            "samples": len(URL_DATASET),
            "validation_accuracy": round(url_acc * 100, 1),
        },
    }
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    result = train_and_save_models()
    print("Trained Satark ML models successfully:")
    print(json.dumps(result, indent=2))
