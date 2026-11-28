"""Bilingual (English & Hindi) plain-language explanation templates for Satark."""

from typing import Any

RISK_LABELS = {
    "Safe": {"en": "Safe", "hi": "सुरक्षित"},
    "Suspicious": {"en": "Suspicious", "hi": "संदिग्ध"},
    "Dangerous": {"en": "Dangerous", "hi": "खतरनाक"},
}

VERDICT_SUMMARIES = {
    "Safe": {
        "en": "No major phishing or scam signs were found. Still verify the sender before sharing personal details.",
        "hi": "इसमें फ़िशिंग या स्कैम के कोई बड़े संकेत नहीं मिले। फिर भी व्यक्तिगत जानकारी साझा करने से पहले भेजने वाले की पुष्टि ज़रूर करें।",
    },
    "Suspicious": {
        "en": "This shows warning signs commonly seen in scam messages or untrusted links. Do not click or share OTP/PIN without verifying.",
        "hi": "इसमें स्कैम संदेशों या अविश्वसनीय लिंक जैसे चेतावनी संकेत हैं। बिना पुष्टि किए लिंक पर क्लिक न करें और OTP/PIN साझा न करें।",
    },
    "Dangerous": {
        "en": "High risk of phishing or financial scam! Do NOT open this link, pay money, or share any OTP, UPI PIN, or KYC details.",
        "hi": "फ़िशिंग या आर्थिक धोखाधड़ी का बहुत बड़ा खतरा! इस लिंक को न खोलें, पैसे न भेजें और कोई भी OTP, UPI PIN या KYC जानकारी न दें।",
    },
}

RULE_TEMPLATES: dict[str, dict[str, str]] = {
    "raw_ip_url": {
        "en": "The link uses a raw IP address ({detail}) instead of a real website name — scammers use this to hide their identity.",
        "hi": "यह लिंक असली वेबसाइट नाम की जगह सीधे IP एड्रेस ({detail}) का उपयोग करता है — ठग अपनी पहचान छुपाने के लिए ऐसा करते हैं।",
    },
    "no_https": {
        "en": "The link does not use secure HTTPS encryption (starts with http://), so data can be intercepted.",
        "hi": "यह लिंक सुरक्षित HTTPS एन्क्रिप्शन का उपयोग नहीं करता (http:// से शुरू होता है), जिससे आपका डेटा चोरी हो सकता है।",
    },
    "url_shortener": {
        "en": "Uses a URL shortener ({detail}) that hides the real destination website.",
        "hi": "इसमें शॉर्ट लिंक ({detail}) का उपयोग हुआ है, जो असली वेबसाइट का पता छुपाता है।",
    },
    "brand_impersonation": {
        "en": "Pretends to be a trusted brand ({detail}), but the domain is NOT their official website.",
        "hi": "यह लिंक एक भरोसेमंद ब्रांड ({detail}) की नकल कर रहा है, लेकिन यह उनकी आधिकारिक वेबसाइट नहीं है।",
    },
    "lookalike_domain": {
        "en": "The web address looks like a look-alike or misspelled version of {detail} (typosquatting).",
        "hi": "यह वेब पता {detail} की नकल या गलत वर्तनी जैसा दिखता है (टाइपोस्क्वैटिंग स्कैम)।",
    },
    "punycode_homoglyph": {
        "en": "Uses hidden international characters (punycode xn--) to visually mimic a trusted website.",
        "hi": "यह लिंक भरोसेमंद वेबसाइट जैसा दिखने के लिए छिपे हुए अक्षरों (punycode xn--) का इस्तेमाल कर रहा है।",
    },
    "unicode_homoglyph": {
        "en": "Uses look-alike non-English characters inside the web address to impersonate a real site.",
        "hi": "यह वेब पता असली वेबसाइट की नकल करने के लिए मिलते-जुलते गैर-अंग्रेज़ी अक्षरों का इस्तेमाल करता है।",
    },
    "brand_link_mismatch": {
        "en": "The message claims to be from {detail}, but the link leads to an unrelated unofficial website.",
        "hi": "यह संदेश {detail} की तरफ से होने का दावा करता है, लेकिन इसका लिंक किसी अलग अनजान वेबसाइट पर ले जाता है।",
    },
    "email_display_spoof": {
        "en": "The email sender name pretends to be {detail}, but the actual email address is unofficial.",
        "hi": "ईमेल भेजने वाले का नाम {detail} जैसा दिखता है, लेकिन असली ईमेल पता आधिकारिक नहीं है।",
    },
    "email_reply_mismatch": {
        "en": "The email 'Reply-To' domain ({detail}) does not match the sender's domain — a classic phishing trick.",
        "hi": "ईमेल का 'Reply-To' डोमेन ({detail}) भेजने वाले के डोमेन से अलग है — यह फ़िशिंग की आम पहचान है।",
    },
    "email_free_webmail_impersonation": {
        "en": "Uses a free personal email ({detail}) to send urgent bank, job, or government notices.",
        "hi": "बैंक, नौकरी या सरकारी सूचना भेजने के लिए मुफ्त व्यक्तिगत ईमेल ({detail}) का उपयोग किया गया है।",
    },
    "email_risky_attachment": {
        "en": "Mentions or lures you to open a dangerous file type ({detail}) often used to steal data.",
        "hi": "संदेश में खतरनाक फाइल ({detail}) खोलने को कहा गया है, जिसका इस्तेमाल डेटा चोरी के लिए होता है।",
    },
    "risky_tld": {
        "en": "Uses a high-risk domain ending ({detail}) frequently abused for throwaway scam websites.",
        "hi": "यह लिंक एक संदिग्ध डोमेन एक्सटेंशन ({detail}) का उपयोग करता है, जिसका इस्तेमाल अक्सर नकली वेबसाइटें बनाने के लिए होता है।",
    },
    "at_symbol_trick": {
        "en": "Contains '@' inside the web address — a trick to make you look at a fake name before '@' while opening a different site.",
        "hi": "लिंक में '@' का इस्तेमाल हुआ है — यह एक चालाकी है जिससे आप नकली नाम देखें और असली साइट कहीं और खुले।",
    },
    "excessive_subdomains": {
        "en": "The link has unusually many subdomains ({detail}), often used to disguise a fake website.",
        "hi": "इस लिंक में बहुत सारे सबडोमेन ({detail}) हैं, जिनका उपयोग अक्सर नकली साइट छुपाने के लिए किया जाता है।",
    },
    "suspicious_url_keywords": {
        "en": "The web path asks for sensitive actions ({detail}) on an unverified domain.",
        "hi": "यह अनजान वेबसाइट लिंक संवेदनशील कार्रवाई ({detail}) करने के लिए कह रहा है।",
    },
    "long_url": {
        "en": "The link is unusually long ({detail} characters), a common tactic to hide tracking or phishing parameters.",
        "hi": "यह लिंक असामान्य रूप से लंबा ({detail} अक्षर) है, जो अक्सर फ़िशिंग लिंक छुपाने के लिए किया जाता है।",
    },
    "official_domain": {
        "en": "Verified official domain detected ({detail}).",
        "hi": "आधिकारिक और सत्यापित डोमेन ({detail}) की पहचान हुई।",
    },
    "unverified_domain": {
        "en": "This is an unverified third-party website ({detail}), not a recognized official bank, shopping, or government domain.",
        "hi": "यह एक असत्यापित थर्ड-पार्टी वेबसाइट ({detail}) है — यह किसी मान्यता प्राप्त बैंक, शॉपिंग या सरकारी साइट की सूची में नहीं है।",
    },
    "urgency_threat": {
        "en": "Uses fear or extreme urgency ({detail}) to pressure you into acting fast without thinking.",
        "hi": "यह संदेश डर या जल्दबाज़ी ({detail}) दिखाकर बिना सोचे-समझे क्लिक करने का दबाव डालता है।",
    },
    "kyc_scam": {
        "en": "Mentions urgent KYC / PAN / bank account verification ({detail}) — banks never ask for KYC via random SMS links.",
        "hi": "संदेश में तुरंत KYC / PAN / बैंक खाता अपडेट ({detail}) करने को कहा गया है — बैंक कभी SMS लिंक से KYC नहीं मांगते।",
    },
    "prize_lottery": {
        "en": "Promises unexpected prizes, cashbacks, or lottery winnings ({detail}) — classic bait to steal money or data.",
        "hi": "अचानक इनाम, कैशबैक या लॉटरी जीतने ({detail}) का लालच दिया गया है — यह पैसा या डेटा चुराने का आम तरीका है।",
    },
    "job_scam": {
        "en": "Offers easy work-from-home or daily-income tasks ({detail}), a common Telegram/WhatsApp job fraud pattern.",
        "hi": "आसान घर बैठे काम या रोज़ाना कमाई ({detail}) का लालच दिया गया है, जो टेलीग्राम/व्हाट्सएप जॉब स्कैम की पहचान है।",
    },
    "parcel_scam": {
        "en": "Claims an undelivered parcel or customs hold ({detail}) asking you to click a link or pay a small fee.",
        "hi": "रुके हुए पार्सल या कस्टम शुल्क ({detail}) का दावा किया गया है — यह डिलीवरी लिंक के नाम पर ठगी का तरीका है।",
    },
    "otp_pin_request": {
        "en": "Asks for OTP, PIN, CVV, or upfront fee / QR payment ({detail}) — never share these with anyone.",
        "hi": "OTP, PIN, CVV या शुल्क/QR भुगतान ({detail}) मांगा जा रहा है — इन्हें कभी किसी के साथ साझा न करें।",
    },
    "ml_text_scam": {
        "en": "The wording and tone of this message closely match common phishing and scam messages ({detail}% match).",
        "hi": "इस संदेश के शब्द और लिखने का तरीका आम ठगी और फ़िशिंग संदेशों से बहुत मिलता-जुलता है ({detail}% समानता)।",
    },
    "ml_url_phishing": {
        "en": "The structure of this web link matches patterns frequently used in fake websites ({detail}% match).",
        "hi": "इस वेब लिंक की बनावट नकली वेबसाइटों में इस्तेमाल होने वाले पैटर्न से मिलती है ({detail}% समानता)।",
    },
    "upi_cashback_trap": {
        "en": "UPI payment trap detected ({detail}): entering your UPI PIN or approving a upi://pay link ALWAYS deducts money — it never credits cashback or refunds.",
        "hi": "UPI भुगतान जाल मिला ({detail}): UPI PIN डालने या upi://pay लिंक स्वीकार करने से हमेशा पैसे कटते हैं — कैशबैक या रिफंड कभी नहीं आता।",
    },
    "upi_brand_vpa_spoof": {
        "en": "The UPI ID ({detail}) pretends to be a bank, brand, or support desk using a personal/unverified handle.",
        "hi": "यह UPI ID ({detail}) निजी हैंडल से बैंक, कंपनी या कस्टमर केयर होने का नाटक कर रही है।",
    },
    "upi_pay_link_detected": {
        "en": "Contains a direct UPI payment trigger ({detail}) inside an unsolicited message — verify payee before tapping.",
        "hi": "संदेश में सीधा UPI भुगतान लिंक ({detail}) मौजूद है — क्लिक करने से पहले प्राप्तकर्ता की पुष्टि करें।",
    },
    "remote_access_scam": {
        "en": "Asks to install remote screen-sharing app ({detail}) — scammers use this to view your screen and drain bank/UPI apps.",
        "hi": "रिमोट स्क्रीन-शेयरिंग ऐप ({detail}) इंस्टॉल करने को कह रहा है — ठग इससे आपका फोन देखकर बैंक/UPI खाते खाली करते हैं।",
    },
    "apk_scam_lure": {
        "en": "Pushes an Android .apk file ({detail}) outside Google Play Store — high risk of banking/OTP-stealing malware.",
        "hi": "Play Store के बाहर से .apk फाइल ({detail}) भेज रहा है — यह OTP और बैंक डेटा चुराने वाला वायरस हो सकता है।",
    },
    "digital_arrest_scam": {
        "en": "Matches 'Digital Arrest' fraud script ({detail}) — Indian police, CBI, or TRAI never arrest or demand money on video calls/SMS.",
        "hi": "यह 'डिजिटल अरेस्ट' ठगी ({detail}) जैसा है — पुलिस, CBI या TRAI कभी वीडियो कॉल या SMS पर पैसे नहीं मांगते।",
    },
    "guard_non_financial_safe": {
        "en": "Normal non-financial message with no risky links, UPI triggers, or scam patterns.",
        "hi": "यह सामान्य गैर-वित्तीय संदेश है जिसमें कोई संदिग्ध लिंक, UPI जाल या ठगी का संकेत नहीं है।",
    },
    "free_hosting_scam_lure": {
        "en": "Uses a free hosting link ({detail}) paired with banking, KYC, or prize lures — a common zero-cost phishing trap.",
        "hi": "बैंक, KYC या इनाम के नाम पर मुफ्त होस्टिंग लिंक ({detail}) का इस्तेमाल किया गया है — यह नकली पेज का आम तरीका है।",
    },
    "upi_mandate_trap": {
        "en": "Contains a UPI AutoPay/mandate trigger ({detail}) that can authorize recurring money deductions from your account.",
        "hi": "इसमें UPI AutoPay/मैंडेट लिंक ({detail}) है जिससे आपके खाते से बार-बार पैसे कट सकते हैं।",
    },
    "mirror_telegram_stealer": {
        "en": "Attacker X-Ray found a hidden credential-stealing sink ({detail}) inside the page scripts that silently forwards victim data.",
        "hi": "पेज के कोड में छिपा डेटा-चोरी सिंक ({detail}) मिला जो चुपचाप पीड़ित का OTP/पासवर्ड ठग को भेजता है।",
    },
    "mirror_credential_form": {
        "en": "Contains sensitive banking/OTP/PIN input fields ({detail}) submitting to an unverified destination.",
        "hi": "इस पेज पर बैंक/OTP/PIN मांगने वाला संदिग्ध फॉर्म ({detail}) मिला जो असत्यापित सर्वर पर डेटा भेजता है।",
    },
    "mirror_driveby_payload": {
        "en": "Attempts an automatic download or hidden redirect to a risky payload ({detail}).",
        "hi": "यह पेज अपने-आप खतरनाक फाइल डाउनलोड या रीडायरेक्ट ({detail}) करने की कोशिश कर रहा है।",
    },
    "mirror_brand_clone": {
        "en": "Visual Brand Clone detected: Page pretends to be '{detail}' in title/heading while hosted on an unofficial domain.",
        "hi": "नकली वेबसाइट क्लोन: पेज का शीर्षक '{detail}' होने का नाटक करता है जबकि डोमेन आधिकारिक नहीं है।",
    },
}


def format_reason(code: str, detail: str = "") -> dict[str, Any]:
    """Return bilingual plain-language reason object for a rule or ML finding."""
    template = RULE_TEMPLATES.get(code)
    if not template:
        return {"code": code, "en": detail, "hi": detail}
    return {
        "code": code,
        "en": template["en"].format(detail=detail),
        "hi": template["hi"].format(detail=detail),
    }


def get_action_advice(risk_level: str) -> dict[str, list[str]]:
    """Return plain-language next steps in English and Hindi based on risk level."""
    if risk_level == "Dangerous":
        return {
            "en": [
                "Do NOT tap the link, download any APK file, or reply to the sender.",
                "Never share OTP, UPI PIN, ATM PIN, or scan any QR code to 'receive' money.",
                "Verify directly using the official app or website typed manually in your browser.",
                "If you already clicked or lost money, call India Cyber Crime Helpline 1930 immediately or report at cybercrime.gov.in.",
            ],
            "hi": [
                "इस लिंक पर क्लिक न करें, कोई APK फाइल डाउनलोड न करें और न ही जवाब दें।",
                "पैसे 'पाने' के लिए कभी OTP, UPI PIN, ATM PIN साझा न करें और न ही QR कोड स्कैन करें।",
                "पुष्टि करने के लिए हमेशा ब्राउज़र में खुद आधिकारिक वेबसाइट टाइप करें या आधिकारिक ऐप खोलें।",
                "यदि आपने पहले ही क्लिक कर दिया है या पैसे कट गए हैं, तो तुरंत साइबर क्राइम हेल्पलाइन 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।",
            ],
        }
    if risk_level == "Suspicious":
        return {
            "en": [
                "Pause and double-check who sent this message before opening any link.",
                "Do not enter passwords, bank details, or personal IDs on this page.",
                "Confirm directly through the official customer care number or official mobile app.",
            ],
            "hi": [
                "किसी भी लिंक को खोलने से पहले रुकें और जांचें कि यह संदेश किसने भेजा है।",
                "इस पेज पर पासवर्ड, बैंक विवरण या व्यक्तिगत पहचान पत्र न डालें।",
                "आधिकारिक कस्टमर केयर नंबर या आधिकारिक मोबाइल ऐप के ज़रिए सीधे पुष्टि करें।",
            ],
        }
    return {
        "en": [
            "Even if a link looks safe, always check the address bar before typing passwords.",
            "Never share OTPs or UPI PINs with anyone claiming to be bank or courier staff.",
        ],
        "hi": [
            "भले ही लिंक सुरक्षित दिखे, पासवर्ड डालने से पहले एड्रेस बार ज़रूर जांचें।",
            "बैंक या कूरियर कर्मचारी होने का दावा करने वाले किसी भी व्यक्ति को OTP या UPI PIN न बताएं।",
        ],
    }
