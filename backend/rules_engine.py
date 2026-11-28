"""Rule-based phishing URL & scam message analyzer for Satark."""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Any
from urllib.parse import urlparse

from backend.explanations import format_reason

# Official trusted brand domains -> keywords associated with each brand
TRUSTED_BRANDS: dict[str, list[str]] = {
    "sbi.co.in": ["sbi", "onlinesbi", "yono"],
    "onlinesbi.sbi": ["onlinesbi", "sbi"],
    "sbi.bank.in": ["sbi", "onlinesbi", "yono", "yonoretail"],
    "sbicard.com": ["sbicard", "sbi"],
    "yonosbi.com": ["yonosbi", "yono", "sbi"],
    "hdfcbank.com": ["hdfc", "hdfcbank"],
    "hdfc.bank.in": ["hdfc", "hdfcbank"],
    "icicibank.com": ["icici", "icicibank"],
    "icici.bank.in": ["icici", "icicibank"],
    "axisbank.com": ["axis", "axisbank"],
    "axis.bank.in": ["axis", "axisbank"],
    "kotak.com": ["kotak"],
    "pnbindia.in": ["pnb"],
    "bankofbaroda.in": ["bankofbaroda", "bob"],
    "rbi.org.in": ["rbi"],
    "npci.org.in": ["npci", "upi"],
    "paytm.com": ["paytm"],
    "phonepe.com": ["phonepe"],
    "pay.google.com": ["gpay", "googlepay"],
    "bhimupi.org.in": ["bhim"],
    "uidai.gov.in": ["aadhaar", "uidai"],
    "digilocker.gov.in": ["digilocker"],
    "incometax.gov.in": ["incometax", "efiling"],
    "irctc.co.in": ["irctc"],
    "indiapost.gov.in": ["indiapost", "dak"],
    "parivahan.gov.in": ["parivahan", "echallan"],
    "epfindia.gov.in": ["epfo", "epfindia"],
    "amazon.in": ["amazon"],
    "amazon.com": ["amazon"],
    "flipkart.com": ["flipkart"],
    "meesho.com": ["meesho"],
    "bluedart.com": ["bluedart"],
    "delhivery.com": ["delhivery"],
    "dtdc.in": ["dtdc"],
    "google.com": ["google", "gmail"],
    "microsoft.com": ["microsoft", "office365"],
    "whatsapp.com": ["whatsapp"],
    "instagram.com": ["instagram"],
    "netflix.com": ["netflix"],
    "apple.com": ["apple", "icloud"],
    "github.com": ["github"],
    "wikipedia.org": ["wikipedia"],
    "youtube.com": ["youtube"],
    "linkedin.com": ["linkedin"],
    "python.org": ["python"],
    "aws.amazon.com": ["aws"],
    "stackoverflow.com": ["stackoverflow"],
    "chatgpt.com": ["chatgpt"],
    "openai.com": ["openai"],
    "claude.ai": ["claude"],
    "x.com": ["twitter"],
    "reddit.com": ["reddit"],
    "medium.com": ["medium"],
    "notion.so": ["notion"],
    "figma.com": ["figma"],
    "canva.com": ["canva"],
    "vercel.com": ["vercel"],
    "discord.com": ["discord"],
    "zomato.com": ["zomato"],
    "swiggy.com": ["swiggy"],
    "bookmyshow.com": ["bookmyshow"],
    "airtel.in": ["airtel"],
    "jio.com": ["jio"],
    "razorpay.com": ["razorpay"],
    "leetcode.com": ["leetcode"],
    "geeksforgeeks.org": ["geeksforgeeks"],
    "w3schools.com": ["w3schools"],
    "nptel.ac.in": ["nptel"],
    "udemy.com": ["udemy"],
    "coursera.org": ["coursera"],
    "github.io": ["github"],
    "youtu.be": ["youtube"],
    "google.co.in": ["google"],
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "ow.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "goo.gl",
    "t.ly",
    "v.gd",
}

RISKY_TLDS = {
    ".xyz",
    ".top",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".click",
    ".loan",
    ".win",
    ".vip",
    ".icu",
    ".buzz",
    ".work",
}

SUSPICIOUS_URL_PATHS = [
    "kyc",
    "update-pan",
    "pan-update",
    "claim-prize",
    "lucky-draw",
    "lottery",
    "redelivery",
    "customs-fee",
    "login-secure",
    "verify-account",
    "account-verify",
    "blocked",
    "suspend",
    "unlock",
    "apk",
    "upi-pin",
    "yono",
]

MESSAGE_PATTERN_GROUPS: list[tuple[str, int, list[str]]] = [
    (
        "urgency_threat",
        22,
        [
            "urgent",
            "immediately",
            "within 24 hours",
            "24 hrs",
            "today only",
            "last warning",
            "final notice",
            "account blocked",
            "will be blocked",
            "suspended",
            "deactivated",
            "disconnected tonight",
            "electricity bill",
            "power cut",
            "legal action",
            "police complaint",
            "turant",
            "band ho jayega",
            "aaj hi",
        ],
    ),
    (
        "kyc_scam",
        24,
        [
            "kyc",
            "pan card",
            "aadhaar update",
            "re-kyc",
            "kyc expired",
            "kyc pending",
            "update your kyc",
            "verify bank account",
            "netbanking blocked",
            "yono blocked",
        ],
    ),
    (
        "prize_lottery",
        24,
        [
            "congratulations",
            "you have won",
            "winner",
            "lucky draw",
            "lottery",
            "jackpot",
            "cashback",
            "claim your prize",
            "claim reward",
            "free iphone",
            "crore",
            "lakh",
            "gift voucher",
        ],
    ),
    (
        "job_scam",
        22,
        [
            "part time job",
            "part-time job",
            "work from home",
            "daily income",
            "earn daily",
            "like youtube",
            "subscribe and earn",
            "telegram task",
            "hr manager",
            "no experience needed",
            "registration fee",
            "prepaid task",
        ],
    ),
    (
        "parcel_scam",
        22,
        [
            "undelivered parcel",
            "package on hold",
            "incomplete address",
            "failed delivery",
            "redelivery",
            "customs clearance",
            "customs fee",
            "india post",
            "courier held",
            "track your parcel",
        ],
    ),
    (
        "otp_pin_request",
        26,
        [
            "share otp",
            "send otp",
            "upi pin",
            "enter pin",
            "cvv",
            "atm pin",
            "scan qr",
            "receive money",
            "processing fee",
            "refundable deposit",
            "download apk",
        ],
    ),
]

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>'\"\)\]]+|"
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|in|co\.in|org|org\.in|gov\.in|net|sbi|xyz|top|tk|ml|ga|cf|gq|click|loan|win|support|info|biz|io|ly|live|site|online|icu|buzz|me|club)(?:/[^\s<>'\"\)\]]*)?",
    re.IGNORECASE,
)


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if len(a) < len(b):
        return levenshtein_distance(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a):
        curr = [i + 1]
        for j, ch_b in enumerate(b):
            insertions = prev[j + 1] + 1
            deletions = curr[j] + 1
            substitutions = prev[j] + (ch_a != ch_b)
            curr.append(min(insertions, deletions, substitutions))
        prev = curr
    return prev[-1]


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs or domain-like links from input text."""
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    seen: set[str] = set()
    urls: list[str] = []
    for raw in matches:
        cleaned = raw.rstrip(".,;:!?")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def normalize_url(raw_url: str) -> tuple[str, bool]:
    """Ensure URL has a scheme for parsing and record whether scheme was explicit."""
    stripped = raw_url.strip()
    has_scheme = stripped.lower().startswith(("http://", "https://"))
    if not has_scheme:
        return f"http://{stripped}", False
    return stripped, True


def _is_ip_address(host: str) -> bool:
    """Check if hostname is an IPv4/IPv6 or integer-encoded IP address."""
    clean_host = host.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return bool(re.fullmatch(r"0x[0-9a-f]+|\d{8,12}", clean_host, re.IGNORECASE))


RESTRICTED_OFFICIAL_INDIAN_TLDS = (".bank.in", ".gov.in", ".nic.in", ".sbi", ".ac.in", ".edu.in")
COMMON_NON_BRAND_WORDS = {"apply", "india", "maple", "pages", "local", "notes", "money", "daily", "retail", "login", "portal"}


def _matches_trusted_domain(host: str) -> str | None:
    """Return the trusted root domain if host is an exact match, subdomain, or RBI/Govt restricted TLD."""
    if not host or not host.isascii() or "xn--" in host:
        return None
    for official in TRUSTED_BRANDS:
        if host == official or host.endswith(f".{official}"):
            return official
    for r_tld in RESTRICTED_OFFICIAL_INDIAN_TLDS:
        if host.endswith(r_tld) and len(host) > len(r_tld):
            return host
    return None


def _detect_brand_impersonation(host: str) -> tuple[str | None, str | None]:
    """Check if host impersonates or typosquats a trusted brand without being official."""
    if _matches_trusted_domain(host):
        return None, None

    labels = [part for part in host.split(".") if part and part not in {"www", "com", "in", "co", "org", "net", "gov", "bank"}]
    joined_host = host.replace("-", "").replace(".", "")
    primary_label = labels[-1] if labels else ""

    for official, keywords in TRUSTED_BRANDS.items():
        brand_root = official.split(".")[0]
        for kw in keywords:
            if len(kw) >= 3 and kw in joined_host:
                return "brand_impersonation", official

        for label in ([primary_label] if primary_label else []):
            if label in COMMON_NON_BRAND_WORDS:
                continue
            max_dist = 1 if len(brand_root) <= 6 else 2
            if len(brand_root) >= 4 and abs(len(label) - len(brand_root)) <= max_dist:
                dist = levenshtein_distance(label, brand_root)
                if 1 <= dist <= max_dist:
                    return "lookalike_domain", official
                # Common visual homoglyph substitutions (rn->m, 1->l, 0->o, vv->w)
                normalized_label = label.replace("rn", "m").replace("0", "o").replace("1", "l").replace("vv", "w")
                if normalized_label == brand_root and label != brand_root:
                    return "lookalike_domain", official

    return None, None


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string for URL randomness inspection."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def extract_url_ml_features(raw_url: str) -> list[float]:
    """Extract numeric lexical features from a URL for the ML phishing classifier."""
    normalized, has_scheme = normalize_url(raw_url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    full = raw_url.lower()

    dot_count = host.count(".")
    hyphen_count = host.count("-")
    digit_count = sum(c.isdigit() for c in full)
    special_count = sum(full.count(ch) for ch in ("@", "?", "=", "&", "%", "_"))
    uses_https = 1.0 if full.startswith("https://") else 0.0
    is_ip = 1.0 if _is_ip_address(host) else 0.0
    is_shortener = 1.0 if any(host == s or host.endswith(f".{s}") for s in URL_SHORTENERS) else 0.0
    has_risky_tld = 1.0 if any(host.endswith(tld) for tld in RISKY_TLDS) else 0.0
    suspicious_kw_hits = float(sum(1 for kw in SUSPICIOUS_URL_PATHS if kw in full))
    brand_flag = 1.0 if _detect_brand_impersonation(host)[0] is not None else 0.0
    official_flag = 1.0 if _matches_trusted_domain(host) is not None else 0.0
    entropy = calculate_shannon_entropy(host + parsed.path)

    return [
        float(len(raw_url)),
        float(len(host)),
        float(dot_count),
        float(hyphen_count),
        float(digit_count),
        float(special_count),
        uses_https,
        0.0 if has_scheme else 1.0,
        is_ip,
        is_shortener,
        has_risky_tld,
        suspicious_kw_hits,
        brand_flag,
        official_flag,
        entropy,
    ]


def analyze_url_rules(raw_url: str) -> dict[str, Any]:
    """Run deterministic rule-based phishing checks on a single URL."""
    normalized, has_explicit_scheme = normalize_url(raw_url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    full_lower = raw_url.lower()

    score = 0
    reasons: list[dict[str, Any]] = []
    matched_tokens: list[str] = []

    if not host:
        return {"url": raw_url, "score": 0, "reasons": [], "matched_tokens": [], "is_official": False}

    official_match = _matches_trusted_domain(host)

    # Check '@' ONLY inside authority/netloc (user@evil.com), NOT paths like medium.com/@author
    if "@" in (parsed.netloc or ""):
        score += 35
        reasons.append(format_reason("at_symbol_trick"))
        matched_tokens.append("@")

    if _is_ip_address(host):
        score += 42
        reasons.append(format_reason("raw_ip_url", host))
        matched_tokens.append(host)

    if has_explicit_scheme and parsed.scheme == "http":
        score += 18
        reasons.append(format_reason("no_https"))
        matched_tokens.append("http://")

    if "xn--" in host:
        score += 38
        reasons.append(format_reason("punycode_homoglyph"))
        matched_tokens.append(host)
    elif not host.isascii():
        score += 42
        reasons.append(format_reason("unicode_homoglyph"))
        matched_tokens.append(host)

    for shortener in URL_SHORTENERS:
        if host == shortener or host.endswith(f".{shortener}"):
            score += 28
            reasons.append(format_reason("url_shortener", shortener))
            matched_tokens.append(shortener)
            break

    imp_type, imp_brand = _detect_brand_impersonation(host)
    if imp_type and imp_brand:
        score += 42
        reasons.append(format_reason(imp_type, imp_brand))
        matched_tokens.append(host)

    for tld in RISKY_TLDS:
        if host.endswith(tld):
            score += 22
            reasons.append(format_reason("risky_tld", tld))
            matched_tokens.append(tld)
            break

    subdomain_count = len([p for p in host.split(".") if p])
    if subdomain_count >= 5 and not official_match:
        score += 18
        reasons.append(format_reason("excessive_subdomains", str(subdomain_count)))

    if not official_match:
        path_and_query = f"{parsed.path}?{parsed.query}".lower()
        path_hits = [
            kw
            for kw in SUSPICIOUS_URL_PATHS
            if re.search(rf"(?:^|[/\-_.=?&]){re.escape(kw)}(?:$|[/\-_.=?&])", path_and_query)
        ]
        if path_hits:
            score += min(24, 10 + len(path_hits) * 6)
            reasons.append(format_reason("suspicious_url_keywords", ", ".join(path_hits[:3])))
            matched_tokens.extend(path_hits[:3])

    if len(raw_url) > 140 and not official_match and score > 0:
        score += 10
        reasons.append(format_reason("long_url", str(len(raw_url))))

    if official_match and score == 0:
        reasons.append(format_reason("official_domain", official_match))
    elif not official_match and score == 0:
        # Informational only — unknown domain with ZERO risk signals is Safe
        reasons.append(format_reason("unverified_domain", host))
    elif not official_match:
        # Already has risk flags — just label it unverified (no extra score)
        reasons.append(format_reason("unverified_domain", host))

    return {
        "url": raw_url,
        "host": host,
        "score": min(score, 100),
        "reasons": reasons,
        "matched_tokens": list(dict.fromkeys(matched_tokens)),
        "is_official": bool(official_match),
    }


def analyze_message_rules(message: str) -> dict[str, Any]:
    """Run rule-based scam phrase & social-engineering checks on message text."""
    lowered = message.lower()
    score = 0
    reasons: list[dict[str, Any]] = []
    matched_tokens: list[str] = []

    for code, weight, phrases in MESSAGE_PATTERN_GROUPS:
        hits = [phrase for phrase in phrases if phrase in lowered]
        if hits:
            score += weight + min(10, (len(hits) - 1) * 4)
            reasons.append(format_reason(code, ", ".join(hits[:3])))
            matched_tokens.extend(hits)

    return {
        "score": min(score, 100),
        "reasons": reasons,
        "matched_tokens": list(dict.fromkeys(matched_tokens)),
    }


def detect_message_brand_mismatch(message: str, url_reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect when a message names a trusted brand but links to an unrelated unofficial domain."""
    if not message or not url_reports:
        return {"score": 0, "reasons": [], "matched_tokens": []}

    lowered = message.lower()
    mentioned_officials: list[tuple[str, str]] = []
    for official, keywords in TRUSTED_BRANDS.items():
        for kw in keywords:
            if len(kw) >= 3 and re.search(rf"\b{re.escape(kw)}\b", lowered):
                mentioned_officials.append((official, kw))
                break

    if not mentioned_officials:
        return {"score": 0, "reasons": [], "matched_tokens": []}

    unofficial_urls = [ur for ur in url_reports if not ur.get("is_official")]
    if not unofficial_urls:
        return {"score": 0, "reasons": [], "matched_tokens": []}

    official_label, kw = mentioned_officials[0]
    return {
        "score": 32,
        "reasons": [format_reason("brand_link_mismatch", official_label)],
        "matched_tokens": [kw, unofficial_urls[0]["url"]],
    }
