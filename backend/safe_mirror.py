"""Zero-Risk Safe Mirror & Attacker Exfiltration Code X-Ray engine for Satark.

Safely fetches an untrusted URL in an isolated, cookie-free, JS-disabled probe
(blocking private/LAN SSRF ranges and aborting binary/.apk downloads) to trace
redirects, inspect the TLS certificate, detect Telegram/Webhook stealer scripts
and hidden OTP/UPI/Card forms, and render a sanitized visual preview.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

from backend.explanations import RISK_LABELS, format_reason
from backend.ml_classifier import predict_url_phishing_probability
from backend.rules_engine import TRUSTED_BRANDS, _matches_trusted_domain, analyze_url_rules, normalize_url
from backend.upi_guard import UPI_URI_REGEX

MAX_HOPS = 6
MAX_HTML_BYTES = 180_000
PROBE_TIMEOUT = 5.5

SENSITIVE_FIELD_WORDS = (
    "password",
    "passcode",
    "otp",
    "pin",
    "upi",
    "cvv",
    "cvc",
    "card",
    "atm",
    "pan",
    "aadhaar",
    "dob",
    "account",
    "cif",
    "mpin",
)

STEALER_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Telegram Bot Exfiltration API", re.compile(r"api\.telegram\.org/bot[0-9A-Za-z:_-]+", re.IGNORECASE)),
    ("Discord Webhook Stealer", re.compile(r"discord(?:app)?\.com/api/webhooks/[^\s'\"`]+", re.IGNORECASE)),
    ("External Webhook Collector", re.compile(r"https?://(?:webhook\.site|pipedream\.net|formsubmit\.co|api\.emailjs\.com)[^\s'\"`]*", re.IGNORECASE)),
    ("Keystroke / Clipboard Listener", re.compile(r"addEventListener\s*\(\s*['\"](?:keydown|keyup|input|paste)['\"]", re.IGNORECASE)),
]

JS_REDIRECT_REGEX = re.compile(
    r"(?:window\.location(?:\.href)?\s*=|location\.replace\s*\(|location\.assign\s*\()\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)

APK_LINK_REGEX = re.compile(r"[^\s'\"<>]+\.(?:apk|exe|scr|bat|msi|iso)(?:\?[^\s'\"<>]*)?", re.IGNORECASE)


def _is_private_or_loopback_host(host: str) -> bool:
    """Block SSRF against loopback, private LAN, and cloud metadata IPs."""
    clean = host.strip("[]").lower()
    if clean in {"localhost", "metadata.google.internal"} or clean.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(clean)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    except ValueError:
        pass
    try:
        resolved = socket.getaddrinfo(clean, None, proto=socket.IPPROTO_TCP)
        for item in resolved:
            ip_str = item[4][0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return True
    except Exception:
        # Unresolvable domain — let the network probe fail cleanly with DNS error
        return False
    return False


class _SafeMirrorHTMLParser(HTMLParser):
    """Parse HTML structure safely without executing scripts, capturing wireframe & traps."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title = ""
        self._in_title = False
        self._in_script = False
        self._in_style = False
        self._current_script: list[str] = []
        self.scripts: list[str] = []
        self.headings: list[str] = []
        self._capture_heading = False
        self._heading_buf: list[str] = []
        self.text_chunks: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._active_form: dict[str, Any] | None = None
        self.inputs: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []
        self._active_link_href = ""
        self._active_link_text: list[str] = []
        self._in_link = False
        self.meta_refreshes: list[str] = []
        self.tracking_pixels = 0
        self.iframe_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "title":
            self._in_title = True
        elif t == "script":
            self._in_script = True
            self._current_script = []
        elif t == "style":
            self._in_style = True
        elif t in {"h1", "h2"}:
            self._capture_heading = True
            self._heading_buf = []
        elif t == "meta":
            if attr_map.get("http-equiv", "").lower() == "refresh":
                content = attr_map.get("content", "")
                if content:
                    self.meta_refreshes.append(content)
        elif t == "iframe":
            self.iframe_count += 1
        elif t == "img":
            w = attr_map.get("width", "")
            h = attr_map.get("height", "")
            if w in {"0", "1"} or h in {"0", "1"}:
                self.tracking_pixels += 1
        elif t == "form":
            action = attr_map.get("action", "").strip()
            resolved_action = urljoin(self.base_url, action) if action and self.base_url else action
            self._active_form = {
                "action": resolved_action or "(self)",
                "method": (attr_map.get("method", "GET") or "GET").upper(),
                "fields": [],
            }
            self.forms.append(self._active_form)
        elif t in {"input", "button"}:
            itype = attr_map.get("type", "text").lower()
            name = attr_map.get("name", "") or attr_map.get("id", "")
            placeholder = attr_map.get("placeholder", "")
            if itype != "hidden":
                entry = {"tag": t, "type": itype, "name": name, "placeholder": placeholder}
                self.inputs.append(entry)
                if self._active_form is not None:
                    self._active_form["fields"].append(entry)
        elif t == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self._in_link = True
                self._active_link_href = href if "://" in href else urljoin(self.base_url, href)
                self._active_link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "script":
            self._in_script = False
            code = "".join(self._current_script).strip()
            if code:
                self.scripts.append(code)
            self._current_script = []
        elif t == "style":
            self._in_style = False
        elif t in {"h1", "h2"} and self._capture_heading:
            self._capture_heading = False
            txt = " ".join("".join(self._heading_buf).split())
            if txt:
                self.headings.append(txt[:140])
        elif t == "form":
            self._active_form = None
        elif t == "a" and self._in_link:
            self._in_link = False
            label = " ".join("".join(self._active_link_text).split())[:80] or self._active_link_href[:60]
            self.links.append({"text": label, "href": self._active_link_href})

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title = " ".join((self.title + " " + data).split())[:160]
        elif self._in_script:
            self._current_script.append(data)
        elif self._in_style:
            return
        else:
            if self._capture_heading:
                self._heading_buf.append(data)
            if self._in_link:
                self._active_link_text.append(data)
            cleaned = " ".join(data.split())
            if cleaned and len(self.text_chunks) < 40:
                self.text_chunks.append(cleaned[:180])


def inspect_tls_certificate(host: str, port: int = 443) -> dict[str, Any]:
    """Perform a read-only TLS handshake to inspect certificate issuer and validity."""
    clean_host = host.strip("[]")
    if not clean_host or _is_private_or_loopback_host(clean_host):
        return {"available": False, "reason": "Skipped for local/private host"}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((clean_host, port), timeout=3.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert() or {}
        issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
        subject_parts = dict(x[0] for x in cert.get("subject", ()) if x)
        return {
            "available": True,
            "verified": True,
            "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA",
            "subject": subject_parts.get("commonName") or clean_host,
            "valid_from": cert.get("notBefore", ""),
            "valid_until": cert.get("notAfter", ""),
        }
    except ssl.SSLCertVerificationError as exc:
        return {"available": True, "verified": False, "error": f"SSL verification failed: {exc.reason}"}
    except Exception as exc:
        return {"available": False, "reason": str(exc)[:120]}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _probe_remote_url(start_url: str) -> dict[str, Any]:
    """Trace HTTP redirects step-by-step without cookies and fetch safe HTML snippet."""
    opener = urllib.request.build_opener(_NoRedirect())
    current_url = start_url
    hops: list[dict[str, Any]] = []
    final_html = ""
    content_type = ""
    blocked_binary = ""
    fetch_error = ""

    for hop_idx in range(1, MAX_HOPS + 1):
        parsed = urlparse(current_url)
        host = parsed.hostname or ""
        if parsed.scheme.lower() not in {"http", "https"} or not host:
            fetch_error = "Unsupported scheme or missing hostname."
            break
        if _is_private_or_loopback_host(host):
            fetch_error = f"Outbound probe blocked for private/internal address ({host})."
            hops.append({"hop": hop_idx, "status": "BLOCKED", "url": current_url, "host": host})
            break

        req = urllib.request.Request(
            current_url,
            headers={
                "User-Agent": "SatarkSafeMirror/2.1 (+isolated-no-cookie-scanner)",
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=PROBE_TIMEOUT) as resp:
                status = getattr(resp, "status", 200)
                content_type = resp.headers.get("Content-Type", "")
                hops.append({"hop": hop_idx, "status": status, "url": current_url, "host": host})

                lower_ct = content_type.lower()
                if any(b in lower_ct for b in ("android.package-archive", "octet-stream", "x-msdownload", "zip")):
                    blocked_binary = f"Binary/Installer download ({content_type})"
                    break
                if "html" in lower_ct or "text/" in lower_ct or not lower_ct:
                    raw_bytes = resp.read(MAX_HTML_BYTES)
                    final_html = raw_bytes.decode("utf-8", errors="ignore")
                break
        except urllib.error.HTTPError as err:
            status = err.code
            loc = err.headers.get("Location") if err.headers else None
            hops.append({"hop": hop_idx, "status": status, "url": current_url, "host": host})
            if status in {301, 302, 303, 307, 308} and loc:
                next_url = urljoin(current_url, loc)
                if next_url.lower().startswith(("upi://", "tez://", "phonepe://", "intent://")):
                    blocked_binary = f"Redirected to mobile payment/intent URI: {next_url[:80]}"
                    break
                current_url = next_url
                continue
            fetch_error = f"HTTP {status}"
            break
        except Exception as exc:
            hops.append({"hop": hop_idx, "status": "ERR", "url": current_url, "host": host})
            fetch_error = str(exc)[:140]
            break

    return {
        "final_url": current_url,
        "hops": hops,
        "html": final_html,
        "content_type": content_type,
        "blocked_binary": blocked_binary,
        "fetch_error": fetch_error,
    }


def _analyze_parsed_mirror(url: str, html: str, blocked_binary: str = "") -> dict[str, Any]:
    """Analyze parsed HTML DOM & scripts for stealer sinks, fake forms, and brand clones."""
    norm_url, _ = normalize_url(url)
    final_host = (urlparse(norm_url).hostname or "").lower()
    parser = _SafeMirrorHTMLParser(norm_url)
    if html:
        parser.feed(html)

    exfiltration_sinks: list[dict[str, str]] = []
    hidden_traps: list[str] = []
    reasons: list[dict[str, Any]] = []
    score = 0

    all_script_code = "\n".join(parser.scripts)

    # 1. Stealer sink scripts (Telegram Bot API, Discord Webhooks, Keyloggers)
    for label, pattern in STEALER_SINK_PATTERNS:
        m = pattern.search(all_script_code) or (pattern.search(html) if html else None)
        if m:
            snippet = m.group(0)[:100]
            exfiltration_sinks.append({"type": label, "target": snippet})
            score += 48
            reasons.append(format_reason("mirror_telegram_stealer", f"{label}: {snippet}"))

    # 2. Credential / OTP / UPI-PIN / Card harvesting forms
    sensitive_inputs: list[str] = []
    for inp in parser.inputs:
        blob = f"{inp['type']} {inp['name']} {inp['placeholder']}".lower()
        if inp["type"] == "password" or any(w in blob for w in SENSITIVE_FIELD_WORDS):
            sensitive_inputs.append(inp["placeholder"] or inp["name"] or inp["type"])

    is_official_host = _matches_trusted_domain(final_host) is not None
    if sensitive_inputs and not is_official_host:
        score += 38
        detail = ", ".join(dict.fromkeys(sensitive_inputs[:4]))
        reasons.append(format_reason("mirror_credential_form", detail))
        for f in parser.forms:
            exfiltration_sinks.append({"type": f"Form ({f['method']})", "target": f["action"][:100]})

    # 3. Drive-by downloads, meta-refresh, JS redirects, or UPI intents
    if blocked_binary:
        score += 46
        hidden_traps.append(blocked_binary)
        reasons.append(format_reason("mirror_driveby_payload", blocked_binary))

    for link in parser.links:
        href = link["href"]
        if UPI_URI_REGEX.match(href):
            score += 40
            hidden_traps.append(f"UPI Intent Link: {href[:90]}")
            reasons.append(format_reason("mirror_driveby_payload", href[:70]))
            break
        if APK_LINK_REGEX.search(href):
            score += 46
            hidden_traps.append(f"Executable / APK Link: {href[:90]}")
            reasons.append(format_reason("mirror_driveby_payload", href[:70]))
            break

    for mr in parser.meta_refreshes:
        hidden_traps.append(f"Meta Refresh Redirect: {mr[:80]}")
    for js_r in JS_REDIRECT_REGEX.findall(all_script_code):
        hidden_traps.append(f"JS Redirect Trigger: {js_r[:80]}")
        if APK_LINK_REGEX.search(js_r) or js_r.lower().startswith(("upi://", "intent://")):
            score += 42
            reasons.append(format_reason("mirror_driveby_payload", js_r[:70]))

    # 4. Brand Clone Title vs Actual Domain check
    title_blob = f"{parser.title} {' '.join(parser.headings)}".lower()
    if title_blob and not is_official_host:
        for official, kws in TRUSTED_BRANDS.items():
            if any(re.search(rf"\b{re.escape(kw)}\b", title_blob) for kw in kws):
                # Avoid flagging articles merely discussing e.g. python/github/google unless form is present or brand is bank/wallet
                is_financial_brand = official in {
                    "sbi.co.in", "onlinesbi.sbi", "hdfcbank.com", "icicibank.com",
                    "axisbank.com", "kotak.com", "pnbindia.in", "paytm.com",
                    "phonepe.com", "pay.google.com", "uidai.gov.in", "digilocker.gov.in",
                    "incometax.gov.in", "indiapost.gov.in",
                }
                if is_financial_brand or sensitive_inputs:
                    score += 36
                    reasons.append(format_reason("mirror_brand_clone", f"{official} (Title: {parser.title[:45]})"))
                    break

    return {
        "dom_score": min(score, 100),
        "reasons": reasons,
        "exfiltration_sinks": exfiltration_sinks,
        "hidden_traps": list(dict.fromkeys(hidden_traps)),
        "stripped_preview": {
            "title": parser.title or "(No page title)",
            "headings": parser.headings[:4],
            "text_lines": [line for line in parser.text_chunks if line][:10],
            "forms": parser.forms[:3],
            "links": parser.links[:8],
        },
        "sandbox_stats": {
            "scripts_neutralized": len(parser.scripts),
            "forms_locked": len(parser.forms),
            "iframes_stripped": parser.iframe_count,
            "trackers_blocked": parser.tracking_pixels,
        },
    }


def inspect_url_in_safe_mirror(url: str, html_override: str | None = None) -> dict[str, Any]:
    """Run full Zero-Risk Safe Mirror inspection on a live URL or captured HTML source."""
    cleaned_url = (url or "https://untrusted-sample.local").strip()
    url_rule_report = analyze_url_rules(cleaned_url)
    url_ml_prob = predict_url_phishing_probability(cleaned_url)

    mode = "html_source" if (html_override and html_override.strip()) else "live_probe"
    if mode == "html_source":
        norm_url, _ = normalize_url(cleaned_url)
        host = urlparse(norm_url).hostname or "captured-source"
        probe_data = {
            "final_url": norm_url,
            "hops": [{"hop": 1, "status": "HTML_SOURCE", "url": norm_url, "host": host}],
            "html": html_override or "",
            "content_type": "text/html (captured source)",
            "blocked_binary": "",
            "fetch_error": "",
        }
        tls_info = {"available": False, "reason": "Offline HTML source inspection mode"}
    else:
        norm_url, _ = normalize_url(cleaned_url)
        probe_data = _probe_remote_url(norm_url)
        final_parsed = urlparse(probe_data["final_url"])
        tls_info = (
            inspect_tls_certificate(final_parsed.hostname or "", final_parsed.port or 443)
            if final_parsed.scheme.lower() == "https"
            else {"available": False, "reason": "Site does not use HTTPS"}
        )

    dom_report = _analyze_parsed_mirror(
        probe_data["final_url"],
        probe_data["html"],
        blocked_binary=probe_data["blocked_binary"],
    )

    # Combine URL rule + ML + Live DOM/Exfiltration X-Ray
    final_url_rules = analyze_url_rules(probe_data["final_url"])
    base_url_score = max(url_rule_report["score"], final_url_rules["score"])
    dom_score = dom_report["dom_score"]
    is_official = final_url_rules["is_official"] and base_url_score == 0 and dom_score == 0

    if is_official:
        total_score = min(16, int(round(0.2 * url_ml_prob)))
    else:
        hybrid_url = int(round(0.65 * base_url_score + 0.35 * url_ml_prob))
        total_score = max(hybrid_url, dom_score)
        if base_url_score >= 25 and dom_score >= 30:
            total_score = min(100, total_score + 18)
        if tls_info.get("available") and tls_info.get("verified") is False:
            total_score = min(100, total_score + 20)
    total_score = max(0, min(100, total_score))

    risk_level = "Dangerous" if total_score >= 65 else ("Suspicious" if total_score >= 30 else "Safe")

    # Merge unique reasons
    all_reasons: list[dict[str, Any]] = []
    seen = set()
    for r in dom_report["reasons"] + [
        ur for ur in (url_rule_report["reasons"] + final_url_rules["reasons"]) if ur["code"] != "unverified_domain"
    ]:
        key = (r["code"], r["en"])
        if key not in seen:
            seen.add(key)
            all_reasons.append(r)

    if not all_reasons:
        all_reasons.append(
            {
                "code": "mirror_clean",
                "en": "No credential-stealing forms, Telegram/webhook exfiltrators, or drive-by downloads found inside the sandboxed page.",
                "hi": "सैंडबॉक्स जांच में पेज के अंदर कोई डेटा-चोरी फॉर्म, टेलीग्राम सिंक या खतरनाक डाउनलोड नहीं मिला।",
            }
        )

    return {
        "mode": mode,
        "input_url": cleaned_url,
        "final_url": probe_data["final_url"],
        "risk_score": total_score,
        "risk_level": risk_level,
        "risk_labels": RISK_LABELS[risk_level],
        "redirect_chain": probe_data["hops"],
        "content_type": probe_data["content_type"],
        "fetch_error": probe_data["fetch_error"],
        "tls_info": tls_info,
        "exfiltration_sinks": dom_report["exfiltration_sinks"],
        "hidden_traps": dom_report["hidden_traps"],
        "stripped_preview": dom_report["stripped_preview"],
        "sandbox_stats": dom_report["sandbox_stats"],
        "reasons": all_reasons,
    }
