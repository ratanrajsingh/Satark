/* =========================================================
   Satark — background.js  (Service Worker)
   Fixed: correct badge logic, smart warning threshold,
   no double-fire, offline heuristics only for real signals
   ========================================================= */

const API_BASE    = "http://127.0.0.1:8000";
const bypassedUrls = new Set();

// ── SKIP INTERNAL / BROWSER URLS ─────────────────────────
function skipUrl(url) {
  if (!url) return true;
  const skip = ["chrome://","chrome-extension://","edge://","about:",
                "data:","javascript:","http://127.0.0.1","http://localhost",
                "https://127.0.0.1","https://localhost"];
  return skip.some(p => url.startsWith(p));
}

// ── EXTRACT DOMAIN FOR DISPLAY ───────────────────────────
function getDomain(url) {
  try { return new URL(url).hostname.replace(/^www\./, ""); }
  catch { return url.slice(0, 60); }
}

// ── OFFLINE HEURISTICS — only fires on REAL signals ──────
// Returns score 0 (safe/unknown) unless strong signals present.
// Unknown domains are NOT penalised — only blatant red flags.
function offlineHeuristicCheck(url) {
  const lower = url.toLowerCase();
  const reasons = [];
  let score = 0;

  try {
    const h = new URL(url).hostname.toLowerCase();
    if (
      h.endsWith(".bank.in") ||
      h.endsWith(".gov.in") ||
      h.endsWith(".nic.in") ||
      h.endsWith(".sbi") ||
      h.endsWith(".ac.in") ||
      h.endsWith(".edu.in")
    ) {
      return { risk_score: 0, risk_level: "Safe", reasons: [], offline: true };
    }
  } catch {}

  // Raw IP address
  if (/^https?:\/\/(\d{1,3}\.){3}\d{1,3}/.test(lower)) {
    score += 55;
    reasons.push({ en: "Uses a raw IP address instead of a real domain name.",
                   hi: "असली डोमेन की जगह सीधे IP एड्रेस का उपयोग।" });
  }

  // URL shortener
  if (/\b(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|ow\.ly|tiny\.cc|soo\.gd)\b/.test(lower)) {
    score += 35;
    reasons.push({ en: "URL shortener hides the real destination.",
                   hi: "शॉर्ट लिंक असली पता छुपाता है।" });
  }

  // High-risk TLD
  if (/\.(xyz|top|tk|ml|ga|cf|gq|click|loan|win|vip|icu|buzz|work|site|fun|live)\b/.test(lower)) {
    score += 28;
    reasons.push({ en: "High-risk domain extension frequently abused by scammers.",
                   hi: "स्कैमर्स द्वारा अक्सर दुरुपयोग किया जाने वाला डोमेन।" });
  }

  // No HTTPS (plain HTTP only — not raw IP, already covered)
  if (lower.startsWith("http://") && score === 0) {
    score += 22;
    reasons.push({ en: "No HTTPS — connection is not encrypted.",
                   hi: "HTTPS नहीं है — कनेक्शन सुरक्षित नहीं।" });
  }

  // Suspicious keywords in path (ONLY count if NOT an obvious legit domain)
  const suspiciousPaths = ["kyc-update","kyc_update","verify-account","account-verify",
    "login-secure","secure-login","banking-alert","paytm-kyc","sbi-kyc",
    "claim-prize","free-gift","reward-claim","parcel-delivery","india-post-parcel"];
  const pathHit = suspiciousPaths.find(k => lower.includes(k));
  if (pathHit && score === 0) {
    score += 32;
    reasons.push({ en: `URL contains suspicious keyword: "${pathHit}"`,
                   hi: `URL में संदिग्ध शब्द मिला: "${pathHit}"` });
  }

  // Excessive subdomains on non-brand domain
  try {
    const h = new URL(url).hostname;
    const parts = h.split(".");
    if (parts.length >= 5) {
      score += 20;
      reasons.push({ en: "Too many subdomains — common phishing trick.",
                     hi: "बहुत अधिक subdomain — फ़िशिंग का सामान्य तरीका।" });
    }
  } catch {}

  const risk_level = score >= 65 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe";
  return { risk_score: Math.min(score, 100), risk_level, reasons, offline: true };
}

// ── CALL SATARK API ───────────────────────────────────────
async function analyzeUrl(url, source = "extension-guard") {
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: url, source }),
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } catch {
    // Server offline or timeout — use offline heuristics
    return offlineHeuristicCheck(url);
  }
}

// ── BADGE ─────────────────────────────────────────────────
function setTabBadge(tabId, risk_level, risk_score) {
  if (!tabId) return;
  if (risk_level === "Dangerous") {
    chrome.action.setBadgeText({ tabId, text: "BAD" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#ef4444" });
  } else if (risk_level === "Suspicious") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#f59e0b" });
  } else if (risk_score > 0 && risk_score < 30) {
    // Low risk — show score only, no alarm
    chrome.action.setBadgeText({ tabId, text: `${risk_score}` });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#3b82f6" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#22c55e" });
  }
}

// ── CONTEXT MENU ──────────────────────────────────────────
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "satark-check",
    title: "🛡 Check with Satark",
    contexts: ["selection", "link"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  const target = info.linkUrl || info.selectionText;
  if (!target) return;
  const result = await analyzeUrl(target, "extension-context");
  const domain = getDomain(target);
  const params = new URLSearchParams({
    target, score: result.risk_score, level: result.risk_level,
    domain, reasons: JSON.stringify(result.reasons || []),
    manual: "1"
  });
  chrome.tabs.create({ url: chrome.runtime.getURL(`warning.html?${params}`) });
});

// ── MESSAGE BUS ───────────────────────────────────────────
function offlineGuardFallback(payload) {
  const blob = `${payload.sender || ""} ${payload.subject || ""} ${payload.text || ""}`.toLowerCase();
  const hasFinancialOrScam = /(upi:\/\/|@okaxis|@ybl|@paytm|kyc|sbi|hdfc|icici|blocked|suspended|cashback|refund|lottery|prize|\.apk|anydesk|teamviewer|quicksupport|bit\.ly|tinyurl|\.xyz|\.click|digital arrest)/.test(blob);
  if (!hasFinancialOrScam) {
    return { guard_badge: "green_tick", risk_score: 0, risk_level: "Safe", offline: true, reasons: [] };
  }
  const res = offlineHeuristicCheck(blob);
  const upiTrap = /upi:\/\/pay/.test(blob) && /(cashback|refund|prize|reward|claim|won)/.test(blob);
  const apkTrap = /\.apk\b|anydesk|teamviewer|quicksupport|kyc-update|sbi-kyc/.test(blob);
  const score = Math.min(100, Math.max(res.risk_score, upiTrap ? 80 : 0, apkTrap ? 70 : 0));
  const isRed = score >= 40;
  return {
    guard_badge: isRed ? "red_dot" : "green_tick",
    risk_score: score,
    risk_level: score >= 65 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe",
    reasons: res.reasons,
    offline: true,
  };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "BYPASS_URL" && msg.url) {
    bypassedUrls.add(msg.url);
    sendResponse({ ok: true });
    return;
  }
  if (msg.type === "GET_ANALYSIS" && msg.url) {
    analyzeUrl(msg.url, "extension-popup").then(r => sendResponse(r));
    return true;
  }
  if (msg.type === "SANITY_LOCK_EVENT" && msg.payload) {
    fetch(`${API_BASE}/api/sanity-lock/event`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(msg.payload),
    })
      .then(r => r.json())
      .then(d => sendResponse(d))
      .catch(() => sendResponse({ ok: false, offline: true }));
    return true;
  }
  if (msg.type === "GUARD_SCAN" && msg.payload) {
    (async () => {
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 5000);
        const res = await fetch(`${API_BASE}/api/guard/scan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(msg.payload),
          signal: ctrl.signal,
        });
        clearTimeout(timer);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        sendResponse(await res.json());
      } catch {
        sendResponse(offlineGuardFallback(msg.payload));
      }
    })();
    return true;
  }
});

// ── TAB NAVIGATION — the main guard ──────────────────────
// Only trigger on URL change (not status changes) to avoid double-firing.
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (!changeInfo.url) return;
  const url = changeInfo.url;
  if (skipUrl(url)) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  // Clear previous tab badge immediately while evaluating the new URL
  chrome.action.setBadgeText({ tabId, text: "..." });
  chrome.action.setBadgeBackgroundColor({ tabId, color: "#475569" });

  const result = await analyzeUrl(url, "extension-guard");
  setTabBadge(tabId, result.risk_level, result.risk_score);

  // Show warning page ONLY for high-confidence Dangerous (score >= 65)
  if (!bypassedUrls.has(url) && result.risk_level === "Dangerous" && result.risk_score >= 65) {
    const domain = getDomain(url);
    const params = new URLSearchParams({
      target: url, score: result.risk_score, level: result.risk_level,
      domain, reasons: JSON.stringify(result.reasons || [])
    });
    chrome.tabs.update(tabId, { url: chrome.runtime.getURL(`warning.html?${params}`) });
  }
});

// ── TAB SWITCH — refresh badge ────────────────────────────
chrome.tabs.onActivated.addListener(({ tabId }) => {
  chrome.tabs.get(tabId, async (tab) => {
    if (chrome.runtime.lastError || !tab?.url || skipUrl(tab.url)) return;
    // Use cached analysis — just re-score the URL
    const result = await analyzeUrl(tab.url, "extension-tab-activate");
    setTabBadge(tabId, result.risk_level, result.risk_score);
  });
});
