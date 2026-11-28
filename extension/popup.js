/* =========================================================
   Satark — popup.js
   ========================================================= */
const API_BASE = "http://127.0.0.1:8000";
let lang     = "en";
let lastData = null;

const L = {
  en: { check:"🛡 Check Safety", checking:"Checking...", safe:"Safe",
        suspicious:"Suspicious", dangerous:"Dangerous",
        noThreat:"No threats detected", lowRisk:"Low risk — stay alert",
        warning:"Potential threat detected!", critical:"Dangerous — do not proceed!",
        lang:"HI", offline:"Offline Mode" },
  hi: { check:"🛡 सुरक्षा जांचें", checking:"जांच हो रही है...", safe:"सुरक्षित",
        suspicious:"संदिग्ध", dangerous:"खतरनाक",
        noThreat:"कोई खतरा नहीं", lowRisk:"कम जोखिम — सतर्क रहें",
        warning:"संभावित खतरा मिला!", critical:"खतरनाक — आगे मत जाएं!",
        lang:"EN", offline:"ऑफलाइन मोड" },
};

function getDomain(url) {
  try { return new URL(url).hostname.replace(/^www\./, ""); }
  catch { return url.slice(0, 50); }
}

function renderResult(data, inputText) {
  lastData = data;
  const level = data.risk_level || "Safe";
  const score = data.risk_score || 0;
  const t = L[lang];

  // Show offline pill if heuristic only
  document.getElementById("offlinePill").style.display =
    data.offline ? "inline-block" : "none";

  // Verdict bar
  const bar = document.getElementById("verdictBar");
  bar.className = `verdict-bar ${level}`;
  document.getElementById("vIcon").className = `verdict-icon ${level}`;
  document.getElementById("vIcon").textContent =
    level === "Safe" ? "✓" : level === "Suspicious" ? "!" : "✕";
  document.getElementById("vName").className = `verdict-name ${level}`;

  const levelNames = { Safe: t.safe, Suspicious: t.suspicious, Dangerous: t.dangerous };
  document.getElementById("vName").textContent = levelNames[level] || level;

  const subMap = {
    Safe:       score > 0 ? t.lowRisk : t.noThreat,
    Suspicious: t.warning,
    Dangerous:  t.critical,
  };
  document.getElementById("vSub").textContent = subMap[level];

  document.getElementById("vScore").textContent = score;

  // Risk fill bar
  const fill = document.getElementById("riskFill");
  fill.className = `risk-bar-fill ${level}`;
  fill.style.width = "0%";
  setTimeout(() => { fill.style.width = `${score}%`; }, 60);

  // Domain
  document.getElementById("vDomain").textContent =
    getDomain(inputText) || inputText.slice(0, 60);

  // Reasons
  const reasons = data.reasons || [];
  const box = document.getElementById("reasonsBox");
  if (reasons.length === 0) {
    box.innerHTML = `<div class="reason-item">
      <div class="reason-dot Safe"></div>
      <span>${lang === "hi" ? "कोई संदिग्ध संकेत नहीं मिला।" : "No suspicious signals detected."}</span>
    </div>`;
  } else {
    box.innerHTML = reasons.slice(0, 4).map(r => `
      <div class="reason-item">
        <div class="reason-dot ${level}"></div>
        <span>${escHtml(r[lang] || r.en || "")}</span>
      </div>`).join("");
  }

  // Show result
  document.getElementById("resultBox").style.display = "block";
}

function escHtml(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

async function doCheck(text) {
  text = text.trim();
  if (!text) return;

  const btn    = document.getElementById("checkBtn");
  const spinner= document.getElementById("spinner");
  const btnTxt = document.getElementById("checkBtnText");

  btn.disabled = true;
  spinner.style.display = "block";
  btnTxt.textContent = L[lang].checking;

  try {
    const res = await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, source: "extension-popup" }),
    });
    const data = await res.json();
    renderResult(data, text);
  } catch {
    // Offline — use heuristics
    const data = offlineHeuristicCheck(text);
    renderResult(data, text);
    document.getElementById("offlinePill").style.display = "inline-block";
  } finally {
    btn.disabled = false;
    spinner.style.display = "none";
    btnTxt.textContent = L[lang].check;
  }
}

function offlineHeuristicCheck(url) {
  const lower = url.toLowerCase();
  const reasons = [];
  let score = 0;
  if (/^https?:\/\/(\d{1,3}\.){3}\d{1,3}/.test(lower)) {
    score += 55;
    reasons.push({ en: "Uses a raw IP address instead of a real domain.", hi: "असली डोमेन की जगह IP एड्रेस।" });
  }
  if (/\b(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy)\b/.test(lower)) {
    score += 35;
    reasons.push({ en: "URL shortener hides real destination.", hi: "शॉर्ट लिंक असली पता छुपाता है।" });
  }
  if (/\.(xyz|top|tk|ml|ga|cf|gq|click|loan|win|vip|icu)\b/.test(lower)) {
    score += 28;
    reasons.push({ en: "High-risk domain extension.", hi: "उच्च-जोखिम वाला डोमेन एक्सटेंशन।" });
  }
  if (lower.startsWith("http://") && score === 0) {
    score += 22;
    reasons.push({ en: "No HTTPS encryption.", hi: "HTTPS एन्क्रिप्शन नहीं।" });
  }
  const suspPaths = ["kyc-update","verify-account","claim-prize","parcel-delivery"];
  const hit = suspPaths.find(k => lower.includes(k));
  if (hit && score === 0) {
    score += 32;
    reasons.push({ en: `Suspicious keyword in URL: "${hit}"`, hi: `URL में संदिग्ध शब्द: "${hit}"` });
  }
  const level = score >= 65 ? "Dangerous" : score >= 30 ? "Suspicious" : "Safe";
  return { risk_score: Math.min(score, 100), risk_level: level, reasons, offline: true };
}

// ── SCAN CURRENT TAB ─────────────────────────────────────
document.getElementById("scanTabBtn").addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
    if (tabs[0]?.url) {
      document.getElementById("popupInput").value = tabs[0].url;
      doCheck(tabs[0].url);
    }
  });
});

// ── CHECK BUTTON ─────────────────────────────────────────
document.getElementById("checkBtn").addEventListener("click", () => {
  doCheck(document.getElementById("popupInput").value);
});

// Enter key in textarea
document.getElementById("popupInput").addEventListener("keydown", e => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    doCheck(document.getElementById("popupInput").value);
  }
});

// ── LANGUAGE TOGGLE ───────────────────────────────────────
document.getElementById("langBtn").addEventListener("click", () => {
  lang = lang === "en" ? "hi" : "en";
  document.getElementById("langBtn").textContent = L[lang].lang;
  document.getElementById("checkBtnText").textContent = L[lang].check;
  if (lastData) renderResult(lastData, document.getElementById("popupInput").value || "");
});

// ── DASHBOARD LINK ────────────────────────────────────────
document.getElementById("openDashboard").addEventListener("click", e => {
  e.preventDefault();
  chrome.tabs.create({ url: "http://127.0.0.1:8000" });
});

// ── ON LOAD: show current tab domain ─────────────────────
chrome.tabs.query({ active: true, currentWindow: true }, tabs => {
  const tab = tabs[0];
  if (!tab?.url) return;
  const url = tab.url;
  const domEl = document.getElementById("tabDomain");
  if (url.startsWith("chrome://") || url.startsWith("chrome-extension://")) {
    domEl.textContent = "Browser page (not checked)";
    document.getElementById("scanTabBtn").disabled = true;
    return;
  }
  try {
    const h = new URL(url).hostname.replace(/^www\./,"");
    domEl.textContent = h;
  } catch {
    domEl.textContent = url.slice(0, 40);
  }
});
