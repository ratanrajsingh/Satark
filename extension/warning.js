/* =========================================================
   Satark — warning.js
   ========================================================= */
let lang = "en";

const params  = new URLSearchParams(location.search);
const target  = params.get("target") || "";
const score   = parseInt(params.get("score") || "0", 10);
const level   = params.get("level") || "Dangerous";
const domain  = params.get("domain") || "";
const isManual= params.get("manual") === "1";

let reasons = [];
try { reasons = JSON.parse(params.get("reasons") || "[]"); } catch {}

const L = {
  en: {
    dangerLabel:"⚠ Satark Danger Alert", suspLabel:"⚠ Satark Warning",
    dangerTitle:"Stop! This link is dangerous.", suspTitle:"Caution! This link looks risky.",
    dangerSub:"Satark detected strong phishing signals. We strongly recommend going back.",
    suspSub:"Satark found suspicious patterns. Review before proceeding.",
    siteLabel:"Site you are about to visit",
    whyLabel:"Why Satark flagged this",
    noReasons:"Suspicious patterns detected by Satark AI.",
    goBack:"← Go Back Safely", proceed:"Open Anyway (Risky)",
    langBtn:"हिंदी में देखें",
  },
  hi: {
    dangerLabel:"⚠ सतर्क — खतरे की चेतावनी", suspLabel:"⚠ सतर्क — चेतावनी",
    dangerTitle:"रुकें! यह लिंक खतरनाक है।", suspTitle:"सावधान! यह लिंक संदिग्ध है।",
    dangerSub:"Satark ने मजबूत फ़िशिंग संकेत पाए। वापस जाना सुरक्षित है।",
    suspSub:"Satark को संदिग्ध पैटर्न मिले। आगे जाने से पहले सोचें।",
    siteLabel:"आप जिस साइट पर जाने वाले हैं",
    whyLabel:"Satark ने यह क्यों फ़्लैग किया",
    noReasons:"Satark AI द्वारा संदिग्ध पैटर्न मिले।",
    goBack:"← सुरक्षित वापस जाएं", proceed:"फिर भी खोलें (जोखिम)",
    langBtn:"Switch to English",
  },
};

function getDomain(url) {
  try { return new URL(url).hostname.replace(/^www\./, ""); }
  catch { return url.slice(0, 50); }
}

function render() {
  const t = L[lang];
  const isDangerous = level === "Dangerous";
  const panel = document.getElementById("panel");
  panel.className = `panel ${level}`;

  document.getElementById("bannerLabel").textContent = isDangerous ? t.dangerLabel : t.suspLabel;
  document.getElementById("bannerTitle").textContent = isDangerous ? t.dangerTitle : t.suspTitle;
  document.getElementById("bannerSub").textContent   = isDangerous ? t.dangerSub   : t.suspSub;
  document.getElementById("shieldIcon").textContent  = isDangerous ? "🚫" : "⚠";

  document.getElementById("scoreNum").textContent = score;

  // Risk bar animation
  const fill = document.getElementById("riskFill");
  fill.style.width = "0%";
  setTimeout(() => { fill.style.width = `${Math.min(score, 100)}%`; }, 100);

  // Domain display
  const host = domain || getDomain(target);
  document.getElementById("domainHost").textContent = host;
  document.getElementById("fullUrl").textContent = target.length > 100
    ? target.slice(0, 100) + "…"
    : target;

  // Reasons
  document.getElementById("reasonsTitle").textContent = t.whyLabel;
  const list = document.getElementById("reasonsList");
  if (!reasons.length) {
    list.innerHTML = `<div class="reason-item">
      <div class="reason-num">!</div>
      <div class="reason-text">${t.noReasons}</div>
    </div>`;
  } else {
    list.innerHTML = reasons.slice(0, 5).map((r, i) => `
      <div class="reason-item">
        <div class="reason-num">${i + 1}</div>
        <div class="reason-text">${escHtml(r[lang] || r.en || "")}</div>
      </div>`).join("");
  }

  document.getElementById("goBackBtn").textContent  = t.goBack;
  document.getElementById("proceedBtn").textContent = t.proceed;
  document.getElementById("langBtn").textContent    = t.langBtn;
}

function escHtml(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

// ── ACTIONS ───────────────────────────────────────────────
document.getElementById("goBackBtn").addEventListener("click", () => {
  window.history.length > 1 ? window.history.back() : window.close();
});

document.getElementById("proceedBtn").addEventListener("click", () => {
  if (!target) return;
  // Tell background to bypass this URL
  chrome.runtime.sendMessage({ type: "BYPASS_URL", url: target });
  window.location.href = target;
});

document.getElementById("langBtn").addEventListener("click", () => {
  lang = lang === "en" ? "hi" : "en";
  render();
});

// ── INIT ─────────────────────────────────────────────────
render();
