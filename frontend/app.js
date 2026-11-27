const UI_TEXT = {
  en: {
    brandTag: "Link & Scam Message Safety Checker",
    tabChecker: "Check Link / Message",
    tabTips: "Scam Tips",
    tabHistory: "History",
    langBtn: "हिंदी में देखें",
    heroTitle: "Is this link or message safe?",
    heroDesc:
      "Paste any SMS, WhatsApp forward, or website link about KYC, prizes, jobs, or parcel deliveries to check for scams in seconds.",
    inputLabel: "Paste link or message text",
    placeholder:
      "Example: URGENT: Your SBI YONO account will be blocked today. Update KYC at http://sbi-kyc-update.xyz",
    presetHint: "Try an example:",
    privacyNote: "Checks suspicious links, look-alike domains, and common scam phrases instantly.",
    clearBtn: "Clear",
    analyzeBtn: "Check Safety",
    analyzingBtn: "Checking...",
    riskScoreLabel: "Risk Score:",
    highlightedLabel: "Checked Content (Suspicious parts highlighted)",
    reasonsLabel: "Why it got this result",
    adviceLabel: "What you should do",
    helplineBanner:
      "Already clicked a scam link or lost money? Call India Cyber Crime Helpline 1930 or report at cybercrime.gov.in immediately.",
    tipsTitle: "How to Recognise Common Scams",
    tipsSub: "Simple warning signs every student and parent should know.",
    historyTitle: "Checked Links & Messages History",
    filterAll: "All",
    filterDangerous: "Dangerous",
    filterSuspicious: "Suspicious",
    filterSafe: "Safe",
    clearHistoryBtn: "Clear",
    statTotal: "Total Checked",
    statDangerous: "Dangerous",
    statSuspicious: "Suspicious",
    statSafe: "Safe",
    colVerdict: "Verdict",
    colScore: "Risk Score",
    colInput: "Checked Link / Message",
    noHistory: "No checks recorded yet. Try checking a link or message first!",
  },
  hi: {
    brandTag: "लिंक और स्कैम संदेश सुरक्षा जांचकर्ता",
    tabChecker: "लिंक / संदेश जांचें",
    tabTips: "स्कैम से बचाव",
    tabHistory: "इतिहास",
    langBtn: "Switch to English",
    heroTitle: "क्या यह लिंक या संदेश सुरक्षित है?",
    heroDesc:
      "KYC अपडेट, इनाम, नौकरी या पार्सल डिलीवरी से जुड़ा कोई भी SMS, WhatsApp संदेश या लिंक यहाँ पेस्ट करें और सेकंडों में जांचें।",
    inputLabel: "लिंक या संदेश यहाँ पेस्ट करें",
    placeholder:
      "उदाहरण: URGENT: आपका SBI YONO खाता आज बंद हो जाएगा। इस लिंक पर KYC अपडेट करें http://sbi-kyc-update.xyz",
    presetHint: "उदाहरण आज़माएं:",
    privacyNote: "नकली वेबसाइट, शॉर्ट लिंक और स्कैम शब्दों की तुरंत जांच करता है।",
    clearBtn: "साफ़ करें",
    analyzeBtn: "सुरक्षा जांचें",
    analyzingBtn: "जांच हो रही है...",
    riskScoreLabel: "जोखिम स्कोर:",
    highlightedLabel: "जांचा गया संदेश / लिंक (खतरनाक हिस्से हाइलाइट किए गए)",
    reasonsLabel: "यह परिणाम क्यों मिला",
    adviceLabel: "आपको क्या करना चाहिए",
    helplineBanner:
      "यदि आपने गलती से लिंक खोल दिया है या पैसे कट गए हैं, तो तुरंत साइबर क्राइम हेल्पलाइन 1930 पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।",
    tipsTitle: "आम स्कैम को कैसे पहचानें",
    tipsSub: "आसान चेतावनी संकेत जो हर छात्र और अभिभावक को पता होने चाहिए।",
    historyTitle: "जांचे गए लिंक और संदेशों का इतिहास",
    filterAll: "सभी",
    filterDangerous: "खतरनाक",
    filterSuspicious: "संदिग्ध",
    filterSafe: "सुरक्षित",
    clearHistoryBtn: "मिटाएं",
    statTotal: "कुल जांच",
    statDangerous: "खतरनाक",
    statSuspicious: "संदिग्ध",
    statSafe: "सुरक्षित",
    colVerdict: "परिणाम",
    colScore: "जोखिम स्कोर",
    colInput: "जांचा गया लिंक / संदेश",
    noHistory: "अभी कोई जांच दर्ज नहीं है। पहले कोई लिंक या संदेश जांचें!",
  },
};

let currentLang = "en";
let lastResult = null;
let lastInputText = "";
let currentFilter = "ALL";
let cachedPresets = [];
let cachedTips = [];

function escapeHtml(str) {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function highlightTokens(text, tokens) {
  let safe = escapeHtml(text);
  if (!tokens || !tokens.length) return safe;
  const sorted = [...new Set(tokens)].sort((a, b) => b.length - a.length);
  for (const tok of sorted) {
    if (!tok || tok.length < 2) continue;
    const escapedTok = escapeHtml(tok).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const regex = new RegExp(`(${escapedTok})`, "gi");
    safe = safe.replace(regex, '<mark class="flag-mark">$1</mark>');
  }
  return safe;
}

function switchTab(tabName) {
  ["checker", "tips", "history"].forEach((name) => {
    document.getElementById(`view-${name}`).classList.toggle("hidden", name !== tabName);
  });
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-tab") === tabName);
  });
  if (tabName === "history") {
    loadHistory();
  }
}

function applyLanguage() {
  const dict = UI_TEXT[currentLang];
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
  document.getElementById("langToggleBtn").textContent = dict.langBtn;
  document.getElementById("inputText").placeholder = dict.placeholder;
  renderPresets();
  renderTips();
  if (lastResult) renderResult(lastResult, lastInputText);
}

function renderPresets() {
  const row = document.getElementById("presetRow");
  row.innerHTML = "";
  cachedPresets.forEach((p) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-btn";
    btn.textContent = currentLang === "hi" ? p.title_hi : p.title_en;
    btn.addEventListener("click", () => {
      document.getElementById("inputText").value = p.text;
      runAnalysis();
    });
    row.appendChild(btn);
  });
}

function renderTips() {
  const grid = document.getElementById("tipsGrid");
  grid.innerHTML = "";
  cachedTips.forEach((tip) => {
    const card = document.createElement("div");
    card.className = "tip-card";
    const title = currentLang === "hi" ? tip.category_hi : tip.category;
    const flags = currentLang === "hi" ? tip.red_flags_hi : tip.red_flags_en;
    const rule = currentLang === "hi" ? tip.rule_hi : tip.rule_en;
    card.innerHTML = `
      <h3>${escapeHtml(title)}</h3>
      <ul>${flags.map((f) => `<li>${escapeHtml(f)}</li>`).join("")}</ul>
      <div class="tip-rule">${escapeHtml(rule)}</div>
    `;
    grid.appendChild(card);
  });
}

function renderResult(data, rawInput) {
  const section = document.getElementById("resultSection");
  section.classList.remove("hidden");

  const level = data.risk_level;
  const score = data.risk_score;

  const banner = document.getElementById("verdictBanner");
  banner.className = `verdict-banner verdict-${level}`;

  const icon = document.getElementById("verdictIcon");
  icon.className = `verdict-icon icon-${level}`;
  icon.textContent = level === "Safe" ? "✓" : level === "Suspicious" ? "!" : "✕";

  const levelEl = document.getElementById("riskLevelText");
  levelEl.className = `verdict-level text-${level}`;
  levelEl.textContent = data.risk_labels[currentLang] || level;

  document.getElementById("scoreNumber").textContent = score;

  const fill = document.getElementById("riskMeterFill");
  fill.className = `risk-meter-fill fill-${level}`;
  fill.style.width = `${score}%`;

  document.getElementById("riskSummary").textContent = data.summary[currentLang] || data.summary.en;
  document.getElementById("highlightedInput").innerHTML = highlightTokens(rawInput, data.highlight_tokens);

  document.getElementById("reasonsList").innerHTML = data.reasons
    .map((r) => `<li>• ${escapeHtml(r[currentLang] || r.en)}</li>`)
    .join("");

  const adviceItems = data.advice[currentLang] || data.advice.en;
  document.getElementById("adviceList").innerHTML = adviceItems
    .map((item) => `<li>✓ ${escapeHtml(item)}</li>`)
    .join("");
}

async function runAnalysis() {
  const textarea = document.getElementById("inputText");
  const text = textarea.value.trim();
  if (!text) return;

  const btn = document.getElementById("analyzeBtn");
  btn.disabled = true;
  btn.textContent = UI_TEXT[currentLang].analyzingBtn;

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, source: "web" }),
    });
    if (!res.ok) throw new Error("Analysis failed");
    const data = await res.json();
    lastResult = data;
    lastInputText = text;
    renderResult(data, text);
  } catch (err) {
    alert("Could not reach Satark server. Please check that the server is running.");
  } finally {
    btn.disabled = false;
    btn.textContent = UI_TEXT[currentLang].analyzeBtn;
  }
}

async function loadHistory() {
  const query = currentFilter !== "ALL" ? `?risk_level=${encodeURIComponent(currentFilter)}` : "";
  const res = await fetch(`/api/history${query}`);
  const data = await res.json();

  document.getElementById("statTotal").textContent = data.stats.total || 0;
  document.getElementById("statDangerous").textContent = data.stats.Dangerous || 0;
  document.getElementById("statSuspicious").textContent = data.stats.Suspicious || 0;
  document.getElementById("statSafe").textContent = data.stats.Safe || 0;

  const tbody = document.getElementById("historyBody");
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="3" style="color:#64748b;text-align:center;padding:20px;">${escapeHtml(
      UI_TEXT[currentLang].noHistory
    )}</td></tr>`;
    return;
  }

  tbody.innerHTML = "";
  data.items.forEach((item) => {
    const tr = document.createElement("tr");
    tr.className = "history-row";
    tr.innerHTML = `
      <td><span class="pill-badge pill-${item.risk_level}">${escapeHtml(item.risk_level)}</span></td>
      <td><strong>${item.risk_score}</strong>/100</td>
      <td class="truncate-cell">${escapeHtml(item.raw_input)}</td>
    `;
    tr.addEventListener("click", () => {
      document.getElementById("inputText").value = item.raw_input;
      switchTab("checker");
      runAnalysis();
    });
    tbody.appendChild(tr);
  });
}

async function loadInitialData() {
  const [presetsRes, tipsRes] = await Promise.all([fetch("/api/presets"), fetch("/api/tips")]);
  cachedPresets = await presetsRes.json();
  cachedTips = await tipsRes.json();
  applyLanguage();
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
});

document.getElementById("langToggleBtn").addEventListener("click", () => {
  currentLang = currentLang === "en" ? "hi" : "en";
  applyLanguage();
  loadHistory();
});

document.getElementById("analyzeBtn").addEventListener("click", runAnalysis);
document.getElementById("clearBtn").addEventListener("click", () => {
  document.getElementById("inputText").value = "";
  document.getElementById("resultSection").classList.add("hidden");
  lastResult = null;
});

document.querySelectorAll(".filter-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.getAttribute("data-filter");
    loadHistory();
  });
});

document.getElementById("clearHistoryBtn").addEventListener("click", async () => {
  await fetch("/api/history", { method: "DELETE" });
  await loadHistory();
});

loadInitialData();
