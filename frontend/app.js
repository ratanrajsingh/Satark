/* =========================================================
   SATARK — Full App JS
   Apple-style SPA | Team Zero Gravity | OVERCLOCK 26'
   ========================================================= */

// ── TRANSLATIONS ─────────────────────────────────────────
const UI_TEXT = {
  en: {
    tabChecker:"Check Link / Message", tabTips:"Scam Tips", tabHistory:"History",
    langBtn:"हिंदी में देखें",
    heroTitle:"Checked.", heroDesc:"India's first bilingual phishing detector. Powered by AI trained on 5,800+ real Indian scam patterns.",
    inputLabel:"Paste link or message text", modeText:"Link / SMS", modeEmail:"Email Fraud",
    modeImage:"Screenshot / Image",
    emailSenderLabel:"From (Sender Name & Email)", emailReplyLabel:"Reply-To (Optional)",
    emailSubjectLabel:"Email Subject", emailBodyLabel:"Email Message Body",
    emailPresetBtn:"Try Fake Bank Email Example",
    imageLabel:"Upload suspicious screenshot or image",
    imageDropHint:"Click to select PNG, JPG, or WEBP",
    imageSubHint:"OCR extracts text & hidden links from screenshots automatically",
    placeholder:"Example: URGENT: Your SBI YONO account will be blocked today. Update KYC at http://sbi-kyc-update.xyz",
    presetHint:"Try an example →",
    privacyNote:"Instant check — no data stored on external servers.",
    clearBtn:"✕ Clear", analyzeBtn:"🔍 Check Safety", analyzingBtn:"Checking...",
    riskScoreLabel:"Risk Score",
    highlightedLabel:"Checked Content",
    reasonsLabel:"Why it got this result", adviceLabel:"What you should do",
    helplineBanner:"Already clicked a scam link or lost money? Call India Cyber Crime Helpline 1930 or report at cybercrime.gov.in immediately.",
    tipsTitle:"How to Recognise Common Scams", tipsSub:"Simple warning signs every student and parent should know.",
    historyTitle:"Checked Links & Messages History",
    filterAll:"All", filterDangerous:"🔴 Dangerous", filterSuspicious:"🟡 Suspicious", filterSafe:"🟢 Safe",
    clearHistoryBtn:"🗑 Clear",
    statTotal:"Total Checked", statDangerous:"Dangerous", statSuspicious:"Suspicious", statSafe:"Safe",
    colVerdict:"Verdict", colScore:"Risk Score", colInput:"Checked Link / Message",
    noHistory:"No checks yet. Try checking a link or message!",
  },
  hi: {
    tabChecker:"लिंक / संदेश जांचें", tabTips:"स्कैम से बचाव", tabHistory:"इतिहास",
    langBtn:"Switch to English",
    heroTitle:"जांचा गया।", heroDesc:"भारत का पहला द्विभाषी फ़िशिंग डिटेक्टर। 5,800+ असली भारतीय स्कैम पैटर्न पर प्रशिक्षित।",
    inputLabel:"लिंक या संदेश यहाँ पेस्ट करें", modeText:"लिंक / SMS", modeEmail:"ईमेल धोखाधड़ी",
    modeImage:"स्क्रीनशॉट / इमेज",
    emailSenderLabel:"भेजने वाला (नाम और ईमेल)", emailReplyLabel:"Reply-To (वैकल्पिक)",
    emailSubjectLabel:"ईमेल का विषय", emailBodyLabel:"ईमेल संदेश",
    emailPresetBtn:"नकली बैंक ईमेल उदाहरण आज़माएं",
    imageLabel:"संदिग्ध स्क्रीनशॉट या इमेज अपलोड करें",
    imageDropHint:"PNG, JPG, या WEBP चुनने के लिए क्लिक करें",
    imageSubHint:"इमेज के अंदर छिपे टेक्स्ट और लिंक की अपने-आप जांच करता है।",
    placeholder:"उदाहरण: URGENT: आपका SBI YONO खाता आज बंद हो जाएगा। http://sbi-kyc-update.xyz पर KYC अपडेट करें",
    presetHint:"उदाहरण आज़माएं →",
    privacyNote:"तुरंत जांच — कोई डेटा बाहरी सर्वर पर नहीं भेजा जाता।",
    clearBtn:"✕ साफ़ करें", analyzeBtn:"🔍 सुरक्षा जांचें", analyzingBtn:"जांच हो रही है...",
    riskScoreLabel:"जोखिम स्कोर",
    highlightedLabel:"जांचा गया संदेश / लिंक",
    reasonsLabel:"यह परिणाम क्यों मिला", adviceLabel:"आपको क्या करना चाहिए",
    helplineBanner:"यदि आपने गलती से लिंक खोल दिया है या पैसे कट गए हैं, तो तुरंत साइबर क्राइम हेल्पलाइन 1930 पर कॉल करें।",
    tipsTitle:"आम स्कैम को कैसे पहचानें", tipsSub:"आसान चेतावनी संकेत जो हर छात्र और अभिभावक को पता होने चाहिए।",
    historyTitle:"जांचे गए लिंक और संदेशों का इतिहास",
    filterAll:"सभी", filterDangerous:"🔴 खतरनाक", filterSuspicious:"🟡 संदिग्ध", filterSafe:"🟢 सुरक्षित",
    clearHistoryBtn:"🗑 मिटाएं",
    statTotal:"कुल जांच", statDangerous:"खतरनाक", statSuspicious:"संदिग्ध", statSafe:"सुरक्षित",
    colVerdict:"परिणाम", colScore:"जोखिम स्कोर", colInput:"जांचा गया लिंक / संदेश",
    noHistory:"अभी कोई जांच दर्ज नहीं है।",
  },
};

// ── STATE ─────────────────────────────────────────────────
let currentLang   = "en";
let currentMode   = "text";
let currentView   = "home";
let lastResult    = null;
let lastInputText = "";
let currentFilter = "ALL";
let cachedPresets = [];
let cachedTips    = [];

// ── UTILS ─────────────────────────────────────────────────
function escapeHtml(str) {
  return String(str)
    .replace(/&/g,"&amp;").replace(/</g,"&lt;")
    .replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}

function highlightTokens(text, tokens) {
  let safe = escapeHtml(text);
  if (!tokens || !tokens.length) return safe;
  const sorted = [...new Set(tokens)].sort((a,b) => b.length - a.length);
  for (const tok of sorted) {
    if (!tok || tok.length < 2) continue;
    const esc = escapeHtml(tok).replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
    safe = safe.replace(new RegExp(`(${esc})`, "gi"), '<mark class="flag-mark">$1</mark>');
  }
  return safe;
}

// ── NAV / VIEW SWITCHING ──────────────────────────────────
const ALL_VIEWS = ["home","checker","tips","history"];

function showView(viewName) {
  // handle sub-mode shortcuts from nav panel
  const modeMap = { "email-nav":"email", "image-nav":"image", "bulk-nav":"bulk" };
  if (modeMap[viewName]) {
    setMode(modeMap[viewName]);
    viewName = "checker";
  }

  currentView = viewName;
  ALL_VIEWS.forEach(v => {
    const el = document.getElementById(`view-${v}`);
    if (el) el.classList.toggle("hidden", v !== viewName);
  });

  // Update active nav link
  document.querySelectorAll(".nav-link").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });

  // Load data for certain views
  if (viewName === "history") loadHistory();
  if (viewName === "home")    loadLiveStats();

  // scroll to top
  window.scrollTo({ top: 0, behavior: "smooth" });
  closeNav();
}

function startChecking() {
  showView("checker");
}

// ── HAMBURGER MENU ────────────────────────────────────────
function openNav() {
  document.getElementById("navOverlay").classList.add("open");
  document.getElementById("hamburgerBtn").classList.add("open");
  document.body.style.overflow = "hidden";
}

function closeNav() {
  document.getElementById("navOverlay").classList.remove("open");
  document.getElementById("hamburgerBtn").classList.remove("open");
  document.body.style.overflow = "";
}

document.getElementById("hamburgerBtn").addEventListener("click", () => {
  document.getElementById("navOverlay").classList.contains("open") ? closeNav() : openNav();
});
document.getElementById("navBackdrop").addEventListener("click", closeNav);

document.querySelectorAll(".nav-link").forEach(btn => {
  btn.addEventListener("click", () => showView(btn.dataset.view));
});

// ── NAVBAR & BIDIRECTIONAL SCROLL CHOREOGRAPHY ─────────────
let lastScrollY = window.scrollY;

window.addEventListener("scroll", () => {
  const curY = window.scrollY;
  const scrollingUp = curY < lastScrollY;
  lastScrollY = curY;

  document.body.classList.toggle("scrolling-up", scrollingUp && curY > 30);
  document.getElementById("navbar").classList.toggle("scrolled", curY > 20);

  // Scroll progress bar
  const docH = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
  const pct = Math.min(100, Math.max(0, (curY / docH) * 100));
  const prog = document.getElementById("scrollProgress");
  if (prog) prog.style.width = `${pct}%`;

  // Floating Scroll-to-Top pill
  const topBtn = document.getElementById("scrollTopBtn");
  if (topBtn) topBtn.classList.toggle("show", curY > 240);

  // Smooth parallax depth on hero blobs while scrolling
  const b1 = document.querySelector(".hero-blob-1");
  const b2 = document.querySelector(".hero-blob-2");
  if (b1) b1.style.transform = `translate3d(0, ${Math.min(120, curY * 0.14)}px, 0)`;
  if (b2) b2.style.transform = `translate3d(0, ${Math.max(-100, -curY * 0.12)}px, 0)`;
}, { passive: true });

const scrollTopBtn = document.getElementById("scrollTopBtn");
if (scrollTopBtn) {
  scrollTopBtn.addEventListener("click", () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  });
}

// ── BIDIRECTIONAL SCROLL REVEAL (IntersectionObserver) ─────
let revealObs = null;
function initReveal() {
  if (revealObs) revealObs.disconnect();
  revealObs = new IntersectionObserver((entries) => {
    entries.forEach(e => {
      if (e.isIntersecting) {
        e.target.classList.add("visible");
      } else {
        // Re-arms cards smoothly so scrolling back up replays the dashing upward animation
        e.target.classList.remove("visible");
      }
    });
  }, { threshold: 0.1, rootMargin: "0px 0px -30px 0px" });
  document.querySelectorAll(".reveal").forEach(el => revealObs.observe(el));
}

// ── LANGUAGE ──────────────────────────────────────────────
function applyLanguage() {
  const d = UI_TEXT[currentLang];
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const k = el.getAttribute("data-i18n");
    if (d[k] !== undefined) el.textContent = d[k];
  });
  document.getElementById("langToggleBtn").textContent = d.langBtn;
  const ta = document.getElementById("inputText");
  if (ta) ta.placeholder = d.placeholder;
  renderPresets();
  renderTips();
  if (lastResult) renderResult(lastResult, lastInputText);
}

document.getElementById("langToggleBtn").addEventListener("click", () => {
  currentLang = currentLang === "en" ? "hi" : "en";
  applyLanguage();
  if (currentView === "history") loadHistory();
});

// ── MODE SWITCHING ────────────────────────────────────────
function setMode(mode) {
  currentMode = mode;
  document.querySelectorAll(".mode-pill").forEach(p =>
    p.classList.toggle("active", p.dataset.mode === mode)
  );
  ["text","email","image","bulk"].forEach(m => {
    const el = document.getElementById(`mode-${m}`);
    if (el) el.classList.toggle("hidden", m !== mode);
  });
}

document.querySelectorAll(".mode-pill").forEach(pill => {
  pill.addEventListener("click", () => setMode(pill.dataset.mode));
});

// ── PRESETS ───────────────────────────────────────────────
function renderPresets() {
  const row = document.getElementById("presetRow");
  if (!row) return;
  row.innerHTML = "";
  cachedPresets.forEach(p => {
    const btn = document.createElement("button");
    btn.type = "button"; btn.className = "preset-btn";
    btn.textContent = currentLang === "hi" ? p.title_hi : p.title_en;
    btn.addEventListener("click", () => {
      document.getElementById("inputText").value = p.text;
      setMode("text");
      runAnalysis();
    });
    row.appendChild(btn);
  });
}

// ── TIPS ─────────────────────────────────────────────────
function renderTips() {
  const grid = document.getElementById("tipsGrid");
  if (!grid) return;
  grid.innerHTML = "";
  cachedTips.forEach(tip => {
    const card = document.createElement("div");
    card.className = "tip-card reveal";
    const title  = currentLang === "hi" ? tip.category_hi : tip.category;
    const flags  = currentLang === "hi" ? tip.red_flags_hi : tip.red_flags_en;
    const rule   = currentLang === "hi" ? tip.rule_hi      : tip.rule_en;
    card.innerHTML = `
      <h3>${escapeHtml(title)}</h3>
      <ul>${flags.map(f => `<li>${escapeHtml(f)}</li>`).join("")}</ul>
      <div class="tip-rule">${escapeHtml(rule)}</div>`;
    grid.appendChild(card);
  });
  // re-observe new elements
  initReveal();
}

// ── RESULT RENDER ─────────────────────────────────────────
function renderResult(data, rawInput) {
  const section = document.getElementById("resultSection");
  section.classList.remove("hidden");
  // force re-animation
  section.style.animation = "none";
  section.offsetHeight; // reflow
  section.style.animation = "";

  const level = data.risk_level;
  const score = data.risk_score;

  const banner = document.getElementById("verdictBanner");
  banner.className = `verdict-banner verdict-${level}`;

  const icon = document.getElementById("verdictIcon");
  icon.className = `verdict-icon icon-${level}`;
  icon.textContent = level === "Safe" ? "✓" : level === "Suspicious" ? "!" : "✕";

  const lv = document.getElementById("riskLevelText");
  lv.className = `verdict-level text-${level}`;
  lv.textContent = data.risk_labels?.[currentLang] || level;

  document.getElementById("scoreNumber").textContent = score;
  const fill = document.getElementById("riskMeterFill");
  fill.className = `risk-fill fill-${level}`;
  // animate width after a tick
  fill.style.width = "0%";
  setTimeout(() => { fill.style.width = `${score}%`; }, 60);

  document.getElementById("riskSummary").textContent =
    data.summary?.[currentLang] || data.summary?.en || "";

  document.getElementById("highlightedInput").innerHTML =
    highlightTokens(rawInput, data.highlight_tokens);

  document.getElementById("reasonsList").innerHTML =
    (data.reasons || []).map(r =>
      `<li>• ${escapeHtml(r[currentLang] || r.en || "")}</li>`
    ).join("");

  const advice = data.advice?.[currentLang] || data.advice?.en || [];
  document.getElementById("adviceList").innerHTML =
    advice.map(a => `<li>${escapeHtml(a)}</li>`).join("");

  section.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ── ANALYSIS ─────────────────────────────────────────────
async function runAnalysis() {
  const btn = document.getElementById("analyzeBtn");
  btn.disabled = true;
  btn.textContent = UI_TEXT[currentLang].analyzingBtn;

  try {
    let data = null, previewText = "";

    if (currentMode === "text") {
      const text = document.getElementById("inputText").value.trim();
      if (!text) return;
      previewText = text;
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, source: "web" }),
      });
      if (!res.ok) throw new Error("Analysis failed");
      data = await res.json();

    } else if (currentMode === "email") {
      const sender   = document.getElementById("emailSender").value.trim();
      const reply_to = document.getElementById("emailReplyTo").value.trim();
      const subject  = document.getElementById("emailSubject").value.trim();
      const body     = document.getElementById("emailBody").value.trim();
      if (!body) return;
      previewText = `From: ${sender}\nSubject: ${subject}\n\n${body}`;
      const res = await fetch("/api/analyze-email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender, reply_to, subject, body }),
      });
      if (!res.ok) throw new Error("Email analysis failed");
      data = await res.json();

    } else if (currentMode === "image") {
      const fileInput = document.getElementById("imageFileInput");
      if (!fileInput.files || !fileInput.files[0]) return;
      const formData = new FormData();
      formData.append("file", fileInput.files[0]);
      const res = await fetch("/api/analyze-image", { method: "POST", body: formData });
      if (!res.ok) throw new Error("Image scan failed");
      data = await res.json();
      previewText = data.extracted_text || "(No readable text found in image)";

    } else if (currentMode === "bulk") {
      const raw = document.getElementById("bulkInput").value.trim();
      if (!raw) return;
      const texts = raw.split("\n").map(l => l.trim()).filter(Boolean).slice(0, 5);
      const res = await fetch("/api/bulk-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ texts }),
      });
      if (!res.ok) throw new Error("Bulk check failed");
      const bd = await res.json();
      const cmap = { Safe:"var(--green)", Suspicious:"var(--amber)", Dangerous:"var(--red)" };
      const bgmap = { Safe:"var(--gbg)", Suspicious:"var(--abg)", Dangerous:"var(--rbg)" };
      const brdmap = { Safe:"var(--gbrd)", Suspicious:"var(--abrd)", Dangerous:"var(--rbrd)" };
      document.getElementById("bulkResults").innerHTML = `
        <div class="bulk-overall">
          Overall: <span style="color:${cmap[bd.overall_risk_level]};font-weight:700;">
            ${bd.overall_risk_level} — ${bd.overall_risk_score}/100
          </span> across ${bd.total} link(s)
        </div>
        ${bd.results.map((r,i) => `
          <div style="background:${bgmap[r.risk_level]};border:1px solid ${brdmap[r.risk_level]};
            border-radius:10px;padding:12px 16px;">
            <div style="font-size:0.72rem;color:var(--t3);margin-bottom:4px;">Link ${i+1}</div>
            <div style="font-size:0.82rem;word-break:break-all;margin-bottom:5px;color:var(--t2);">
              ${escapeHtml(r.input)}
            </div>
            <span style="font-weight:700;color:${cmap[r.risk_level]};">${r.risk_level}</span>
            <span style="color:var(--t3);font-size:0.8rem;"> — ${r.risk_score}/100 — ${escapeHtml(r.top_reason)}</span>
          </div>`
        ).join("")}`;
      loadLiveStats();
      return;
    }

    if (data) {
      lastResult = data; lastInputText = previewText;
      renderResult(data, previewText);
      loadLiveStats();
    }
  } catch (err) {
    alert("Could not reach Satark server. Make sure the server is running at http://127.0.0.1:8000");
  } finally {
    btn.disabled = false;
    btn.textContent = UI_TEXT[currentLang].analyzeBtn;
  }
}

// ── CLEAR ────────────────────────────────────────────────
document.getElementById("clearBtn").addEventListener("click", () => {
  ["inputText","emailSender","emailReplyTo","emailSubject","emailBody"].forEach(id => {
    const el = document.getElementById(id); if (el) el.value = "";
  });
  const fi = document.getElementById("imageFileInput"); if (fi) fi.value = "";
  const fn = document.getElementById("imageFileName");
  if (fn) fn.textContent = UI_TEXT[currentLang].imageDropHint;
  const bulkIn = document.getElementById("bulkInput"); if (bulkIn) bulkIn.value = "";
  const bulkR = document.getElementById("bulkResults"); if (bulkR) bulkR.innerHTML = "";
  document.getElementById("resultSection").classList.add("hidden");
  lastResult = null;
});

document.getElementById("analyzeBtn").addEventListener("click", runAnalysis);

// ── EMAIL PRESET ──────────────────────────────────────────
document.getElementById("emailPresetBtn").addEventListener("click", () => {
  document.getElementById("emailSender").value = "SBI Support <sbi-kyc-alert99@gmail.com>";
  document.getElementById("emailReplyTo").value = "verify@sbi-update-help.xyz";
  document.getElementById("emailSubject").value = "URGENT: Your SBI Netbanking KYC is Suspended";
  document.getElementById("emailBody").value =
    "Dear Customer, your account will be blocked in 24 hours. Open attached kyc_form.apk or verify immediately at http://sbi-kyc-update.xyz/login";
  runAnalysis();
});

// ── IMAGE FILE PICKER ─────────────────────────────────────
document.getElementById("imageFileInput").addEventListener("change", e => {
  const f = e.target.files[0];
  if (f) document.getElementById("imageFileName").textContent = `📎 ${f.name}`;
});

// ── HISTORY ───────────────────────────────────────────────
async function loadHistory() {
  const q = currentFilter !== "ALL" ? `?risk_level=${encodeURIComponent(currentFilter)}` : "";
  try {
    const res = await fetch(`/api/history${q}`);
    const data = await res.json();

    document.getElementById("statTotal").textContent     = data.stats.total      || 0;
    document.getElementById("statDangerous").textContent = data.stats.Dangerous  || 0;
    document.getElementById("statSuspicious").textContent= data.stats.Suspicious || 0;
    document.getElementById("statSafe").textContent      = data.stats.Safe       || 0;

    const tbody = document.getElementById("historyBody");
    if (!data.items.length) {
      tbody.innerHTML = `<tr><td colspan="3" style="color:var(--t3);text-align:center;padding:28px;">
        ${escapeHtml(UI_TEXT[currentLang].noHistory)}</td></tr>`;
      return;
    }
    tbody.innerHTML = "";
    data.items.forEach(item => {
      const tr = document.createElement("tr");
      tr.className = "history-row";
      tr.innerHTML = `
        <td><span class="pill-badge pill-${item.risk_level}">${escapeHtml(item.risk_level)}</span></td>
        <td><strong>${item.risk_score}</strong>/100</td>
        <td class="truncate-cell">${escapeHtml(item.raw_input)}</td>`;
      tr.addEventListener("click", () => {
        document.getElementById("inputText").value = item.raw_input;
        setMode("text");
        showView("checker");
        setTimeout(runAnalysis, 100);
      });
      tbody.appendChild(tr);
    });
  } catch (_) {}
}

document.querySelectorAll(".filter-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.dataset.filter;
    loadHistory();
  });
});

document.getElementById("clearHistoryBtn").addEventListener("click", async () => {
  await fetch("/api/history", { method: "DELETE" });
  await loadHistory();
  loadLiveStats();
});

// ── LIVE STATS ────────────────────────────────────────────
async function loadLiveStats() {
  try {
    const res = await fetch("/api/live-stats");
    if (!res.ok) return;
    const d = await res.json();
    const animateNum = (id, val) => {
      const el = document.getElementById(id);
      if (!el) return;
      const start = parseInt(el.textContent) || 0;
      const end   = val || 0;
      if (start === end) { el.textContent = end; return; }
      const dur = 600, startTime = performance.now();
      const step = now => {
        const p = Math.min((now - startTime) / dur, 1);
        el.textContent = Math.round(start + (end - start) * p);
        if (p < 1) requestAnimationFrame(step);
      };
      requestAnimationFrame(step);
    };
    animateNum("lsThreats", d.threats_blocked);
    animateNum("lsTotal",   d.total_checked);
    animateNum("lsSafe",    d.safe);
  } catch (_) {}
}

// ── INITIAL DATA ──────────────────────────────────────────
async function loadInitialData() {
  try {
    const [presetsRes, tipsRes] = await Promise.all([
      fetch("/api/presets"), fetch("/api/tips")
    ]);
    cachedPresets = await presetsRes.json();
    cachedTips    = await tipsRes.json();
  } catch (_) {}
  applyLanguage();
}

// ── BOOT ─────────────────────────────────────────────────
loadInitialData();
loadLiveStats();
initReveal();

// Keyboard shortcut: Escape closes menu
document.addEventListener("keydown", e => {
  if (e.key === "Escape") closeNav();
});
