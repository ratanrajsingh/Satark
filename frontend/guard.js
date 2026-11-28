/* Satark Message, Gmail & UPI Guard Standalone App (Apple-dark UI) */

let lang = "en";
let badgeFilter = "all";
let lastManualResult = null;

const GUARD_I18N = {
  en: {
    langBtn: "हिंदी में देखें",
    navOverview: "Guard Overview",
    navInbox: "Live Protected Inbox",
    navUpi: "UPI & Link Scanner",
    navHow: "How Live Sync Works",
    livePill: "Google Messages · Gmail · UPI Guard Active",
    heroLine1: "Spot scams before",
    heroLine2: "you ever tap open.",
    heroDesc:
      "Real-time Chrome guard for Google Messages Web & Gmail. Integrated fraud links, UPI collect traps, and .apk lures get a 🔴 Red Dot so you delete safely — while normal chats keep a quiet ✓ Green Tick.",
    ctaStart: "Open Live Guard",
    statRed: "🔴 Red Dot Blocked",
    statGreen: "✓ Green Tick Safe",
    statTotal: "Total Guarded",
    inboxTitle: "Live Protected Inbox (Messages & Gmail)",
    upiTitle: "UPI Deep-Link & Pre-Open Scanner",
    lblChannel: "Source",
    lblSender: "Sender / Email (Optional)",
    lblMessage: "Paste SMS, Email Preview, or UPI Link (upi://pay?...)",
    sampleHint: "Test realistic examples →",
    guardNote: "Checks UPI traps, APKs, and integrated links with zero false alarms on normal chats.",
    scanBtn: "🛡 Scan Before Opening",
    scanningBtn: "Scanning...",
    howEyebrow: "Real Protection · Zero Fake Data",
    howHeading: "How Live Google Messages & Gmail Guard Works",
    step1Title: "Enable Satark Extension",
    step1Desc:
      "Open chrome://extensions and click Reload on Satark. No Google passwords or third-party cloud access required.",
    step2Title: "Open Messages Web or Gmail",
    step2Desc:
      "Sign in with your Google account at messages.google.com/web or mail.google.com — Satark watches previews automatically.",
    step3Title: "🔴 Red Dot Before You Click",
    step3Desc:
      "Fraud/UPI traps get a glowing 🔴 Red Dot & click blocker; normal everyday chats get a quiet ✓ Green Tick.",
  },
  hi: {
    langBtn: "Switch to English",
    navOverview: "गार्ड ओवरव्यू",
    navInbox: "लाइव सुरक्षित इनबॉक्स",
    navUpi: "UPI और लिंक स्कैनर",
    navHow: "लाइव सुरक्षा कैसे काम करती है",
    livePill: "Google Messages · Gmail · UPI गार्ड सक्रिय",
    heroLine1: "संदेश खोलने से पहले ही",
    heroLine2: "ठगी को पहचानें।",
    heroDesc:
      "Google Messages Web और Gmail के लिए रियल-टाइम सुरक्षा। खतरनाक लिंक, UPI कैशबैक जाल और .apk वायरस पर 🔴 लाल बिंदु दिखता है ताकि आप बिना खोले डिलीट करें, और सामान्य चैट पर छोटा ✓ हरा टिक।",
    ctaStart: "लाइव गार्ड खोलें",
    statRed: "🔴 लाल बिंदु (खतरा)",
    statGreen: "✓ हरा टिक (सुरक्षित)",
    statTotal: "कुल जांचे गए",
    inboxTitle: "लाइव सुरक्षित इनबॉक्स (Messages और Gmail)",
    upiTitle: "UPI लिंक और प्री-ओपन स्कैनर",
    lblChannel: "स्रोत",
    lblSender: "भेजने वाला / ईमेल (वैकल्पिक)",
    lblMessage: "SMS, ईमेल या UPI लिंक (upi://pay?...) यहाँ पेस्ट करें",
    sampleHint: "उदाहरण आज़माएं →",
    guardNote: "UPI जाल, APK और छिपे लिंक की जांच — सामान्य संदेशों पर कोई गलत अलर्ट नहीं।",
    scanBtn: "🛡 खोलने से पहले जांचें",
    scanningBtn: "जांच हो रही है...",
    howEyebrow: "असली सुरक्षा · कोई नकली डेटा नहीं",
    howHeading: "Google Messages और Gmail गार्ड कैसे काम करता है",
    step1Title: "Satark एक्सटेंशन चालू करें",
    step1Desc: "chrome://extensions खोलें और Satark पर Reload दबाएं। किसी पासवर्ड की ज़रूरत नहीं।",
    step2Title: "Messages Web या Gmail खोलें",
    step2Desc: "अपने Google अकाउंट से messages.google.com/web या mail.google.com खोलें — Satark अपने-आप जांच करेगा।",
    step3Title: "क्लिक करने से पहले 🔴 लाल बिंदु",
    step3Desc: "धोखाधड़ी/UPI जाल पर 🔴 लाल बिंदु और क्लिक ब्लॉक; सामान्य संदेशों पर छोटा ✓ हरा टिक।",
  },
};

const SAMPLES = {
  upi_trap: {
    channel: "google_messages",
    sender: "VM-REWARD",
    text: "Congratulations! You won Rs 5,000 PhonePe cashback. Click to receive money now: upi://pay?pa=reward.claim@okaxis&pn=PhonePe%20Cashback&am=5000&tn=Cashback%20Claim",
  },
  apk_sms: {
    channel: "google_messages",
    sender: "+91-98104-55219",
    text: "URGENT: Your SBI YONO account will be blocked tonight. Download SBI_KYC_Update.apk immediately at http://sbi-kyc-update.xyz",
  },
  gmail_spoof: {
    channel: "gmail",
    sender: "HDFC Bank Alert <hdfc-kyc-desk@gmail.com>",
    text: "Subject: PAN Card Suspended — Verify at https://hdfc-pan-verify.click within 24 hours or netbanking will be deactivated.",
  },
  normal_chat: {
    channel: "google_messages",
    sender: "Rohan (College)",
    text: "Bro class is in lab 3 at 10:30 AM today, bring your laptop charger.",
  },
};

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function channelLabel(ch) {
  if (ch === "google_messages") return "💬 Google Messages";
  if (ch === "gmail") return "📧 Gmail";
  return "💳 UPI / Manual";
}

function scrollToSection(id) {
  const el = document.getElementById(id);
  if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
}
window.scrollToSection = scrollToSection;

// ── HAMBURGER & NAVBAR ────────────────────────────────────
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
document.querySelectorAll(".nav-link[data-scroll]").forEach((btn) => {
  btn.addEventListener("click", () => {
    closeNav();
    scrollToSection(btn.getAttribute("data-scroll"));
  });
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeNav();
});
let lastScrollY = window.scrollY;
window.addEventListener(
  "scroll",
  () => {
    const curY = window.scrollY;
    const scrollingUp = curY < lastScrollY;
    lastScrollY = curY;

    document.body.classList.toggle("scrolling-up", scrollingUp && curY > 30);
    document.getElementById("navbar").classList.toggle("scrolled", curY > 20);

    const docH = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const pct = Math.min(100, Math.max(0, (curY / docH) * 100));
    const prog = document.getElementById("scrollProgress");
    if (prog) prog.style.width = `${pct}%`;

    const topBtn = document.getElementById("scrollTopBtn");
    if (topBtn) topBtn.classList.toggle("show", curY > 240);

    const b1 = document.querySelector(".hero-blob-1");
    const b2 = document.querySelector(".hero-blob-2");
    if (b1) b1.style.transform = `translate3d(0, ${Math.min(120, curY * 0.14)}px, 0)`;
    if (b2) b2.style.transform = `translate3d(0, ${Math.max(-100, -curY * 0.12)}px, 0)`;
  },
  { passive: true }
);

const scrollTopBtn = document.getElementById("scrollTopBtn");
if (scrollTopBtn) {
  scrollTopBtn.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));
}

function setGuardChannel(ch) {
  const hiddenInput = document.getElementById("scanChannel");
  if (hiddenInput) hiddenInput.value = ch;
  document.querySelectorAll("#guardSourceDock .mode-pill").forEach((p) => {
    p.classList.toggle("active", p.getAttribute("data-channel") === ch);
  });
}

document.querySelectorAll("#guardSourceDock .mode-pill").forEach((pill) => {
  pill.addEventListener("click", () => setGuardChannel(pill.getAttribute("data-channel")));
});

// ── SCROLL REVEAL ─────────────────────────────────────────
let revealObs = null;
function initReveal() {
  if (revealObs) revealObs.disconnect();
  revealObs = new IntersectionObserver(
    (entries) => {
      entries.forEach((e) => {
        if (e.isIntersecting) {
          e.target.classList.add("visible");
        } else {
          e.target.classList.remove("visible");
        }
      });
    },
    { threshold: 0.1, rootMargin: "0px 0px -30px 0px" }
  );
  document.querySelectorAll(".reveal").forEach((el) => revealObs.observe(el));
}

// ── LANGUAGE ──────────────────────────────────────────────
function applyLanguage() {
  const dict = GUARD_I18N[lang];
  document.querySelectorAll("[data-gi18n]").forEach((el) => {
    const k = el.getAttribute("data-gi18n");
    if (dict[k] !== undefined) el.textContent = dict[k];
  });
  document.getElementById("langBtn").textContent = dict.langBtn;
  document.getElementById("runGuardBtn").textContent = dict.scanBtn;
}

// ── ANIMATED COUNTERS ─────────────────────────────────────
function animateStat(id, target) {
  const el = document.getElementById(id);
  if (!el) return;
  const start = parseInt(el.textContent, 10) || 0;
  const end = target || 0;
  if (start === end) {
    el.textContent = end;
    return;
  }
  const dur = 450;
  const t0 = performance.now();
  const step = (now) => {
    const p = Math.min((now - t0) / dur, 1);
    el.textContent = Math.round(start + (end - start) * p);
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

// ── FEED RENDER ───────────────────────────────────────────
function renderFeed(data) {
  animateStat("cntRed", data.stats.red_dot || 0);
  animateStat("cntGreen", data.stats.green_tick || 0);
  animateStat("cntTotal", data.stats.total || 0);

  const list = document.getElementById("feedList");
  if (!data.items.length) {
    list.innerHTML = `<div class="guard-empty">${
      lang === "hi"
        ? "अभी कोई स्कैन किया गया संदेश नहीं है। Chrome में <strong>messages.google.com/web</strong> या <strong>mail.google.com</strong> खोलें या दाईं ओर किसी संदेश/UPI लिंक की जांच करें।"
        : "No scanned messages yet. Open <strong>messages.google.com/web</strong> or <strong>mail.google.com</strong> in Chrome (with Satark Extension), or test a message / UPI link on the right."
    }</div>`;
    return;
  }

  list.innerHTML = data.items
    .map((item) => {
      const isRed = item.guard_badge === "red_dot";
      const marker = isRed
        ? `<div class="dot-marker" title="Fraud / Scam Risk"></div>`
        : `<div class="tick-marker" title="Safe">✓</div>`;
      const hint = item.action_hint?.[lang] || item.action_hint?.en || "";
      const topReason = item.reasons?.[0]?.[lang] || item.reasons?.[0]?.en || "";
      return `
        <div class="feed-item ${item.guard_badge}">
          ${marker}
          <div class="item-main">
            <div class="item-top">
              <span class="item-sender">${esc(item.sender || "Unknown Sender")}</span>
              <div class="item-tags">
                <span class="tag">${channelLabel(item.channel)}</span>
                <span class="tag">${esc(item.category)}</span>
                <span class="tag ${isRed ? "red" : "green"}">
                  ${isRed ? `🔴 Risk ${item.risk_score}/100` : `✓ Safe (${item.risk_score}/100)`}
                </span>
              </div>
            </div>
            <div class="item-preview">${esc(item.preview)}</div>
            <div class="item-foot">
              <span class="item-hint ${isRed ? "red" : "green"}">${esc(isRed ? topReason || hint : hint)}</span>
              <div class="item-btns">
                <button class="mini-btn" data-inspect="${item.id}" type="button">${lang === "hi" ? "विवरण" : "Inspect Safely"}</button>
                <button class="mini-btn del" data-delete="${item.id}" type="button">${lang === "hi" ? "डिलीट" : "Delete"}</button>
              </div>
            </div>
          </div>
        </div>
      `;
    })
    .join("");

  list.querySelectorAll("[data-delete]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete");
      await fetch(`/api/guard/item/${id}`, { method: "DELETE" });
      loadFeed();
    });
  });

  list.querySelectorAll("[data-inspect]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = Number(btn.getAttribute("data-inspect"));
      const item = data.items.find((x) => x.id === id);
      if (item) {
        renderManualVerdict(item);
        scrollToSection("guard-scanner-panel");
      }
    });
  });
}

function renderManualVerdict(res) {
  lastManualResult = res;
  const box = document.getElementById("verdictBox");
  const isRed = res.guard_badge === "red_dot";
  box.className = `verdict-card ${res.guard_badge}`;
  box.classList.remove("hidden");

  const upiLinks = res.upi_details?.upi_links || [];
  const vpas = res.upi_details?.vpas || [];

  let upiHtml = "";
  if (upiLinks.length) {
    const u = upiLinks[0];
    upiHtml = `
      <div class="upi-box">
        <strong style="color:#fca5a5;">💳 Decoded UPI Payment Intent (Read Before Paying!)</strong>
        <div class="upi-grid">
          <span class="upi-k">Payee VPA:</span><span class="upi-v">${esc(u.pa || "—")}</span>
          <span class="upi-k">Payee Name:</span><span class="upi-v">${esc(u.pn || "—")}</span>
          <span class="upi-k">Amount:</span><span class="upi-v">${esc(u.am ? `₹${u.am} (${u.cu})` : "User entered")}</span>
          <span class="upi-k">Note:</span><span class="upi-v">${esc(u.tn || "—")}</span>
        </div>
      </div>
    `;
  } else if (vpas.length) {
    upiHtml = `
      <div class="upi-box">
        <strong>💳 Detected UPI IDs:</strong> ${vpas.map((v) => `<code>${esc(v)}</code>`).join(", ")}
      </div>
    `;
  }

  const reasons = (res.reasons || [])
    .slice(0, 4)
    .map((r) => `<li>• ${esc(r[lang] || r.en || "")}</li>`)
    .join("");

  box.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;">
      <div style="display:flex;align-items:center;gap:11px;">
        ${isRed ? `<div class="dot-marker" style="margin:0;"></div>` : `<div class="tick-marker" style="margin:0;">✓</div>`}
        <div>
          <strong style="color:${isRed ? "var(--red)" : "var(--green)"};font-size:0.96rem;">
            ${esc(res.badge_label?.[lang] || res.badge_label?.en || (isRed ? "Fraud Risk" : "Safe"))}
          </strong>
          <div style="font-size:0.75rem;color:var(--t3);margin-top:2px;">${esc(res.category || "")} · Risk Score ${res.risk_score}/100</div>
        </div>
      </div>
    </div>
    ${upiHtml}
    <ul class="reasons-ul">${reasons}</ul>
  `;
}

async function loadFeed() {
  try {
    const q = badgeFilter !== "all" ? `?badge=${encodeURIComponent(badgeFilter)}` : "";
    const res = await fetch(`/api/guard/feed${q}`);
    if (!res.ok) return;
    const data = await res.json();
    renderFeed(data);
  } catch (_) {}
}

async function runManualGuardScan() {
  const channel = document.getElementById("scanChannel").value;
  const sender = document.getElementById("scanSender").value.trim();
  const text = document.getElementById("scanText").value.trim();
  if (!text) return;

  const btn = document.getElementById("runGuardBtn");
  btn.disabled = true;
  btn.textContent = GUARD_I18N[lang].scanningBtn;
  try {
    const res = await fetch("/api/guard/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ channel, sender, text, save: true }),
    });
    if (!res.ok) throw new Error("Scan failed");
    const data = await res.json();
    renderManualVerdict(data);
    loadFeed();
  } catch (_) {
    alert("Could not reach Satark server.");
  } finally {
    btn.disabled = false;
    btn.textContent = GUARD_I18N[lang].scanBtn;
  }
}

document.getElementById("runGuardBtn").addEventListener("click", runManualGuardScan);

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const s = SAMPLES[btn.getAttribute("data-sample")];
    if (!s) return;
    setGuardChannel(s.channel);
    document.getElementById("scanSender").value = s.sender;
    document.getElementById("scanText").value = s.text;
    runManualGuardScan();
  });
});

document.querySelectorAll(".fbtn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".fbtn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    badgeFilter = btn.getAttribute("data-filter");
    loadFeed();
  });
});

document.getElementById("clearFeedBtn").addEventListener("click", async () => {
  await fetch("/api/guard/clear", { method: "DELETE" });
  loadFeed();
});

document.getElementById("langBtn").addEventListener("click", () => {
  lang = lang === "en" ? "hi" : "en";
  applyLanguage();
  loadFeed();
  if (lastManualResult) renderManualVerdict(lastManualResult);
});

applyLanguage();
initReveal();
loadFeed();
setInterval(loadFeed, 3500);
