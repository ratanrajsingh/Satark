/* Satark Digital Escrow / 20-Second Sanity Lock */

let lang = "en";
let activeCloneKey = "sbi";
let lockTimer = null;
let formUnlocked = false;

const CLONES = {
  sbi: {
    addr: "⚠ http://sbi-yono-kyc-update.xyz/login",
    host: "sbi-yono-kyc-update.xyz",
    brand: "SBI / OnlineSBI",
    official: "sbi.co.in",
    title: "State Bank of India — OnlineSBI KYC",
    lbl1: "Account / CIF Number",
    lbl2: "ATM PIN / 6-Digit OTP",
  },
  phonepe: {
    addr: "⚠ https://phonepe-cashback-win.top/claim",
    host: "phonepe-cashback-win.top",
    brand: "PhonePe",
    official: "phonepe.com",
    title: "PhonePe Rs 5,000 Cashback Claim",
    lbl1: "Registered Mobile / UPI ID",
    lbl2: "4-Digit or 6-Digit UPI PIN",
  },
  amazon: {
    addr: "⚠ https://arnazon-refund-desk.click/verify",
    host: "arnazon-refund-desk.click",
    brand: "Amazon",
    official: "amazon.in",
    title: "Amazon India Order Refund Desk",
    lbl1: "Email / Mobile Number",
    lbl2: "Card CVV / Bank OTP",
  },
};

function esc(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function scrollToSection(id) {
  document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
}
window.scrollToSection = scrollToSection;

// ── NAVBAR & SCROLL CHOREOGRAPHY ──────────────────────────
let lastScrollY = window.scrollY;
window.addEventListener(
  "scroll",
  () => {
    const curY = window.scrollY;
    document.body.classList.toggle("scrolling-up", curY < lastScrollY && curY > 30);
    lastScrollY = curY;
    document.getElementById("navbar").classList.toggle("scrolled", curY > 20);
    const docH = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
    const prog = document.getElementById("scrollProgress");
    if (prog) prog.style.width = `${Math.min(100, Math.max(0, (curY / docH) * 100))}%`;
    document.getElementById("scrollTopBtn")?.classList.toggle("show", curY > 220);
  },
  { passive: true }
);
document.getElementById("scrollTopBtn")?.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));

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
document.querySelectorAll(".nav-link[data-scroll]").forEach((b) => {
  b.addEventListener("click", () => {
    closeNav();
    scrollToSection(b.getAttribute("data-scroll"));
  });
});

// ── SIMULATOR SWITCHER ────────────────────────────────────
function loadClone(key) {
  activeCloneKey = key;
  const c = CLONES[key];
  formUnlocked = false;
  resetEscrow();
  document.querySelectorAll("#cloneSelector .mode-pill").forEach((p) => {
    p.classList.toggle("active", p.getAttribute("data-clone") === key);
  });
  document.getElementById("cloneAddr").textContent = c.addr;
  document.getElementById("cloneBrandTitle").textContent = c.title;
  document.getElementById("cloneLbl1").textContent = c.lbl1;
  document.getElementById("cloneLbl2").textContent = c.lbl2;
  document.getElementById("cloneInput1").value = "";
  document.getElementById("cloneInput2").value = "";
}

document.querySelectorAll("#cloneSelector .mode-pill").forEach((p) => {
  p.addEventListener("click", () => loadClone(p.getAttribute("data-clone")));
});

function resetEscrow() {
  if (lockTimer) clearInterval(lockTimer);
  lockTimer = null;
  document.getElementById("cloneFormWrap").classList.remove("blurred");
  document.getElementById("escrowOverlay").classList.add("hidden");
  document.getElementById("simSubmitBtn").disabled = false;
}

async function triggerSanityLock(fieldType) {
  if (formUnlocked || !document.getElementById("escrowOverlay").classList.contains("hidden")) return;
  const c = CLONES[activeCloneKey];

  document.getElementById("cloneFormWrap").classList.add("blurred");
  document.getElementById("simSubmitBtn").disabled = true;
  document.getElementById("escrowOverlay").classList.remove("hidden");

  document.getElementById("escrowHeadline").innerHTML =
    lang === "hi"
      ? `रुकें — आप अपना <span style="color:#fca5a5;">${esc(fieldType)}</span> असली <span style="color:#34d399;">${esc(c.official)}</span> पर नहीं, <span style="color:#f87171;">${esc(c.host)}</span> पर डाल रहे हैं!`
      : `STOP — You are typing ${esc(fieldType)} onto <span style="color:#f87171;">${esc(c.host)}</span>, NOT <span style="color:#34d399;">${esc(c.official)}</span>!`;

  let left = 20;
  const cntEl = document.getElementById("escrowCountdown");
  const ubtn = document.getElementById("escrowUnlockBtn");
  cntEl.textContent = "20";
  ubtn.disabled = true;
  ubtn.textContent = "Unlock in 20s";

  lockTimer = setInterval(() => {
    left -= 1;
    cntEl.textContent = String(Math.max(0, left));
    if (left <= 0) {
      clearInterval(lockTimer);
      ubtn.disabled = false;
      ubtn.textContent = "Unlock Form (Not Recommended)";
    } else {
      ubtn.textContent = `Unlock in ${left}s`;
    }
  }, 1000);

  try {
    await fetch("/api/sanity-lock/event", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        untrusted_host: c.host,
        page_url: `https://${c.host}/verify`,
        claimed_brand: c.brand,
        official_domain: c.official,
        field_type: fieldType,
        action_taken: "locked_submit",
        source: "simulator",
      }),
    });
    loadFeed();
  } catch (_) {}
}

document.getElementById("cloneInput1").addEventListener("input", (e) => {
  if (e.target.value.length >= 1) triggerSanityLock(CLONES[activeCloneKey].lbl1);
});
document.getElementById("cloneInput2").addEventListener("input", (e) => {
  if (e.target.value.length >= 1) triggerSanityLock(CLONES[activeCloneKey].lbl2);
});
document.getElementById("escrowAbortBtn").addEventListener("click", () => {
  document.getElementById("cloneInput1").value = "";
  document.getElementById("cloneInput2").value = "";
  formUnlocked = false;
  resetEscrow();
});
document.getElementById("escrowUnlockBtn").addEventListener("click", () => {
  formUnlocked = true;
  resetEscrow();
});

// ── LIVE TELEMETRY LOG ────────────────────────────────────
async function loadFeed() {
  try {
    const res = await fetch("/api/sanity-lock/feed");
    if (!res.ok) return;
    const d = await res.json();
    document.getElementById("slTotal").textContent = d.stats.total_locks || 0;
    document.getElementById("slSaved").textContent = d.stats.credentials_saved || 0;
    document.getElementById("slBrands").textContent = d.stats.brands_protected || 0;

    const list = document.getElementById("sanityLogList");
    if (!d.items.length) {
      list.innerHTML = `<div style="padding:36px 14px;text-align:center;color:var(--t3);font-size:0.84rem;">
        No keyboard-level freezes logged yet. Type into the simulator on the left (or visit a lookalike form with the Chrome Extension) to see live Sanity Lock logs.
      </div>`;
      return;
    }
    list.innerHTML = d.items
      .map(
        (it) => `
      <div class="log-row">
        <div class="log-top">
          <span class="log-host">🔒 Blocked on ${esc(it.untrusted_host)}</span>
          <span class="tag red">${esc(it.field_type)}</span>
        </div>
        <div style="color:var(--t2);line-height:1.45;">
          Claimed <strong>${esc(it.claimed_brand)}</strong> — Official site is <span class="log-real">${esc(it.official_domain)}</span>
        </div>
        <div style="font-size:0.72rem;color:var(--t3);margin-top:4px;">Source: ${esc(it.source)} · Action: Submit Frozen (20s Escrow)</div>
      </div>`
      )
      .join("");
  } catch (_) {}
}

document.getElementById("clearLocksBtn").addEventListener("click", async () => {
  await fetch("/api/sanity-lock/clear", { method: "DELETE" });
  loadFeed();
});

document.getElementById("langBtn").addEventListener("click", () => {
  lang = lang === "en" ? "hi" : "en";
  document.getElementById("langBtn").textContent = lang === "en" ? "हिंदी में देखें" : "Switch to English";
});

loadFeed();
setInterval(loadFeed, 3500);
