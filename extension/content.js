/* Satark In-Page Guard + Digital Escrow / "20-Second Sanity Lock" Browser Shield
 * 1. Alerts on unencrypted HTTP pages asking for password/OTP/PIN.
 * 2. Watches keyboard input on untrusted pages claiming to be banks/brands:
 *    The moment a user starts typing sensitive credentials (OTP/PIN/CVV/Password/Email),
 *    Satark physically freezes the Submit button, blurs the form, and enforces a 20s Sanity Lock!
 */
(function () {
  const host = (window.location.hostname || "").toLowerCase();
  if (!host || host === "127.0.0.1" || host === "localhost") return;

  // ── 1. Existing HTTP Sensitive-Form Top Banner ──────────────
  if (window.location.protocol === "http:") {
    const hasPasswordInput = Boolean(document.querySelector('input[type="password"]'));
    const bodyText = (document.body ? document.body.innerText : "").toLowerCase();
    const asksSensitive = /(enter otp|upi pin|cvv|kyc update|atm pin|pan number)/.test(bodyText);
    if (hasPasswordInput || asksSensitive) {
      const banner = document.createElement("div");
      banner.style.cssText =
        "position:fixed;top:0;left:0;right:0;z-index:2147483645;background:#dc2626;color:#fff;padding:10px 16px;font-family:Segoe UI,sans-serif;font-size:14px;font-weight:700;display:flex;justify-content:space-between;align-items:center;box-shadow:0 4px 12px rgba(0,0,0,0.3);";
      banner.innerHTML =
        '<span>Satark Warning: This page is NOT encrypted (HTTP) and asks for sensitive login/OTP/PIN details!</span><button id="satark-dismiss" style="background:#fff;color:#dc2626;border:none;border-radius:6px;padding:4px 10px;font-weight:700;cursor:pointer;">Dismiss</button>';
      document.body.prepend(banner);
      document.getElementById("satark-dismiss")?.addEventListener("click", () => banner.remove());
    }
  }

  // ── 2. Digital Escrow / 20-Second Sanity Lock ───────────────
  const BRAND_RULES = [
    { official: "sbi.co.in", name: "SBI / OnlineSBI", keys: ["sbi", "onlinesbi", "yono", "state bank of india"] },
    { official: "hdfcbank.com", name: "HDFC Bank", keys: ["hdfc", "hdfcbank"] },
    { official: "icicibank.com", name: "ICICI Bank", keys: ["icici", "icicibank"] },
    { official: "axisbank.com", name: "Axis Bank", keys: ["axis bank", "axisbank"] },
    { official: "kotak.com", name: "Kotak Bank", keys: ["kotak"] },
    { official: "pnbindia.in", name: "Punjab National Bank", keys: ["pnb", "punjab national bank"] },
    { official: "paytm.com", name: "Paytm", keys: ["paytm"] },
    { official: "phonepe.com", name: "PhonePe", keys: ["phonepe"] },
    { official: "pay.google.com", name: "Google Pay", keys: ["gpay", "google pay"] },
    { official: "uidai.gov.in", name: "UIDAI / Aadhaar", keys: ["aadhaar", "uidai"] },
    { official: "incometax.gov.in", name: "Income Tax India", keys: ["income tax", "incometax", "efiling"] },
    { official: "indiapost.gov.in", name: "India Post", keys: ["india post", "indiapost"] },
    { official: "amazon.in", name: "Amazon", keys: ["amazon"] },
    { official: "flipkart.com", name: "Flipkart", keys: ["flipkart"] },
  ];

  const TRUSTED_SAFE_DOMAINS = [
    ...BRAND_RULES.map((b) => b.official),
    "onlinesbi.sbi",
    "amazon.com",
    "google.com",
    "accounts.google.com",
    "mail.google.com",
    "messages.google.com",
    "microsoft.com",
    "login.live.com",
    "github.com",
    "apple.com",
    "digilocker.gov.in",
    "rbi.org.in",
    "npci.org.in",
    "zomato.com",
    "swiggy.com",
    "bookmyshow.com",
    "razorpay.com",
    "airtel.in",
    "jio.com",
    "udemy.com",
    "coursera.org",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "vercel.com",
    "canva.com",
    "figma.com",
    "notion.so",
    "discord.com",
  ];

  const isRestrictedOfficial =
    host.endsWith(".bank.in") ||
    host.endsWith(".gov.in") ||
    host.endsWith(".nic.in") ||
    host.endsWith(".sbi") ||
    host.endsWith(".ac.in") ||
    host.endsWith(".edu.in");

  const isOfficialTrusted =
    isRestrictedOfficial ||
    TRUSTED_SAFE_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`));
  if (isOfficialTrusted) return;

  function detectImpersonatedBrand() {
    // Only check page title, main H1/H2 headings, and logo alt text — NOT random body copy
    // (e.g. a real ecommerce site listing "Pay via Paytm/HDFC" in footer must NOT trigger!)
    const logoAlts = Array.from(document.querySelectorAll('img[alt*="logo" i], img[src*="logo" i]'))
      .map((img) => img.getAttribute("alt") || "")
      .join(" ");
    const headings = Array.from(document.querySelectorAll("h1, h2"))
      .slice(0, 3)
      .map((h) => h.innerText || "")
      .join(" ");
    const blob = `${document.title || ""} ${logoAlts} ${headings}`.toLowerCase();

    for (const brand of BRAND_RULES) {
      if (brand.keys.some((kw) => new RegExp(`\\b${kw.replace(/\s+/g, "\\s+")}\\b`, "i").test(blob))) {
        return brand;
      }
    }
    if (/\.(xyz|top|tk|ml|ga|cf|gq|click|loan|win|vip|icu|buzz|web\.app|firebaseapp\.com)$/.test(host) || window.location.protocol === "http:") {
      return { official: "the official verified website", name: "Untrusted / Unverified Site" };
    }
    return null;
  }

  function classifySensitiveField(el) {
    if (!el || el.tagName !== "INPUT") return null;
    const type = (el.getAttribute("type") || "text").toLowerCase();
    const descriptor = `${type} ${el.name || ""} ${el.id || ""} ${el.placeholder || ""} ${el.getAttribute("aria-label") || ""}`.toLowerCase();
    if (type === "password") return "Password / PIN";
    if (/(otp|mpin|upi.?pin|atm.?pin)/.test(descriptor)) return "OTP / UPI PIN";
    if (/(cvv|cvc|card.?num|debit|credit)/.test(descriptor)) return "Card / CVV";
    if (/(aadhaar|pan|cif|account)/.test(descriptor)) return "Bank / Govt ID";
    if (type === "email" || /\bemail\b/.test(descriptor)) return "Email / Login";
    return null;
  }

  const unlockedForms = new WeakSet();
  let lockActive = false;

  function freezeFormAndShowEscrow(formEl, fieldLabel, brand) {
    if (lockActive || (formEl && unlockedForms.has(formEl))) return;
    lockActive = true;

    // 1. Physically blur form & disable every submit/button inside it
    const targetForm = formEl || document.body;
    const prevFilter = targetForm.style.filter;
    const prevPE = targetForm.style.pointerEvents;
    if (formEl) {
      formEl.style.transition = "filter 0.25s ease";
      formEl.style.filter = "blur(8px)";
      formEl.style.pointerEvents = "none";
      formEl.querySelectorAll('button, input[type="submit"], input[type="button"]').forEach((btn) => {
        btn.dataset.satarkPrevDisabled = btn.disabled ? "1" : "0";
        btn.disabled = true;
      });
    }

    // 2. Log intervention telemetry to Satark backend
    try {
      chrome.runtime.sendMessage({
        type: "SANITY_LOCK_EVENT",
        payload: {
          untrusted_host: host,
          page_url: window.location.href,
          claimed_brand: brand.name,
          official_domain: brand.official,
          field_type: fieldLabel,
          action_taken: "locked_submit",
          source: "extension",
        },
      });
    } catch {}

    // 3. Render 20-Second Sanity Lock Overlay
    const overlay = document.createElement("div");
    overlay.id = "satark-sanity-lock-overlay";
    overlay.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;background:rgba(3,6,14,0.86);backdrop-filter:blur(10px);display:flex;align-items:center;justify-content:center;padding:20px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;";
    overlay.innerHTML = `
      <div style="max-width:520px;width:100%;background:#0c111e;border:2px solid #ef4444;border-radius:20px;padding:28px;color:#f8fafc;box-shadow:0 28px 80px rgba(239,68,68,0.38);">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;">
          <span style="padding:4px 12px;border-radius:999px;background:rgba(239,68,68,0.18);border:1px solid rgba(239,68,68,0.45);color:#fca5a5;font-size:11px;font-weight:800;letter-spacing:0.08em;">🛡️ SATARK 20-SECOND SANITY LOCK</span>
          <span style="font-size:12px;color:#94a3b8;font-weight:600;">Form Frozen</span>
        </div>
        <h2 style="font-size:21px;font-weight:800;line-height:1.25;margin:0 0 10px;color:#fff;">
          STOP — You are typing ${fieldLabel} onto <span style="color:#f87171;">${host}</span>, NOT <span style="color:#34d399;">${brand.official}</span>!
        </h2>
        <p style="font-size:14px;color:#cbd5e1;line-height:1.6;margin:0 0 16px;">
          This page looks like <strong>${brand.name}</strong>, but its web address does not match their official domain.
          Satark blurred the form and physically froze the Submit button to stop credential theft.
        </p>
        <div style="background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.35);border-radius:12px;padding:12px 14px;margin-bottom:18px;font-size:13px;color:#fde68a;">
          ⏳ Sanity Cooling-Off Timer: <strong id="satark-lock-secs">20</strong>s remaining before manual unlock is even allowed.
        </div>
        <div style="display:flex;gap:10px;flex-wrap:wrap;">
          <button id="satark-leave-safe" style="flex:1;padding:12px 16px;border:none;border-radius:12px;background:#22c55e;color:#052e16;font-size:14px;font-weight:800;cursor:pointer;">← Leave This Site Safely</button>
          <button id="satark-unlock-btn" disabled style="padding:12px 14px;border:1px solid #475569;border-radius:12px;background:transparent;color:#64748b;font-size:13px;font-weight:600;cursor:not-allowed;">Unlock in 20s</button>
        </div>
      </div>
    `;
    document.body.appendChild(overlay);

    let remaining = 20;
    const secsEl = document.getElementById("satark-lock-secs");
    const unlockBtn = document.getElementById("satark-unlock-btn");
    const timer = setInterval(() => {
      remaining -= 1;
      if (secsEl) secsEl.textContent = String(Math.max(0, remaining));
      if (remaining <= 0) {
        clearInterval(timer);
        if (unlockBtn) {
          unlockBtn.disabled = false;
          unlockBtn.style.color = "#cbd5e1";
          unlockBtn.style.cursor = "pointer";
          unlockBtn.textContent = "Unlock Form (Not Recommended)";
        }
      } else if (unlockBtn) {
        unlockBtn.textContent = `Unlock in ${remaining}s`;
      }
    }, 1000);

    document.getElementById("satark-leave-safe")?.addEventListener("click", () => {
      clearInterval(timer);
      window.history.length > 1 ? window.history.back() : (window.location.href = "about:blank");
    });

    unlockBtn?.addEventListener("click", () => {
      if (remaining > 0) return;
      clearInterval(timer);
      if (formEl) {
        unlockedForms.add(formEl);
        formEl.style.filter = prevFilter;
        formEl.style.pointerEvents = prevPE;
        formEl.querySelectorAll('button, input[type="submit"], input[type="button"]').forEach((btn) => {
          btn.disabled = btn.dataset.satarkPrevDisabled === "1";
        });
      }
      overlay.remove();
      lockActive = false;
    });
  }

  document.addEventListener(
    "input",
    (e) => {
      const target = e.target;
      if (!(target instanceof HTMLInputElement) || !target.value) return;
      const fieldLabel = classifySensitiveField(target);
      if (!fieldLabel) return;
      const formEl = target.closest("form");
      if (formEl && unlockedForms.has(formEl)) return;
      const brand = detectImpersonatedBrand();
      if (brand) {
        freezeFormAndShowEscrow(formEl, fieldLabel, brand);
      }
    },
    true
  );

  document.addEventListener(
    "submit",
    (e) => {
      const formEl = e.target instanceof HTMLFormElement ? e.target : null;
      if (formEl && unlockedForms.has(formEl)) return;
      const brand = detectImpersonatedBrand();
      if (!brand || !formEl) return;
      const hasSensitive = Array.from(formEl.querySelectorAll("input")).some((i) => classifySensitiveField(i));
      if (hasSensitive) {
        e.preventDefault();
        e.stopPropagation();
        freezeFormAndShowEscrow(formEl, "Credentials / OTP", brand);
      }
    },
    true
  );
})();
