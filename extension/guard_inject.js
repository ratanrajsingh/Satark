/* Satark Live Guard for Google Messages Web (messages.google.com) & Gmail (mail.google.com)
 * 1. Scans unread inbox previews BEFORE opening -> stamps Red Dot (fraud/UPI/bank risk) or small Green Tick (safe).
 * 2. Scans ALL links (href / upi:// / .apk) integrated inside opened messages/emails and blocks dangerous one-tap traps.
 */
(function () {
  const HOST = window.location.hostname;
  const IS_GMAIL = HOST.includes("mail.google.com");
  const IS_GMESSAGES = HOST.includes("messages.google.com");
  if (!IS_GMAIL && !IS_GMESSAGES) return;

  const scanCache = new Map();
  let stats = { red: 0, green: 0 };

  function ensureStyles() {
    if (document.getElementById("satark-guard-styles")) return;
    const style = document.createElement("style");
    style.id = "satark-guard-styles";
    style.textContent = `
      .satark-row-badge {
        display: inline-flex; align-items: center; gap: 5px;
        margin-left: 6px; margin-right: 6px; vertical-align: middle;
        font-family: "Segoe UI", system-ui, sans-serif; z-index: 5;
      }
      .satark-red-dot {
        width: 11px; height: 11px; border-radius: 50%; display: inline-block;
        background: #ef4444; box-shadow: 0 0 8px rgba(239,68,68,0.95);
        border: 1.5px solid #fecaca; cursor: help;
      }
      .satark-red-pill {
        font-size: 10px; font-weight: 800; color: #fecaca;
        background: rgba(220,38,38,0.9); padding: 1px 6px; border-radius: 999px;
        letter-spacing: 0.03em;
      }
      .satark-green-tick {
        width: 15px; height: 15px; border-radius: 50%; display: inline-flex;
        align-items: center; justify-content: center;
        background: rgba(34,197,94,0.16); border: 1px solid rgba(34,197,94,0.45);
        color: #16a34a; font-size: 10px; font-weight: 900; line-height: 1;
      }
      .satark-danger-link {
        background: rgba(239,68,68,0.16) !important;
        border: 1.5px solid #ef4444 !important;
        border-radius: 6px !important;
        padding: 1px 6px !important;
        color: #b91c1c !important;
        text-decoration: line-through !important;
      }
      .satark-link-tag {
        display: inline-block; margin-left: 5px; padding: 1px 6px; border-radius: 999px;
        background: #dc2626; color: #fff; font-size: 10px; font-weight: 800;
        font-family: "Segoe UI", system-ui, sans-serif; vertical-align: middle;
      }
      #satark-floating-pill {
        position: fixed; bottom: 16px; right: 16px; z-index: 2147483640;
        background: #0b1020; color: #f1f5f9; border: 1px solid rgba(96,165,250,0.35);
        border-radius: 999px; padding: 7px 14px; font-family: "Segoe UI", system-ui, sans-serif;
        font-size: 12px; font-weight: 600; display: flex; align-items: center; gap: 10px;
        box-shadow: 0 10px 28px rgba(0,0,0,0.45);
      }
      #satark-floating-pill a { color: #60a5fa; text-decoration: none; font-weight: 700; }
      #satark-click-warn {
        position: fixed; inset: 0; z-index: 2147483647; background: rgba(0,0,0,0.74);
        display: flex; align-items: center; justify-content: center; padding: 18px;
        font-family: "Segoe UI", system-ui, sans-serif;
      }
      .satark-modal {
        max-width: 450px; width: 100%; background: #0f172a; color: #f8fafc;
        border: 2px solid #ef4444; border-radius: 16px; padding: 22px;
        box-shadow: 0 24px 60px rgba(239,68,68,0.3);
      }
    `;
    document.head.appendChild(style);
  }

  function extractEmbeddedLinks(containerEl) {
    if (!containerEl) return [];
    const links = [];
    containerEl.querySelectorAll("a[href]").forEach((a) => {
      const href = (a.getAttribute("href") || "").trim();
      if (href && !href.startsWith("#") && !href.startsWith("https://messages.google.com") && !href.startsWith("https://mail.google.com")) {
        links.push(href);
      }
    });
    return [...new Set(links)].slice(0, 8);
  }

  function updateFloatingPill() {
    ensureStyles();
    let pill = document.getElementById("satark-floating-pill");
    if (!pill) {
      pill = document.createElement("div");
      pill.id = "satark-floating-pill";
      document.body.appendChild(pill);
    }
    pill.innerHTML = `
      <span>🛡 Satark Guard</span>
      <span style="color:#f87171;">● ${stats.red}</span>
      <span style="color:#4ade80;">✓ ${stats.green}</span>
      <a href="http://127.0.0.1:8000/guard" target="_blank" rel="noopener">Open Guard ↗</a>
    `;
  }

  function recomputeStats() {
    let red = 0;
    let green = 0;
    scanCache.forEach((v) => {
      if (v.guard_badge === "red_dot") red += 1;
      else green += 1;
    });
    stats = { red, green };
    updateFloatingPill();
  }

  function showPreOpenWarning(titleText, sender, reasons, onProceed) {
    const existing = document.getElementById("satark-click-warn");
    if (existing) existing.remove();
    const wrap = document.createElement("div");
    wrap.id = "satark-click-warn";
    const reasonText = reasons?.[0]?.en || "High risk of UPI payment trap, bank KYC phishing, or malware link.";
    wrap.innerHTML = `
      <div class="satark-modal">
        <div style="font-size:13px;font-weight:800;color:#f87171;margin-bottom:6px;">🔴 SATARK SCAM &amp; PAYMENT SHIELD</div>
        <div style="font-size:17px;font-weight:700;margin-bottom:8px;">${titleText}</div>
        <div style="font-size:13px;color:#cbd5e1;margin-bottom:10px;"><strong>Target:</strong> ${String(sender).replace(/</g, "&lt;")}</div>
        <div style="font-size:13px;color:#fecaca;background:rgba(239,68,68,0.14);padding:10px;border-radius:10px;margin-bottom:16px;">${reasonText.replace(/</g, "&lt;")}</div>
        <div style="display:flex;gap:10px;">
          <button id="satark-stay-safe" style="flex:1;padding:10px;border:none;border-radius:10px;background:#22c55e;color:#052e16;font-weight:800;cursor:pointer;">Stay Safe (Block)</button>
          <button id="satark-open-risk" style="padding:10px 14px;border:1px solid #475569;border-radius:10px;background:transparent;color:#94a3b8;font-weight:600;cursor:pointer;">Proceed Anyway</button>
        </div>
      </div>
    `;
    document.body.appendChild(wrap);
    document.getElementById("satark-stay-safe").addEventListener("click", () => wrap.remove());
    document.getElementById("satark-open-risk").addEventListener("click", () => {
      wrap.remove();
      onProceed();
    });
  }

  function stampBadge(targetEl, result, sender) {
    if (!targetEl) return;
    let holder = targetEl.querySelector(".satark-row-badge");
    if (!holder) {
      holder = document.createElement("span");
      holder.className = "satark-row-badge";
      targetEl.appendChild(holder);
    }

    if (result.guard_badge === "red_dot") {
      const tip = result.reasons?.[0]?.en || "Fraud / UPI scam risk — delete without opening";
      holder.innerHTML = `<span class="satark-red-dot" title="${tip.replace(/"/g, "")}"></span><span class="satark-red-pill">DANGER</span>`;
      targetEl.dataset.satarkGuard = "red_dot";
      if (!targetEl.dataset.satarkBound) {
        targetEl.dataset.satarkBound = "1";
        targetEl.addEventListener(
          "click",
          (e) => {
            if (targetEl.dataset.satarkAllowOnce === "1") {
              targetEl.dataset.satarkAllowOnce = "";
              return;
            }
            if (targetEl.dataset.satarkGuard === "red_dot") {
              e.preventDefault();
              e.stopPropagation();
              showPreOpenWarning("Do not open — integrated fraud link or UPI trap detected!", sender, result.reasons, () => {
                targetEl.dataset.satarkAllowOnce = "1";
                targetEl.click();
              });
            }
          },
          true
        );
      }
    } else {
      holder.innerHTML = `<span class="satark-green-tick" title="Satark Safe — non-scam message">✓</span>`;
      targetEl.dataset.satarkGuard = "green_tick";
    }
  }

  function scanRow(rowEl, payload, badgeHostEl) {
    const linksSig = (payload.embedded_links || []).join(",");
    const sig = `${payload.channel}::${payload.sender}::${payload.subject || ""}::${payload.text}::${linksSig}`.slice(0, 320);
    if (!payload.text || payload.text.length < 3) return;
    if (rowEl.dataset.satarkSig === sig) return;
    rowEl.dataset.satarkSig = sig;

    if (scanCache.has(sig)) {
      stampBadge(badgeHostEl || rowEl, scanCache.get(sig), payload.sender);
      return;
    }

    chrome.runtime.sendMessage({ type: "GUARD_SCAN", payload }, (res) => {
      if (chrome.runtime.lastError || !res) return;
      scanCache.set(sig, res);
      stampBadge(badgeHostEl || rowEl, res, payload.sender);
      recomputeStats();
    });
  }

  function guardIntegratedLinksInsideBody(containersSelector, channel) {
    document.querySelectorAll(containersSelector).forEach((container) => {
      const containerText = (container.innerText || "").slice(0, 600);
      container.querySelectorAll("a[href]").forEach((anchor) => {
        const href = (anchor.getAttribute("href") || "").trim();
        if (!href || href.startsWith("#") || href.startsWith("mailto:")) return;
        if (href.includes("messages.google.com") || href.includes("mail.google.com") || href.includes("127.0.0.1:8000")) return;
        if (anchor.dataset.satarkHrefChecked === href) return;
        anchor.dataset.satarkHrefChecked = href;

        const payload = {
          channel,
          sender: "Embedded Link",
          text: `${containerText} ${anchor.innerText || ""}`.trim(),
          embedded_links: [href],
          save: false,
        };
        chrome.runtime.sendMessage({ type: "GUARD_SCAN", payload }, (res) => {
          if (chrome.runtime.lastError || !res) return;
          if (res.guard_badge === "red_dot") {
            anchor.classList.add("satark-danger-link");
            if (!anchor.nextElementSibling || !anchor.nextElementSibling.classList.contains("satark-link-tag")) {
              const tag = document.createElement("span");
              tag.className = "satark-link-tag";
              tag.textContent = "⛔ SATARK BLOCKED";
              anchor.insertAdjacentElement("afterend", tag);
            }
            anchor.addEventListener(
              "click",
              (e) => {
                if (anchor.dataset.satarkAllowLink === "1") {
                  anchor.dataset.satarkAllowLink = "";
                  return;
                }
                e.preventDefault();
                e.stopPropagation();
                showPreOpenWarning("Dangerous integrated link blocked before money/data loss!", href, res.reasons, () => {
                  anchor.dataset.satarkAllowLink = "1";
                  window.open(href, "_blank", "noopener");
                });
              },
              true
            );
          }
        });
      });
    });
  }

  function scanGoogleMessages() {
    const rows = document.querySelectorAll(
      'mws-conversation-list-item, [data-e2e-conversation], a[href*="/conversations/"]'
    );
    rows.forEach((row) => {
      const senderEl = row.querySelector('[data-e2e-conversation-name], .name, h3, span[dir="auto"]');
      const snippetEl = row.querySelector('[data-e2e-conversation-snippet], .snippet, mws-conversation-snippet');
      const sender = (senderEl ? senderEl.innerText : "").trim() || "SMS Contact";
      const snippet = (snippetEl ? snippetEl.innerText : row.innerText || "").trim();
      if (!snippet) return;
      const embedded_links = extractEmbeddedLinks(row);
      scanRow(row, { channel: "google_messages", sender, text: snippet, embedded_links }, senderEl || row);
    });
    guardIntegratedLinksInsideBody("mws-message-wrapper, mws-messages-list, main", "google_messages");
  }

  function scanGmail() {
    const rows = document.querySelectorAll("tr.zA");
    rows.forEach((row) => {
      const senderNode = row.querySelector(".yW span[email], .yW .zF, .yW .yP");
      const senderEmail = senderNode?.getAttribute("email") || "";
      const senderName = (senderNode?.innerText || "").trim();
      const sender = senderEmail ? `${senderName} <${senderEmail}>` : senderName || "Email Sender";
      const subj = (row.querySelector(".bog, .bqe")?.innerText || "").trim();
      const snip = (row.querySelector(".y2")?.innerText || "").replace(/^\s*-\s*/, "").trim();
      const combined = `${subj} ${snip}`.trim();
      if (!combined) return;
      const embedded_links = extractEmbeddedLinks(row);
      const hostTarget = row.querySelector(".yX") || row.querySelector(".a4W") || row;
      scanRow(row, { channel: "gmail", sender, subject: subj, text: snip || subj, embedded_links }, hostTarget);
    });
    guardIntegratedLinksInsideBody(".a3s.aiL, .ii.gt", "gmail");
  }

  function runScanPass() {
    ensureStyles();
    updateFloatingPill();
    if (IS_GMESSAGES) scanGoogleMessages();
    if (IS_GMAIL) scanGmail();
  }

  let debounceTimer = null;
  const observer = new MutationObserver(() => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(runScanPass, 450);
  });

  observer.observe(document.body, { childList: true, subtree: true });
  setTimeout(runScanPass, 1200);
  setInterval(runScanPass, 4000);
})();
