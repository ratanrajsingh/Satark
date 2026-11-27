const API_BASE = "http://127.0.0.1:8000";
const bypassedUrls = new Set();

function isLocalOrExtensionUrl(url) {
  return (
    !url ||
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("edge://") ||
    url.startsWith("about:") ||
    url.startsWith("http://127.0.0.1") ||
    url.startsWith("http://localhost")
  );
}

async function analyzeWithBackend(text, source = "extension") {
  const response = await fetch(`${API_BASE}/api/analyze`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, source }),
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "satark-check-selection",
    title: "Check with Satark (Phishing & Scam Shield)",
    contexts: ["selection", "link"],
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const targetText = info.linkUrl || info.selectionText;
  if (!targetText) return;
  try {
    const result = await analyzeWithBackend(targetText, "extension-context");
    const warningUrl = chrome.runtime.getURL(
      `warning.html?target=${encodeURIComponent(targetText)}&score=${result.risk_score}&level=${encodeURIComponent(
        result.risk_level
      )}&reasons=${encodeURIComponent(JSON.stringify(result.reasons))}&manual=1`
    );
    chrome.tabs.create({ url: warningUrl });
  } catch (err) {
    console.warn("Satark backend offline during context check:", err);
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "BYPASS_URL" && message.url) {
    bypassedUrls.add(message.url);
    sendResponse({ ok: true });
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const targetUrl = changeInfo.url;
  if (!targetUrl || isLocalOrExtensionUrl(targetUrl)) return;
  if (bypassedUrls.has(targetUrl)) return;

  try {
    const result = await analyzeWithBackend(targetUrl, "extension-guard");
    if (result.risk_level === "Dangerous" || result.risk_level === "Suspicious") {
      const warningUrl = chrome.runtime.getURL(
        `warning.html?target=${encodeURIComponent(targetUrl)}&score=${result.risk_score}&level=${encodeURIComponent(
          result.risk_level
        )}&reasons=${encodeURIComponent(JSON.stringify(result.reasons))}`
      );
      chrome.tabs.update(tabId, { url: warningUrl });
    }
  } catch (err) {
    // Fail open if local server is stopped so normal browsing isn't broken
  }
});
