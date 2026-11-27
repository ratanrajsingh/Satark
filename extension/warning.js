const params = new URLSearchParams(window.location.search);
const target = params.get("target") || "";
const score = params.get("score") || "0";
const level = params.get("level") || "Dangerous";
let reasons = [];
try {
  reasons = JSON.parse(params.get("reasons") || "[]");
} catch (e) {
  reasons = [];
}

let lang = "en";

function renderWarning() {
  const panel = document.getElementById("panel");
  if (level === "Suspicious") {
    panel.classList.add("suspicious");
  }

  document.getElementById("badge").textContent =
    lang === "hi"
      ? `सतर्क सुरक्षा चेतावनी • ${level} (${score}/100)`
      : `Satark Shield • ${level} (${score}/100)`;

  document.getElementById("headline").textContent =
    lang === "hi"
      ? "सावधान! यह लिंक फ़िशिंग या स्कैम हो सकता है।"
      : "Wait! This link may be a phishing or scam site.";

  document.getElementById("targetBox").textContent = target;
  document.getElementById("langBtn").textContent = lang === "hi" ? "Switch to English" : "हिंदी में देखें";
  document.getElementById("goBackBtn").textContent = lang === "hi" ? "सुरक्षित वापस जाएं" : "Go Back Safely";
  document.getElementById("proceedBtn").textContent =
    lang === "hi" ? "फिर भी खोलें (जोखिम भरा)" : "Open Anyway (Not Recommended)";

  const list = document.getElementById("reasonsList");
  list.innerHTML = "";
  reasons.forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r[lang] || r.en || "";
    list.appendChild(li);
  });
}

document.getElementById("langBtn").addEventListener("click", () => {
  lang = lang === "en" ? "hi" : "en";
  renderWarning();
});

document.getElementById("goBackBtn").addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.close();
  }
});

document.getElementById("proceedBtn").addEventListener("click", () => {
  if (!target.startsWith("http")) return;
  chrome.runtime.sendMessage({ type: "BYPASS_URL", url: target }, () => {
    window.location.href = target;
  });
});

renderWarning();
