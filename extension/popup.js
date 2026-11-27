const API_BASE = "http://127.0.0.1:8000";
let lang = "en";
let lastData = null;

function renderPopupResult(data) {
  const box = document.getElementById("resultBox");
  box.style.display = "block";
  const badge = document.getElementById("verdictBadge");
  badge.className = `badge ${data.risk_level}`;
  badge.textContent = `${data.risk_labels[lang] || data.risk_level} — ${data.risk_score}/100`;

  const ul = document.getElementById("reasonsUl");
  ul.innerHTML = "";
  (data.reasons || []).slice(0, 4).forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r[lang] || r.en;
    ul.appendChild(li);
  });
}

async function checkText(text) {
  const trimmed = text.trim();
  if (!trimmed) return;
  const btn = document.getElementById("checkBtn");
  btn.textContent = "...";
  try {
    const res = await fetch(`${API_BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: trimmed, source: "extension-popup" }),
    });
    const data = await res.json();
    lastData = data;
    renderPopupResult(data);
  } catch (err) {
    const box = document.getElementById("resultBox");
    box.style.display = "block";
    document.getElementById("verdictBadge").textContent = "Backend Offline";
    document.getElementById("reasonsUl").innerHTML =
      "<li>Start Satark server on http://127.0.0.1:8000 first.</li>";
  } finally {
    btn.textContent = lang === "hi" ? "जांचें" : "Check Risk";
  }
}

document.getElementById("checkBtn").addEventListener("click", () => {
  checkText(document.getElementById("popupInput").value);
});

document.getElementById("scanTabBtn").addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (tabs[0] && tabs[0].url) {
      document.getElementById("popupInput").value = tabs[0].url;
      checkText(tabs[0].url);
    }
  });
});

document.getElementById("langBtn").addEventListener("click", () => {
  lang = lang === "en" ? "hi" : "en";
  document.getElementById("langBtn").textContent = lang === "en" ? "HI" : "EN";
  if (lastData) renderPopupResult(lastData);
});
