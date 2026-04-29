/**
 * kmerScan — Popup Script
 * Queries background for current tab URL check result
 */

const LABELS = {
  SAFE:   { text: "Sécurisé",    class: "safe"   },
  LOW:    { text: "Risque Faible", class: "low"   },
  MEDIUM: { text: "Risque Moyen", class: "medium" },
  HIGH:   { text: "Risque Élevé", class: "high"   },
};

const CATEGORY_FR = {
  momo_scam:       "Arnaque MoMo",
  fake_recruitment:"Faux Recrutement",
  phishing:        "Phishing",
  malware:         "Logiciel Malveillant",
  fake_govt:       "Usurpation Officielle",
  pyramid_scheme:  "Pyramide Financière",
  fake_promo:      "Fausse Promotion",
  unknown:         "Suspect",
};

async function getCurrentTabURL() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.url || null;
}

async function renderResult(url) {
  const content = document.getElementById("content");

  try {
    const result = await chrome.runtime.sendMessage({ type: "CHECK_URL", url });

    if (!result) {
      content.innerHTML = `
        <div class="status-card low">
          <div class="status-row">
            <div class="risk-dot"></div>
            <div class="risk-label">Hors ligne</div>
          </div>
          <div class="domain">Impossible de joindre l'API kmerScan</div>
        </div>`;
      return;
    }

    const label = LABELS[result.risk_label] || LABELS.SAFE;
    const category = CATEGORY_FR[result.threat_detail?.category] || "";
    const duration = result.check_duration_ms
      ? `Analyse: ${result.check_duration_ms}ms`
      : "";

    content.innerHTML = `
      <div class="status-card ${label.class}">
        <div class="status-row">
          <div class="risk-dot"></div>
          <div class="risk-label">${label.text}</div>
        </div>
        <div class="domain">${result.domain || new URL(url).hostname}</div>
        ${category ? `<div class="category-tag">${category}</div>` : ""}
        ${duration ? `<div class="duration">${duration} ${result.cached ? "· En cache" : ""}</div>` : ""}
      </div>`;

  } catch (err) {
    content.innerHTML = `
      <div class="status-card low">
        <div class="domain">Erreur: ${err.message}</div>
      </div>`;
  }
}

// Init
(async () => {
  const url = await getCurrentTabURL();
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
    document.getElementById("content").innerHTML = `
      <div class="loading">Page non analysable</div>`;
    return;
  }

  await renderResult(url);

  document.getElementById("recheck-btn").addEventListener("click", async () => {
    document.getElementById("content").innerHTML = `
      <div class="loading"><div class="spinner"></div> Analyse...</div>`;
    await renderResult(url);
  });

  document.getElementById("report-link").addEventListener("click", () => {
    chrome.runtime.sendMessage({
      type: "REPORT_URL",
      url,
      reason: "Reported from popup",
    }, (response) => {
      document.getElementById("report-link").textContent =
        response?.success ? "✅ Signalé !" : "❌ Erreur";
    });
  });
})();
