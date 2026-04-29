/**
 * kmerScan — Content Script
 * Injects Shadow DOM notification for LOW risk URLs
 * Runs at document_start to catch early navigations
 */

(async function kmerScanContent() {
  // Only run in main frame
  if (window.self !== window.top) return;

  // Query background for any pending LOW risk data for this tab
  let riskData = null;
  try {
    riskData = await chrome.runtime.sendMessage({ type: "GET_LOW_RISK" });
  } catch {
    return; // Extension context invalidated
  }

  if (!riskData) return;

  // ── Shadow DOM Notification ───────────────────────────────────────────────
  injectLowRiskBanner(riskData);
})();

function injectLowRiskBanner(data) {
  // Use Shadow DOM to isolate styles from host page
  const host = document.createElement("div");
  host.id = "kmerscan-shadow-host";
  host.style.cssText = `
    position: fixed;
    top: 16px;
    right: 16px;
    z-index: 2147483647;
    font-family: sans-serif;
  `;

  const shadow = host.attachShadow({ mode: "closed" });

  const style = document.createElement("style");
  style.textContent = `
    .banner {
      background: #fff3cd;
      border: 2px solid #f0ad4e;
      border-radius: 10px;
      padding: 14px 18px;
      max-width: 340px;
      box-shadow: 0 4px 20px rgba(0,0,0,0.18);
      animation: slideIn 0.3s cubic-bezier(0.16,1,0.3,1);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    @keyframes slideIn {
      from { transform: translateX(120%); opacity: 0; }
      to   { transform: translateX(0);   opacity: 1; }
    }
    .header {
      display: flex;
      align-items: center;
      gap: 8px;
      font-weight: 700;
      font-size: 13px;
      color: #856404;
    }
    .icon { font-size: 20px; }
    .body { font-size: 12px; color: #555; line-height: 1.5; }
    .category {
      display: inline-block;
      background: #f0ad4e22;
      color: #856404;
      border-radius: 4px;
      padding: 1px 6px;
      font-size: 11px;
      font-weight: 600;
    }
    .actions {
      display: flex;
      gap: 8px;
      margin-top: 2px;
    }
    .btn {
      flex: 1;
      padding: 6px 10px;
      border: none;
      border-radius: 6px;
      font-size: 11px;
      font-weight: 600;
      cursor: pointer;
      transition: opacity 0.15s;
    }
    .btn:hover { opacity: 0.85; }
    .btn-dismiss { background: #e9ecef; color: #555; }
    .btn-report  { background: #f0ad4e; color: #fff; }
    .close {
      position: absolute;
      top: 10px;
      right: 12px;
      cursor: pointer;
      font-size: 16px;
      color: #999;
      background: none;
      border: none;
      line-height: 1;
    }
  `;

  const categoryLabels = {
    fake_promo: "Fausse promo",
    momo_scam: "Arnaque MoMo",
    fake_recruitment: "Faux recrutement",
    phishing: "Phishing",
    fake_govt: "Faux site officiel",
    pyramid_scheme: "Pyramide financière",
    unknown: "Suspect",
  };

  const catLabel = categoryLabels[data.category] || "Suspect";

  const banner = document.createElement("div");
  banner.className = "banner";
  banner.style.position = "relative";
  banner.innerHTML = `
    <button class="close" title="Fermer">✕</button>
    <div class="header">
      <span class="icon">⚠️</span>
      <span>kmerScan — Avertissement</span>
    </div>
    <div class="body">
      Ce site présente des caractéristiques suspectes.
      <br><span class="category">${catLabel}</span>
    </div>
    <div class="actions">
      <button class="btn btn-dismiss">Continuer</button>
      <button class="btn btn-report">Signaler</button>
    </div>
  `;

  shadow.appendChild(style);
  shadow.appendChild(banner);
  document.documentElement.appendChild(host);

  // Auto-dismiss after 8 seconds
  const dismissTimer = setTimeout(() => host.remove(), 8000);

  shadow.querySelector(".close").addEventListener("click", () => {
    clearTimeout(dismissTimer);
    host.remove();
  });

  shadow.querySelector(".btn-dismiss").addEventListener("click", () => {
    clearTimeout(dismissTimer);
    host.remove();
  });

  shadow.querySelector(".btn-report").addEventListener("click", () => {
    clearTimeout(dismissTimer);
    chrome.runtime.sendMessage({
      type: "REPORT_URL",
      url: window.location.href,
      reason: `User reported from LOW risk banner — category: ${data.category}`,
    });
    banner.innerHTML = `
      <div class="header">
        <span class="icon">✅</span>
        <span>Merci pour votre signalement !</span>
      </div>
    `;
    setTimeout(() => host.remove(), 2000);
  });
}
