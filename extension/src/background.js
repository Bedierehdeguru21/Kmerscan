/**
 * kmerScan — Background Service Worker
 * Intercepts navigation, queries backend, manages risk-based responses
 */

const API_BASE = "http://localhost:8000/api/v1";
const EXTENSION_ID = chrome.runtime.id;

// In-flight check deduplication
const pendingChecks = new Map();

// ── URL Check ────────────────────────────────────────────────────────────────

async function checkURL(url) {
  // Skip chrome:// and extension pages
  if (!url.startsWith("http://") && !url.startsWith("https://")) return null;
  if (url.includes("localhost:8000")) return null;
  if (url.includes(EXTENSION_ID)) return null;

  // Dedup in-flight requests
  if (pendingChecks.has(url)) {
    return pendingChecks.get(url);
  }

  const checkPromise = fetch(`${API_BASE}/check-url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
    signal: AbortSignal.timeout(3000), // 3s max wait
  })
    .then((r) => r.json())
    .catch((err) => {
      console.warn("[kmerScan] API unreachable:", err.message);
      return null;
    })
    .finally(() => pendingChecks.delete(url));

  pendingChecks.set(url, checkPromise);
  return checkPromise;
}

// ── Navigation Listener ──────────────────────────────────────────────────────

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return; // Main frame only
  const { url, tabId } = details;

  const result = await checkURL(url);
  if (!result || result.risk_label === "SAFE") return;

  const { risk_label, bypass_token } = result;

  if (risk_label === "HIGH") {
    // Redirect to blocked page immediately
    const blockedURL =
      chrome.runtime.getURL("pages/blocked.html") +
      `?url=${encodeURIComponent(url)}&category=${result.threat_detail?.category || "unknown"}`;

    chrome.tabs.update(tabId, { url: blockedURL });
    updateBadge(tabId, "HIGH");

  } else if (risk_label === "MEDIUM") {
    // Soft redirect to warning page with bypass token
    const warningURL =
      chrome.runtime.getURL("pages/warning.html") +
      `?url=${encodeURIComponent(url)}&token=${bypass_token || ""}&category=${result.threat_detail?.category || ""}`;

    chrome.tabs.update(tabId, { url: warningURL });
    updateBadge(tabId, "MEDIUM");

  } else if (risk_label === "LOW") {
    // Store for content script injection (Shadow DOM notification)
    await chrome.storage.session.set({
      [`low_risk_${tabId}`]: {
        url,
        category: result.threat_detail?.category,
        keywords: result.threat_detail?.matched_keywords || [],
      },
    });
    updateBadge(tabId, "LOW");
  }
});

// ── Badge Management ─────────────────────────────────────────────────────────

function updateBadge(tabId, riskLabel) {
  const config = {
    HIGH:   { text: "⚠", color: "#e53935" },
    MEDIUM: { text: "!",  color: "#f57c00" },
    LOW:    { text: "~",  color: "#fbc02d" },
    SAFE:   { text: "",   color: "#43a047" },
  }[riskLabel] || { text: "", color: "#666" };

  chrome.action.setBadgeText({ text: config.text, tabId });
  chrome.action.setBadgeBackgroundColor({ color: config.color, tabId });
}

// Clear badge on navigation complete
chrome.webNavigation.onCompleted.addListener(({ tabId, frameId, url }) => {
  if (frameId !== 0) return;
  // Only clear if safe
  chrome.storage.session.get(`low_risk_${tabId}`, (data) => {
    if (!data[`low_risk_${tabId}`]) {
      updateBadge(tabId, "SAFE");
    }
  });
});

// ── Bypass Token Validation ───────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "VALIDATE_BYPASS") {
    const { url, token } = message;
    fetch(`${API_BASE}/validate-bypass`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, token }),
    })
      .then((r) => r.json())
      .then((data) => sendResponse({ valid: data.valid }))
      .catch(() => sendResponse({ valid: false }));
    return true; // Keep channel open for async
  }

  if (message.type === "REPORT_URL") {
    const { url, reason } = message;
    fetch(`${API_BASE}/report-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, reason }),
    })
      .then((r) => r.json())
      .then((data) => sendResponse({ success: data.success }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }

  if (message.type === "CHECK_URL") {
    checkURL(message.url).then(sendResponse);
    return true;
  }

  if (message.type === "GET_LOW_RISK") {
    const tabId = sender.tab?.id;
    chrome.storage.session.get(`low_risk_${tabId}`, (data) => {
      sendResponse(data[`low_risk_${tabId}`] || null);
      // Clear after delivery
      chrome.storage.session.remove(`low_risk_${tabId}`);
    });
    return true;
  }
});

// ── Declarative Net Request: Dynamic HIGH risk rules ─────────────────────────

export async function addBlockRule(url) {
  const rules = await chrome.declarativeNetRequest.getDynamicRules();
  const nextId = (rules.length ? Math.max(...rules.map((r) => r.id)) : 0) + 1;

  await chrome.declarativeNetRequest.updateDynamicRules({
    addRules: [
      {
        id: nextId,
        priority: 1,
        action: {
          type: "redirect",
          redirect: {
            url:
              chrome.runtime.getURL("pages/blocked.html") +
              `?url=${encodeURIComponent(url)}&category=malware`,
          },
        },
        condition: {
          urlFilter: url,
          resourceTypes: ["main_frame"],
        },
      },
    ],
  });
}
