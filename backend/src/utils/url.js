const { isSuspiciousTld } = require("./text");

function isJavascriptUrl(u) {
  return String(u || "").trim().toLowerCase().startsWith("javascript:");
}

function isDataUrl(u) {
  return String(u || "").trim().toLowerCase().startsWith("data:");
}

function safeHostname(u) {
  try {
    return new URL(String(u)).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function isIpHostname(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(String(host || ""));
}

function isLinkShortener(host) {
  const shorteners = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly"]);
  return shorteners.has(String(host || "").toLowerCase());
}

function hasPhishingPathKeywords(u) {
  try {
    const url = new URL(String(u));
    const path = (url.pathname || "").toLowerCase();
    const keywords = ["login", "verify", "reset", "account", "secure", "update", "payment", "invoice", "webscr"];
    return keywords.some(k => path.includes(k));
  } catch {
    return false;
  }
}

/**
 * High-risk URL feature = exists at least once in the email (not per-url scoring)
 */
function isHighRiskUrl(u) {
  const s = String(u || "").trim();
  const lower = s.toLowerCase();

  // javascript/data handled separately in scoringEngine
  if (lower.startsWith("javascript:") || lower.startsWith("data:")) return false;

  let host = "";
  try {
    host = new URL(s).hostname.toLowerCase();
  } catch {
    // malformed URL isn't a strong signal in this simplified model
    return false;
  }

  if (isIpHostname(host)) return true;
  if (host.includes("xn--")) return true; // punycode
  if (isSuspiciousTld(host)) return true;
  if (isLinkShortener(host)) return true;
  if (hasPhishingPathKeywords(s)) return true;

  return false;
}

module.exports = {
  isJavascriptUrl,
  isDataUrl,
  safeHostname,
  isHighRiskUrl,
  isIpHostname,
  isLinkShortener,
  hasPhishingPathKeywords
};