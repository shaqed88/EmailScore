function hasAny(text, list) {
  const t = String(text || "").toLowerCase();
  return (list || []).some(w => t.includes(String(w).toLowerCase()));
}

function extractEmail(s) {
  const m = String(s || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  return m ? m[0].toLowerCase() : "";
}

function domainOf(email) {
  if (!email) return "";
  const idx = email.indexOf("@");
  return idx >= 0 ? email.slice(idx + 1).toLowerCase() : "";
}

function looksNoReply(email) {
  return /^no[-_]?reply@|^donotreply@|^do[-_]?not[-_]?reply@/i.test(email);
}

function isSuspiciousTld(host) {
  const tld = (String(host || "").split(".").pop() || "").toLowerCase();
  const suspicious = new Set(["zip", "top", "xyz", "icu", "click", "work", "support", "rest", "mom", "country"]);
  return suspicious.has(tld);
}

function hasHyphenTrick(host) {
  const first = String(host || "").split(".")[0] || "";
  return first.includes("-") && host.length >= 18;
}

function extOf(filename) {
  const m = String(filename || "").match(/\.([a-z0-9]{1,6})$/i);
  return m ? m[1].toLowerCase() : "";
}

module.exports = {
  hasAny,
  extractEmail,
  domainOf,
  looksNoReply,
  isSuspiciousTld,
  hasHyphenTrick,
  extOf
};