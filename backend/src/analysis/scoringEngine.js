const {
  hasAny,
  extractEmail,
  domainOf,
  looksNoReply,
  isSuspiciousTld,
  hasHyphenTrick,
  extOf
} = require("../utils/text");

const {
  isJavascriptUrl,
  isDataUrl,
  safeHostname,
  isHighRiskUrl
} = require("../utils/url");

const { unique, clamp } = require("../utils/misc");
const BL = require("../storage/blacklistStore");

/**
 * Helper: checks if linkDomain is same as fromDomain or subdomain of it
 */
function isSameOrSubdomain(linkDomain, fromDomain) {
  if (!linkDomain || !fromDomain) return false;
  return linkDomain === fromDomain || linkDomain.endsWith("." + fromDomain);
}

function scoreEmail(input) {
  const {
    subject = "",
    from = "",
    replyTo = "",
    bodySnippet = "",
    urls = [],
    intel = [],
    attachments = [],
    hasZip = false,
    history = [] // ✅ NEW: last scans context
  } = input || {};

  let score = 0;
  const indicators = [];

  const add = (title, details, points) => {
    if (!points) return;
    score += points;
    indicators.push({ title, details, points });
  };

  // -----------------------
  // 1) Subject rules
  // -----------------------
  if (hasAny(subject, ["urgent", "action required", "final notice", "immediately", "asap"])) {
    add("Suspicious subject", "Urgency language detected", 12);
  }

  if (hasAny(subject, ["invoice", "payment", "refund", "billing", "transaction"])) {
    add("Payment-related subject", "Billing/payment keywords detected", 10);
  }

  // -----------------------
  // 2) From / Reply-To rules
  // -----------------------
  const fromEmail = extractEmail(from);
  const replyEmail = extractEmail(replyTo);

  const fromDomain = domainOf(fromEmail);
  const replyDomain = domainOf(replyEmail);

  // -----------------------
  // 0) User Blacklist (hard override)
  // -----------------------
  if (BL.has(fromEmail) || BL.has(fromDomain)) {
    return {
      score: 100,
      verdict: "MALICIOUS",
      indicators: [{
        title: "Blacklist match",
        details: "Blocked by user policy",
        points: 100
      }],
      top_indicators: [{
        title: "Blacklist match",
        details: "Blocked by user policy",
        points: 100
      }],
      all_indicators: [{
        title: "Blacklist match",
        details: "Blocked by user policy",
        points: 100
      }]
    };
  }

  // No-reply: keep as NON-scoring (common in legit emails)
  // If you want it visible in UI, do it on frontend as "Info".

  if (fromEmail && replyEmail && fromDomain && replyDomain && fromDomain !== replyDomain) {
    add("Reply-To mismatch", `From: ${fromDomain} | Reply-To: ${replyDomain}`, 20);
  }

  if (fromDomain) {
    if (fromDomain.includes("xn--")) add("Punycode sender domain", fromDomain, 18);
    if (isSuspiciousTld(fromDomain)) add("Suspicious sender TLD", fromDomain, 10);
    if (hasHyphenTrick(fromDomain)) add("Suspicious sender domain pattern", fromDomain, 10);
  }

  // -----------------------
  // 3) Body snippet rules
  // -----------------------
  if (hasAny(bodySnippet, ["verify", "verification", "login", "sign in", "password", "reset", "otp", "2fa"])) {
    add("Credential harvesting language", "Login/verify/reset keywords detected", 14);
  }

  if (hasAny(bodySnippet, ["urgent", "immediately", "suspended", "blocked", "limited time", "final notice", "warning"])) {
    add("Urgent language in body", "Threat/urgency wording detected", 12);
  }

  const bodyLen = String(bodySnippet || "").trim().length;
  const urlCount = Array.isArray(urls) ? urls.length : 0;
  if (bodyLen > 0 && bodyLen < 80 && urlCount >= 2) {
    add("Short body + multiple links", `Body ~${bodyLen} chars, URLs: ${urlCount}`, 12);
  }

  // -----------------------
  // 4) URL rules (SIMPLIFIED, no caps-in-caps)
  // -----------------------
  const urlList = Array.isArray(urls) ? urls.slice(0, 50).map(String) : [];

  if (urlList.length > 0) {
    const linkDomains = unique(urlList.map(safeHostname).filter(Boolean));

    // A) Dangerous schemes (strong)
    if (urlList.some(isJavascriptUrl)) {
      add("Dangerous link scheme", "javascript: link detected", 40);
    }
    if (urlList.some(isDataUrl)) {
      add("Dangerous link scheme", "data: URI detected", 25);
    }

    // Alignment analysis
    let alignedCount = 0;
    if (fromDomain) {
      for (const u of urlList) {
        const d = safeHostname(u);
        if (isSameOrSubdomain(d, fromDomain)) alignedCount++;
      }
    }
    const alignedRatio = urlList.length ? (alignedCount / urlList.length) : 0;

    // B) Domain mismatch (strong-medium)
    if (fromDomain) {
      if (alignedCount === 0 && linkDomains.length > 0) {
        add("Sender/link domain mismatch", `No aligned links to sender domain (${fromDomain})`, 18);
      } else if (alignedRatio > 0 && alignedRatio < 0.7) {
        add("Sender/link domain mismatch", `Only ~${Math.round(alignedRatio * 100)}% links align with sender domain`, 12);
      }
    }

    // C) Many different domains (medium)
    if (linkDomains.length >= 4) {
      add("Many link domains", `Unique domains: ${linkDomains.length}`, 8);
    }

    // D) Any high-risk URL feature exists (medium)
    if (urlList.some(isHighRiskUrl)) {
      add("High-risk link pattern", "At least one link matches high-risk pattern", 12);
    }
  }

  // -----------------------
  // 4.5) Threat Intel (VirusTotal) - SIMPLE
  // -----------------------
  const intelList = Array.isArray(intel) ? intel : [];

  const anyMalicious = intelList.some(r => (r && (r.malicious || 0) > 0));
  const anySuspicious =
    !anyMalicious && intelList.some(r => (r && (r.suspicious || 0) > 0));

  if (anyMalicious) {
    add("Threat intel: malicious URL", "VirusTotal flagged at least one URL", 70);
  } else if (anySuspicious) {
    add("Threat intel: suspicious URL", "VirusTotal marked at least one URL as suspicious", 35);
  }

  // -----------------------
  // 5) Attachments rules (metadata only)
  // -----------------------
  const attList = Array.isArray(attachments) ? attachments.slice(0, 20) : [];

  if (attList.length >= 1) {
    add("Has attachments", `Attachments: ${attList.length}`, 5);
  }

  const zipPresent = hasZip === true || attList.some(a => a && a.isZip);
  if (zipPresent) {
    add("ZIP attachment detected", "ZIP present in attachments", 18);
  }

  const suspiciousExts = new Set(["exe", "js", "vbs", "scr", "bat", "cmd", "iso", "img", "lnk", "msi"]);
  const foundExts = attList
    .map(a => (a && a.filename) ? String(a.filename).toLowerCase() : "")
    .map(extOf)
    .filter(ext => suspiciousExts.has(ext));

  if (foundExts.length > 0) {
    add("Suspicious attachment type", `Extensions: ${unique(foundExts).join(", ")}`, 25);
  }

  const doubleExt = attList
    .map(a => (a && a.filename) ? String(a.filename).toLowerCase() : "")
    .filter(fn => /.+\.(pdf|doc|docx|xls|xlsx|jpg|png)\.(exe|js|vbs|scr|bat|cmd)$/i.test(fn));

  if (doubleExt.length > 0) {
    add("Double extension trick", doubleExt.slice(0, 2).join(" | "), 30);
  }

  // -----------------------
  // Finalize (base verdict)
  // -----------------------
  score = clamp(score, 0, 100);

  let verdict = "SAFE";
  if (score >= 40) verdict = "SUSPICIOUS";
  if (score >= 70) verdict = "MALICIOUS";

  // -----------------------
  // 6) History-aware rule: Repeat sender escalation (✅ NEW)
  // -----------------------
  const hist = Array.isArray(history) ? history : [];
  const senderKey = String(from || "").toLowerCase();

  // In history we store sender as payload.from (full "From" string)
  const seenRecently = senderKey && hist.some(h => String(h.sender || "").toLowerCase() === senderKey);

  if (seenRecently) {
    const v = String(verdict).toLowerCase();

    let bonus = 5;
    let details = "Sender appeared in recent scans";

    if (v.includes("malicious") || v.includes("suspicious")) {
      bonus = 15;
      details = "Repeat sender with suspicious/malicious verdict";
    } else if (score > 40) {
      bonus = 10;
      details = "Repeat sender with elevated risk score";
    }

    score = clamp(score + bonus, 0, 100);
    indicators.push({
      title: "Repeat sender detected",
      details,
      points: bonus
    });

    // Recompute verdict after bonus
    verdict = "SAFE";
    if (score >= 40) verdict = "SUSPICIOUS";
    if (score >= 70) verdict = "MALICIOUS";
  }

  indicators.sort((a, b) => (b.points || 0) - (a.points || 0));

  return {
    score,
    verdict,
    indicators,
    top_indicators: indicators.slice(0, 7),
    all_indicators: indicators
  };
}

module.exports = { scoreEmail };