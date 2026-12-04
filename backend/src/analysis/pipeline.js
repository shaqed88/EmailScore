// src/analysis/pipeline.js
// Full analysis pipeline, shared by the API (emailController) and the evaluation script.
//
//   1. Threat intel on URLs (VirusTotal)          -- optional
//   2. Rule-based scoring engine                   -- always
//   3. Naive Bayes text classifier (boost)         -- optional
//   4. LLM (Claude) wording + impersonation check  -- optional
//   5. Final verdict

const { scoreEmail } = require("./scoringEngine");
const { enrichUrls } = require("./intelligence");
const { analyzeWithLLM } = require("./llmAnalyzer");

// Weight of the LLM in the final score (0..1). The rest comes from rules + Naive Bayes.
const LLM_WEIGHT = Math.max(0, Math.min(1, Number(process.env.LLM_WEIGHT ?? 0.5)));

// Indicators that are hard evidence: the LLM may raise the score but never lower it below them
const HARD_SIGNALS = ["Blacklist match", "Threat intel: malicious URL"];

function verdictOf(score) {
  // same thresholds and labels as scoringEngine.js
  if (score >= 70) return "MALICIOUS";
  if (score >= 40) return "SUSPICIOUS";
  return "SAFE";
}

function bodyOf(payload) {
  return payload.body || payload.bodySnippet || payload.text || payload.plainBody || "";
}

/**
 * @param {object} payload  email fields: subject, from, replyTo, bodySnippet, urls, attachments, hasZip
 * @param {object} options  { history, useIntel, useML, useLLM }
 */
async function analyzeEmail(payload = {}, options = {}) {
  const {
    history = [],
    useIntel = true,
    useML = true,
    useLLM = true
  } = options;

  const started = Date.now();
  const bodyText = bodyOf(payload);

  // 1) URL threat intel and LLM analysis run in parallel (both are network calls)
  const [intel, llm] = await Promise.all([
    useIntel ? enrichUrls(payload.urls || []) : Promise.resolve([]),
    useLLM ? analyzeWithLLM({ ...payload, body: bodyText }) : Promise.resolve(null)
  ]);

  // 2) rule-based scoring engine
  const result = scoreEmail({ ...payload, intel, history });
  result.indicators = result.indicators || [];
  result.rule_score = result.score;

  // 3) Naive Bayes text classifier: confidence multiplier + visible indicator
  if (useML) {
    // loaded lazily so the rules-only mode works even without the "natural" package
    const { classifyEmailText } = require("./mlClassifier");
    const mlResult = classifyEmailText(payload.subject || "", bodyText);
    result.ml = mlResult;

    if (mlResult.ml_label === "phishing-like") {
      const originalScore = result.score || 0;
      result.score = Math.min(100, Math.round(originalScore * 1.1));

      result.indicators.push({
        title: "ML phishing-language boost",
        details:
          "Naive Bayes classified the email text as phishing-like and boosted the score from " +
          originalScore + " to " + result.score,
        points: result.score - originalScore
      });
    }
  }
  result.ml_score = result.score;

  // 4) LLM (Claude) assessment of the wording + impersonation
  if (useLLM) {
    result.llm = llm;
    if (llm && llm.available) {
      const before = result.score;
      let combined = Math.round((1 - LLM_WEIGHT) * before + LLM_WEIGHT * llm.phishing_probability);

      const hasHardSignal = result.indicators.some(i => HARD_SIGNALS.includes(i.title));
      if (hasHardSignal) combined = Math.max(before, combined);

      result.score = Math.max(0, Math.min(100, combined));

      const imp = llm.impersonation.detected
        ? ` Impersonation of: ${llm.impersonation.claimed_identity || "unknown entity"}.`
        : "";

      result.indicators.push({
        title: `AI analysis: ${llm.label} (${llm.phishing_probability}%)`,
        details: (llm.summary + imp).trim(),
        points: result.score - before
      });
    } else {
      result.indicators.push({
        title: "AI analysis unavailable",
        details: (llm && llm.reason) || "LLM not reachable, score based on rules + Naive Bayes only",
        points: 0
      });
    }
  }

  // 5) final verdict
  result.verdict = verdictOf(result.score);
  result.indicators.sort((a, b) => Math.abs(b.points || 0) - Math.abs(a.points || 0));
  result.top_indicators = result.indicators.slice(0, 7);
  result.all_indicators = result.indicators;
  result.latency_ms = Date.now() - started;

  return result;
}

module.exports = { analyzeEmail, verdictOf };
