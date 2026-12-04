const { analyzeEmail } = require("../analysis/pipeline");
const SH = require("../storage/scanHistoryStore");

async function scanEmail(req, res) {
  try {
    const payload = req.body || {};

    // bring last 10 scans as context for the scoring engine (repeat-sender rule)
    const history = SH.getLast(10) || [];

    // rules + Naive Bayes + LLM (see src/analysis/pipeline.js)
    const result = await analyzeEmail(payload, { history });

    // save to history after scoring
    SH.addScan({
      subject: payload.subject || "",
      sender: payload.from || payload.sender || "",
      score: result.score,
      verdict: result.verdict,
      urlsCount: (payload.urls || []).length
    });

    return res.json(result);

  } catch (err) {
    console.error("scanEmail error:", err);
    return res.status(500).json({
      error: "scan_failed",
      message: String(err?.message || err)
    });
  }
}

module.exports = { scanEmail };
