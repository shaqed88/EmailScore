// evaluation/evaluate.js
// Runs the labeled test set through three configurations of the pipeline and computes metrics:
//   rules         - rule-based engine only
//   rules+nb      - rules + Naive Bayes boost
//   rules+nb+llm  - full system with Claude (needs ANTHROPIC_API_KEY)
//
// Usage (from the EmailScore-Backend folder):
//   node evaluation/evaluate.js            # all configurations that can run
//   node evaluation/evaluate.js --intel    # also query VirusTotal (slow: free API = 4 requests/min)
//
// Output: evaluation/results/summary.md, summary.json and per_email_<config>.csv
// A message counts as "flagged" when the verdict is SUSPICIOUS or MALICIOUS.

try { require("dotenv").config(); } catch { /* dotenv not installed: use real env vars */ }
const fs = require("fs");
const path = require("path");
const { analyzeEmail } = require("../src/analysis/pipeline");

const DATA_FILE = path.join(__dirname, "emails.json");
const OUT_DIR = path.join(__dirname, "results");
const useIntel = process.argv.includes("--intel");

function hasModule(name) {
  try { require.resolve(name); return true; } catch { return false; }
}

const CONFIGS = [
  { name: "rules", useML: false, useLLM: false },
  { name: "rules+nb", useML: true, useLLM: false, needs: () => hasModule("natural") || "package 'natural' is not installed (run npm install)" },
  { name: "rules+nb+llm", useML: true, useLLM: true, needs: () => (hasModule("natural") && !!(process.env.ANTHROPIC_API_KEY || process.env.OPENROUTER_API_KEY)) || "needs npm install and ANTHROPIC_API_KEY or OPENROUTER_API_KEY in .env" }
];

function pct(x) { return Number.isFinite(x) ? (x * 100).toFixed(1) + "%" : "-"; }

function metrics(rows) {
  let tp = 0, fn = 0, fp = 0, tn = 0;
  for (const r of rows) {
    const flagged = r.verdict !== "SAFE";
    if (r.label === "phishing") flagged ? tp++ : fn++;
    else flagged ? fp++ : tn++;
  }
  const precision = tp / (tp + fp);
  const recall = tp / (tp + fn);
  const lat = rows.map(r => r.latency_ms).sort((a, b) => a - b);
  return {
    tp, fn, fp, tn,
    detection_rate: recall,
    false_positive_rate: fp / (fp + tn),
    precision,
    accuracy: (tp + tn) / rows.length,
    f1: (2 * precision * recall) / (precision + recall),
    avg_latency_ms: Math.round(lat.reduce((a, b) => a + b, 0) / lat.length),
    p95_latency_ms: lat[Math.min(lat.length - 1, Math.ceil(lat.length * 0.95) - 1)]
  };
}

function csvCell(v) {
  const s = String(v ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

async function run() {
  const emails = JSON.parse(fs.readFileSync(DATA_FILE, "utf-8"));
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const summary = { date: new Date().toISOString(), n: emails.length, intel: useIntel, configs: {} };

  for (const cfg of CONFIGS) {
    const ok = cfg.needs ? cfg.needs() : true;
    if (ok !== true) {
      console.log(`- skipping ${cfg.name}: ${ok}`);
      summary.configs[cfg.name] = { skipped: ok };
      continue;
    }

    console.log(`- running ${cfg.name} on ${emails.length} emails...`);
    const rows = [];
    for (const e of emails) {
      // history = [] so that the repeat-sender rule does not leak between test emails
      const r = await analyzeEmail(e, { history: [], useIntel, useML: cfg.useML, useLLM: cfg.useLLM });
      rows.push({
        id: e.id,
        label: e.label,
        category: e.category,
        rule_score: r.rule_score,
        ml_score: r.ml_score,
        llm_probability: r.llm && r.llm.available ? r.llm.phishing_probability : "",
        impersonation: r.llm && r.llm.available ? (r.llm.impersonation.detected ? r.llm.impersonation.claimed_identity || "yes" : "no") : "",
        score: r.score,
        verdict: r.verdict,
        correct: (r.verdict !== "SAFE") === (e.label === "phishing"),
        latency_ms: r.latency_ms,
        top_indicators: (r.top_indicators || []).slice(0, 3).map(i => `${i.title} (${i.points})`).join("; "),
        llm_summary: r.llm && r.llm.available ? r.llm.summary : ""
      });
    }

    const m = metrics(rows);
    summary.configs[cfg.name] = { metrics: m, errors: rows.filter(r => !r.correct).map(r => r.id) };

    const header = Object.keys(rows[0]);
    const csv = [header.join(",")].concat(rows.map(r => header.map(h => csvCell(r[h])).join(","))).join("\n");
    fs.writeFileSync(path.join(OUT_DIR, `per_email_${cfg.name.replace(/\+/g, "_")}.csv`), "﻿" + csv);
  }

  // Markdown summary
  const names = Object.keys(summary.configs).filter(n => summary.configs[n].metrics);
  const line = (label, f) => `| ${label} | ` + names.map(n => f(summary.configs[n].metrics)).join(" | ") + " |";
  const md = [
    `# Evaluation results`,
    ``,
    `Date: ${summary.date}  `,
    `Test set: ${summary.n} labeled emails (${emails.filter(e => e.label === "phishing").length} phishing, ${emails.filter(e => e.label !== "phishing").length} legitimate)  `,
    `VirusTotal: ${useIntel ? "on" : "off"}  `,
    `Flagged = verdict SUSPICIOUS or MALICIOUS`,
    ``,
    `| Metric | ` + names.join(" | ") + " |",
    `|---|` + names.map(() => "---").join("|") + "|",
    line("Detection rate (recall)", m => pct(m.detection_rate)),
    line("Missed phishing (FN)", m => m.fn),
    line("False alarms (FP)", m => m.fp),
    line("False positive rate", m => pct(m.false_positive_rate)),
    line("Precision", m => pct(m.precision)),
    line("Accuracy", m => pct(m.accuracy)),
    line("F1", m => m.f1.toFixed(3)),
    line("Avg latency (ms)", m => m.avg_latency_ms),
    line("p95 latency (ms)", m => m.p95_latency_ms),
    ``,
    `## Misclassified emails`,
    ``
  ];
  for (const n of Object.keys(summary.configs)) {
    const c = summary.configs[n];
    md.push(c.skipped ? `- **${n}**: skipped (${c.skipped})` : `- **${n}**: ${c.errors.length ? c.errors.join(", ") : "none"}`);
  }

  fs.writeFileSync(path.join(OUT_DIR, "summary.json"), JSON.stringify(summary, null, 2));
  fs.writeFileSync(path.join(OUT_DIR, "summary.md"), md.join("\n") + "\n");
  console.log("\n" + md.join("\n"));
}

run().catch(err => {
  console.error(err);
  process.exit(1);
});
