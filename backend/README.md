# EmailScore — Backend

Backend service for **EmailScore**, an LLM-based anti-phishing tool for Gmail.
It analyzes an email (sender, subject, body, links, attachment names), rates the risk that it is phishing
on a 0–100 scale, detects impersonation, and returns a verdict with the reasons behind it.

The Gmail add-on that calls this service is in [`../frontend`](../frontend).

---

## How an email is scored

`src/analysis/pipeline.js` runs the full pipeline (used by both the API and the evaluation script):

| Step | File | What it does |
|---|---|---|
| Threat intel | `src/analysis/intelligence.js` | Checks each URL's reputation on VirusTotal |
| Rule engine | `src/analysis/scoringEngine.js` | Weighted rules: Reply-To mismatch, suspicious domains/TLDs, punycode, urgency and credential keywords, dangerous links, risky attachments, user blacklist, repeat sender |
| Naive Bayes | `src/analysis/mlClassifier.js` | Small text classifier (`natural`); phishing-like text boosts the score ×1.1 |
| LLM | `src/analysis/llmAnalyzer.js` | Claude (Anthropic API or OpenRouter) reads the wording and returns phishing probability, impersonation (and of whom), reasons and a one-line summary as JSON |
| Final score | `src/analysis/pipeline.js` | `(1 − LLM_WEIGHT) × (rules + NB) + LLM_WEIGHT × LLM` (default 50/50). Blacklist and VirusTotal-malicious are hard signals the LLM cannot lower. Without an API key the system falls back to rules + Naive Bayes |

Verdicts: `SAFE` (< 40), `SUSPICIOUS` (40–69), `MALICIOUS` (≥ 70).

VirusTotal and Claude are called in parallel. The LLM prompt treats the email as untrusted data
(prompt-injection guard) and the answer is validated before use.

---

## Setup

```bash
npm install
cp .env.example .env     # then fill in the keys
npm start                # http://localhost:8000
```

`.env` variables:

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | for LLM (or OpenRouter) | – | Anthropic API key |
| `OPENROUTER_API_KEY` | for LLM (or Anthropic) | – | OpenRouter key: the same Claude models through OpenRouter |
| `LLM_PROVIDER` | no | by key set | `anthropic` or `openrouter` |
| `OPENROUTER_MODEL` | no | `anthropic/claude-haiku-5.5` | Claude model on OpenRouter |
| `VT_API_KEY` | for URL intel | – | VirusTotal API key |
| `ANTHROPIC_MODEL` | no | `claude-haiku-5-5` | Claude model |
| `LLM_WEIGHT` | no | `0.5` | Weight of the LLM in the final score (0–1) |
| `LLM_TIMEOUT_MS` | no | `20000` | LLM request timeout |
| `PORT` | no | `8000` | Server port |

To reach the server from the Gmail add-on, expose it with a tunnel (e.g. `ngrok http 8000`) and set
`BACKEND_BASE_URL` in the add-on.

---

## API

| Method | Path | Description |
|---|---|---|
| `POST` | `/scan` | Body: `{subject, from, replyTo, bodySnippet, urls[], attachments[], hasZip}` → `{score, verdict, rule_score, ml, llm, indicators, top_indicators, latency_ms}` |
| `GET` | `/history?limit=10` | Last scans (subject, sender, score, verdict) |
| `GET` / `POST` / `DELETE` | `/settings/blacklist` | Manage the sender blacklist |

---

## Evaluation

`evaluation/emails.json` holds 40 labeled synthetic emails (20 phishing, 20 legitimate, including Hebrew),
covering impersonation, password reset, payment requests, personal-details requests, delivery and attachments,
each with a legitimate look-alike.

```bash
node evaluation/evaluate.js           # rules / rules+NB / rules+NB+LLM
node evaluation/evaluate.js --intel   # also query VirusTotal (slow on the free tier)
```

Results are written to `evaluation/results/` (`summary.md`, `summary.json`, one CSV per configuration).
Configurations whose requirements are missing (the `natural` package or `ANTHROPIC_API_KEY`) are skipped.

---

## Project structure

```text
server.js                 # Express entry point
src/
├─ routes/                # API endpoints
├─ controllers/           # Request handling
├─ analysis/              # pipeline, rules, Naive Bayes, LLM, VirusTotal
├─ storage/               # Blacklist + scan history (local, dev)
└─ utils/                 # Helpers
evaluation/
├─ emails.json            # Labeled test set
├─ evaluate.js            # Metrics script
└─ results/               # Output of the last run
```

## Privacy

Emails are analyzed in memory. Up to 4,000 characters of the body are sent to the Anthropic API for the
LLM step. Scan history keeps only subject, sender, score and verdict of the last 10 scans.
