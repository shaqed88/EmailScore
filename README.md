# EmailScore

LLM-based anti-phishing tool for Gmail. A Gmail add-on sends the opened email to a Node.js service, which rates the risk that it is phishing (0-100), detects impersonation and explains the verdict. Scoring combines weighted rules, VirusTotal URL reputation, a Naive Bayes text classifier and Claude (Anthropic API).

| Folder | What it is |
|---|---|
| [`backend/`](backend) | Node.js + Express scoring service, LLM analysis, evaluation set and script |
| [`frontend/`](frontend) | Gmail add-on (Google Apps Script) |

## Quick start

```bash
cd backend
npm install
cp .env.example .env   # add ANTHROPIC_API_KEY and VT_API_KEY
npm start              # http://localhost:8000
```

Then expose the server (e.g. `ngrok http 8000`), set `BACKEND_BASE_URL` in `frontend/code.js` and deploy the add-on. Details: [backend/README.md](backend/README.md), [frontend/README.md](frontend/README.md).

## Evaluation

```bash
cd backend
node evaluation/evaluate.js
```

Compares rules only, rules + Naive Bayes and the full system with Claude on 40 labeled emails. Results go to `backend/evaluation/results/`.
