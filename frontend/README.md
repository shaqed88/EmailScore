# EmailScore — Gmail Add-on

Gmail add-on (Google Apps Script) for **EmailScore**, an LLM-based anti-phishing tool.
It analyzes the opened email and shows a phishing risk score, verdict, the AI (Claude) explanation
and the indicators behind the decision.

The scoring service is in [`../backend`](../backend).

## What it does
- Runs inside Gmail as a side-panel add-on
- Extracts email metadata: subject, from, reply-to, date, body (up to 2,000 characters), URLs, attachment names
- Sends them to the backend `/scan` endpoint
- Shows score + verdict, an **AI analysis** section (phishing probability, impersonation, reasons)
  and the top indicators with their points
- Block / unblock the sender, view the blacklist and recent scans

## Tech
- Google Apps Script (CardService UI)
- GmailApp / Gmail add-on contextual trigger (`buildAddOn(e)`)

## Files
- `appsscript.json` — Apps Script manifest (scopes, add-on name)
- `code.js` — add-on logic and UI
- `.gitignore` — keeps local files such as `.clasp.json` out of git

## Setup
1. Start the backend and expose it (e.g. `ngrok http 8000`).
2. Set `BACKEND_BASE_URL` at the top of `code.js` to that address.
3. Push to Apps Script with `clasp push` (or paste the files into the Apps Script editor).
4. In Apps Script: **Deploy → Test deployments → Install**, then open an email in Gmail and open EmailScore
   from the side panel.

> `.clasp.json` is intentionally ignored and should not be committed.
