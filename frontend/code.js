/***********************
 * CONFIG
 ***********************/
var BACKEND_BASE_URL = "https://redactional-proadvertising-sid.ngrok-free.dev";
var PANEL_LOGO_URL = "https://drive.google.com/uc?export=view&id=1sr-eAbskmwzNP5u3r7iaaweyNxDoZ6WU";
var BODY_SNIPPET_MAX_CHARS = 2000;

/***********************
 * MAIN ENTRY
 ***********************/
function buildAddOn(e) {
  var messageId = e.gmail && e.gmail.messageId;
  if (!messageId) {
    return [buildErrorCard_("Missing context", "No messageId").build()];
  }

  var message = GmailApp.getMessageById(messageId);

  var subject = message.getSubject() || "";
  var from = message.getFrom() || "";
  var senderEmail = extractEmail_(from);
  var replyTo = safeGetReplyTo_(message) || "";
  var date = safeGetDate_(message);

  var plainBody = message.getPlainBody() || "";
  var htmlBody = message.getBody() || "";
  var bodyText = plainBody || stripHtml_(htmlBody) || "";
  var bodySnippet = normalizeWhitespace_(bodyText).slice(0, BODY_SNIPPET_MAX_CHARS);

  var urls = normalizeUrls_(extractUrls_(plainBody, htmlBody));

  var attMeta = extractAttachmentsMeta_(message);
  var hasZip = attMeta.hasZip;
  var attachmentsMeta = attMeta.attachments;

  var payload = {
    subject: subject,
    from: from,
    replyTo: replyTo,
    date: date,
    bodySnippet: bodySnippet,
    urls: urls,
    attachments: attachmentsMeta,
    hasZip: hasZip
  };

  var result;
  try {
    result = callBackendScan_(payload);
  } catch (err) {
    return [buildErrorCard_("Backend error", String(err)).build()];
  }

  var score = clamp100_(result.score);
  var verdict = result.verdict || "Safe";
  var indicators = result.indicators || [];

  indicators.sort(function (a, b) { return (b.points || 0) - (a.points || 0); });
  var top = indicators.slice(0, 7);

  var card = CardService.newCardBuilder();

  // Header
  card.addSection(
    CardService.newCardSection().addWidget(
      CardService.newDecoratedText()
        .setText("<b>Email Analysis</b>")
        .setBottomLabel("Verdict: " + verdict + " | Score: " + score + "/100")
        .setIconUrl(PANEL_LOGO_URL)
    )
  );

  // AI (LLM) analysis
  if (result.llm && result.llm.available) {
    var ai = CardService.newCardSection().setHeader("AI analysis (Claude)");
    ai.addWidget(
      CardService.newDecoratedText()
        .setText("<b>Phishing probability: " + result.llm.phishing_probability + "%</b>")
        .setBottomLabel(esc_(result.llm.summary || ""))
        .setWrapText(true)
    );
    if (result.llm.impersonation && result.llm.impersonation.detected) {
      ai.addWidget(
        CardService.newTextParagraph().setText(
          "<b>Impersonation:</b> " + esc_(result.llm.impersonation.claimed_identity || "unknown entity")
        )
      );
    }
    (result.llm.reasons || []).forEach(function (r) {
      ai.addWidget(CardService.newTextParagraph().setText("• " + esc_(r)));
    });
    card.addSection(ai);
  }

  // Indicators
  var sec = CardService.newCardSection().setHeader("Top indicators");
  if (top.length === 0) {
    sec.addWidget(CardService.newTextParagraph().setText("No indicators"));
  } else {
    top.forEach(function (x) {
      sec.addWidget(
        CardService.newDecoratedText()
          .setText("<b>" + esc_(x.title) + "</b>")
          .setBottomLabel(esc_(x.details || "") + "   •   " + ((x.points || 0) >= 0 ? "+" : "") + (x.points || 0) + " pts")
      );
    });
  }
  card.addSection(sec);

  // -------- BLACKLIST ACTIONS --------
  if (senderEmail) {
    card.addSection(
      CardService.newCardSection()
        .addWidget(
          CardService.newTextButton()
            .setText("⛔ Block Sender")
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName("blockSender")
                .setParameters({ email: senderEmail })
            )
        )
        .addWidget(
          CardService.newTextButton()
            .setText("✅ Remove from blacklist")
            .setOnClickAction(
              CardService.newAction()
                .setFunctionName("unblockSender")
                .setParameters({ email: senderEmail })
            )
        )
    );
  }

  // View Blacklist button
  card.addSection(
    CardService.newCardSection().addWidget(
      CardService.newTextButton()
        .setText("📋 View Blacklist")
        .setOnClickAction(
          CardService.newAction().setFunctionName("viewBlacklist")
        )
    )
  );

  // -------- RECENT SCANS (last 3) --------
  try {
    var history = callBackendHistory_(3) || [];
    var hs = CardService.newCardSection().setHeader("Recent scans");

    if (!history.length) {
      hs.addWidget(CardService.newTextParagraph().setText("No recent scans"));
    } else {
      history.forEach(function (h) {
        var v = h.verdict || "";
        var s = clamp100_(h.score);
        var when = timeAgo_(h.timestamp || "");
        var subj = (h.subject || "").trim();

        var line = "• <b>" + esc_(v) + "</b> — " + s + (when ? (" — " + esc_(when)) : "");
        if (subj) line += "<br/><font color=\"#777777\">" + esc_(subj.slice(0, 60)) + "</font>";

        hs.addWidget(CardService.newTextParagraph().setText(line));
      });

      hs.addWidget(
        CardService.newTextParagraph().setText("<font color=\"#777777\">Showing last 3 of 10 stored scans</font>")
      );
    }

    card.addSection(hs);
  } catch (e) {
    // don't fail the whole card if history fails
  }

  return [card.build()];
}

/***********************
 * BLACKLIST ACTIONS
 ***********************/
function blockSender(e) {
  var email = e.parameters.email;

  UrlFetchApp.fetch(BACKEND_BASE_URL + "/settings/blacklist", {
    method: "post",
    contentType: "application/json",
    payload: JSON.stringify({ email: email }),
    headers: { "ngrok-skip-browser-warning": "1" }
  });

  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText("Blocked: " + email))
    .build();
}

function unblockSender(e) {
  var email = e.parameters.email;

  UrlFetchApp.fetch(
    BACKEND_BASE_URL + "/settings/blacklist/" + encodeURIComponent(email),
    {
      method: "delete",
      headers: { "ngrok-skip-browser-warning": "1" }
    }
  );

  return CardService.newActionResponseBuilder()
    .setNotification(CardService.newNotification().setText("Removed: " + email))
    .build();
}

/***********************
 * BACKEND CALLS
 ***********************/
function callBackendScan_(payload) {
  var resp = UrlFetchApp.fetch(BACKEND_BASE_URL + "/scan", {
    method: "post",
    contentType: "application/json",
    payload: JSON.stringify(payload),
    headers: { "ngrok-skip-browser-warning": "1" }
  });

  return JSON.parse(resp.getContentText());
}

function callBackendHistory_(limit) {
  var resp = UrlFetchApp.fetch(
    BACKEND_BASE_URL + "/history?limit=" + encodeURIComponent(limit || 3),
    {
      method: "get",
      headers: { "ngrok-skip-browser-warning": "1" }
    }
  );

  return JSON.parse(resp.getContentText());
}

/***********************
 * HELPERS
 ***********************/
function extractEmail_(s) {
  var m = String(s || "").match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  return m ? m[0] : "";
}

function extractUrls_(plain, html) {
  var text = (plain || "") + "\n" + (html || "");
  var regex = /(https?:\/\/[^\s"'<>]+)/ig;
  var arr = [], m;
  while ((m = regex.exec(text)) !== null) arr.push(m[1]);
  return arr;
}

function normalizeUrls_(urls) {
  var seen = {};
  var out = [];
  (urls || []).forEach(function (u) {
    u = String(u || "").trim();
    if (!u || seen[u]) return;
    seen[u] = true;
    out.push(u);
  });
  return out;
}

function extractAttachmentsMeta_(message) {
  var atts = [];
  var hasZip = false;
  try {
    var blobs = message.getAttachments({ includeInlineImages: false }) || [];
    blobs.forEach(function (b) {
      var name = b.getName() || "";
      var lower = name.toLowerCase();
      var isZip = lower.endsWith(".zip");
      if (isZip) hasZip = true;
      atts.push({ filename: name, isZip: isZip });
    });
  } catch (e) {}
  return { attachments: atts, hasZip: hasZip };
}

function safeGetReplyTo_(message) {
  try { return message.getReplyTo() || ""; } catch (e) { return ""; }
}

function safeGetDate_(message) {
  try { return message.getDate().toISOString(); } catch (e) { return ""; }
}

function stripHtml_(html) {
  return String(html || "").replace(/<[^>]+>/g, " ");
}

function normalizeWhitespace_(s) {
  return String(s || "").replace(/\s+/g, " ").trim();
}

function clamp100_(n) {
  return Math.max(0, Math.min(100, Number(n || 0)));
}

function esc_(s) {
  return String(s || "").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function timeAgo_(iso) {
  try {
    var t = new Date(iso).getTime();
    var diff = Date.now() - t;
    if (diff < 0) diff = 0;

    var sec = Math.floor(diff / 1000);
    if (sec < 60) return sec + "s ago";

    var min = Math.floor(sec / 60);
    if (min < 60) return min + "m ago";

    var hr = Math.floor(min / 60);
    if (hr < 24) return hr + "h ago";

    var day = Math.floor(hr / 24);
    return day + "d ago";
  } catch (e) {
    return "";
  }
}

function buildErrorCard_(title, details) {
  return CardService.newCardBuilder().addSection(
    CardService.newCardSection().addWidget(
      CardService.newTextParagraph().setText(title + ": " + details)
    )
  );
}

function viewBlacklist() {
  var resp = UrlFetchApp.fetch(
    BACKEND_BASE_URL + "/settings/blacklist",
    {
      method: "get",
      headers: { "ngrok-skip-browser-warning": "1" }
    }
  );

  var list = JSON.parse(resp.getContentText());

  var text = list.length
    ? list.join("\n")
    : "Blacklist is empty";

  return CardService.newActionResponseBuilder()
    .setNotification(
      CardService.newNotification().setText(text)
    )
    .build();
}