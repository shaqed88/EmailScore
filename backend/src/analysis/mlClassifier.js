const natural = require("natural");

const classifier = new natural.BayesClassifier();

/***********************
 * TRAINING DATA
 ***********************/

// Phishing-like examples
classifier.addDocument(
  "urgent verify your account immediately login password suspended security alert",
  "phishing"
);

classifier.addDocument(
  "click here reset your password account verification required",
  "phishing"
);

classifier.addDocument(
  "unusual activity detected confirm your identity immediately",
  "phishing"
);

classifier.addDocument(
  "your account will be suspended verify your login credentials now",
  "phishing"
);

classifier.addDocument(
  "payment failed invoice overdue update your bank account details",
  "phishing"
);

classifier.addDocument(
  "security warning permanent suspension restore access verify account",
  "phishing"
);

classifier.addDocument(
  "login required confirm account information access will be blocked",
  "phishing"
);

classifier.addDocument(
  "verify your identity urgent action required within 24 hours",
  "phishing"
);

// Safe examples
classifier.addDocument(
  "team meeting tomorrow project update thanks",
  "safe"
);

classifier.addDocument(
  "lecture notes attached university assignment",
  "safe"
);

classifier.addDocument(
  "schedule update for next week meeting",
  "safe"
);

classifier.addDocument(
  "thanks for your help see you tomorrow",
  "safe"
);

classifier.addDocument(
  "weekly project summary meeting notes attached",
  "safe"
);

classifier.addDocument(
  "class reminder homework submission deadline university course",
  "safe"
);

classifier.addDocument(
  "following our conversation here is the document",
  "safe"
);

classifier.addDocument(
  "please review the attached file when you have time",
  "safe"
);

classifier.train();

/***********************
 * CLASSIFY FUNCTION
 ***********************/
function classifyEmailText(subject = "", body = "") {
  const text = `${subject} ${body}`.toLowerCase();

  const results = classifier.getClassifications(text);

  const phishing = results.find(r => r.label === "phishing");
  const safe = results.find(r => r.label === "safe");

  const phishingVal = phishing ? phishing.value : 0;
  const safeVal = safe ? safe.value : 0;

  // Normalize Naive Bayes values into a readable 0-100 score
  const total = phishingVal + safeVal || 1;
  const phishingScore = Math.round((phishingVal / total) * 100);

  return {
    ml_model: "Naive Bayes",
    ml_label: phishingScore >= 50 ? "phishing-like" : "safe-like",
    ml_score: phishingScore,
    ml_confidence: {
      phishing: phishingVal,
      safe: safeVal
    }
  };
}

module.exports = { classifyEmailText };