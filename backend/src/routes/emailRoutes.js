const express = require("express");
const router = express.Router();

const { scanEmail } = require("../controllers/emailController");
const BL = require("../storage/blacklistStore");
const SH = require("../storage/scanHistoryStore"); // ✅ NEW

// -------- Scan --------
router.post("/scan", scanEmail);

// -------- History --------
router.get("/history", (req, res) => {
  const limit = Number(req.query.limit || 10);
  res.json(SH.getLast(limit));
});

// -------- Add --------
router.post("/settings/blacklist", (req, res) => {
  const { email } = req.body || {};
  BL.add(email);
  res.json({ ok: true });
});

// -------- List --------
router.get("/settings/blacklist", (req, res) => {
  res.json(BL.getAll());
});

// -------- Remove --------
router.delete("/settings/blacklist/:email", (req, res) => {
  BL.remove(req.params.email);
  res.json({ ok: true });
});

module.exports = router;