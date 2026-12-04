// server.js
require("dotenv").config();
const express = require("express");
const cors = require("cors");

const app = express();

// 1) Middlewares
app.use(cors());
app.use(express.json({ limit: "1mb" }));

// 2) Health check
app.get("/", (req, res) => {
  res.json({ message: "Backend is alive" });
});

// 3) Routes
// מחבר את כל ה-endpoints שמוגדרים ב-src/routes/emailRoutes.js
const emailRoutes = require("./src/routes/emailRoutes");

// אם ב-emailRoutes יש router.post("/scan", ...)
// אז זה ייצור POST /scan
app.use("/", emailRoutes);

// אופציונלי (מומלץ) אם אתה רוצה prefix קבוע:
// app.use("/api", emailRoutes); // ואז זה יהיה POST /api/scan

// 4) 404 fallback (כל מה שלא נתפס ע"י routes)
app.use((req, res) => {
  res.status(404).json({ error: "not_found", path: req.originalUrl });
});

// 5) Global error handler (ליתר ביטחון)
app.use((err, req, res, next) => {
  console.error("Unhandled error:", err);
  res.status(500).json({ error: "server_error", message: "Unexpected error" });
});

// 6) Start server
const PORT = Number(process.env.PORT) || 8000;
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});