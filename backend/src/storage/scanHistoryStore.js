const fs = require("fs");
const path = require("path");

const FILE = path.join(__dirname, "../../scanHistory.json");
const MAX = 10;

function readAll() {
  try {
    if (!fs.existsSync(FILE)) return [];
    const raw = fs.readFileSync(FILE, "utf-8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeAll(arr) {
  fs.writeFileSync(FILE, JSON.stringify(arr, null, 2));
}

function addScan(scan) {
  const history = readAll();

  history.push({
    id: `${Date.now()}-${Math.random().toString(16).slice(2)}`,
    timestamp: new Date().toISOString(),
    ...scan,
  });

  writeAll(history.slice(-MAX));
}

function getLast(limit = 10) {
  return readAll().slice(-limit).reverse(); // newest first
}

module.exports = { addScan, getLast };