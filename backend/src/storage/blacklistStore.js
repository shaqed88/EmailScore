const blacklist = new Set();

function normalize(v) {
  return String(v || "").trim().toLowerCase();
}

function add(entry) {
  const x = normalize(entry);
  if (x) blacklist.add(x);
}

function remove(entry) {
  blacklist.delete(normalize(entry));
}

function has(entry) {
  return blacklist.has(normalize(entry));
}

function getAll() {
  return Array.from(blacklist);
}

module.exports = { add, remove, has, getAll };