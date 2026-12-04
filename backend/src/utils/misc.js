function unique(arr) {
  const seen = new Set();
  const out = [];
  for (const x of arr || []) {
    const v = String(x || "");
    if (!v || seen.has(v)) continue;
    seen.add(v);
    out.push(v);
  }
  return out;
}

function truncate(s, n) {
  s = String(s || "");
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function clamp(n, a, b) {
  return Math.max(a, Math.min(b, n));
}

module.exports = { unique, truncate, clamp };