
const axios = require("axios");

const VT_API_KEY = process.env.VT_API_KEY;

async function getUrlIntel(url) {
    console.log("VT CALL:", url);
  try {
    const id = Buffer.from(String(url))
  .toString("base64")
  .replace(/=/g, "")
  .replace(/\+/g, "-")
  .replace(/\//g, "_");

    const res = await axios.get(`https://www.virustotal.com/api/v3/urls/${id}`, {
      headers: { "x-apikey": VT_API_KEY },
      timeout: 5000
    });

    const stats = res.data.data.attributes.last_analysis_stats;
    console.log("VT RESPONSE:", url, stats);
    console.log("VT HIT:", url, stats);

    return {
      url,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0
    };
  } catch (e) {
    console.log("VT ERROR:", e.response?.status, e.message);
    return { url, malicious: 0, suspicious: 0, error: true };
  }
}

async function enrichUrls(urls = []) {
  const results = [];
  for (const url of urls) {
    results.push(await getUrlIntel(url));
  }
  return results;
}

module.exports = { enrichUrls };