/**
 * Feature Extractor
 * Extracts ML features from a URL and web content
 */

const https = require("https");
const http = require("http");
const { URL } = require("url");
const tls = require("tls");
const dns = require("dns").promises;

// Known brands for typosquatting detection
const KNOWN_BRANDS = [
  "google", "facebook", "amazon", "apple", "microsoft", "paypal",
  "netflix", "instagram", "twitter", "linkedin", "youtube", "github",
  "dropbox", "spotify", "reddit", "pinterest", "snapchat", "whatsapp",
  "telegram", "zoom", "slack", "adobe", "ebay", "alibaba", "walmart",
  "chase", "citibank", "wellsfargo", "bankofamerica", "americanexpress",
];

const SUSPICIOUS_TLDS = [
  ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
  ".download", ".stream", ".loan", ".work", ".party", ".win",
];


/**
 * Calculate Shannon entropy of a string
 */
function calculateEntropy(str) {
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  const len = str.length;
  return -Object.values(freq).reduce((sum, c) => {
    const p = c / len;
    return sum + p * Math.log2(p);
  }, 0);
}

/**
 * Levenshtein distance between two strings
 */
function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) => Array.from({ length: n + 1 }, (_, j) => i === 0 ? j : j === 0 ? i : 0));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j - 1], dp[i - 1][j], dp[i][j - 1]);
    }
  }
  return dp[m][n];
}

/**
 * Count URL redirects safely
 */
async function countRedirects(urlStr, maxRedirects = 5) {
  let redirects = 0;
  let currentUrl = urlStr;

  for (let i = 0; i < maxRedirects; i++) {
    try {
      const result = await new Promise((resolve, reject) => {
        const parsedUrl = new URL(currentUrl);
        const lib = parsedUrl.protocol === "https:" ? https : http;
        const req = lib.get(currentUrl, {
          timeout: 3000,
          headers: { "User-Agent": "PhishGuard/1.0" },
        }, (res) => {
          if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
            resolve({ redirect: true, location: res.headers.location });
          } else {
            resolve({ redirect: false });
          }
          res.destroy();
        });
        req.on("error", () => resolve({ redirect: false }));
        req.on("timeout", () => { req.destroy(); resolve({ redirect: false }); });
      });

      if (result.redirect) {
        redirects++;
        currentUrl = result.location.startsWith("http") ? result.location : new URL(result.location, currentUrl).href;
      } else {
        break;
      }
    } catch {
      break;
    }
  }
  return redirects;
}

/**
 * Get SSL certificate information
 */
async function getSSLInfo(hostname) {
  return new Promise((resolve) => {
    const socket = tls.connect(443, hostname, {
      servername: hostname,
      rejectUnauthorized: false,
      timeout: 5000,
    }, () => {
      try {
        const cert = socket.getPeerCertificate(true);
        const issuer = cert.issuer ? Object.values(cert.issuer).join(", ") : "Unknown";
        const expiryDate = cert.valid_to ? new Date(cert.valid_to) : null;
        const now = new Date();
        const daysUntilExpiry = expiryDate ? Math.floor((expiryDate - now) / (1000 * 60 * 60 * 24)) : 0;
        const selfSigned = cert.issuer && cert.subject
          ? JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)
          : false;
        socket.end();
        resolve({
          valid: true,
          issuer,
          expiryDate,
          daysUntilExpiry,
          selfSigned,
          authorized: socket.authorized,
        });
      } catch {
        socket.end();
        resolve({ valid: false, issuer: null, expiryDate: null, daysUntilExpiry: 0, selfSigned: false });
      }
    });
    socket.on("error", () => resolve({ valid: false, issuer: null, expiryDate: null, daysUntilExpiry: 0, selfSigned: false }));
    socket.on("timeout", () => { socket.destroy(); resolve({ valid: false }); });
  });
}

/**
 * Detect typosquatting by comparing hostname to known brands
 */
function detectTyposquatting(hostname) {
  const domain = hostname.replace(/^www\./, "").split(".")[0].toLowerCase();
  let bestMatch = null;
  let minDistance = Infinity;

  for (const brand of KNOWN_BRANDS) {
    if (domain === brand) return { typosquatting: false, brand, levenshteinScore: 0 };
    const dist = levenshtein(domain, brand);
    const threshold = Math.max(2, Math.floor(brand.length * 0.25));
    if (dist <= threshold && dist < minDistance) {
      minDistance = dist;
      bestMatch = brand;
    }
  }

  return {
    typosquatting: bestMatch !== null,
    suspectedBrand: bestMatch,
    levenshteinScore: bestMatch ? minDistance : null,
  };
}

/**
 * Check domain age via DNS (approximation)
 * Returns -1 if lookup fails
 */
async function estimateDomainAge(hostname) {
  try {
    await dns.resolve(hostname, "A");
    // Without a WHOIS library, return a heuristic value
    // In production, integrate a WHOIS API here
    return 365; // Default assumption for existing domains
  } catch {
    return 0; // Domain doesn't resolve → likely new/fake
  }
}

/**
 * Main feature extraction function
 */
async function extractFeatures(urlStr) {
  const parsed = new URL(urlStr);
  const hostname = parsed.hostname;
  const path = parsed.pathname + parsed.search;

  // --- Basic URL features ---
  const urlLength = urlStr.length;
  const hasAtSymbol = urlStr.includes("@") ? 1 : 0;
  const hasDoubleSlash = urlStr.replace("://", "").includes("//") ? 1 : 0;
  const numSubdomains = hostname.split(".").length - 2;
  const hasHttps = parsed.protocol === "https:" ? 1 : 0;
  const numDots = (urlStr.match(/\./g) || []).length;
  const hasHyphen = hostname.includes("-") ? 1 : 0;
  const numDigits = (urlStr.match(/\d/g) || []).length;
  const pathLength = path.length;
  const hasPort = parsed.port ? 1 : 0;
  const urlEntropy = parseFloat(calculateEntropy(urlStr).toFixed(4));
  const hasSuspiciousTld = SUSPICIOUS_TLDS.some(tld => hostname.endsWith(tld)) ? 1 : 0;
  const hasIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) ? 1 : 0;

  // --- Async features (with fallbacks) ---
  const [redirectCount, domainAgeDays, sslInfo, typosquat] = await Promise.allSettled([
    countRedirects(urlStr),
    estimateDomainAge(hostname),
    hasHttps ? getSSLInfo(hostname) : Promise.resolve({ valid: false }),
    Promise.resolve(detectTyposquatting(hostname)),
  ]);

  return {
    features: {
      url_length: urlLength,
      has_at_symbol: hasAtSymbol,
      has_double_slash: hasDoubleSlash,
      num_subdomains: Math.max(0, numSubdomains),
      domain_age_days: domainAgeDays.status === "fulfilled" ? domainAgeDays.value : 365,
      has_https: hasHttps,
      redirect_count: redirectCount.status === "fulfilled" ? redirectCount.value : 0,
      has_ip_address: hasIpAddress,
      url_entropy: urlEntropy,
      num_dots: numDots,
      has_hyphen: hasHyphen,
      has_suspicious_tld: hasSuspiciousTld,
      num_digits: numDigits,
      path_length: pathLength,
      has_port: hasPort,
    },
    sslInfo: sslInfo.status === "fulfilled" ? sslInfo.value : { valid: false },
    domainAnalysis: typosquat.status === "fulfilled" ? typosquat.value : { typosquatting: false },
    hostname,
  };
}

module.exports = {
  extractFeatures,
  detectTyposquatting,
  getSSLInfo,
  calculateEntropy,
  levenshtein,
  KNOWN_BRANDS,
};
