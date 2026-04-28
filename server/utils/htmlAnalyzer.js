/**
 * HTML & Brand Analysis Utilities
 * Scrapes and analyzes page content for phishing indicators
 */

const axios = require("axios");
const cheerio = require("cheerio");
const { KNOWN_BRANDS } = require("./featureExtractor");

const BRAND_KEYWORDS = {
  paypal: ["paypal", "pay pal", "payment", "account"],
  google: ["google", "gmail", "g suite", "drive"],
  facebook: ["facebook", "fb", "instagram", "meta"],
  apple: ["apple", "icloud", "itunes", "appstore"],
  amazon: ["amazon", "aws", "prime"],
  microsoft: ["microsoft", "outlook", "office", "azure", "windows"],
  netflix: ["netflix", "streaming"],
  bankofamerica: ["bank of america", "bofa"],
  chase: ["chase", "jp morgan"],
  wellsfargo: ["wells fargo"],
};

/**
 * Fetch and analyze HTML content of a URL
 */
async function analyzeHtml(urlStr) {
  const result = {
    hasPasswordField: false,
    hasSuspiciousForm: false,
    externalFormAction: false,
    formActionUrl: null,
    pageTitle: "",
    hasFavicon: false,
    brandMentions: [],
    linkCount: 0,
    externalLinkRatio: 0,
  };

  try {
    const { hostname } = new URL(urlStr);
    const response = await axios.get(urlStr, {
      timeout: 8000,
      maxRedirects: 3,
      headers: {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
      },
      validateStatus: (s) => s < 500,
    });

    const $ = cheerio.load(response.data);

    // ── Page title ────────────────────────────────────────────────────────
    result.pageTitle = $("title").text().trim().substring(0, 200);

    // ── Favicon ───────────────────────────────────────────────────────────
    result.hasFavicon =
      $('link[rel="icon"], link[rel="shortcut icon"]').length > 0;

    // ── Form analysis ─────────────────────────────────────────────────────
    $("form").each((_, form) => {
      const action = $(form).attr("action") || "";
      const inputs = $(form).find("input");

      let hasPassword = false;
      inputs.each((_, input) => {
        const type = $(input).attr("type") || "";
        if (type.toLowerCase() === "password") hasPassword = true;
      });

      if (hasPassword) {
        result.hasPasswordField = true;
        result.hasSuspiciousForm = true;

        // Check if form submits to an external domain
        if (action && action.startsWith("http")) {
          try {
            const actionHost = new URL(action).hostname;
            if (actionHost !== hostname) {
              result.externalFormAction = true;
              result.formActionUrl = action;
            }
          } catch { /* ignore */ }
        }
      }
    });

    // ── Link analysis ─────────────────────────────────────────────────────
    let externalLinks = 0;
    const allLinks = $("a[href]");
    result.linkCount = allLinks.length;

    allLinks.each((_, link) => {
      const href = $(link).attr("href") || "";
      if (href.startsWith("http")) {
        try {
          const linkHost = new URL(href).hostname;
          if (linkHost !== hostname) externalLinks++;
        } catch { /* ignore */ }
      }
    });

    result.externalLinkRatio =
      result.linkCount > 0
        ? parseFloat((externalLinks / result.linkCount).toFixed(3))
        : 0;

    // ── Brand mention detection ───────────────────────────────────────────
    const bodyText = ($("body").text() + result.pageTitle).toLowerCase();
    for (const [brand, keywords] of Object.entries(BRAND_KEYWORDS)) {
      if (keywords.some((kw) => bodyText.includes(kw))) {
        result.brandMentions.push(brand);
      }
    }
  } catch (err) {
    result.error = err.message;
  }

  return result;
}

/**
 * Detect brand impersonation
 * Returns which brand is being impersonated and confidence
 */
function detectBrandImpersonation(hostname, htmlAnalysis) {
  const domain = hostname.replace(/^www\./, "").split(".")[0].toLowerCase();
  const { pageTitle = "", brandMentions = [] } = htmlAnalysis;
  const titleLower = pageTitle.toLowerCase();

  // Check if hostname doesn't match any brand but page mentions a brand
  for (const brand of KNOWN_BRANDS) {
    const domainContainsBrand = domain.includes(brand);
    const titleMentionsBrand = titleLower.includes(brand);
    const bodyMentionsBrand = brandMentions.includes(brand);

    if (!domainContainsBrand && (titleMentionsBrand || bodyMentionsBrand)) {
      return {
        detected: true,
        brand,
        pageTitle,
        confidence: titleMentionsBrand && bodyMentionsBrand ? "high" : "medium",
      };
    }
  }

  return { detected: false, brand: null };
}

/**
 * Query Google Safe Browsing API
 */
async function checkGoogleSafeBrowsing(url) {
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!apiKey) {
    return { checked: false, isMalicious: false, threatTypes: [] };
  }

  try {
    const response = await axios.post(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
      {
        client: { clientId: "phishguard", clientVersion: "1.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: [{ url }],
        },
      },
      { timeout: 5000 }
    );

    const matches = response.data.matches || [];
    return {
      checked: true,
      isMalicious: matches.length > 0,
      threatTypes: matches.map((m) => m.threatType),
    };
  } catch (err) {
    console.error("Google Safe Browsing error:", err.message);
    return { checked: false, isMalicious: false, threatTypes: [], error: err.message };
  }
}

/**
 * Query VirusTotal API
 */
async function checkVirusTotal(url) {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) {
    return { checked: false, positives: 0, total: 0 };
  }

  try {
    // Submit URL for scanning
    const submitRes = await axios.post(
      "https://www.virustotal.com/vtapi/v2/url/scan",
      `apikey=${apiKey}&url=${encodeURIComponent(url)}`,
      {
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        timeout: 8000,
      }
    );

    // Wait briefly then retrieve report
    await new Promise((r) => setTimeout(r, 2000));

    const reportRes = await axios.get(
      `https://www.virustotal.com/vtapi/v2/url/report?apikey=${apiKey}&resource=${encodeURIComponent(url)}`,
      { timeout: 8000 }
    );

    const data = reportRes.data;
    return {
      checked: true,
      positives: data.positives || 0,
      total: data.total || 0,
      scanDate: data.scan_date,
      permalink: data.permalink,
    };
  } catch (err) {
    console.error("VirusTotal error:", err.message);
    return { checked: false, positives: 0, total: 0, error: err.message };
  }
}

module.exports = {
  analyzeHtml,
  detectBrandImpersonation,
  checkGoogleSafeBrowsing,
  checkVirusTotal,
};
