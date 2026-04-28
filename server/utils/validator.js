/**
 * URL Input Sanitization & Validation
 */

const { URL } = require("url");

// Simple HTML entity encoder to prevent XSS
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

/**
 * Validate and sanitize a URL string
 * Returns { valid, url, error }
 */
function validateUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return { valid: false, error: "URL is required." };
  }

  // Trim and basic sanitize
  let url = rawUrl.trim();

  // Block obviously dangerous inputs
  if (url.length > 2048) {
    return { valid: false, error: "URL is too long (max 2048 characters)." };
  }

  // Add protocol if missing
  if (!/^https?:\/\//i.test(url)) {
    url = "https://" + url;
  }

  // Check for script injection
  const dangerous = /<script|javascript:|data:|vbscript:/i;
  if (dangerous.test(url)) {
    return { valid: false, error: "URL contains potentially dangerous content." };
  }

  // Parse and validate URL structure
  try {
    const parsed = new URL(url);

    // Only allow http/https
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return { valid: false, error: "Only HTTP and HTTPS URLs are supported." };
    }

    // Hostname must exist
    if (!parsed.hostname || parsed.hostname.length < 2) {
      return { valid: false, error: "Invalid URL: missing or invalid hostname." };
    }

    return { valid: true, url };
  } catch {
    return { valid: false, error: "Invalid URL format. Please enter a valid URL." };
  }
}

module.exports = { validateUrl, escapeHtml };
