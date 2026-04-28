/**
 * POST /api/analyze-url
 * Main analysis orchestration route
 */

const express = require("express");
const axios = require("axios");
const router = express.Router();

const { validateUrl } = require("../utils/validator");
const { extractFeatures } = require("../utils/featureExtractor");
const { analyzeHtml, detectBrandImpersonation, checkGoogleSafeBrowsing, checkVirusTotal } = require("../utils/htmlAnalyzer");
const Analysis = require("../models/Analysis");

const ML_SERVICE_URL = process.env.ML_SERVICE_URL || "http://localhost:8000";


/**
 * Combine all signals into a final risk assessment
 */
function computeFinalRisk(mlResult, htmlAnalysis, sslInfo, domainAnalysis, threatIntel) {
  let score = mlResult?.riskScore ?? 50;
  const flags = [];

  // SSL adjustments
  if (!sslInfo?.valid) { score += 10; flags.push("No valid SSL certificate"); }
  if (sslInfo?.selfSigned) { score += 8; flags.push("Self-signed certificate"); }
  if (sslInfo?.daysUntilExpiry < 7 && sslInfo?.daysUntilExpiry >= 0) { score += 5; flags.push("SSL expiring soon"); }

  // Domain adjustments
  if (domainAnalysis?.typosquatting) { score += 20; flags.push(`Typosquatting detected (similar to "${domainAnalysis.suspectedBrand}")`); }

  // HTML adjustments
  if (htmlAnalysis?.externalFormAction) { score += 25; flags.push("Form submits to external domain"); }
  if (htmlAnalysis?.hasPasswordField && htmlAnalysis?.externalLinkRatio > 0.7) { score += 10; flags.push("Password field with high external links"); }

  // Brand impersonation
  if (htmlAnalysis?.brandImpersonation?.detected) { score += 15; flags.push(`Brand impersonation: ${htmlAnalysis.brandImpersonation.brand}`); }

  // Threat intel
  if (threatIntel?.googleSafeBrowsing?.isMalicious) { score += 30; flags.push("Flagged by Google Safe Browsing"); }
  if (threatIntel?.virusTotal?.checked && threatIntel.virusTotal.positives > 3) {
    score += 20;
    flags.push(`VirusTotal: ${threatIntel.virusTotal.positives}/${threatIntel.virusTotal.total} detections`);
  }

  score = Math.min(100, Math.max(0, score));

  let classification = "safe";
  if (score >= 70) classification = "phishing";
  else if (score >= 35) classification = "suspicious";

  return { score: Math.round(score), classification, flags };
}


router.post("/", async (req, res) => {
  const startTime = Date.now();

  // ── Validate input ─────────────────────────────────────────────────────
  const { url: rawUrl } = req.body;
  const { valid, url, error } = validateUrl(rawUrl);

  if (!valid) {
    return res.status(400).json({ success: false, error });
  }

  try {
    const { hostname } = new URL(url);

    // ── Parallel analysis (features + HTML + threat intel) ─────────────
    const [featuresResult, htmlResult, gsb, vt] = await Promise.allSettled([
      extractFeatures(url),
      analyzeHtml(url),
      checkGoogleSafeBrowsing(url),
      checkVirusTotal(url),
    ]);

    const featureData = featuresResult.status === "fulfilled" ? featuresResult.value : null;
    const htmlData = htmlResult.status === "fulfilled" ? htmlResult.value : {};
    const gsbData = gsb.status === "fulfilled" ? gsb.value : { checked: false };
    const vtData = vt.status === "fulfilled" ? vt.value : { checked: false };

    // ── ML Prediction ──────────────────────────────────────────────────
    let mlResult = null;
    if (featureData?.features) {
      try {
        const mlResponse = await axios.post(`${ML_SERVICE_URL}/predict`, featureData.features, { timeout: 10000 });
        mlResult = {
          classification: mlResponse.data.classification,
          riskScore: mlResponse.data.risk_score,
          probabilitySafe: mlResponse.data.probability_safe,
          probabilitySuspicious: mlResponse.data.probability_suspicious,
          probabilityPhishing: mlResponse.data.probability_phishing,
          confidence: mlResponse.data.confidence,
        };
      } catch (mlErr) {
        console.warn("ML service unavailable, using heuristics:", mlErr.message);
        // Fallback heuristic score
        mlResult = { riskScore: 50, classification: "suspicious", confidence: 50 };
      }
    }

    // ── Brand impersonation (from HTML analysis) ───────────────────────
    const brandImpersonation = htmlData
      ? detectBrandImpersonation(hostname, htmlData)
      : { detected: false };

    const htmlWithBrand = { ...htmlData, brandImpersonation };

    // ── Threat intelligence container ──────────────────────────────────
    const threatIntelligence = {
      googleSafeBrowsing: gsbData,
      virusTotal: vtData,
    };

    // ── Final risk computation ─────────────────────────────────────────
    const { score, classification, flags } = computeFinalRisk(
      mlResult,
      htmlWithBrand,
      featureData?.sslInfo,
      featureData?.domainAnalysis,
      threatIntelligence
    );

    const analysisTime = Date.now() - startTime;

    // ── Build response payload ─────────────────────────────────────────
    const payload = {
      success: true,
      url,
      domain: hostname,
      result: {
        classification,
        riskScore: score,
        confidence: mlResult?.confidence ?? 50,
        flags,
      },
      mlPrediction: mlResult,
      features: featureData?.features ?? null,
      sslInfo: featureData?.sslInfo ?? null,
      domainAnalysis: featureData?.domainAnalysis ?? null,
      htmlAnalysis: htmlWithBrand,
      threatIntelligence,
      analysisTime,
      timestamp: new Date().toISOString(),
    };

    // ── Persist to MongoDB (non-blocking) ─────────────────────────────
    try {
      await Analysis.create({
        url,
        domain: hostname,
        result: { classification, riskScore: score, confidence: mlResult?.confidence },
        mlPrediction: mlResult,
        features: featureData?.features ? {
          urlLength: featureData.features.url_length,
          hasAtSymbol: !!featureData.features.has_at_symbol,
          hasDoubleSlash: !!featureData.features.has_double_slash,
          numSubdomains: featureData.features.num_subdomains,
          domainAgeDays: featureData.features.domain_age_days,
          hasHttps: !!featureData.features.has_https,
          redirectCount: featureData.features.redirect_count,
          hasIpAddress: !!featureData.features.has_ip_address,
          urlEntropy: featureData.features.url_entropy,
          numDots: featureData.features.num_dots,
          hasHyphen: !!featureData.features.has_hyphen,
          numDigits: featureData.features.num_digits,
          pathLength: featureData.features.path_length,
        } : undefined,
        sslInfo: featureData?.sslInfo,
        domainAnalysis: featureData?.domainAnalysis,
        htmlAnalysis: {
          hasPasswordField: htmlData.hasPasswordField,
          hasSuspiciousForm: htmlData.hasSuspiciousForm,
          externalFormAction: htmlData.externalFormAction,
          formActionUrl: htmlData.formActionUrl,
        },
        brandImpersonation: {
          detected: brandImpersonation.detected,
          brand: brandImpersonation.brand,
          pageTitle: htmlData.pageTitle,
        },
        threatIntelligence,
        analysisTime,
        ipAddress: (req.ip || "").substring(0, 15),
      });
    } catch (dbErr) {
      console.warn("DB save failed:", dbErr.message);
    }

    return res.json(payload);

  } catch (err) {
    console.error("Analysis error:", err);
    return res.status(500).json({
      success: false,
      error: "Analysis failed. Please try again.",
      details: process.env.NODE_ENV === "development" ? err.message : undefined,
    });
  }
});

module.exports = router;
