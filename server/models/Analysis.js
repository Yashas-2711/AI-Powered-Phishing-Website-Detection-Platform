/**
 * URL Analysis Model - MongoDB Schema
 */

const mongoose = require("mongoose");

const analysisSchema = new mongoose.Schema(
  {
    url: {
      type: String,
      required: true,
      trim: true,
      maxlength: 2048,
    },
    domain: {
      type: String,
      trim: true,
    },
    result: {
      classification: {
        type: String,
        enum: ["safe", "suspicious", "phishing"],
        required: true,
      },
      riskScore: {
        type: Number,
        min: 0,
        max: 100,
        required: true,
      },
      confidence: Number,
    },
    mlPrediction: {
      classification: String,
      riskScore: Number,
      probabilitySafe: Number,
      probabilitySuspicious: Number,
      probabilityPhishing: Number,
    },
    features: {
      urlLength: Number,
      hasAtSymbol: Boolean,
      hasDoubleSlash: Boolean,
      numSubdomains: Number,
      domainAgeDays: Number,
      hasHttps: Boolean,
      redirectCount: Number,
      hasIpAddress: Boolean,
      urlEntropy: Number,
      numDots: Number,
      hasHyphen: Boolean,
      numDigits: Number,
      pathLength: Number,
    },
    sslInfo: {
      valid: Boolean,
      issuer: String,
      expiryDate: Date,
      daysUntilExpiry: Number,
      selfSigned: Boolean,
    },
    domainAnalysis: {
      typosquatting: Boolean,
      suspectedBrand: String,
      levenshteinScore: Number,
    },
    htmlAnalysis: {
      hasPasswordField: Boolean,
      hasSuspiciousForm: Boolean,
      externalFormAction: Boolean,
      formActionUrl: String,
    },
    brandImpersonation: {
      detected: Boolean,
      brand: String,
      pageTitle: String,
    },
    threatIntelligence: {
      googleSafeBrowsing: {
        checked: Boolean,
        isMalicious: Boolean,
        threatTypes: [String],
      },
      virusTotal: {
        checked: Boolean,
        positives: Number,
        total: Number,
      },
    },
    screenshot: {
      captured: Boolean,
      path: String,
    },
    analysisTime: Number, // milliseconds
    ipAddress: String,    // requester's IP (anonymized)
  },
  {
    timestamps: true,
  }
);

// Index for fast queries
analysisSchema.index({ createdAt: -1 });
analysisSchema.index({ "result.classification": 1 });
analysisSchema.index({ domain: 1 });

module.exports = mongoose.model("Analysis", analysisSchema);
