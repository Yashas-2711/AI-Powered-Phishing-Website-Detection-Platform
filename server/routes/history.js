/**
 * GET /api/history
 * History dashboard – list and filter past analyses
 */

const express = require("express");
const router = express.Router();
const Analysis = require("../models/Analysis");

// GET /api/history?status=phishing&limit=50&page=1
router.get("/", async (req, res) => {
  try {
    const { status, limit = 20, page = 1, search } = req.query;

    const filter = {};
    if (status && ["safe", "suspicious", "phishing"].includes(status)) {
      filter["result.classification"] = status;
    }
    if (search) {
      // Sanitize: only allow URL-safe chars in search
      const safe = search.replace(/[^a-zA-Z0-9.\-_/:@?=&%]/g, "");
      filter.url = { $regex: safe, $options: "i" };
    }

    const pageNum = Math.max(1, parseInt(page));
    const limitNum = Math.min(100, Math.max(1, parseInt(limit)));
    const skip = (pageNum - 1) * limitNum;

    const [records, total] = await Promise.all([
      Analysis.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limitNum)
        .select("-__v")
        .lean(),
      Analysis.countDocuments(filter),
    ]);

    // Summary stats
    const stats = await Analysis.aggregate([
      {
        $group: {
          _id: "$result.classification",
          count: { $sum: 1 },
          avgRisk: { $avg: "$result.riskScore" },
        },
      },
    ]);

    const statsMap = { safe: 0, suspicious: 0, phishing: 0, avgRisk: 0 };
    stats.forEach((s) => {
      if (s._id) statsMap[s._id] = s.count;
    });
    statsMap.total = total;

    res.json({
      success: true,
      data: records,
      pagination: {
        total,
        page: pageNum,
        limit: limitNum,
        pages: Math.ceil(total / limitNum),
      },
      stats: statsMap,
    });
  } catch (err) {
    console.error("History fetch error:", err);
    res.status(500).json({ success: false, error: "Failed to fetch history." });
  }
});

// GET /api/history/:id – single record
router.get("/:id", async (req, res) => {
  try {
    const record = await Analysis.findById(req.params.id).select("-__v").lean();
    if (!record) return res.status(404).json({ success: false, error: "Record not found." });
    res.json({ success: true, data: record });
  } catch (err) {
    res.status(500).json({ success: false, error: "Failed to fetch record." });
  }
});

// DELETE /api/history/:id
router.delete("/:id", async (req, res) => {
  try {
    await Analysis.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: "Record deleted." });
  } catch (err) {
    res.status(500).json({ success: false, error: "Failed to delete record." });
  }
});

module.exports = router;
