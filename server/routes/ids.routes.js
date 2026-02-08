const express = require('express');
const router = express.Router();
const { KMPMatcher } = require('../engines/kmpEngine');

// Initialize KMP matcher with threat patterns
let idsMatcher = KMPMatcher.createSamplePatterns();

// GET /api/ids/patterns - Get all threat patterns
router.get('/patterns', (req, res) => {
  res.json({
    patterns: idsMatcher.getPatterns(),
    totalPatterns: idsMatcher.patterns.size
  });
});

// POST /api/ids/scan - Scan content for threats
router.post('/scan', (req, res) => {
  const { content, packetId } = req.body;
  
  if (!content) {
    return res.status(400).json({ error: 'Content is required' });
  }
  
  const result = idsMatcher.scanForThreats(content);
  result.packetId = packetId || `PKT-${Date.now()}`;
  
  // Emit threat detection via socket
  const io = req.app.get('io');
  if (io && result.threatsFound > 0) {
    io.emit('threat:detected', {
      packetId: result.packetId,
      threats: result.threats,
      timestamp: result.scannedAt
    });
  }
  
  res.json(result);
});

// POST /api/ids/pattern - Add new threat pattern
router.post('/pattern', (req, res) => {
  const { name, pattern, severity, description } = req.body;
  
  if (!name || !pattern) {
    return res.status(400).json({ error: 'Name and pattern are required' });
  }
  
  const result = idsMatcher.addPattern(name, pattern, severity || 'MEDIUM', description || '');
  
  res.json(result);
});

// POST /api/ids/search - Detailed KMP search with steps
router.post('/search', (req, res) => {
  const { text, pattern } = req.body;
  
  if (!text || !pattern) {
    return res.status(400).json({ error: 'Text and pattern are required' });
  }
  
  const result = idsMatcher.search(text, pattern);
  
  res.json(result);
});

// GET /api/ids/history - Get scan history
router.get('/history', (req, res) => {
  const limit = parseInt(req.query.limit) || 20;
  res.json({
    history: idsMatcher.matchHistory.slice(-limit),
    totalScans: idsMatcher.matchHistory.length
  });
});

module.exports = router;
