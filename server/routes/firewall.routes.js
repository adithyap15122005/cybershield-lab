const express = require('express');
const router = express.Router();
const { Trie } = require('../engines/trieEngine');

// Initialize firewall Trie with sample rules
let firewall = Trie.createSampleFirewall();

// GET /api/firewall/rules - Get all firewall rules
router.get('/rules', (req, res) => {
    res.json({
        rules: firewall.getAllRules(),
        totalRules: firewall.ruleCount
    });
});

// POST /api/firewall/check - Check IP against rules
router.post('/check', (req, res) => {
    const { ip } = req.body;

    if (!ip) {
        return res.status(400).json({ error: 'IP address is required' });
    }

    const result = firewall.checkIP(ip);

    // Emit firewall check via socket
    const io = req.app.get('io');
    if (io) {
        io.emit('firewall:check', result);
    }

    res.json(result);
});

// POST /api/firewall/rules - Add new firewall rule
router.post('/rules', (req, res) => {
    const { ip, rule, reason } = req.body;

    if (!ip || !rule) {
        return res.status(400).json({ error: 'IP and rule (ALLOW/BLOCK) are required' });
    }

    const result = firewall.insertRule(ip, rule.toUpperCase(), { reason: reason || '' });

    res.json({
        ...result,
        totalRules: firewall.ruleCount
    });
});

// GET /api/firewall/visualization - Get Trie structure for visualization
router.get('/visualization', (req, res) => {
    res.json(firewall.toVisualization());
});

// DELETE /api/firewall/reset - Reset firewall to defaults
router.delete('/reset', (req, res) => {
    firewall = Trie.createSampleFirewall();

    res.json({
        success: true,
        message: 'Firewall reset to default rules',
        rules: firewall.getAllRules()
    });
});

module.exports = router;
