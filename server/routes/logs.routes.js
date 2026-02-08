const express = require('express');
const router = express.Router();

// GET /api/logs - Get all logs from Simulator
router.get('/', (req, res) => {
    const logSimulator = req.app.get('logSimulator');
    if (!logSimulator) return res.status(503).json({ error: 'Log Simulator not available' });

    res.json({
        logs: logSimulator.getChain(),
        chainLength: logSimulator.getChain().length,
        timestamp: Date.now()
    });
});

// POST /api/logs - Add new log entry
router.post('/', (req, res) => {
    const { event, user, details, category } = req.body;
    const logSimulator = req.app.get('logSimulator');

    if (!logSimulator) return res.status(503).json({ error: 'Log Simulator not available' });

    logSimulator.addLog(
        event || 'MANUAL_ENTRY',
        user || 'admin',
        category || 'ADMIN'
    );

    res.json({ success: true, message: 'Log added to forensic chain' });
});

// GET /api/logs/verify - Verify chain integrity
router.get('/verify', (req, res) => {
    const logSimulator = req.app.get('logSimulator');
    if (!logSimulator) return res.status(503).json({ error: 'Log Simulator not available' });

    logSimulator.verifyChain(); // This emits events
    res.json({ status: logSimulator.verificationStatus });
});

// POST /api/logs/tamper - Simulate tampering
router.post('/tamper', (req, res) => {
    const logSimulator = req.app.get('logSimulator');
    if (!logSimulator) return res.status(503).json({ error: 'Log Simulator not available' });

    logSimulator.simulateTamper();
    res.json({ success: true, message: 'Tamper simulation triggered' });
});

// POST /api/logs/repair - Repair chain
router.post('/repair', (req, res) => {
    const logSimulator = req.app.get('logSimulator');
    if (!logSimulator) return res.status(503).json({ error: 'Log Simulator not available' });

    logSimulator.repairChain();
    res.json({ success: true, message: 'Chain repair triggered' });
});

module.exports = router;
