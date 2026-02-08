const express = require('express');
const router = express.Router();
const { SlidingWindowCounter, STATUS } = require('../engines/slidingWindowEngine');

// Initialize sliding window (60 second window, 100 request threshold)
let ddosDetector = new SlidingWindowCounter(60000, 100);

// Allow external engine injection
const setEngine = (engine) => {
    ddosDetector = engine;
};

// POST /api/ddos/request - Log an incoming request
router.post('/request', (req, res) => {
    const ip = req.body.ip || req.ip || 'unknown';
    const metadata = req.body.metadata || {};

    const result = ddosDetector.addRequest(ip, metadata);

    // Emit alert if threshold exceeded
    const io = req.app.get('io');
    if (io) {
        if (result.alert) {
            io.emit('ddos:alert', {
                type: result.alert,
                currentRate: result.currentRate,
                threshold: result.threshold,
                ip,
                status: result.status,
                timestamp: result.timestamp
            });
        }
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json(result);
});

// GET /api/ddos/status - Get current rate status
router.get('/status', (req, res) => {
    res.json(ddosDetector.getStatus());
});

// GET /api/ddos/alerts - Get recent alerts
router.get('/alerts', (req, res) => {
    const limit = parseInt(req.query.limit) || 10;
    res.json({
        alerts: ddosDetector.getAlerts(limit),
        totalAlerts: ddosDetector.alerts.length
    });
});

// POST /api/ddos/simulate - Simulate traffic burst
router.post('/simulate', (req, res) => {
    const { count = 50, ip = 'attacker.malicious.ip' } = req.body;

    const result = ddosDetector.simulateBurst(count, ip);

    // Emit simulation results
    const io = req.app.get('io');
    if (io) {
        io.emit('ddos:simulation', result);
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json(result);
});

// POST /api/ddos/block-ip - Block an IP address
router.post('/block-ip', (req, res) => {
    const { ip } = req.body;
    if (!ip) {
        return res.status(400).json({ error: 'IP address is required' });
    }

    const result = ddosDetector.blockIP(ip);

    const io = req.app.get('io');
    if (io) {
        io.emit('ddos:ip_blocked', { ip, timestamp: Date.now() });
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json(result);
});

// POST /api/ddos/unblock-ip - Unblock an IP address
router.post('/unblock-ip', (req, res) => {
    const { ip } = req.body;
    if (!ip) {
        return res.status(400).json({ error: 'IP address is required' });
    }

    const result = ddosDetector.unblockIP(ip);

    const io = req.app.get('io');
    if (io) {
        io.emit('ddos:ip_unblocked', { ip, timestamp: Date.now() });
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json(result);
});

// POST /api/ddos/rate-limit - Rate limit an IP address
router.post('/rate-limit', (req, res) => {
    const { ip, durationMs = 60000, delayMs = 500 } = req.body;
    if (!ip) {
        return res.status(400).json({ error: 'IP address is required' });
    }

    const result = ddosDetector.rateLimitIP(ip, durationMs, delayMs);

    const io = req.app.get('io');
    if (io) {
        io.emit('ddos:ip_rate_limited', { ip, durationMs, delayMs, timestamp: Date.now() });
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json(result);
});

// POST /api/ddos/autonomous - Toggle autonomous mode
router.post('/autonomous', (req, res) => {
    const { enabled } = req.body;
    const result = ddosDetector.setAutonomousMode(!!enabled);

    const io = req.app.get('io');
    if (io) {
        io.emit('ddos:autonomous_mode', { enabled: result.autonomousMode, timestamp: Date.now() });
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json(result);
});

// POST /api/ddos/reset - Reset the detector
router.post('/reset', (req, res) => {
    ddosDetector.reset();

    const io = req.app.get('io');
    if (io) {
        io.emit('ddos:reset', { timestamp: Date.now() });
        io.emit('ddos:update', ddosDetector.getStatus());
    }

    res.json({
        success: true,
        message: 'DDoS detector reset',
        status: ddosDetector.getStatus()
    });
});

// PUT /api/ddos/config - Update configuration
router.put('/config', (req, res) => {
    const { windowSizeMs, threshold } = req.body;

    ddosDetector = new SlidingWindowCounter(
        windowSizeMs || ddosDetector.windowSizeMs,
        threshold || ddosDetector.threshold
    );

    res.json({
        success: true,
        config: {
            windowSizeMs: ddosDetector.windowSizeMs,
            threshold: ddosDetector.threshold
        }
    });
});

module.exports = { router, setEngine };

