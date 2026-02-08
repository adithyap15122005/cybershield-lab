/**
 * Sliding Window Engine - Rate Limiting & DDoS Detection
 * Powers: Traffic spike detection, Request throttling, Entropy-based attack detection
 */

// Status state machine
const STATUS = {
    NORMAL: 'NORMAL',
    SUSPICIOUS: 'SUSPICIOUS',
    ATTACK: 'ATTACK',
    CONFIRMED: 'CONFIRMED'
};

class SlidingWindowCounter {
    constructor(windowSizeMs = 60000, threshold = 30) {
        this.windowSizeMs = windowSizeMs;
        this.threshold = threshold;
        this.requests = [];
        this.alerts = [];
        this.ipCounts = new Map();
        this.ipWindows = new Map(); // Per-IP sliding window: Map<ip, timestamp[]>
        this.blockedIPs = new Set();
        this.rateLimitedIPs = new Map(); // Map<ip, { until: timestamp, count: number }>

        // Baseline tracking (5-minute rolling average)
        this.baselineWindow = 5 * 60 * 1000; // 5 minutes
        this.historicalRates = []; // { timestamp, rate }
        this.baseline = 5; // Start with healthy demo baseline (5 RPS)
        this.lastBaselineUpdate = 0;

        // State machine
        this.status = STATUS.NORMAL;
        this.statusSince = Date.now();
        this.statusEnteredAt = Date.now(); // For persistence checks
        this.normalConditionSince = null; // For recovery delay
        this.decisionReason = "System operating within normal parameters.";

        this.suspiciousCounter = 0;
        this.attackCounter = 0;

        // Autonomous mode
        this.autonomousMode = false;
        this.demoAttackMode = false;
        this.autoActions = []; // Log of automated actions
    }

    /**
     * Calculate Shannon entropy for IP distribution
     * Low entropy = concentrated traffic (potential DDoS)
     * High entropy = distributed traffic (normal)
     */
    calculateEntropy() {
        if (this.requests.length === 0) return 1; // Max entropy when no requests

        const total = this.requests.length;
        let entropy = 0;

        for (const [ip, count] of this.ipCounts.entries()) {
            const probability = count / total;
            if (probability > 0) {
                entropy -= probability * Math.log2(probability);
            }
        }

        // Normalize to 0-1 range (log2 of unique IPs is max entropy)
        const maxEntropy = Math.log2(Math.max(this.ipCounts.size, 1));
        return maxEntropy > 0 ? entropy / maxEntropy : 1;
    }

    /**
     * Get rate per second for a specific IP
     */
    getIPRate(ip) {
        const timestamps = this.ipWindows.get(ip) || [];
        const now = Date.now();
        const windowStart = now - this.windowSizeMs;
        const recentTimestamps = timestamps.filter(t => t >= windowStart);
        return recentTimestamps.length / (this.windowSizeMs / 1000);
    }

    /**
     * Update baseline from historical rates
     * Only samples during NORMAL state to prevent attack-bloat
     */
    updateBaseline() {
        const now = Date.now();

        // Only sample every 5 seconds to prevent overhead and bias
        if (now - this.lastBaselineUpdate < 5000) return;
        this.lastBaselineUpdate = now;

        // ONLY record baseline when system is NORMAL
        // If system is SUSPICIOUS/ATTACK, we keep the previous baseline as the target
        if (this.status !== STATUS.NORMAL) return;

        const cutoff = now - this.baselineWindow;
        this.historicalRates = this.historicalRates.filter(r => r.timestamp >= cutoff);

        const currentRate = this.requests.length / (this.windowSizeMs / 1000);
        this.historicalRates.push({ timestamp: now, rate: currentRate });

        if (this.historicalRates.length > 0) {
            const sum = this.historicalRates.reduce((acc, r) => acc + r.rate, 0);
            this.baseline = Math.max(2, sum / this.historicalRates.length); // Minimum baseline of 2 RPS
        }
    }

    /**
     * Update status based on state machine logic
     * Tightened Refinement Logic:
     * - SUSPICIOUS: RPS > 2x Baseline
     * - UNDER_ATTACK: RPS > 3x Baseline AND Entropy < 0.7
     * - DDOS_CONFIRMED: Persistence of UNDER_ATTACK > 60s
     * - NORMAL: RPS <= 1.5x Baseline AND Entropy >= 0.7 (with 30s recovery delay)
     */
    updateStatus() {
        const now = Date.now();
        const currentRate = this.requests.length / (this.windowSizeMs / 1000);
        const entropy = this.calculateEntropy();
        const rateRatio = this.baseline > 0 ? currentRate / this.baseline : 1;
        const previousStatus = this.status;

        let intendedStatus = STATUS.NORMAL;
        let currentReason = "Metrics within baseline.";

        // Determine intended status based on current window metrics
        if (rateRatio > 3.0 && entropy < 0.7) {
            intendedStatus = STATUS.ATTACK;
            currentReason = `High volume (${rateRatio.toFixed(1)}x baseline) and low entropy (${entropy.toFixed(2)}) detected.`;
        } else if (rateRatio > 2.0) {
            intendedStatus = STATUS.SUSPICIOUS;
            currentReason = `Elevated request rate (${rateRatio.toFixed(1)}x baseline) detected.`;
        } else if (rateRatio <= 1.5 && entropy >= 0.7) {
            intendedStatus = STATUS.NORMAL;
            currentReason = "Traffic volume and distribution stabilized.";
        } else {
            // In-between state: keep current status but don't reset recovery timer if in one
            intendedStatus = this.status;
            currentReason = this.decisionReason;
        }

        // --- Transition Logic ---

        // 1. Escalation: NORMAL/SUSPICIOUS -> ATTACK
        if (intendedStatus === STATUS.ATTACK && this.status !== STATUS.ATTACK && this.status !== STATUS.CONFIRMED) {
            this.status = STATUS.ATTACK;
            this.statusEnteredAt = now;
            this.decisionReason = currentReason;
            this.normalConditionSince = null;
            this.statusSince = now;
            if (this.autonomousMode) this.triggerAutonomousDefense();
        }
        // 2. Escalation: UNDER_ATTACK -> DDOS_CONFIRMED (Persistence > 60s)
        else if (this.status === STATUS.ATTACK && intendedStatus === STATUS.ATTACK) {
            if (now - this.statusEnteredAt > 60000) {
                this.status = STATUS.CONFIRMED;
                this.statusEnteredAt = now;
                this.statusSince = now;
                this.decisionReason = "Sustained high-volume concentrated attack (>60s). DDoS CONFIRMED.";
                if (this.autonomousMode) this.triggerAutonomousDefense();
            }
        }
        // 3. Escalation: NORMAL -> SUSPICIOUS
        else if (intendedStatus === STATUS.SUSPICIOUS && this.status === STATUS.NORMAL) {
            this.status = STATUS.SUSPICIOUS;
            this.statusEnteredAt = now;
            this.statusSince = now;
            this.decisionReason = currentReason;
            this.normalConditionSince = null;
        }
        // 4. Recovery: Any -> NORMAL (Delay 30s)
        else if (intendedStatus === STATUS.NORMAL && this.status !== STATUS.NORMAL) {
            if (!this.normalConditionSince) {
                this.normalConditionSince = now;
            } else if (now - this.normalConditionSince > 30000) {
                this.status = STATUS.NORMAL;
                this.statusEnteredAt = now;
                this.statusSince = now;
                this.decisionReason = currentReason;
                this.normalConditionSince = null;
            } else {
                this.decisionReason = `Stabilizing... Recovery in ${Math.ceil((30000 - (now - this.normalConditionSince)) / 1000)}s`;
            }
        } else if (intendedStatus !== STATUS.NORMAL) {
            // If metrics are not in normal bounds, reset recovery timer
            this.normalConditionSince = null;
        }

        return { previousStatus, currentStatus: this.status };
    }

    /**
     * Trigger autonomous defense actions
     */
    triggerAutonomousDefense() {
        const topIPs = this.getTopIPs(3);
        const now = Date.now();

        for (const { ip, requests } of topIPs) {
            const ipRate = this.getIPRate(ip);

            // Block IPs with high rates
            if (ipRate > 5) { // > 5 req/s
                this.blockedIPs.add(ip);
                this.autoActions.push({
                    action: 'BLOCKED',
                    ip,
                    reason: `Rate ${ipRate.toFixed(1)} req/s exceeds autonomous limit`,
                    timestamp: now
                });
            }
            // Rate limit IPs with moderate rates
            else if (ipRate > 2) { // > 2 req/s
                this.rateLimitedIPs.set(ip, {
                    until: now + 30000, // 30 seconds
                    delayMs: 1000 // 1s delay
                });
                this.autoActions.push({
                    action: 'RATE_LIMITED',
                    ip,
                    reason: `Rate ${ipRate.toFixed(1)} req/s, applying 1s latency`,
                    timestamp: now
                });
            }
        }
    }

    /**
     * Add a request to the sliding window
     */
    addRequest(ip = 'anonymous', metadata = {}) {
        const now = Date.now();

        // Check if IP is blocked
        if (this.blockedIPs.has(ip)) {
            return {
                accepted: false,
                blocked: true,
                reason: 'IP_BLOCKED',
                timestamp: now
            };
        }

        // Check if IP is rate limited
        const rateLimit = this.rateLimitedIPs.get(ip);
        if (rateLimit && rateLimit.until > now) {
            return {
                accepted: true,
                rateLimited: true,
                delayMs: rateLimit.delayMs,
                timestamp: now
            };
        }

        // Add request with timestamp
        this.requests.push({
            timestamp: now,
            ip,
            metadata
        });

        // Update IP counter
        this.ipCounts.set(ip, (this.ipCounts.get(ip) || 0) + 1);

        // Update per-IP window
        if (!this.ipWindows.has(ip)) {
            this.ipWindows.set(ip, []);
        }
        this.ipWindows.get(ip).push(now);

        // Clean old requests outside window
        this.cleanWindow(now);

        // Update baseline and status
        this.updateBaseline();
        this.updateStatus();

        // Check for threshold breach
        const currentRate = this.requests.length / (this.windowSizeMs / 1000);
        const isAlert = currentRate >= this.threshold;

        if (isAlert) {
            const alert = {
                type: 'RATE_LIMIT_EXCEEDED',
                currentRate,
                threshold: this.threshold,
                windowMs: this.windowSizeMs,
                topIPs: this.getTopIPs(5),
                entropy: this.calculateEntropy(),
                status: this.status,
                timestamp: now
            };
            this.alerts.push(alert);
        }

        return {
            accepted: !isAlert,
            currentRequests: this.requests.length,
            currentRate,
            threshold: this.threshold,
            status: this.status,
            timestamp: now
        };
    }

    /**
     * Remove requests outside the current window
     */
    cleanWindow(now = Date.now()) {
        const cutoff = now - this.windowSizeMs;

        // Reset IP counts for expired requests
        const expiredRequests = this.requests.filter(r => r.timestamp < cutoff);
        for (const req of expiredRequests) {
            const count = this.ipCounts.get(req.ip) || 0;
            if (count <= 1) {
                this.ipCounts.delete(req.ip);
            } else {
                this.ipCounts.set(req.ip, count - 1);
            }
        }

        // Clean per-IP windows
        for (const [ip, timestamps] of this.ipWindows.entries()) {
            const filtered = timestamps.filter(t => t >= cutoff);
            if (filtered.length === 0) {
                this.ipWindows.delete(ip);
            } else {
                this.ipWindows.set(ip, filtered);
            }
        }

        // Clean expired rate limits
        for (const [ip, limit] of this.rateLimitedIPs.entries()) {
            if (limit.until < now) {
                this.rateLimitedIPs.delete(ip);
            }
        }

        this.requests = this.requests.filter(r => r.timestamp >= cutoff);
    }

    /**
     * Get current window statistics
     */
    getStatus() {
        this.cleanWindow();

        const now = Date.now();
        const windowStart = now - this.windowSizeMs;

        // Calculate requests per second
        const requestsPerSecond = this.requests.length / (this.windowSizeMs / 1000);

        // Calculate time distribution
        const bucketSize = this.windowSizeMs / 10; // 10 buckets
        const distribution = new Array(10).fill(0);

        for (const req of this.requests) {
            const bucketIndex = Math.min(9, Math.floor((req.timestamp - windowStart) / bucketSize));
            if (bucketIndex >= 0) {
                distribution[bucketIndex]++;
            }
        }

        const entropy = this.calculateEntropy();
        const topIPs = this.getTopIPs(5);

        return {
            currentRequests: this.requests.length,
            threshold: this.threshold,
            windowSizeMs: this.windowSizeMs,
            utilizationPercent: (this.requests.length / this.threshold) * 100,
            requestsPerSecond: parseFloat(requestsPerSecond.toFixed(2)),
            baselineRPS: parseFloat(this.baseline.toFixed(2)),
            uniqueIPs: this.ipCounts.size,
            entropy: parseFloat(entropy.toFixed(3)),
            distribution,
            topIPs,
            status: this.status,
            statusSince: this.statusSince,
            statusEnteredAt: this.statusEnteredAt,
            timeInStatus: Math.floor((now - this.statusEnteredAt) / 1000),
            decisionReason: this.decisionReason,
            autonomousMode: this.autonomousMode,
            demoAttackMode: this.demoAttackMode,
            blockedCount: this.blockedIPs.size,
            rateLimitedCount: this.rateLimitedIPs.size,
            autoActions: this.autoActions.slice(-10),
            timestamp: now
        };
    }

    /**
     * Get top IPs by request count with threat flagging
     */
    getTopIPs(count = 5) {
        const totalReqs = this.requests.length;
        if (totalReqs === 0) return [];

        // Mean requests per IP in the current window
        const avgReqsPerIP = totalReqs / Math.max(1, this.ipCounts.size);
        const meanIPRPS = avgReqsPerIP / (this.windowSizeMs / 1000);

        return Array.from(this.ipCounts.entries())
            .sort((a, b) => b[1] - a[1])
            .slice(0, count)
            .map(([ip, requests]) => {
                const ipRate = this.getIPRate(ip);
                const sharePercent = (requests / totalReqs) * 100;

                // Authoritative Threat Rule: 3x Mean RPS OR > 30% share (if status not NORMAL)
                const isThreat = (ipRate > meanIPRPS * 3 || sharePercent > 30) && this.status !== STATUS.NORMAL;

                return {
                    ip,
                    requests,
                    ratePerSecond: parseFloat(ipRate.toFixed(2)),
                    sharePercent: parseFloat(sharePercent.toFixed(1)),
                    isThreat
                };
            });
    }

    /**
     * Get recent alerts
     */
    getAlerts(limit = 10) {
        return this.alerts.slice(-limit);
    }

    /**
     * Block an IP manually
     */
    blockIP(ip) {
        this.blockedIPs.add(ip);
        this.autoActions.push({
            action: 'BLOCKED',
            ip,
            reason: 'Manual block',
            timestamp: Date.now()
        });
        return { success: true, blocked: ip };
    }

    /**
     * Unblock an IP
     */
    unblockIP(ip) {
        this.blockedIPs.delete(ip);
        return { success: true, unblocked: ip };
    }

    /**
     * Rate limit an IP manually
     */
    rateLimitIP(ip, durationMs = 60000, delayMs = 500) {
        this.rateLimitedIPs.set(ip, {
            until: Date.now() + durationMs,
            delayMs
        });
        this.autoActions.push({
            action: 'RATE_LIMITED',
            ip,
            reason: `Manual rate limit for ${durationMs / 1000}s`,
            timestamp: Date.now()
        });
        return { success: true, rateLimited: ip, durationMs, delayMs };
    }

    /**
     * Set autonomous mode
     */
    setAutonomousMode(enabled) {
        this.autonomousMode = enabled;
        return { autonomousMode: this.autonomousMode };
    }

    /**
     * Reset the window
     */
    reset() {
        this.requests = [];
        this.alerts = [];
        this.ipCounts.clear();
        this.ipWindows.clear();
        this.blockedIPs.clear();
        this.rateLimitedIPs.clear();
        this.historicalRates = [];
        this.baseline = 5;
        this.status = STATUS.NORMAL;
        this.statusSince = Date.now();
        this.statusEnteredAt = Date.now();
        this.normalConditionSince = null;
        this.decisionReason = "Reset by user.";
        this.suspiciousCounter = 0;
        this.attackCounter = 0;
        this.autoActions = [];
    }

    /**
     * Update demo mode state
     */
    updateDemoMode(enabled) {
        this.demoAttackMode = !!enabled;
    }

    /**
     * Simulate traffic burst (for demo)
     */
    simulateBurst(count = 50, ip = 'attacker.ip') {
        const results = [];
        for (let i = 0; i < count; i++) {
            results.push(this.addRequest(ip, { simulated: true }));
        }
        return {
            burstSize: count,
            resultsAccepted: results.filter(r => r.accepted).length,
            resultsBlocked: results.filter(r => !r.accepted).length,
            finalStatus: this.getStatus()
        };
    }
}

module.exports = { SlidingWindowCounter, STATUS };
