/**
 * Advanced Log Simulator Service
 * Autonomous log generation with tamper simulation
 */

const crypto = require('crypto');

class LogSimulator {
    constructor(io) {
        this.io = io;
        this.chain = [];
        this.custodyChain = []; // Track access/verification events
        this.incidentTimeline = []; // Track security incidents
        this.isRunning = false;
        this.tamperDetected = false;
        this.verificationStatus = 'VALID';
        this.rootHashAnchor = 'PENDING';

        // Generate RSA Keys for Digital Signatures
        const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
        });
        this.privateKey = privateKey;
        this.publicKey = publicKey;

        // Log event types
        this.eventTypes = {
            NORMAL: [
                'USER_LOGIN_SUCCESS', 'FILE_ACCESS', 'SESSION_START', 'API_REQUEST', 'CACHE_UPDATE'
            ],
            SECURITY: [
                'IDS_ALERT_SQL', 'FIREWALL_BLOCK', 'BRUTE_FORCE_ATTEMPT', 'PRIVILEGE_ESCALATION', 'UNAUTHORIZED_ACCESS'
            ],
            SYSTEM: [
                'SERVICE_RESTART', 'CONFIG_CHANGE', 'BACKUP_COMPLETE', 'MEMORY_WARNING', 'DISK_ALERT'
            ],
            ADMIN: [
                'ADMIN_LOGIN', 'POLICY_UPDATE', 'USER_CREATED', 'PERMISSION_CHANGE', 'AUDIT_EXPORT'
            ]
        };

        this.actors = ['system', 'admin', 'user1', 'user2', 'scheduler', 'api-gateway', 'firewall'];

        // Initial Custody Event
        this.addCustodyEvent('System', 'INITIALIZATION', 'Log vault initialized in WORM mode');
    }

    addCustodyEvent(actor, action, details) {
        const event = {
            id: Date.now() + Math.random().toString(36).substr(2, 9),
            timestamp: Date.now(),
            actor,
            action,
            details
        };
        this.custodyChain.unshift(event);
        if (this.custodyChain.length > 50) this.custodyChain = this.custodyChain.slice(0, 50);
        this.io.emit('custody:update', this.custodyChain);
    }

    addIncidentEvent(type, details, severity = 'LOW') {
        const event = {
            id: Date.now() + Math.random().toString(36).substr(2, 9),
            timestamp: Date.now(),
            type,
            details,
            severity
        };
        this.incidentTimeline.unshift(event);
        if (this.incidentTimeline.length > 50) this.incidentTimeline = this.incidentTimeline.slice(0, 50);
        this.io.emit('timeline:update', this.incidentTimeline);
    }

    start() {
        if (this.isRunning) return;
        this.isRunning = true;
        this.emitState();

        // Generate logs
        this.logInterval = setInterval(() => {
            if (!this.isRunning) return;
            const categoryKeys = Object.keys(this.eventTypes);
            const category = categoryKeys[Math.floor(Math.random() * categoryKeys.length)];
            const events = this.eventTypes[category];
            const event = events[Math.floor(Math.random() * events.length)];
            const actor = this.actors[Math.floor(Math.random() * this.actors.length)];

            this.addLog(event, actor, category);
        }, 3000);

        // Verify chain periodic
        this.verifyInterval = setInterval(() => {
            if (!this.isRunning) return;
            this.verifyChain();
        }, 15000);

        // Simulate Tamper periodic (rare)
        this.tamperInterval = setInterval(() => {
            if (!this.isRunning) return;
            if (Math.random() > 0.7) {
                this.simulateTamper();
            }
        }, 45000);
    }

    stop() {
        this.isRunning = false;
        clearInterval(this.logInterval);
        clearInterval(this.verifyInterval);
        clearInterval(this.tamperInterval);
        this.emitState();
    }

    addLog(data, actor, category = 'NORMAL') {
        const prevHash = this.chain.length > 0
            ? this.chain[this.chain.length - 1].hash
            : '0'.repeat(64);

        const timestamp = Date.now();
        const timeSource = 'Secure NTP (Stratum 1)';

        // Create content to sign
        const content = `${data}|${actor}|${timestamp}|${prevHash}|${timeSource}`;

        // Create Hash
        const hash = crypto
            .createHash('sha256')
            .update(content)
            .digest('hex');

        // Create Digital Signature
        const sign = crypto.createSign('SHA256');
        sign.update(hash);
        sign.end();
        const signature = sign.sign(this.privateKey, 'hex');

        const logEntry = {
            index: this.chain.length,
            data,
            actor,
            category,
            timestamp,
            timeSource,
            prevHash,
            hash,
            signature,
            signer: 'SYSTEM_ROOT_KEY',
            tampered: false
        };

        this.chain.push(logEntry);

        // Keep chain at reasonable size
        if (this.chain.length > 100) {
            this.chain = this.chain.slice(-100);
        }

        this.io.emit('log:added', logEntry);
        this.emitState();
    }

    simulateTamper() {
        if (this.chain.length < 3) return;

        // Tamper with a random log (not the last one)
        const index = Math.floor(Math.random() * (this.chain.length - 2)) + 1;
        const entry = this.chain[index];
        const originalData = entry.data;

        // Modify Data
        entry.data = 'TAMPERED_' + originalData.substring(0, 10);
        entry.tampered = true;
        // Invalidate Signature
        entry.signature = entry.signature.substring(0, 10) + '...INVALID...';

        this.addIncidentEvent('INTEGRITY_BREACH', `Log #${entry.index} modified. Signature invalidated.`, 'CRITICAL');
        this.addCustodyEvent('Unknown', 'TAMPER_ATTEMPT', `Unauthorized modification of Block #${entry.index}`);

        this.io.emit('log:tampered', {
            index: entry.index,
            originalData,
            message: `⚠️ Hacker attempt detected! Log #${entry.index} was modified.`
        });
    }

    verifyChain() {
        this.addCustodyEvent('System', 'VERIFICATION', 'Routine integrity check initiated');

        let isValid = true;
        let invalidIndex = -1;
        let forensicData = null;

        for (let i = 1; i < this.chain.length; i++) {
            const current = this.chain[i];
            const previous = this.chain[i - 1];

            // Verify link
            if (current.prevHash !== previous.hash) {
                isValid = false;
                invalidIndex = i;
                forensicData = { type: 'BROKEN_LINK', details: 'Previous hash mismatch' };
                break;
            }

            // Verify hash (re-compute)
            const content = `${current.data}|${current.actor}|${current.timestamp}|${current.prevHash}|${current.timeSource}`;
            const expectedHash = crypto
                .createHash('sha256')
                .update(content)
                .digest('hex');

            if (current.hash !== expectedHash) {
                isValid = false;
                invalidIndex = i;
                forensicData = { type: 'HASH_MISMATCH', details: 'Content modified, hash does not match' };
                break;
            }

            // Verify Signature using Public Key
            const verify = crypto.createVerify('SHA256');
            verify.update(current.hash);
            verify.end();
            const sigValid = verify.verify(this.publicKey, current.signature, 'hex');

            if (!sigValid) {
                isValid = false;
                invalidIndex = i;
                forensicData = { type: 'INVALID_SIGNATURE', details: 'Digital signature verification failed' };
                break;
            }
        }

        const previousStatus = this.verificationStatus;
        this.verificationStatus = isValid ? 'VALID' : 'CORRUPTED';
        this.tamperDetected = !isValid;

        if (previousStatus !== this.verificationStatus || !isValid) {
            if (!isValid) {
                this.addIncidentEvent('FORENSIC_ALERT', `Chain verification failed at Block #${this.chain[invalidIndex]?.index}. Type: ${forensicData.type}`, 'HIGH');
            }

            this.io.emit('log:verification', {
                status: this.verificationStatus,
                invalidIndex: this.chain[invalidIndex]?.index,
                forensics: forensicData,
                message: isValid
                    ? '✅ Chain integrity verified'
                    : `🚨 TAMPERING DETECTED at Block #${this.chain[invalidIndex]?.index}`
            });
        }

        this.emitState();
    }

    repairChain() {
        this.addCustodyEvent('Admin', 'CHAIN_REPAIR', 'Manual chain repair initiated');

        // Remove tampered entries
        const originalLength = this.chain.length;
        this.chain = this.chain.filter(entry => !entry.tampered);
        const removed = originalLength - this.chain.length;

        // Rebuild hashes and signatures for the remaining chain
        for (let i = 0; i < this.chain.length; i++) {
            const entry = this.chain[i];

            entry.prevHash = i > 0 ? this.chain[i - 1].hash : '0'.repeat(64);

            const content = `${entry.data}|${entry.actor}|${entry.timestamp}|${entry.prevHash}|${entry.timeSource}`;
            entry.hash = crypto
                .createHash('sha256')
                .update(content)
                .digest('hex');

            // Re-sign
            const sign = crypto.createSign('SHA256');
            sign.update(entry.hash);
            sign.end();
            entry.signature = sign.sign(this.privateKey, 'hex');
        }

        this.verificationStatus = 'VALID';
        this.tamperDetected = false;

        this.addIncidentEvent('RECOVERY', `Chain repaired. ${removed} corrupted blocks removed.`, 'MEDIUM');

        this.io.emit('log:repaired', {
            message: '🔧 Chain repaired - corrupted entries removed'
        });

        this.emitState();
    }

    emitState() {
        this.io.emit('log:state', this.getState());
    }

    getState() {
        return {
            chain: this.chain,
            custodyChain: this.custodyChain,
            incidentTimeline: this.incidentTimeline,
            verificationStatus: this.verificationStatus,
            tamperDetected: this.tamperDetected,
            totalLogs: this.chain.length,
            isRunning: this.isRunning
        };
    }
}

module.exports = LogSimulator;
