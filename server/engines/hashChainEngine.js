/**
 * Hash Chain Engine - Tamper-Proof Logging
 * Powers: Secure audit logs, Blockchain-like integrity verification
 */

const crypto = require('crypto');

class LogEntry {
    constructor(data, previousHash = null) {
        this.timestamp = Date.now();
        this.data = data;
        this.previousHash = previousHash;
        this.hash = this.calculateHash();
    }

    calculateHash() {
        const content = JSON.stringify({
            timestamp: this.timestamp,
            data: this.data,
            previousHash: this.previousHash
        });
        return crypto.createHash('sha256').update(content).digest('hex');
    }
}

class HashChain {
    constructor() {
        this.chain = [];
        this.createGenesisLog();
    }

    createGenesisLog() {
        const genesis = new LogEntry({
            event: 'CHAIN_INITIALIZED',
            message: 'CyberShield Lab Security Log Chain Started'
        }, '0'.repeat(64));
        this.chain.push(genesis);
    }

    /**
     * Add a new log entry to the chain
     */
    addLog(data) {
        const previousEntry = this.chain[this.chain.length - 1];
        const newEntry = new LogEntry(data, previousEntry.hash);
        this.chain.push(newEntry);

        return {
            index: this.chain.length - 1,
            hash: newEntry.hash,
            previousHash: newEntry.previousHash,
            timestamp: newEntry.timestamp,
            data: newEntry.data
        };
    }

    /**
     * Verify the entire chain integrity
     */
    verifyChain() {
        const results = [];
        let isValid = true;

        for (let i = 1; i < this.chain.length; i++) {
            const current = this.chain[i];
            const previous = this.chain[i - 1];

            // Recalculate hash
            const recalculatedHash = new LogEntry(
                current.data,
                current.previousHash
            );
            recalculatedHash.timestamp = current.timestamp;

            const hashMatch = current.hash === recalculatedHash.calculateHash();
            const chainMatch = current.previousHash === previous.hash;
            const entryValid = hashMatch && chainMatch;

            if (!entryValid) isValid = false;

            results.push({
                index: i,
                hashMatch,
                chainMatch,
                valid: entryValid,
                hash: current.hash.substring(0, 16) + '...'
            });
        }

        return {
            valid: isValid,
            chainLength: this.chain.length,
            verificationResults: results,
            timestamp: Date.now()
        };
    }

    /**
     * Simulate tampering (for demo purposes)
     */
    tamperLog(index, newData) {
        if (index < 1 || index >= this.chain.length) {
            return { success: false, error: 'Invalid index' };
        }

        // Modify data without updating hash (tampering)
        this.chain[index].data = newData;

        return {
            success: true,
            tamperedIndex: index,
            message: 'Log tampered - chain integrity compromised'
        };
    }

    /**
     * Get all logs for display
     */
    getAllLogs() {
        return this.chain.map((entry, index) => ({
            index,
            timestamp: entry.timestamp,
            data: entry.data,
            hash: entry.hash,
            previousHash: entry.previousHash,
            hashPreview: entry.hash.substring(0, 16) + '...',
            prevHashPreview: entry.previousHash.substring(0, 16) + '...'
        }));
    }

    /**
     * Get chain visualization data
     */
    toVisualization() {
        const nodes = this.chain.map((entry, index) => ({
            id: index,
            hash: entry.hash.substring(0, 8),
            data: typeof entry.data === 'object' ? entry.data.event || 'LOG' : entry.data,
            timestamp: new Date(entry.timestamp).toLocaleTimeString()
        }));

        const edges = [];
        for (let i = 1; i < this.chain.length; i++) {
            edges.push({
                source: i,
                target: i - 1,
                label: 'prevHash'
            });
        }

        return { nodes, edges };
    }
}

module.exports = { HashChain, LogEntry };
