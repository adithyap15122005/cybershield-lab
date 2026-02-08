/**
 * Simulation Service - The Autonomous Brain of CyberShield
 * Management central automation of all security modules
 */

const attackGen = require('../utils/attackGenerator');
const { Graph } = require('../engines/graphEngine');
const { Trie } = require('../engines/trieEngine');
const { HashChain } = require('../engines/hashChainEngine');
const { KMPMatcher } = require('../engines/kmpEngine');
const { SlidingWindowCounter } = require('../engines/slidingWindowEngine');
const { ThreatPriorityQueue } = require('../engines/heapEngine');

class SimulationService {
    constructor() {
        this.mode = 'NORMAL'; // NORMAL, ATTACK_SURGE, SYSTEM_FAILURE
        this.isRunning = false;
        this.intervals = [];

        // Initialize Engines
        this.network = Graph.createSampleNetwork();
        this.firewall = Trie.createSampleFirewall();
        this.logChain = new HashChain();
        this.ids = KMPMatcher.createSamplePatterns();
        this.ddos = new SlidingWindowCounter(60000, 30);
        this.threatQueue = new ThreatPriorityQueue();

        // Supply Chain (simulated separately as it's a different graph)
        this.supplyChain = new Graph();
        this._initSupplyChain();

        this.io = null; // Socket.io instance
    }

    _initSupplyChain() {
        const packages = ['my-app', 'express', 'lodash', 'axios', 'react', 'moment'];
        packages.forEach(p => this.supplyChain.addNode(p, { type: 'library', version: '1.0.0' }));
        this.supplyChain.addEdge('my-app', 'express', false);
        this.supplyChain.addEdge('my-app', 'react', false);
        this.supplyChain.addEdge('express', 'lodash', false);
    }

    setSocket(io) {
        this.io = io;
    }

    setDDoSEngine(engine) {
        this.ddos = engine;
    }

    setMode(mode) {
        console.log(`🔄 Switching Simulation Mode to: ${mode}`);
        this.mode = mode;

        // Bridge: Sync manual mode selection to DDoS engine status
        if (this.ddos) {
            if (mode === 'CRITICAL_FAILURE') {
                this.ddos.status = 'ATTACK';
            } else if (mode === 'ATTACK_SURGE') {
                this.ddos.status = 'SUSPICIOUS';
            } else if (mode === 'NORMAL') {
                this.ddos.status = 'NORMAL';
            }
        }

        if (this.isRunning) {
            this.stop();
            this.start();
        }
    }

    start() {
        if (this.isRunning) return;
        this.isRunning = true;
        console.log(`🚀 Simulation Engine Started in ${this.mode} mode`);

        const frequencies = this.getFrequencies();

        // 1. Malware Simulation
        this.intervals.push(setInterval(() => this.simMalware(), frequencies.malware));

        // 2. IDS / Packet Traffic
        this.intervals.push(setInterval(() => this.simIDS(), frequencies.ids));

        // 3. Firewall Traffic
        this.intervals.push(setInterval(() => this.simFirewall(), frequencies.firewall));

        // 4. Log Generation
        this.intervals.push(setInterval(() => this.simLogs(), frequencies.logs));

        // 5. DDoS Traffic (BURSTS)
        this.intervals.push(setInterval(() => this.simDDoS(), frequencies.ddos));

        // 6. Threat Processing (The SOC Analyst)
        this.intervals.push(setInterval(() => this.simThreatProcessing(), 2000));
    }

    stop() {
        this.intervals.forEach(clearInterval);
        this.intervals = [];
        this.isRunning = false;
        console.log("🛑 Simulation Engine Stopped");
    }

    getFrequencies() {
        switch (this.mode) {
            case 'ATTACK_SURGE':
                return { malware: 8000, ids: 500, firewall: 500, logs: 1000, ddos: 2000 };
            case 'CRITICAL_FAILURE':
                return { malware: 3000, ids: 200, firewall: 200, logs: 200, ddos: 500 };
            case 'NORMAL':
            default:
                return { malware: 30000, ids: 3000, firewall: 2500, logs: 5000, ddos: 5000 };
        }
    }

    // --- Simulation Loops ---

    simMalware() {
        const nodes = this.network.getAllNodes();
        if (Math.random() > (this.mode === 'NORMAL' ? 0.7 : 0.3)) {
            const randomNode = nodes[Math.floor(Math.random() * nodes.length)];
            if (!randomNode.infected) {
                const timeline = this.network.simulateInfection(randomNode.id, 0.9);
                this.emit('malware:spread', { type: 'NEW_INFECTION', timeline });
                this.addThreat('HIGH', 'MALWARE_SPREAD', randomNode.id, `Malware detected on ${randomNode.id}`);
            }
        }
    }

    simIDS() {
        const { content, isMalicious, type } = attackGen.getRandomPayload(this.mode === 'NORMAL' ? 0.1 : 0.6);
        // Note: In a full refactor, we would use the shared `this.ids` instance, 
        // but the `ids.routes.js` might have its own patterns. 
        // Ideally patterns should be synchronized. For now, we rely on the fact that `createSamplePatterns` 
        // generates the same base state.
        const result = this.ids.scanForThreats(content);

        if (result.threatsFound > 0) {
            this.emit('threat:detected', { packetId: `PKT-${Date.now()}`, threats: result.threats });
            result.threats.forEach(t => {
                this.addThreat(t.severity, t.threatName, 'Network', `Pattern match: ${t.pattern}`);
            });
        }
        this.emit('ids:packet', { content, isMalicious, result });
    }

    simFirewall() {
        const ip = attackGen.getRandomIP();
        const result = this.firewall.checkIP(ip);
        this.emit('firewall:check', result);
    }

    simLogs() {
        const logData = attackGen.getRandomLog();
        const entry = this.logChain.addLog(logData);
        this.emit('log:added', entry);
    }

    simDDoS() {
        const burstSize = this.mode === 'NORMAL' ? 1 : 20;
        for (let i = 0; i < burstSize; i++) {
            const ip = attackGen.getRandomIP();
            const result = this.ddos.addRequest(ip);
            if (result.alert) {
                this.emit('ddos:alert', { ...result, ip });
                this.addThreat('CRITICAL', 'DDoS_ATTACK', ip, `Rate limit exceeded: ${result.currentRate} reqs`);
            }
        }
        this.emit('ddos:update', this.ddos.getStatus());
    }

    simThreatProcessing() {
        // Auto-process threats (Analyst AI)
        if (this.threatQueue.heap.size() > 0 && Math.random() > 0.3) {
            const processed = this.threatQueue.processNextThreat();
            this.emit('threat:processed', processed);
            this.emit('threats:status', this.threatQueue.getStatus());
        }
    }

    addThreat(severity, type, source, description) {
        const threat = { severity, type, source, description };
        const result = this.threatQueue.addThreat(threat);
        this.emit('threat:added', result);
        this.emit('threats:status', this.threatQueue.getStatus());
    }

    emit(event, data) {
        if (this.io) {
            this.io.emit(event, data);
        }
    }
}

module.exports = new SimulationService();
