/**
 * Advanced Attack Simulator Service
 * Transforms malware spread into a full cyber attack simulation engine
 */

const { Graph } = require('../engines/graphEngine');

// Node criticality types with weights
const NODE_TYPES = {
    WORKSTATION: { name: 'Workstation', weight: 1, color: 'green', icon: '💻' },
    SERVER: { name: 'Server', weight: 5, color: 'yellow', icon: '🖥️' },
    CRITICAL: { name: 'Critical', weight: 10, color: 'red', icon: '🔴' }
};

// Attack stages
const ATTACK_STAGES = {
    INITIAL: { name: 'Initial Breach', duration: 10000, spreadRate: 0.3 },
    LATERAL: { name: 'Lateral Movement', duration: 15000, spreadRate: 0.6 },
    EXFILTRATION: { name: 'Data Exfiltration', duration: 10000, spreadRate: 0.4 },
    RANSOMWARE: { name: 'Ransomware Deploy', duration: 5000, spreadRate: 0.9 }
};

class AttackSimulator {
    constructor(io) {
        this.io = io;
        this.graph = new Graph();
        this.nodes = [];
        this.edges = [];
        this.infectedNodes = new Set();
        this.isolatedNodes = new Set();
        this.patchedNodes = new Set();

        // Simulation state
        this.isRunning = false;
        this.currentStage = 'INITIAL';
        this.algorithm = 'BFS'; // BFS, DFS, RANDOM, SHORTEST_PATH
        this.infectionRate = 0.7;
        this.mutationCount = 0;
        this.firewallEnabled = true;
        this.firewallBlockRate = 0.3;
        this.defenderAIEnabled = true;

        // Stats
        this.stats = {
            totalNodes: 0,
            infected: 0,
            blocked: 0,
            isolated: 0,
            patched: 0,
            riskScore: 0,
            threatLevel: 'LOW'
        };

        // Attack source
        this.attackSource = {
            name: 'External Botnet',
            ip: '185.234.72.x',
            country: 'Unknown'
        };

        // IDS Alerts
        this.alerts = [];

        this.initializeNetwork();
    }

    initializeNetwork() {
        // Create a realistic network topology
        const nodeConfigs = [
            // Workstations (Low criticality)
            { id: 'WS-001', type: 'WORKSTATION', name: 'Marketing PC 1' },
            { id: 'WS-002', type: 'WORKSTATION', name: 'Marketing PC 2' },
            { id: 'WS-003', type: 'WORKSTATION', name: 'Sales PC 1' },
            { id: 'WS-004', type: 'WORKSTATION', name: 'Sales PC 2' },
            { id: 'WS-005', type: 'WORKSTATION', name: 'HR PC 1' },
            { id: 'WS-006', type: 'WORKSTATION', name: 'Dev PC 1' },
            { id: 'WS-007', type: 'WORKSTATION', name: 'Dev PC 2' },
            { id: 'WS-008', type: 'WORKSTATION', name: 'Finance PC 1' },

            // Servers (Medium criticality)
            { id: 'SRV-001', type: 'SERVER', name: 'Web Server' },
            { id: 'SRV-002', type: 'SERVER', name: 'App Server' },
            { id: 'SRV-003', type: 'SERVER', name: 'File Server' },
            { id: 'SRV-004', type: 'SERVER', name: 'Mail Server' },

            // Critical Assets (High criticality)
            { id: 'DB-001', type: 'CRITICAL', name: 'Database Server' },
            { id: 'AUTH-001', type: 'CRITICAL', name: 'Auth Server' },
            { id: 'DC-001', type: 'CRITICAL', name: 'Domain Controller' },
        ];

        nodeConfigs.forEach(config => {
            const typeInfo = NODE_TYPES[config.type];
            this.nodes.push({
                id: config.id,
                name: config.name,
                type: config.type,
                typeInfo: typeInfo,
                infected: false,
                isolated: false,
                patched: false,
                infectedAt: null
            });
            this.graph.addNode(config.id);
        });

        // Create network connections
        const connections = [
            // Workstations connect to servers
            ['WS-001', 'SRV-001'], ['WS-002', 'SRV-001'],
            ['WS-003', 'SRV-002'], ['WS-004', 'SRV-002'],
            ['WS-005', 'SRV-003'], ['WS-006', 'SRV-002'],
            ['WS-007', 'SRV-002'], ['WS-008', 'SRV-003'],

            // Servers connect to each other
            ['SRV-001', 'SRV-002'], ['SRV-002', 'SRV-003'],
            ['SRV-003', 'SRV-004'], ['SRV-001', 'SRV-004'],

            // Servers connect to critical assets
            ['SRV-002', 'DB-001'], ['SRV-001', 'AUTH-001'],
            ['SRV-003', 'DC-001'], ['SRV-004', 'DC-001'],

            // Critical assets interconnected
            ['DB-001', 'AUTH-001'], ['AUTH-001', 'DC-001'],

            // Lateral paths
            ['WS-001', 'WS-002'], ['WS-003', 'WS-004'],
            ['WS-006', 'WS-007'],
        ];

        connections.forEach(([from, to]) => {
            this.graph.addEdge(from, to);
            this.edges.push({ source: from, target: to });
        });

        this.stats.totalNodes = this.nodes.length;
    }

    start() {
        if (this.isRunning) return;
        this.isRunning = true;
        this.reset();

        // Start with initial breach
        this.addAlert('BREACH', 'Initial breach detected from external source');
        this.io.emit('attack:started', { source: this.attackSource });

        // Infect first node (random workstation)
        const workstations = this.nodes.filter(n => n.type === 'WORKSTATION');
        const victim = workstations[Math.floor(Math.random() * workstations.length)];
        this.infectNode(victim.id, 'Initial compromise via phishing');

        // Start attack loop
        this.attackLoop();
        this.stageLoop();
    }

    stop() {
        this.isRunning = false;
    }

    reset() {
        this.infectedNodes.clear();
        this.isolatedNodes.clear();
        this.patchedNodes.clear();
        this.currentStage = 'INITIAL';
        this.mutationCount = 0;
        this.infectionRate = 0.7;
        this.alerts = [];

        this.nodes.forEach(node => {
            node.infected = false;
            node.isolated = false;
            node.patched = false;
            node.infectedAt = null;
        });

        this.stats = {
            totalNodes: this.nodes.length,
            infected: 0,
            blocked: 0,
            isolated: 0,
            patched: 0,
            riskScore: 0,
            threatLevel: 'LOW'
        };

        this.emitState();
    }

    attackLoop() {
        if (!this.isRunning) return;

        const stage = ATTACK_STAGES[this.currentStage];
        const interval = this.getSpreadInterval();

        setTimeout(() => {
            this.spreadInfection();
            this.attackLoop();
        }, interval);
    }

    stageLoop() {
        if (!this.isRunning) return;

        const stages = Object.keys(ATTACK_STAGES);
        const currentIndex = stages.indexOf(this.currentStage);

        if (currentIndex < stages.length - 1) {
            const stage = ATTACK_STAGES[this.currentStage];
            setTimeout(() => {
                this.currentStage = stages[currentIndex + 1];
                this.addAlert('STAGE', `Attack progressed to: ${ATTACK_STAGES[this.currentStage].name}`);
                this.io.emit('attack:stage', { stage: this.currentStage, info: ATTACK_STAGES[this.currentStage] });
                this.stageLoop();
            }, stage.duration);
        }
    }

    getSpreadInterval() {
        const stage = ATTACK_STAGES[this.currentStage];
        // Faster spread in later stages
        const baseInterval = 2000;
        return Math.max(500, baseInterval * (1 - stage.spreadRate));
    }

    spreadInfection() {
        if (!this.isRunning || this.infectedNodes.size === 0) return;

        const infected = Array.from(this.infectedNodes);
        const sourceNode = infected[Math.floor(Math.random() * infected.length)];

        // Get neighbors based on algorithm
        let targets = this.getTargets(sourceNode);

        if (targets.length === 0) {
            // Check if attack is complete
            if (this.infectedNodes.size >= this.nodes.length - this.patchedNodes.size - this.isolatedNodes.size) {
                this.addAlert('COMPLETE', 'Attack simulation complete - network compromised');
                this.stop();
            }
            return;
        }

        // Try to infect a target
        const target = targets[Math.floor(Math.random() * targets.length)];

        // Check if target is isolated or patched
        if (this.isolatedNodes.has(target) || this.patchedNodes.has(target)) {
            return;
        }

        // Firewall defense check
        if (this.firewallEnabled && Math.random() < this.firewallBlockRate) {
            this.stats.blocked++;
            this.addAlert('FIREWALL', `Firewall blocked infection attempt to ${target}`);
            this.io.emit('attack:blocked', { target, reason: 'Firewall rule' });
            return;
        }

        // Infection attempt
        if (Math.random() < this.infectionRate) {
            this.infectNode(target, `Lateral movement from ${sourceNode}`);

            // Mutation check
            if (this.infectedNodes.size % 3 === 0 && this.mutationCount < 3) {
                this.mutateMalware();
            }

            // Defender AI response
            if (this.defenderAIEnabled) {
                this.defenderResponse(target);
            }
        }
    }

    getTargets(sourceNode) {
        const neighbors = this.graph.getNeighbors(sourceNode) || [];
        const validTargets = neighbors.filter(n =>
            !this.infectedNodes.has(n) &&
            !this.isolatedNodes.has(n) &&
            !this.patchedNodes.has(n)
        );

        switch (this.algorithm) {
            case 'DFS':
                // Prioritize going deeper (servers, then critical)
                return validTargets.sort((a, b) => {
                    const nodeA = this.nodes.find(n => n.id === a);
                    const nodeB = this.nodes.find(n => n.id === b);
                    return (nodeB?.typeInfo?.weight || 0) - (nodeA?.typeInfo?.weight || 0);
                });

            case 'SHORTEST_PATH':
                // Prioritize critical nodes
                const criticals = validTargets.filter(t => {
                    const node = this.nodes.find(n => n.id === t);
                    return node?.type === 'CRITICAL';
                });
                return criticals.length > 0 ? criticals : validTargets;

            case 'RANDOM':
                // Shuffle
                return validTargets.sort(() => Math.random() - 0.5);

            case 'BFS':
            default:
                return validTargets;
        }
    }

    infectNode(nodeId, reason) {
        if (this.infectedNodes.has(nodeId)) return;

        const node = this.nodes.find(n => n.id === nodeId);
        if (!node) return;

        node.infected = true;
        node.infectedAt = Date.now();
        this.infectedNodes.add(nodeId);

        this.stats.infected = this.infectedNodes.size;
        this.calculateRiskScore();

        // Generate appropriate alert based on node type
        if (node.type === 'CRITICAL') {
            this.addAlert('CRITICAL', `🔴 CRITICAL ASSET COMPROMISED: ${node.name}`);
        } else if (node.type === 'SERVER') {
            this.addAlert('HIGH', `🟡 Server compromised: ${node.name}`);
        } else {
            this.addAlert('MEDIUM', `Workstation compromised: ${node.name}`);
        }

        this.io.emit('attack:infection', {
            nodeId,
            node,
            reason,
            stats: this.stats,
            stage: this.currentStage
        });

        this.emitState();
    }

    mutateMalware() {
        this.mutationCount++;
        this.infectionRate = Math.min(0.95, this.infectionRate + 0.1);
        this.addAlert('MUTATION', `⚠️ Malware variant ${this.mutationCount} detected! Spread rate increased.`);
        this.io.emit('attack:mutation', {
            variant: this.mutationCount,
            newInfectionRate: this.infectionRate
        });
    }

    defenderResponse(infectedNodeId) {
        // AI decides whether to isolate based on criticality of neighbors
        const node = this.nodes.find(n => n.id === infectedNodeId);
        const neighbors = this.graph.getNeighbors(infectedNodeId) || [];

        const hasCriticalNeighbor = neighbors.some(n => {
            const neighbor = this.nodes.find(nd => nd.id === n);
            return neighbor?.type === 'CRITICAL' && !neighbor.infected;
        });

        // 50% chance to isolate if critical neighbor exists
        if (hasCriticalNeighbor && Math.random() < 0.5) {
            setTimeout(() => {
                this.isolateNode(infectedNodeId);
            }, 1500);
        }
    }

    isolateNode(nodeId) {
        if (this.isolatedNodes.has(nodeId)) return;

        const node = this.nodes.find(n => n.id === nodeId);
        if (!node) return;

        node.isolated = true;
        this.isolatedNodes.add(nodeId);
        this.stats.isolated = this.isolatedNodes.size;

        this.addAlert('DEFENSE', `🛡️ Defender AI isolated node: ${node.name}`);
        this.io.emit('attack:isolated', { nodeId, node });
        this.emitState();
    }

    deployPatch(nodeIds) {
        nodeIds.forEach(nodeId => {
            if (this.infectedNodes.has(nodeId)) return; // Can't patch infected

            const node = this.nodes.find(n => n.id === nodeId);
            if (!node) return;

            node.patched = true;
            this.patchedNodes.add(nodeId);
        });

        this.stats.patched = this.patchedNodes.size;
        this.addAlert('PATCH', `🔐 Patch deployed to ${nodeIds.length} node(s)`);
        this.io.emit('attack:patched', { nodeIds });
        this.emitState();
    }

    calculateRiskScore() {
        let score = 0;
        this.infectedNodes.forEach(nodeId => {
            const node = this.nodes.find(n => n.id === nodeId);
            if (node) {
                score += node.typeInfo?.weight || 1;
            }
        });

        this.stats.riskScore = score;

        // Calculate threat level
        const maxScore = this.nodes.reduce((sum, n) => sum + (n.typeInfo?.weight || 1), 0);
        const percentage = (score / maxScore) * 100;

        if (percentage >= 60) {
            this.stats.threatLevel = 'CRITICAL';
        } else if (percentage >= 30) {
            this.stats.threatLevel = 'HIGH';
        } else if (percentage >= 10) {
            this.stats.threatLevel = 'MEDIUM';
        } else {
            this.stats.threatLevel = 'LOW';
        }
    }

    addAlert(type, message) {
        const alert = {
            id: Date.now(),
            type,
            message,
            timestamp: new Date().toISOString()
        };
        this.alerts.unshift(alert);
        this.alerts = this.alerts.slice(0, 50); // Keep last 50
        this.io.emit('attack:alert', alert);
    }

    setAlgorithm(algo) {
        this.algorithm = algo;
        this.addAlert('CONFIG', `Attack algorithm changed to: ${algo}`);
    }

    setFirewall(enabled) {
        this.firewallEnabled = enabled;
    }

    setDefenderAI(enabled) {
        this.defenderAIEnabled = enabled;
    }

    emitState() {
        this.io.emit('attack:state', {
            nodes: this.nodes,
            edges: this.edges,
            stats: this.stats,
            stage: this.currentStage,
            stageInfo: ATTACK_STAGES[this.currentStage],
            algorithm: this.algorithm,
            alerts: this.alerts.slice(0, 10),
            source: this.attackSource,
            firewallEnabled: this.firewallEnabled,
            defenderAIEnabled: this.defenderAIEnabled,
            mutationCount: this.mutationCount
        });
    }

    getState() {
        return {
            nodes: this.nodes,
            edges: this.edges,
            stats: this.stats,
            stage: this.currentStage,
            stageInfo: ATTACK_STAGES[this.currentStage],
            algorithm: this.algorithm,
            alerts: this.alerts,
            source: this.attackSource,
            firewallEnabled: this.firewallEnabled,
            defenderAIEnabled: this.defenderAIEnabled,
            mutationCount: this.mutationCount,
            isRunning: this.isRunning
        };
    }
}

module.exports = AttackSimulator;
