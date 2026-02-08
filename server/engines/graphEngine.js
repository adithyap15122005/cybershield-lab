/**
 * Graph Engine - BFS/DFS for Malware Spread & Supply Chain
 * Powers: Worm/Ransomware simulation, Dependency risk analysis
 */

const NODE_STATE = {
    HEALTHY: 'HEALTHY',
    COMPROMISED: 'COMPROMISED',
    ISOLATED: 'ISOLATED',
    PATCHED: 'PATCHED'
};

const ATTACK_STAGE = {
    BREACH: 'BREACH',
    FOOTHOLD: 'FOOTHOLD',
    LATERAL: 'LATERAL',
    ESCALATION: 'ESCALATION',
    EXFIL: 'EXFIL'
};

class Graph {
    constructor() {
        this.adjacencyList = new Map();
        this.nodeData = new Map();
        this.simulationStep = 0;
        this.activeInfections = new Set();
        this.currentStage = null;
    }

    addNode(id, data = {}) {
        if (!this.adjacencyList.has(id)) {
            this.adjacencyList.set(id, []);
            this.nodeData.set(id, {
                id,
                state: NODE_STATE.HEALTHY,
                vulnerability: null,
                depth: 0,
                riskScore: Math.floor(Math.random() * 50) + 10,
                critical: data.critical || false,
                ...data
            });
        }
        return this;
    }

    addEdge(source, target, bidirectional = true) {
        if (!this.adjacencyList.has(source)) this.addNode(source);
        if (!this.adjacencyList.has(target)) this.addNode(target);

        this.adjacencyList.get(source).push(target);
        if (bidirectional) {
            this.adjacencyList.get(target).push(source);
        }
        return this;
    }

    isolateNode(id) {
        const node = this.nodeData.get(id);
        if (node) {
            node.state = NODE_STATE.ISOLATED;
            // Note: In a real graph we might remove edges, 
            // but here we check state during spread logic.
        }
    }

    patchNode(id) {
        const node = this.nodeData.get(id);
        if (node) {
            node.state = NODE_STATE.PATCHED;
        }
    }

    getNeighbors(id) {
        const node = this.nodeData.get(id);
        if (!node || node.state === NODE_STATE.ISOLATED) return [];
        return this.adjacencyList.get(id) || [];
    }

    getNode(id) {
        return this.nodeData.get(id);
    }

    getAllNodes() {
        return Array.from(this.nodeData.values());
    }

    getEdges() {
        const edges = [];
        for (const [source, targets] of this.adjacencyList) {
            for (const target of targets) {
                edges.push({ source, target });
            }
        }
        return edges;
    }

    /**
     * Simulation Logic for Malware Spread
     * Tick-based propagation with probabilistic lateral movement
     */
    nextStep(lateralMoveProb = 0.4) {
        this.simulationStep++;
        const newInfections = [];
        const alerts = [];

        // Determine current attack stage based on penetration depth
        const maxLevel = Math.max(0, ...Array.from(this.activeInfections).map(id => this.nodeData.get(id)?.infectedAt || 0));

        if (this.simulationStep === 1) this.currentStage = ATTACK_STAGE.BREACH;
        else if (maxLevel === 1) this.currentStage = ATTACK_STAGE.FOOTHOLD;
        else if (maxLevel >= 2 && maxLevel < 4) this.currentStage = ATTACK_STAGE.LATERAL;
        else if (this.activeInfections.size > 5) this.currentStage = ATTACK_STAGE.ESCALATION;

        // Final stage check: if critical server is hit
        for (const id of this.activeInfections) {
            if (this.nodeData.get(id)?.critical) {
                this.currentStage = ATTACK_STAGE.EXFIL;
                break;
            }
        }

        const currentlyInfected = Array.from(this.activeInfections);

        currentlyInfected.forEach(sourceId => {
            const neighbors = this.getNeighbors(sourceId);
            neighbors.forEach(targetId => {
                const targetNode = this.nodeData.get(targetId);

                // Only infect healthy/vulnerable nodes. Isolated/Patched are immune.
                if (targetNode && targetNode.state === NODE_STATE.HEALTHY && !this.activeInfections.has(targetId)) {
                    if (Math.random() < lateralMoveProb) {
                        targetNode.state = NODE_STATE.COMPROMISED;
                        targetNode.infectedAt = this.simulationStep;
                        newInfections.push(targetId);
                        this.activeInfections.add(targetId);

                        alerts.push({
                            type: 'IDS_ALERT',
                            severity: targetNode.critical ? 'CRITICAL' : 'HIGH',
                            message: `Suspicious lateral movement detected: ${sourceId} -> ${targetId}`,
                            timestamp: Date.now()
                        });
                    }
                }
            });
        });

        return {
            step: this.simulationStep,
            stage: this.currentStage,
            newInfections,
            alerts,
            totalCompromised: this.activeInfections.size
        };
    }

    startInfection(startId) {
        this.resetInfection();
        const node = this.nodeData.get(startId);
        if (node) {
            node.state = NODE_STATE.COMPROMISED;
            node.infectedAt = 0;
            this.activeInfections.add(startId);
            this.currentStage = ATTACK_STAGE.BREACH;
            this.simulationStep = 0;
        }
    }

    resetInfection() {
        this.simulationStep = 0;
        this.activeInfections.clear();
        this.currentStage = null;
        for (const node of this.nodeData.values()) {
            node.state = NODE_STATE.HEALTHY;
            node.infectedAt = null;
        }
    }

    /**
     * BFS - Breadth-First Search for level-by-level propagation
     */
    bfs(startId, callback) {
        const visited = new Set();
        const queue = [{ id: startId, level: 0 }];
        const order = [];

        while (queue.length > 0) {
            const { id, level } = queue.shift();

            if (visited.has(id)) continue;
            visited.add(id);

            const node = this.nodeData.get(id);
            if (node) {
                order.push({ ...node, level });
                if (callback) callback(node, level);
            }

            const neighbors = this.getNeighbors(id);
            for (const neighbor of neighbors) {
                if (!visited.has(neighbor)) {
                    queue.push({ id: neighbor, level: level + 1 });
                }
            }
        }

        return order;
    }

    calculateDepths(rootId) {
        const visited = new Set();
        const queue = [{ id: rootId, depth: 0, parent: null }];
        this.parentMap = new Map();

        while (queue.length > 0) {
            const { id, depth, parent } = queue.shift();
            if (visited.has(id)) continue;
            visited.add(id);

            const node = this.nodeData.get(id);
            if (node) {
                node.depth = depth;
            }

            if (parent !== null) {
                this.parentMap.set(id, parent);
            }

            const neighbors = this.getNeighbors(id);
            for (const neighbor of neighbors) {
                queue.push({ id: neighbor, depth: depth + 1, parent: id });
            }
        }
    }

    getPathToNode(nodeId, rootId = 'my-app') {
        if (!this.parentMap) this.calculateDepths(rootId);
        const path = [];
        let current = nodeId;
        while (current) {
            path.unshift(current);
            current = this.parentMap.get(current);
        }
        return path;
    }

    static getRecommendation(node) {
        if (!node.vulnerability) return "Maintain current version and monitor.";

        switch (node.severity) {
            case 'CRITICAL':
                return `CRITICAL: Immediate action required. Upgrade to ${node.fixVersion || 'latest'} as soon as possible.`;
            case 'HIGH':
                return `HIGH: Significant security risk. Apply patch for ${node.vulnerability} in the next maintenance window.`;
            case 'MEDIUM':
                return `MEDIUM: Moderate risk. Plan a version upgrade to ${node.fixVersion || 'v1.1.0'}.`;
            default:
                return "Review security bulletins for non-critical patches.";
        }
    }

    static createSampleNetwork(nodeCount = 15) {
        const graph = new Graph();
        const nodeNames = [
            'Server-Main', 'Server-DB', 'Server-Auth', 'Workstation-1', 'Workstation-2',
            'Workstation-3', 'Router-Core', 'Firewall', 'DMZ-Web', 'DMZ-Mail',
            'IoT-Camera', 'IoT-Sensor', 'NAS-Storage', 'Backup-Server', 'VPN-Gateway'
        ];

        for (let i = 0; i < Math.min(nodeCount, nodeNames.length); i++) {
            graph.addNode(nodeNames[i], {
                type: nodeNames[i].split('-')[0].toLowerCase(),
                critical: i < 3 // Main, DB, Auth are critical
            });
        }

        graph.addEdge('Router-Core', 'Firewall');
        graph.addEdge('Firewall', 'Server-Main');
        graph.addEdge('Server-Main', 'Server-DB');
        graph.addEdge('Server-Main', 'Server-Auth');
        graph.addEdge('Router-Core', 'Workstation-1');
        graph.addEdge('Router-Core', 'Workstation-2');
        graph.addEdge('Router-Core', 'Workstation-3');
        graph.addEdge('Firewall', 'DMZ-Web');
        graph.addEdge('Firewall', 'DMZ-Mail');
        graph.addEdge('Router-Core', 'NAS-Storage');
        graph.addEdge('Server-DB', 'Backup-Server');
        graph.addEdge('Router-Core', 'VPN-Gateway');
        graph.addEdge('Workstation-1', 'IoT-Camera');
        graph.addEdge('Workstation-2', 'IoT-Sensor');

        return graph;
    }
}

module.exports = { Graph, NODE_STATE, ATTACK_STAGE };
