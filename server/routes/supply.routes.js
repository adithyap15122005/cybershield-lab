const express = require('express');
const router = express.Router();
const { Graph } = require('../engines/graphEngine');
const { ScannerEngine } = require('../engines/scannerEngine');
const scanner = new ScannerEngine();

// Initialize supply chain graph
let supplyChain = new Graph();

// Create sample supply chain
function initializeSampleSupplyChain() {
    supplyChain = new Graph();

    // Add packages as nodes
    const packages = [
        { id: 'my-app', type: 'application', version: '1.0.0' },
        { id: 'express', type: 'framework', version: '4.18.2' },
        { id: 'lodash', type: 'utility', version: '4.17.21' },
        { id: 'axios', type: 'http', version: '1.4.0' },
        { id: 'moment', type: 'datetime', version: '2.29.4' },
        { id: 'jsonwebtoken', type: 'security', version: '9.0.0' },
        { id: 'body-parser', type: 'middleware', version: '1.20.0' },
        { id: 'cors', type: 'middleware', version: '2.8.5' },
        { id: 'crypto-js', type: 'crypto', version: '4.1.1' },
        { id: 'event-target-shim', type: 'polyfill', version: '5.0.1' }
    ];

    packages.forEach(pkg => supplyChain.addNode(pkg.id, pkg));

    // Add dependencies (directed edges)
    supplyChain.addEdge('my-app', 'express', false);
    supplyChain.addEdge('my-app', 'lodash', false);
    supplyChain.addEdge('my-app', 'axios', false);
    supplyChain.addEdge('express', 'body-parser', false);
    supplyChain.addEdge('express', 'cors', false);
    supplyChain.addEdge('axios', 'event-target-shim', false);
    supplyChain.addEdge('my-app', 'jsonwebtoken', false);
    supplyChain.addEdge('jsonwebtoken', 'crypto-js', false);
    supplyChain.addEdge('my-app', 'moment', false);
    supplyChain.addEdge('lodash', 'event-target-shim', false);
}

initializeSampleSupplyChain();

// GET /api/supply/graph - Get supply chain graph
router.get('/graph', (req, res) => {
    res.json({
        nodes: supplyChain.getAllNodes(),
        edges: supplyChain.getEdges(),
        nodeCount: supplyChain.nodeData.size
    });
});

// POST /api/supply/vulnerability - Inject vulnerability and trace impact
router.post('/vulnerability', (req, res) => {
    const { packageId, vulnerability = 'CVE-2024-XXXX' } = req.body;

    if (!packageId) {
        return res.status(400).json({ error: 'Package ID is required' });
    }

    const node = supplyChain.getNode(packageId);
    if (!node) {
        return res.status(404).json({ error: 'Package not found' });
    }

    // Mark node as vulnerable with rich metadata if in DB
    const mockVuln = (scanner.vulnDb[packageId] && scanner.vulnDb[packageId][0]) || {};
    node.vulnerability = vulnerability;
    node.vulnerableAt = Date.now();
    node.severity = mockVuln.severity || 'HIGH';
    node.riskScore = mockVuln.score || 7.5;
    node.description = mockVuln.description || 'Manual vulnerability injection';
    node.fixVersion = mockVuln.fixVersion || 'v1.0.1';
    node.isBreaking = mockVuln.isBreaking || false;
    node.cveAge = mockVuln.cveAge || '1 day';
    node.lastExploit = mockVuln.lastExploit || 'None';
    node.maintained = mockVuln.maintained || 'Yes';

    // Recalculate depths
    supplyChain.calculateDepths('my-app');

    // Find all affected packages using DFS from root
    const affected = [];
    const checkAffected = (nodeId, path = []) => {
        const edges = supplyChain.adjacencyList.get(nodeId) || [];
        for (const dep of edges) {
            const newPath = [...path, nodeId];
            if (dep === packageId) {
                affected.push({
                    package: nodeId,
                    dependencyPath: [...newPath, dep],
                    depth: newPath.length
                });
            }
            checkAffected(dep, newPath);
        }
    };

    for (const [nodeId] of supplyChain.nodeData) {
        checkAffected(nodeId);
    }

    // Determine status for this injection
    let directCount = 0;
    let transitiveCount = 0;
    supplyChain.getAllNodes().forEach(n => {
        if (n.vulnerability) {
            if (n.depth === 1) directCount++;
            else if (n.depth > 1) transitiveCount++;
        }
    });

    let status = 'SECURE';
    if (directCount > 0) status = 'CRITICAL';
    else if (transitiveCount > 0) status = 'AT RISK (TRANSITIVE)';

    const result = {
        vulnerablePackage: packageId,
        vulnerability,
        affectedPackages: affected,
        affectedCount: affected.length,
        status,
        directCount,
        transitiveCount,
        nodes: supplyChain.getAllNodes(),
        timestamp: Date.now()
    };

    // Emit vulnerability alert
    const io = req.app.get('io');
    if (io) {
        io.emit('supply:vulnerability', result);
    }

    res.json(result);
});

// POST /api/supply/scan - Scan for vulnerabilities
router.post('/scan', (req, res) => {
    // Store previous scan for diffing
    const previousVulns = supplyChain.getAllNodes()
        .filter(n => n.vulnerability)
        .map(n => n.vulnerability);

    // Reset all previous vulnerability data on nodes first
    supplyChain.getAllNodes().forEach(node => {
        delete node.vulnerability;
        delete node.severity;
        delete node.riskScore;
        delete node.adjustedRisk;
        delete node.description;
        delete node.fixVersion;
        delete node.isBreaking;
        delete node.cveAge;
        delete node.lastExploit;
        delete node.maintained;
        delete node.path;
        delete node.recommendation;
    });

    // Recalculate depths from root
    supplyChain.calculateDepths('my-app');

    // Collect all unique dependencies from the graph with depth info
    const dependencies = supplyChain.getAllNodes().map(n => ({
        name: n.id,
        version: n.version,
        depth: n.depth,
        isDirect: n.isDirect,
        path: supplyChain.getPathToNode(n.id).join(' → ')
    }));

    const scanResult = scanner.scan(dependencies);

    // Get diff with previous
    const diff = {
        newCritical: 0,
        newHigh: 0,
        resolved: previousVulns.length
    };

    // Update graph nodes with vulnerability info from scan
    let directCount = 0;
    let transitiveCount = 0;

    scanResult.vulnerabilities.forEach(v => {
        const node = supplyChain.getNode(v.package);
        if (node) {
            node.vulnerability = v.cve;
            node.vulnerableAt = Date.now();
            node.severity = v.severity;
            node.riskScore = v.score;
            node.adjustedRisk = v.adjustedRisk;
            node.description = v.description;
            node.fixVersion = v.fixVersion;
            node.isBreaking = v.isBreaking;
            node.cveAge = v.cveAge;
            node.lastExploit = v.lastExploit;
            node.maintained = v.maintained;
            node.path = v.path;

            // Add recommendation
            node.recommendation = Graph.getRecommendation(node);

            if (node.depth === 1) {
                directCount++;
                if (!previousVulns.includes(v.cve)) {
                    if (v.severity === 'CRITICAL') diff.newCritical++;
                    else if (v.severity === 'HIGH') diff.newHigh++;
                }
            } else if (node.depth > 1) {
                transitiveCount++;
            }

            // Count resolved
            if (previousVulns.includes(v.cve)) {
                diff.resolved--;
            }
        }
    });

    let status = 'SECURE';
    if (directCount > 0) {
        status = 'AT RISK';
    } else if (transitiveCount > 0) {
        status = 'MONITOR';
    }

    const enhancedResult = {
        ...scanResult,
        status,
        directCount,
        transitiveCount,
        diff,
        nodes: supplyChain.getAllNodes(),
        edges: supplyChain.getEdges()
    };

    // Emit scan result
    const io = req.app.get('io');
    if (io) {
        io.emit('supply:scan_result', enhancedResult);
    }

    res.json(enhancedResult);
});

// POST /api/supply/reset - Reset supply chain
router.post('/reset', (req, res) => {
    initializeSampleSupplyChain();

    res.json({
        success: true,
        message: 'Supply chain reset',
        nodes: supplyChain.getAllNodes()
    });
});

// GET /api/supply/dependencies/:packageId - Get dependencies for a package
router.get('/dependencies/:packageId', (req, res) => {
    const { packageId } = req.params;
    const deps = supplyChain.adjacencyList.get(packageId);

    if (!deps) {
        return res.status(404).json({ error: 'Package not found' });
    }

    res.json({
        package: packageId,
        dependencies: deps,
        dependencyCount: deps.length
    });
});

module.exports = router;
