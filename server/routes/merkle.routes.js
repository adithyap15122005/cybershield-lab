const express = require('express');
const router = express.Router();
const { MerkleTree } = require('../engines/merkleEngine');

// Initialize with sample tree
let merkleTree = MerkleTree.createSampleTree();

// POST /api/merkle/build - Build tree from data items
router.post('/build', (req, res) => {
    const { data } = req.body;

    if (!data || !Array.isArray(data) || data.length === 0) {
        return res.status(400).json({ error: 'Data array is required' });
    }

    merkleTree = new MerkleTree();
    merkleTree.build(data);

    res.json({
        success: true,
        rootHash: merkleTree.getRootHash(),
        leafCount: merkleTree.leaves.length,
        treeHeight: merkleTree.levels.length,
        visualization: merkleTree.toVisualization()
    });
});

// GET /api/merkle/root - Get root hash
router.get('/root', (req, res) => {
    res.json({
        rootHash: merkleTree.getRootHash(),
        leafCount: merkleTree.leaves.length
    });
});

// GET /api/merkle/proof/:index - Get proof for leaf at index
router.get('/proof/:index', (req, res) => {
    const index = parseInt(req.params.index);
    const proof = merkleTree.getProof(index);

    if (!proof) {
        return res.status(400).json({ error: 'Invalid leaf index' });
    }

    res.json(proof);
});

// POST /api/merkle/verify - Verify data using proof
router.post('/verify', (req, res) => {
    const { data, proof } = req.body;

    if (!data || !proof) {
        return res.status(400).json({ error: 'Data and proof are required' });
    }

    const result = merkleTree.verifyProof(data, proof);

    // Emit verification result
    const io = req.app.get('io');
    if (io) {
        io.emit('merkle:verified', result);
    }

    res.json(result);
});

// POST /api/merkle/add - Add a new block to the tree
router.post('/add', (req, res) => {
    const { data } = req.body;

    if (!data) {
        return res.status(400).json({ error: 'Data is required' });
    }

    // Capture old root before adding
    const oldRootHash = merkleTree.getRootHash();
    const oldLeafCount = merkleTree.leaves.length;

    merkleTree.addLeaf(data);

    const newRootHash = merkleTree.getRootHash();
    const rootChanged = oldRootHash !== newRootHash;

    // Emit updated state with diff
    const io = req.app.get('io');
    if (io) {
        io.emit('merkle:update', {
            ...merkleTree.toVisualization(),
            diff: {
                oldRootHash,
                newRootHash,
                rootChanged,
                blocksAdded: 1,
                totalBlocks: merkleTree.leaves.length
            }
        });
    }

    res.json({
        success: true,
        rootHash: newRootHash,
        diff: {
            oldRootHash,
            newRootHash,
            rootChanged,
            blocksAdded: 1,
            newBlockIndex: oldLeafCount
        },
        visualization: merkleTree.toVisualization()
    });
});

// POST /api/merkle/tamper - Simulate tampering with a block
router.post('/tamper', (req, res) => {
    const { leafIndex, newData } = req.body;

    if (leafIndex === undefined || !newData) {
        return res.status(400).json({ error: 'leafIndex and newData are required' });
    }

    if (leafIndex < 0 || leafIndex >= merkleTree.leaves.length) {
        return res.status(400).json({ error: 'Invalid leaf index' });
    }

    // Get old values for comparison
    const oldData = merkleTree.leaves[leafIndex].data;
    const oldHash = merkleTree.leaves[leafIndex].hash;
    const oldRootHash = merkleTree.getRootHash();

    // Tamper with the data (simulating an attack)
    merkleTree.leaves[leafIndex].data = newData;
    merkleTree.leaves[leafIndex].hash = merkleTree.hash(newData);

    // Recalculate tree
    merkleTree.recalculate();

    const newRootHash = merkleTree.getRootHash();

    const io = req.app.get('io');
    if (io) {
        io.emit('merkle:tampered', {
            leafIndex,
            oldData,
            newData,
            oldHash,
            newHash: merkleTree.leaves[leafIndex].hash,
            oldRootHash,
            newRootHash,
            integrityCompromised: true
        });
        io.emit('merkle:update', merkleTree.toVisualization());
    }

    res.json({
        success: true,
        tampered: true,
        leafIndex,
        oldData,
        newData,
        oldRootHash,
        newRootHash,
        integrityCompromised: oldRootHash !== newRootHash,
        visualization: merkleTree.toVisualization()
    });
});

// POST /api/merkle/verify-integrity - Check if current tree integrity matches expected root
router.post('/verify-integrity', (req, res) => {
    const { expectedRootHash } = req.body;

    const currentRootHash = merkleTree.getRootHash();
    const valid = currentRootHash === expectedRootHash;

    res.json({
        valid,
        currentRootHash,
        expectedRootHash,
        message: valid ? 'Data integrity verified ✓' : 'INTEGRITY VIOLATION DETECTED!'
    });
});

// POST /api/merkle/reset - Reset the tree
router.post('/reset', (req, res) => {
    merkleTree = new MerkleTree();

    const io = req.app.get('io');
    if (io) {
        io.emit('merkle:update', merkleTree.toVisualization());
    }

    res.json({ success: true, message: 'Tree reset' });
});

// GET /api/merkle/visualization - Get tree visualization
router.get('/visualization', (req, res) => {
    res.json(merkleTree.toVisualization());
});

// GET /api/merkle/leaves - Get all leaf data
router.get('/leaves', (req, res) => {
    res.json({
        leaves: merkleTree.leaves.map((leaf, index) => ({
            index,
            data: leaf.data,
            hash: leaf.hash
        }))
    });
});

module.exports = router;
