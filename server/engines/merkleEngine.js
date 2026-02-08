/**
 * Merkle Tree Engine - Data Integrity Verification
 * Powers: File integrity checking, Blockchain-style verification
 */

const crypto = require('crypto');

class MerkleNode {
    constructor(hash, left = null, right = null, data = null) {
        this.hash = hash;
        this.left = left;
        this.right = right;
        this.data = data; // Only leaf nodes have data
    }
}

class MerkleTree {
    constructor() {
        this.root = null;
        this.leaves = [];
        this.levels = [];
    }

    /**
     * Hash function using SHA-256
     */
    hash(data) {
        return crypto.createHash('sha256')
            .update(typeof data === 'string' ? data : JSON.stringify(data))
            .digest('hex');
    }

    /**
     * Build tree from array of data items
     */
    build(dataItems) {
        if (!dataItems || dataItems.length === 0) {
            this.root = null;
            this.leaves = [];
            this.levels = [];
            return null;
        }

        // Create leaf nodes
        this.leaves = dataItems.map(data => {
            const hash = this.hash(data);
            return new MerkleNode(hash, null, null, data);
        });

        this.recalculate();
        return this.root;
    }

    /**
     * Add a single leaf node and recalculate
     */
    addLeaf(data) {
        const hash = this.hash(data);
        const node = new MerkleNode(hash, null, null, data);
        this.leaves.push(node);
        this.recalculate();
        return node;
    }

    /**
     * Recalculate tree levels and root
     */
    recalculate() {
        if (this.leaves.length === 0) {
            this.root = null;
            this.levels = [];
            return;
        }

        let currentLevel = [...this.leaves];
        this.levels = [currentLevel.map(n => ({ hash: n.hash, data: n.data }))];

        // Build tree bottom-up
        while (currentLevel.length > 1) {
            const nextLevel = [];

            // If odd number of nodes at this level, provide a sibling for the last one
            for (let i = 0; i < currentLevel.length; i += 2) {
                const left = currentLevel[i];
                const right = (i + 1 < currentLevel.length) ? currentLevel[i + 1] : left;

                const combinedHash = this.hash(left.hash + right.hash);
                const parent = new MerkleNode(combinedHash, left, right);
                nextLevel.push(parent);
            }

            currentLevel = nextLevel;
            this.levels.push(nextLevel.map(n => ({ hash: n.hash })));
        }

        this.root = currentLevel[0];
    }

    /**
     * Get the root hash
     */
    getRootHash() {
        return this.root ? this.root.hash : 'EMPTY_TREE';
    }

    /**
     * Get proof path for a leaf index
     */
    getProof(leafIndex) {
        if (leafIndex < 0 || leafIndex >= this.leaves.length) {
            return null;
        }

        const proof = [];
        let index = leafIndex;
        let currentLevel = this.leaves;

        // Pad to even length if needed
        if (currentLevel.length % 2 === 1) {
            currentLevel = [...currentLevel, currentLevel[currentLevel.length - 1]];
        }

        while (currentLevel.length > 1) {
            const isRightNode = index % 2 === 1;
            const siblingIndex = isRightNode ? index - 1 : index + 1;

            if (siblingIndex < currentLevel.length) {
                proof.push({
                    hash: currentLevel[siblingIndex].hash,
                    position: isRightNode ? 'left' : 'right'
                });
            }

            index = Math.floor(index / 2);

            // Build next level
            const nextLevel = [];
            for (let i = 0; i < currentLevel.length; i += 2) {
                const left = currentLevel[i];
                const right = currentLevel[i + 1] || left;
                const combinedHash = this.hash(left.hash + right.hash);
                nextLevel.push(new MerkleNode(combinedHash, left, right));
            }
            currentLevel = nextLevel;
        }

        return {
            leafIndex,
            leafHash: this.leaves[leafIndex].hash,
            proof,
            rootHash: this.root.hash
        };
    }

    /**
     * Verify a data item using its proof
     */
    verifyProof(data, proof) {
        let hash = this.hash(data);

        for (const step of proof.proof) {
            if (step.position === 'left') {
                hash = this.hash(step.hash + hash);
            } else {
                hash = this.hash(hash + step.hash);
            }
        }

        return {
            verified: hash === proof.rootHash,
            computedRoot: hash,
            expectedRoot: proof.rootHash,
            data
        };
    }

    /**
     * Get visualization data for UI
     */
    toVisualization() {
        if (!this.root) return { nodes: [], edges: [], levels: [] };

        const nodes = [];
        const edges = [];
        let nodeId = 0;

        const traverse = (node, level = 0, parentId = null) => {
            const currentId = nodeId++;

            nodes.push({
                id: currentId,
                hash: node.hash.substring(0, 8) + '...',
                fullHash: node.hash,
                level,
                isLeaf: node.data !== null,
                data: node.data
            });

            if (parentId !== null) {
                edges.push({ source: parentId, target: currentId });
            }

            if (node.left) traverse(node.left, level + 1, currentId);
            if (node.right && node.right !== node.left) {
                traverse(node.right, level + 1, currentId);
            }
        };

        traverse(this.root);

        return {
            nodes,
            edges,
            rootHash: this.root.hash,
            leafCount: this.leaves.length,
            treeHeight: this.levels.length
        };
    }

    /**
     * Create sample data for demo
     */
    static createSampleTree() {
        const tree = new MerkleTree();
        const sampleData = [
            'Transaction: Alice -> Bob: $100',
            'Transaction: Bob -> Charlie: $50',
            'Transaction: Charlie -> David: $25',
            'Transaction: David -> Eve: $10',
            'Transaction: Eve -> Alice: $200',
            'Transaction: Frank -> Grace: $75',
            'Transaction: Grace -> Henry: $30',
            'Transaction: Henry -> Frank: $15'
        ];

        tree.build(sampleData);
        return tree;
    }
}

module.exports = { MerkleTree, MerkleNode };
