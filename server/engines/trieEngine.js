/**
 * Trie Engine - Prefix Tree for Firewall IP Filtering
 * Powers: Fast IP rule matching, ACL lookups
 */

class TrieNode {
    constructor() {
        this.children = new Map();
        this.isEnd = false;
        this.rule = null; // 'ALLOW' or 'BLOCK'
        this.metadata = null;
    }
}

class Trie {
    constructor() {
        this.root = new TrieNode();
        this.ruleCount = 0;
    }

    /**
     * Insert an IP rule into the Trie
     * @param {string} ip - IP address or prefix (e.g., "192.168.1" or "192.168.1.100")
     * @param {string} rule - 'ALLOW' or 'BLOCK'
     * @param {object} metadata - Additional rule info
     */
    insertRule(ip, rule = 'BLOCK', metadata = {}) {
        const octets = ip.split('.');
        let node = this.root;
        const path = [];

        for (const octet of octets) {
            if (!node.children.has(octet)) {
                node.children.set(octet, new TrieNode());
            }
            node = node.children.get(octet);
            path.push(octet);
        }

        node.isEnd = true;
        node.rule = rule;
        node.metadata = {
            ...metadata,
            ip,
            createdAt: Date.now(),
            id: ++this.ruleCount
        };

        return { success: true, path, rule };
    }

    /**
     * Check an IP against firewall rules
     * Returns the most specific matching rule
     */
    checkIP(ip) {
        const octets = ip.split('.');
        let node = this.root;
        let lastMatchedRule = null;
        const traversalPath = [];
        const steps = [];

        for (let i = 0; i < octets.length; i++) {
            const octet = octets[i];
            traversalPath.push(octet);

            steps.push({
                step: i + 1,
                octet,
                path: traversalPath.join('.'),
                found: node.children.has(octet)
            });

            if (!node.children.has(octet)) {
                break;
            }

            node = node.children.get(octet);

            if (node.isEnd) {
                lastMatchedRule = {
                    rule: node.rule,
                    matchedPrefix: traversalPath.join('.'),
                    metadata: node.metadata
                };
            }
        }

        return {
            ip,
            result: lastMatchedRule ? lastMatchedRule.rule : 'ALLOW', // Default allow
            matchedRule: lastMatchedRule,
            traversalSteps: steps,
            timestamp: Date.now()
        };
    }

    /**
     * Get all rules in the Trie
     */
    getAllRules() {
        const rules = [];

        const traverse = (node, prefix = []) => {
            if (node.isEnd) {
                rules.push({
                    ip: prefix.join('.'),
                    rule: node.rule,
                    metadata: node.metadata
                });
            }

            for (const [octet, child] of node.children) {
                traverse(child, [...prefix, octet]);
            }
        };

        traverse(this.root);
        return rules;
    }

    /**
     * Visualize Trie structure for UI
     */
    toVisualization() {
        const nodes = [];
        const edges = [];
        let nodeId = 0;

        const traverse = (node, prefix = '', parentId = null) => {
            const currentId = nodeId++;

            nodes.push({
                id: currentId,
                label: prefix || 'ROOT',
                isEnd: node.isEnd,
                rule: node.rule
            });

            if (parentId !== null) {
                edges.push({ source: parentId, target: currentId });
            }

            for (const [octet, child] of node.children) {
                traverse(child, octet, currentId);
            }
        };

        traverse(this.root);
        return { nodes, edges };
    }

    /**
     * Create sample firewall rules
     */
    static createSampleFirewall() {
        const trie = new Trie();

        // Block known malicious IPs
        trie.insertRule('192.168.1.100', 'BLOCK', { reason: 'Known attacker' });
        trie.insertRule('10.0.0', 'BLOCK', { reason: 'Internal network blocked from external' });
        trie.insertRule('172.16', 'ALLOW', { reason: 'VPN range' });
        trie.insertRule('8.8.8.8', 'ALLOW', { reason: 'Google DNS' });
        trie.insertRule('1.1.1.1', 'ALLOW', { reason: 'Cloudflare DNS' });
        trie.insertRule('23.45.67', 'BLOCK', { reason: 'Suspicious subnet' });

        return trie;
    }
}

module.exports = { Trie, TrieNode };
