/**
 * Heap Engine - Priority Queue for Threat Management
 * Powers: Threat prioritization, Alert ordering
 */

class MinHeap {
    constructor(compareFn = (a, b) => a.priority - b.priority) {
        this.heap = [];
        this.compare = compareFn;
    }

    getParentIndex(i) { return Math.floor((i - 1) / 2); }
    getLeftChildIndex(i) { return 2 * i + 1; }
    getRightChildIndex(i) { return 2 * i + 2; }

    hasParent(i) { return this.getParentIndex(i) >= 0; }
    hasLeftChild(i) { return this.getLeftChildIndex(i) < this.heap.length; }
    hasRightChild(i) { return this.getRightChildIndex(i) < this.heap.length; }

    parent(i) { return this.heap[this.getParentIndex(i)]; }
    leftChild(i) { return this.heap[this.getLeftChildIndex(i)]; }
    rightChild(i) { return this.heap[this.getRightChildIndex(i)]; }

    swap(i, j) {
        [this.heap[i], this.heap[j]] = [this.heap[j], this.heap[i]];
    }

    peek() {
        return this.heap.length > 0 ? this.heap[0] : null;
    }

    size() {
        return this.heap.length;
    }

    isEmpty() {
        return this.heap.length === 0;
    }

    /**
     * Insert a new item and bubble up
     */
    insert(item) {
        this.heap.push(item);
        this.heapifyUp();

        return {
            inserted: item,
            heapSize: this.heap.length,
            topPriority: this.peek()
        };
    }

    /**
     * Extract the minimum (highest priority) item
     */
    extractMin() {
        if (this.heap.length === 0) return null;

        const min = this.heap[0];
        const last = this.heap.pop();

        if (this.heap.length > 0) {
            this.heap[0] = last;
            this.heapifyDown();
        }

        return min;
    }

    heapifyUp() {
        let index = this.heap.length - 1;

        while (this.hasParent(index) &&
            this.compare(this.heap[index], this.parent(index)) < 0) {
            this.swap(this.getParentIndex(index), index);
            index = this.getParentIndex(index);
        }
    }

    heapifyDown() {
        let index = 0;

        while (this.hasLeftChild(index)) {
            let smallerChildIndex = this.getLeftChildIndex(index);

            if (this.hasRightChild(index) &&
                this.compare(this.rightChild(index), this.leftChild(index)) < 0) {
                smallerChildIndex = this.getRightChildIndex(index);
            }

            if (this.compare(this.heap[index], this.heap[smallerChildIndex]) <= 0) {
                break;
            }

            this.swap(index, smallerChildIndex);
            index = smallerChildIndex;
        }
    }

    /**
     * Get all items in priority order (doesn't modify heap)
     */
    getAllSorted() {
        const copy = new MinHeap(this.compare);
        copy.heap = [...this.heap];

        const result = [];
        while (!copy.isEmpty()) {
            result.push(copy.extractMin());
        }
        return result;
    }

    /**
     * Get heap structure for visualization
     */
    toVisualization() {
        const nodes = this.heap.map((item, index) => ({
            id: index,
            priority: item.priority,
            data: item.data || item,
            level: Math.floor(Math.log2(index + 1))
        }));

        const edges = [];
        for (let i = 0; i < this.heap.length; i++) {
            if (this.hasLeftChild(i)) {
                edges.push({ source: i, target: this.getLeftChildIndex(i) });
            }
            if (this.hasRightChild(i)) {
                edges.push({ source: i, target: this.getRightChildIndex(i) });
            }
        }

        return { nodes, edges, size: this.heap.length };
    }
}

/**
 * Threat Priority Queue using Min Heap
 * Lower priority number = higher urgency
 */
class ThreatPriorityQueue {
    constructor() {
        // Lower number = higher priority (CRITICAL=1, HIGH=2, MEDIUM=3, LOW=4)
        this.priorityMap = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, INFO: 5 };
        this.heap = new MinHeap((a, b) => {
            if (a.priority !== b.priority) return a.priority - b.priority;
            return a.timestamp - b.timestamp; // Earlier first if same priority
        });
        this.threatHistory = [];
    }

    /**
     * Add a threat alert
     */
    addThreat(threat) {
        const entry = {
            id: `THREAT-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            priority: this.priorityMap[threat.severity] || 3,
            severity: threat.severity,
            type: threat.type,
            source: threat.source,
            description: threat.description,
            timestamp: Date.now(),
            status: 'PENDING'
        };

        this.heap.insert(entry);
        this.threatHistory.push({ ...entry, action: 'ADDED' });

        return {
            threat: entry,
            queueSize: this.heap.size(),
            nextThreat: this.heap.peek()
        };
    }

    /**
     * Get and remove highest priority threat
     */
    processNextThreat() {
        const threat = this.heap.extractMin();
        if (threat) {
            threat.status = 'PROCESSED';
            threat.processedAt = Date.now();
            this.threatHistory.push({ ...threat, action: 'PROCESSED' });
        }
        return threat;
    }

    /**
     * View next threat without removing
     */
    peekNextThreat() {
        return this.heap.peek();
    }

    /**
     * Get all pending threats sorted by priority
     */
    getAllThreats() {
        return this.heap.getAllSorted();
    }

    /**
     * Get queue status
     */
    getStatus() {
        const all = this.heap.heap;
        const bySeverity = {};

        for (const threat of all) {
            bySeverity[threat.severity] = (bySeverity[threat.severity] || 0) + 1;
        }

        return {
            totalPending: this.heap.size(),
            bySeverity,
            nextThreat: this.heap.peek(),
            recentHistory: this.threatHistory.slice(-10)
        };
    }

    /**
     * Get visualization data
     */
    toVisualization() {
        return this.heap.toVisualization();
    }

    /**
     * Create sample threats
     */
    static createSampleQueue() {
        const queue = new ThreatPriorityQueue();

        queue.addThreat({ severity: 'HIGH', type: 'SQL_INJECTION', source: '192.168.1.105', description: 'SQL injection detected in login form' });
        queue.addThreat({ severity: 'CRITICAL', type: 'RANSOMWARE', source: '10.0.0.50', description: 'Ransomware signature detected' });
        queue.addThreat({ severity: 'MEDIUM', type: 'PORT_SCAN', source: '172.16.0.22', description: 'Port scanning activity detected' });
        queue.addThreat({ severity: 'LOW', type: 'FAILED_LOGIN', source: '192.168.1.200', description: 'Multiple failed login attempts' });
        queue.addThreat({ severity: 'HIGH', type: 'XSS', source: '10.0.0.15', description: 'Cross-site scripting attempt' });

        return queue;
    }
}

module.exports = { MinHeap, ThreatPriorityQueue };
