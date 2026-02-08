'use client';
import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { GitBranch, RefreshCw, Check, Shield, Copy, AlertTriangle } from 'lucide-react';
import { merkleAPI } from '@/lib/api';
import { useSocket } from '@/hooks/useSocket';

interface MerkleVisualization {
    nodes: Array<{ id: number; hash: string; fullHash: string; level: number; isLeaf: boolean; data?: string }>;
    edges: Array<{ source: number; target: number }>;
    rootHash: string;
    leafCount: number;
    treeHeight: number;
}

export default function MerkleTreePage() {
    const { subscribe, unsubscribe, isConnected } = useSocket();
    const [visualization, setVisualization] = useState<MerkleVisualization | null>(null);
    const [selectedLeaf, setSelectedLeaf] = useState<number | null>(null);
    const [verificationPath, setVerificationPath] = useState<number[]>([]);
    const [newData, setNewData] = useState('');
    const [dataItems, setDataItems] = useState<string[]>([]);
    const [copied, setCopied] = useState(false);
    const [diff, setDiff] = useState<{ oldRootHash: string; newRootHash: string; rootChanged: boolean } | null>(null);
    const [tamperAlert, setTamperAlert] = useState(false);

    useEffect(() => {
        fetchVisualization();
        fetchLeaves();

        // Subscribe to real-time updates
        subscribe('merkle:update', (data: any) => {
            setVisualization(data);
            if (data.diff) {
                setDiff(data.diff);
                // Clear diff after 5 seconds
                setTimeout(() => setDiff(null), 5000);
            }
            fetchLeaves(); // Sync leaf data
        });

        subscribe('merkle:tampered', (data: any) => {
            setTamperAlert(true);
            setDiff({ oldRootHash: data.oldRootHash, newRootHash: data.newRootHash, rootChanged: true });
            // Flash alert for 8 seconds
            setTimeout(() => setTamperAlert(false), 8000);
        });

        return () => {
            unsubscribe('merkle:update');
            unsubscribe('merkle:tampered');
        };
    }, [subscribe, unsubscribe]);

    const fetchVisualization = async () => {
        try {
            const data: any = await merkleAPI.getVisualization();
            setVisualization(data);
        } catch (error) {
            console.error('Failed to fetch Merkle visualization');
        }
    };

    const fetchLeaves = async () => {
        try {
            const { leaves }: any = await merkleAPI.getLeaves();
            setDataItems(leaves.map((l: any) => l.data));
        } catch (error) {
            console.error('Failed to fetch leaves');
        }
    }

    const rebuildTree = async () => {
        try {
            await merkleAPI.reset();
            setSelectedLeaf(null);
            setVerificationPath([]);
        } catch (error) {
            console.error('Failed to reset tree');
        }
    };

    const addDataItem = async () => {
        if (!newData.trim()) return;
        try {
            await merkleAPI.addBlock(newData);
            setNewData('');
        } catch (error) {
            console.error('Failed to add block');
        }
    };

    const selectLeaf = (leafIndex: number) => {
        setSelectedLeaf(leafIndex);
        if (!visualization) return;

        // Find the node id for this leaf
        const leaves = visualization.nodes.filter(n => n.isLeaf);
        const leafNode = leaves[leafIndex];
        if (!leafNode) return;

        // Calculate verification path (demo)
        // In a real Merkle tree, this would follow siblings up to root
        const path = [leafNode.id];
        let currentId = leafNode.id;

        // Find parent edges
        while (currentId !== 0) { // Root Id is always 0 in our traverse
            const edge = visualization.edges.find(e => e.target === currentId);
            if (edge) {
                path.unshift(edge.source);
                currentId = edge.source;
            } else {
                break;
            }
        }
        setVerificationPath(path);
    };

    const getNodePosition = (id: number, level: number, totalAtLevel: number, index: number) => {
        const width = 800;
        const height = 400;
        const levelHeight = height / 4;
        const nodeSpacing = width / (totalAtLevel + 1);

        return {
            x: nodeSpacing * (index + 1),
            y: level * levelHeight + 50,
        };
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white flex items-center gap-3">
                        <GitBranch className="w-8 h-8 text-cyan-400" />
                        Merkle Tree Integrity
                    </h1>
                    <p className="text-gray-400 mt-1">Data verification using Merkle Tree hash structure</p>
                </div>
                <button onClick={rebuildTree} className="cyber-button flex items-center gap-2">
                    <RefreshCw className="w-4 h-4" />
                    Rebuild Tree
                </button>
            </div>

            {/* Tamper Alert */}
            <AnimatePresence>
                {tamperAlert && (
                    <motion.div
                        initial={{ opacity: 0, y: -20 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={{ opacity: 0, y: -20 }}
                        className="glass-card p-4 border-2 border-red-500 bg-red-500/10 flex items-center gap-3"
                    >
                        <AlertTriangle className="w-8 h-8 text-red-500 animate-pulse" />
                        <div>
                            <p className="text-lg font-bold text-red-400">⚠ INTEGRITY VIOLATION DETECTED</p>
                            <p className="text-sm text-gray-400">Data tampering has modified the Merkle Root!</p>
                        </div>
                    </motion.div>
                )}
            </AnimatePresence>

            {/* Root Hash */}
            {visualization && (
                <div className={`glass-card p-4 border transition-all ${tamperAlert ? 'border-red-500/50 bg-red-500/5' : 'border-cyan-500/30'}`}>
                    <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                            <Shield className={`w-6 h-6 ${tamperAlert ? 'text-red-400' : 'text-cyan-400'}`} />
                            <div>
                                <p className="text-sm text-gray-400">Root Hash (Merkle Root)</p>
                                <p className={`terminal-text ${tamperAlert ? 'text-red-400' : 'text-cyan-400'}`}>{visualization.rootHash}</p>
                            </div>
                        </div>
                        <button
                            onClick={() => {
                                navigator.clipboard.writeText(visualization.rootHash);
                                setCopied(true);
                                setTimeout(() => setCopied(false), 2000);
                            }}
                            className={`px-3 py-1.5 rounded-lg flex items-center gap-2 text-xs transition-all ${copied ? 'bg-emerald-500/20 text-emerald-400' : 'bg-white/10 text-gray-400 hover:bg-white/20'
                                }`}
                        >
                            {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                            {copied ? 'Copied!' : 'Copy'}
                        </button>
                    </div>
                    {/* Diff display */}
                    <AnimatePresence>
                        {diff && diff.rootChanged && (
                            <motion.div
                                initial={{ opacity: 0, height: 0 }}
                                animate={{ opacity: 1, height: 'auto' }}
                                exit={{ opacity: 0, height: 0 }}
                                className="mt-3 pt-3 border-t border-white/10"
                            >
                                <p className="text-xs text-gray-500 mb-1">Root Hash Changed:</p>
                                <div className="grid grid-cols-2 gap-4 text-xs font-mono">
                                    <div>
                                        <p className="text-gray-500 mb-0.5">Previous</p>
                                        <p className="text-red-400/70 truncate">{diff.oldRootHash}</p>
                                    </div>
                                    <div>
                                        <p className="text-gray-500 mb-0.5">Current</p>
                                        <p className="text-emerald-400 truncate">{diff.newRootHash}</p>
                                    </div>
                                </div>
                            </motion.div>
                        )}
                    </AnimatePresence>
                </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Tree Visualization */}
                <div className="lg:col-span-2 glass-card p-6">
                    <h2 className="text-lg font-semibold text-white mb-4">Tree Structure</h2>
                    <div className="h-[400px] bg-black/20 rounded-xl overflow-hidden">
                        <svg width="100%" height="100%" viewBox="0 0 800 400">
                            {/* Edges */}
                            {visualization?.edges.map((edge, i) => {
                                const sourceNode = visualization.nodes.find(n => n.id === edge.source);
                                const targetNode = visualization.nodes.find(n => n.id === edge.target);
                                if (!sourceNode || !targetNode) return null;

                                const nodesAtSourceLevel = visualization.nodes.filter(n => n.level === sourceNode.level);
                                const nodesAtTargetLevel = visualization.nodes.filter(n => n.level === targetNode.level);

                                const sourcePos = getNodePosition(
                                    sourceNode.id,
                                    sourceNode.level,
                                    nodesAtSourceLevel.length,
                                    nodesAtSourceLevel.indexOf(sourceNode)
                                );
                                const targetPos = getNodePosition(
                                    targetNode.id,
                                    targetNode.level,
                                    nodesAtTargetLevel.length,
                                    nodesAtTargetLevel.indexOf(targetNode)
                                );

                                const inPath = verificationPath.includes(edge.source) && verificationPath.includes(edge.target);

                                return (
                                    <line
                                        key={i}
                                        x1={sourcePos.x}
                                        y1={sourcePos.y}
                                        x2={targetPos.x}
                                        y2={targetPos.y}
                                        stroke={inPath ? '#06b6d4' : '#374151'}
                                        strokeWidth={inPath ? 3 : 1}
                                    />
                                );
                            })}

                            {/* Nodes */}
                            {visualization?.nodes.map((node, i) => {
                                const nodesAtLevel = visualization.nodes.filter(n => n.level === node.level);
                                const pos = getNodePosition(node.id, node.level, nodesAtLevel.length, nodesAtLevel.indexOf(node));
                                const inPath = verificationPath.includes(node.id);
                                const isSelected = selectedLeaf !== null && node.isLeaf && visualization.nodes.filter(n => n.level === node.level).indexOf(node) === selectedLeaf;

                                return (
                                    <motion.g
                                        key={node.id}
                                        initial={{ scale: 0 }}
                                        animate={{ scale: 1 }}
                                        transition={{ delay: i * 0.05 }}
                                        onClick={() => node.isLeaf && selectLeaf(nodesAtLevel.indexOf(node))}
                                        style={{ cursor: node.isLeaf ? 'pointer' : 'default' }}
                                    >
                                        <circle
                                            cx={pos.x}
                                            cy={pos.y}
                                            r={node.isLeaf ? 25 : 30}
                                            fill={isSelected ? '#06b6d4' : inPath ? '#0891b2' : node.isLeaf ? '#10b981' : '#6366f1'}
                                            stroke={inPath ? '#06b6d4' : 'transparent'}
                                            strokeWidth={3}
                                        />
                                        <text
                                            x={pos.x}
                                            y={pos.y + 4}
                                            textAnchor="middle"
                                            fill="white"
                                            fontSize="10"
                                            className="terminal-text"
                                        >
                                            {node.hash}
                                        </text>
                                        {node.isLeaf && (
                                            <text
                                                x={pos.x}
                                                y={pos.y + 45}
                                                textAnchor="middle"
                                                fill="#9ca3af"
                                                fontSize="9"
                                            >
                                                {node.data?.substring(0, 20)}...
                                            </text>
                                        )}
                                    </motion.g>
                                );
                            })}
                        </svg>
                    </div>
                    <p className="text-xs text-gray-500 mt-2">Click on leaf nodes to see verification path</p>
                </div>

                {/* Data Items */}
                <div className="space-y-4">
                    <div className="glass-card p-6">
                        <h2 className="text-lg font-semibold text-white mb-4">Data Blocks</h2>
                        <div className="space-y-2 max-h-[200px] overflow-y-auto">
                            {dataItems.map((item, i) => (
                                <div
                                    key={i}
                                    onClick={() => selectLeaf(i)}
                                    className={`p-3 rounded-lg cursor-pointer transition-all ${selectedLeaf === i
                                        ? 'bg-cyan-500/20 border border-cyan-500/50'
                                        : 'bg-white/5 hover:bg-white/10'
                                        }`}
                                >
                                    <p className="text-sm text-gray-300 truncate">{item}</p>
                                </div>
                            ))}
                        </div>
                    </div>

                    <div className="glass-card p-6">
                        <h2 className="text-lg font-semibold text-white mb-4">Add Data</h2>
                        <input
                            type="text"
                            value={newData}
                            onChange={(e) => setNewData(e.target.value)}
                            placeholder="Enter new data block"
                            className="w-full bg-white/5 border border-white/10 rounded-lg px-4 py-2 text-white placeholder-gray-500 mb-3"
                        />
                        <button onClick={addDataItem} className="cyber-button w-full">
                            Add Block
                        </button>
                    </div>

                    {selectedLeaf !== null && (
                        <div className="glass-card p-6 border border-cyan-500/30">
                            <div className="flex items-center gap-2 mb-2">
                                <Check className="w-5 h-5 text-cyan-400" />
                                <h3 className="font-semibold text-cyan-400">Verification Path</h3>
                            </div>
                            <p className="text-sm text-gray-400">
                                To verify leaf #{selectedLeaf}, hash it with sibling nodes up to the root.
                                The computed root must match the stored Merkle Root.
                            </p>
                        </div>
                    )}
                </div>
            </div>

            {/* Algorithm Info */}
            <div className="glass-card p-6">
                <h2 className="text-lg font-semibold text-white mb-4">Merkle Tree Algorithm</h2>
                <p className="text-gray-400">
                    A Merkle Tree hashes data blocks at leaves, then pairs and hashes nodes up to a single root.
                    Any data modification changes the root hash. Verification requires only O(log n) hashes,
                    making it efficient for large datasets like blockchain transactions.
                </p>
            </div>
        </div>
    );
}
