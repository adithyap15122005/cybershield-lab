'use client';

import { useState, useEffect, useMemo } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Package, AlertTriangle, RotateCcw, Zap, Shield, Search, Terminal } from 'lucide-react';
import { supplyAPI } from '@/lib/api';
import { useSocket } from '@/hooks/useSocket';

// --- TYPES ---
interface PackageNode {
    id: string;
    type: string;
    version: string;
    depth?: number;
    isDirect?: boolean;
    vulnerability?: string;
    severity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
    riskScore?: number;
    adjustedRisk?: number;
    description?: string;
    fixVersion?: string;
    isBreaking?: boolean;
    cveAge?: string;
    lastExploit?: string;
    path?: string;
    recommendation?: {
        action: string;
        message: string;
        priority: string;
        effort: string;
    };
}

interface Edge {
    source: string;
    target: string;
}

interface SecurityState {
    nodes: PackageNode[];
    edges: Edge[];
    vulnerabilities: Record<string, any>; // packageId -> vulnInfo
    reachableVulns: Set<string>;
    lastScanId: number | null;
    isScanning: boolean;
}

export default function SupplyChainPage() {
    const { subscribe, unsubscribe } = useSocket();

    // STEP 2: Introduce a real SecurityState
    const [securityState, setSecurityState] = useState<SecurityState>({
        nodes: [],
        edges: [],
        vulnerabilities: {},
        reachableVulns: new Set(),
        lastScanId: null,
        isScanning: false
    });

    const [selectedPackage, setSelectedPackage] = useState<string | null>(null);

    useEffect(() => {
        loadInitialData();

        subscribe('supply:scan_result', (data: any) => {
            // Re-run the local computation when backend emits (real-time sync)
            if (data?.nodes && data?.edges) {
                processScanResult(data.nodes, data.edges);
            }
        });

        return () => {
            unsubscribe('supply:scan_result');
        };
    }, [subscribe, unsubscribe]);

    const loadInitialData = async () => {
        try {
            const data: any = await supplyAPI.getGraph();
            setSecurityState(prev => ({
                ...prev,
                nodes: data.nodes || [],
                edges: data.edges || []
            }));
        } catch (error) {
            console.error('Failed to load initial graph');
        }
    };

    // STEP 4: Reachability must be computed, not described (DFS from my-app)
    const computeReachableVulns = (nodes: PackageNode[], edges: Edge[], vulns: Record<string, any>) => {
        const reachable = new Set<string>();
        const visited = new Set<string>();

        const adjacency = new Map<string, string[]>();
        edges.forEach(e => {
            if (!adjacency.has(e.source)) adjacency.set(e.source, []);
            adjacency.get(e.source)!.push(e.target);
        });

        function dfs(nodeId: string) {
            if (visited.has(nodeId)) return;
            visited.add(nodeId);

            // If this node has a vulnerability, it is reachable from root "my-app"
            if (vulns[nodeId]) {
                reachable.add(nodeId);
            }

            const children = adjacency.get(nodeId) || [];
            children.forEach(child => dfs(child));
        }

        // Always start DFS from the application entry point
        dfs('my-app');
        return reachable;
    };

    const processScanResult = (nodes: PackageNode[], edges: Edge[]) => {
        // Build a local vulnerability map based on node properties
        const vulns: Record<string, any> = {};
        nodes.forEach(n => {
            if (n.vulnerability) vulns[n.id] = n;
        });

        const reachable = computeReachableVulns(nodes, edges, vulns);

        setSecurityState({
            nodes,
            edges,
            vulnerabilities: vulns,
            reachableVulns: reachable,
            lastScanId: Date.now(),
            isScanning: false
        });
    };

    // STEP 3: Make “Scan Dependencies” mutate state
    const scanSupplyChain = async () => {
        setSecurityState(prev => ({ ...prev, isScanning: true }));
        try {
            // In a real app, these would be separate calls or a pipeline
            // Here we use the backend API which already aggregates SBoM + Graph + Vulns
            const data: any = await supplyAPI.scan();
            processScanResult(data.nodes, data.edges);
        } catch (error) {
            console.error('Scan failed');
            setSecurityState(prev => ({ ...prev, isScanning: false }));
        }
    };

    const resetGraph = async () => {
        try {
            await supplyAPI.reset();
            setSelectedPackage(null);
            const data: any = await supplyAPI.getGraph();
            setSecurityState({
                nodes: data.nodes || [],
                edges: data.edges || [],
                vulnerabilities: {},
                reachableVulns: new Set(),
                lastScanId: null,
                isScanning: false
            });
        } catch (error) {
            console.error('Reset failed');
        }
    };

    // STEP 1: Kill static data (Dynamic layout)
    const getNodePosition = useMemo(() => {
        // Calculate layers based on BFS distance from root
        const layers: Record<string, number> = {};
        const queue: [string, number][] = [['my-app', 0]];
        const visited = new Set<string>();

        const adjacency = new Map<string, string[]>();
        securityState.edges.forEach(e => {
            if (!adjacency.has(e.source)) adjacency.set(e.source, []);
            adjacency.get(e.source)!.push(e.target);
        });

        while (queue.length > 0) {
            const [id, depth] = queue.shift()!;
            if (visited.has(id)) continue;
            visited.add(id);
            layers[id] = depth;
            (adjacency.get(id) || []).forEach(child => queue.push([child, depth + 1]));
        }

        return (id: string) => {
            const layer = layers[id] ?? 1;
            const nodesInLayer = securityState.nodes.filter(n => layers[n.id] === layer);
            const posInLayer = nodesInLayer.findIndex(n => n.id === id);

            const width = 700;
            const height = 400;
            const layerHeight = height / 4;
            const nodeSpacing = width / (nodesInLayer.length + 1);

            return {
                x: nodeSpacing * (posInLayer + 1),
                y: layer * layerHeight + 60,
            };
        };
    }, [securityState.nodes, securityState.edges]);

    // STEP 5: Color logic must depend on state
    const getSeverityColor = (nodeId: string) => {
        if (nodeId === 'my-app') return '#8b5cf6'; // App root

        const vuln = securityState.vulnerabilities[nodeId];
        const isReachable = securityState.reachableVulns.has(nodeId);

        if (isReachable) return '#ef4444'; // CRITICAL PATH
        if (vuln) return '#f97316'; // VULNERABLE BUT POTENTIALLY UNREACHABLE
        return '#3b82f6'; // SECURE
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white flex items-center gap-3">
                        <Package className="w-8 h-8 text-pink-400" />
                        Supply Chain Security
                    </h1>
                    <p className="text-gray-400 mt-1">Dependency vulnerability analysis using Directed Graphs</p>
                </div>
                <div className="flex items-center gap-3">
                    {/* STEP 7: Force visual proof */}
                    <div className="flex items-center gap-3 px-3 py-1.5 bg-black/40 rounded-lg border border-white/10 text-[10px] terminal-text">
                        <div className="flex flex-col">
                            <span className="text-gray-500 uppercase">Scan ID</span>
                            <span className="text-white">{securityState.lastScanId || 'N/A'}</span>
                        </div>
                        <div className="w-px h-6 bg-white/10" />
                        <div className="flex flex-col">
                            <span className="text-gray-500 uppercase">Reachable</span>
                            <span className={securityState.reachableVulns.size > 0 ? "text-red-400" : "text-emerald-400"}>
                                {securityState.reachableVulns.size}
                            </span>
                        </div>
                    </div>
                    <button
                        onClick={resetGraph}
                        className="flex items-center gap-2 px-4 py-2 bg-white/10 hover:bg-white/20 text-white rounded-lg transition-colors"
                    >
                        <RotateCcw className="w-4 h-4" />
                        Reset
                    </button>
                    <button
                        onClick={scanSupplyChain}
                        disabled={securityState.isScanning}
                        className={`cyber-button flex items-center gap-2 ${securityState.isScanning ? 'opacity-50' : ''}`}
                    >
                        <Shield className={`w-4 h-4 ${securityState.isScanning ? 'animate-spin' : ''}`} />
                        {securityState.isScanning ? 'Scanning...' : 'Scan Dependencies'}
                    </button>
                </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Dependency Graph */}
                <div className="lg:col-span-8 glass-card p-6 overflow-hidden relative">
                    <div className="flex items-center justify-between mb-4">
                        <h2 className="text-lg font-semibold text-white">Dependency Graph</h2>
                        <div className="flex gap-4 text-xs">
                            <span className="flex items-center gap-1 text-gray-400">
                                <span className="w-3 h-3 rounded-full bg-red-500" /> Reachable
                            </span>
                            <span className="flex items-center gap-1 text-gray-400">
                                <span className="w-3 h-3 rounded-full bg-orange-500" /> Vulnerable
                            </span>
                            <span className="flex items-center gap-1 text-gray-400">
                                <span className="w-3 h-3 rounded-full bg-blue-500" /> Secure
                            </span>
                        </div>
                    </div>
                    <div className="h-[450px] bg-black/20 rounded-xl overflow-hidden cursor-crosshair relative">
                        <svg width="100%" height="100%" viewBox="0 0 700 400" className="touch-none">
                            {/* Edges */}
                            {securityState.edges.map((edge, i) => {
                                const sourcePos = getNodePosition(edge.source);
                                const targetPos = getNodePosition(edge.target);

                                // If target or any descendant is reachable, highlight the path
                                const isAffectedPath = securityState.reachableVulns.has(edge.target);

                                return (
                                    <motion.line
                                        key={`${edge.source}-${edge.target}`}
                                        initial={{ pathLength: 0, opacity: 0 }}
                                        animate={{ pathLength: 1, opacity: 1 }}
                                        x1={sourcePos.x}
                                        y1={sourcePos.y}
                                        x2={targetPos.x}
                                        y2={targetPos.y}
                                        stroke={isAffectedPath ? '#ef4444' : '#374151'}
                                        strokeWidth={isAffectedPath ? 2 : 1}
                                        strokeDasharray={isAffectedPath ? "none" : "4 2"}
                                        markerEnd={`url(#arrow-${isAffectedPath ? 'danger' : 'default'})`}
                                    />
                                );
                            })}

                            <defs>
                                <marker id="arrow-default" markerWidth="10" markerHeight="10" refX="22" refY="3" orient="auto">
                                    <path d="M0,0 L0,6 L9,3 z" fill="#374151" />
                                </marker>
                                <marker id="arrow-danger" markerWidth="10" markerHeight="10" refX="22" refY="3" orient="auto">
                                    <path d="M0,0 L0,6 L9,3 z" fill="#ef4444" />
                                </marker>
                            </defs>

                            {/* Nodes */}
                            {securityState.nodes.map((node) => {
                                const pos = getNodePosition(node.id);
                                const vuln = securityState.vulnerabilities[node.id];
                                const isReachable = securityState.reachableVulns.has(node.id);
                                const isSelected = selectedPackage === node.id;

                                return (
                                    <motion.g
                                        key={node.id}
                                        initial={{ scale: 0 }}
                                        animate={{ scale: isSelected ? 1.1 : 1 }}
                                        whileHover={{ scale: 1.1 }}
                                        onClick={() => setSelectedPackage(node.id)}
                                        style={{ cursor: 'pointer' }}
                                    >
                                        <circle
                                            cx={pos.x}
                                            cy={pos.y}
                                            r={node.id === 'my-app' ? 32 : 24}
                                            fill={getSeverityColor(node.id)}
                                            className={isReachable ? 'animate-pulse' : ''}
                                            stroke={isSelected ? '#fff' : 'transparent'}
                                            strokeWidth={2}
                                            filter={isReachable ? 'drop-shadow(0 0 8px rgba(239, 68, 68, 0.6))' : 'none'}
                                        />
                                        <text x={pos.x} y={pos.y + 4} textAnchor="middle" fill="white" fontSize="10" fontWeight="bold">
                                            {node.id.split('-')[0].substring(0, 8)}
                                        </text>

                                        {isReachable && (
                                            <g transform={`translate(${pos.x + 18}, ${pos.y - 18})`}>
                                                <circle r="8" fill="#ef4444" />
                                                <Zap className="w-3 h-3 text-white" x="-6" y="-6" />
                                            </g>
                                        )}
                                        {vuln && !isReachable && (
                                            <g transform={`translate(${pos.x + 18}, ${pos.y - 18})`}>
                                                <circle r="8" fill="#f97316" />
                                                <AlertTriangle className="w-3 h-3 text-white" x="-6" y="-6" />
                                            </g>
                                        )}
                                    </motion.g>
                                );
                            })}
                        </svg>
                    </div>
                </div>

                {/* Side Panel */}
                <div className="lg:col-span-4 space-y-6">
                    <AnimatePresence mode="wait">
                        {selectedPackage ? (
                            <motion.div
                                key="details"
                                initial={{ opacity: 0, x: 20 }}
                                animate={{ opacity: 1, x: 0 }}
                                exit={{ opacity: 0, x: 20 }}
                                className="glass-card p-6 border-pink-500/20"
                            >
                                <div className="flex items-center justify-between mb-4">
                                    <h2 className="text-lg font-bold text-white flex items-center gap-2">
                                        <Package className="w-5 h-5 text-pink-400" />
                                        Resolution Engine
                                    </h2>
                                    <button onClick={() => setSelectedPackage(null)} className="text-gray-500 hover:text-white">
                                        <RotateCcw className="w-4 h-4" />
                                    </button>
                                </div>

                                {securityState.vulnerabilities[selectedPackage] ? (
                                    <div className="space-y-4">
                                        <div className={`p-3 border rounded-lg ${securityState.reachableVulns.has(selectedPackage) ? 'bg-red-500/10 border-red-500/30' : 'bg-orange-500/10 border-orange-500/30'}`}>
                                            <div className="flex justify-between items-start">
                                                <span className="text-xs font-bold font-mono">{securityState.vulnerabilities[selectedPackage].vulnerability}</span>
                                                <span className={`text-[10px] px-2 py-0.5 rounded bg-black/40`}>
                                                    {securityState.vulnerabilities[selectedPackage].severity}
                                                </span>
                                            </div>
                                            <p className="text-sm text-white mt-2">{securityState.vulnerabilities[selectedPackage].description}</p>
                                        </div>

                                        <div className="grid grid-cols-2 gap-3 text-xs">
                                            <div className="p-2 bg-white/5 rounded">
                                                <p className="text-gray-500 mb-1">Status</p>
                                                <p className={securityState.reachableVulns.has(selectedPackage) ? 'text-red-400 font-bold' : 'text-orange-400'}>
                                                    {securityState.reachableVulns.has(selectedPackage) ? 'REACHABLE' : 'UNREACHABLE'}
                                                </p>
                                            </div>
                                            <div className="p-2 bg-white/5 rounded">
                                                <p className="text-gray-500 mb-1">Package</p>
                                                <p className="text-white truncate">{selectedPackage}</p>
                                            </div>
                                        </div>

                                        <div className="pt-4 border-t border-white/10">
                                            <p className="text-xs font-semibold text-gray-500 mb-2 uppercase">Recommendation</p>
                                            <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 rounded-lg">
                                                <p className="text-sm text-emerald-400 font-medium">Upgrade to {securityState.vulnerabilities[selectedPackage].fixVersion || 'latest'}</p>
                                                <button className="w-full mt-3 py-2 bg-emerald-500 hover:bg-emerald-600 text-white rounded text-xs font-bold transition-colors">
                                                    Apply Automated Fix
                                                </button>
                                            </div>
                                        </div>
                                    </div>
                                ) : (
                                    <div className="text-center py-10">
                                        <Shield className="w-12 h-12 text-emerald-500/30 mx-auto mb-3" />
                                        <p className="text-sm font-medium text-white">{selectedPackage}</p>
                                        <p className="text-xs text-emerald-400 mt-1">Status: Secure</p>
                                    </div>
                                )}
                            </motion.div>
                        ) : (
                            <motion.div
                                key="list"
                                initial={{ opacity: 0 }}
                                animate={{ opacity: 1 }}
                                className="glass-card p-6"
                            >
                                <div className="flex items-center justify-between mb-4">
                                    <h2 className="text-lg font-semibold text-white">Package Registry</h2>
                                    <Search className="w-4 h-4 text-gray-500" />
                                </div>

                                {/* STEP 6: Package Registry must be reactive */}
                                <div className="space-y-2 max-h-[450px] overflow-y-auto pr-2 scrollbar-thin scrollbar-thumb-white/10">
                                    {securityState.nodes.map((node) => {
                                        const isReachable = securityState.reachableVulns.has(node.id);
                                        const isVulnerable = !!securityState.vulnerabilities[node.id];

                                        return (
                                            <div
                                                key={node.id}
                                                onClick={() => setSelectedPackage(node.id)}
                                                className={`p-3 rounded-lg border transition-all hover:translate-x-1 ${isReachable ? 'bg-red-500/10 border-red-500/30 hover:bg-red-500/20' :
                                                        isVulnerable ? 'bg-orange-500/10 border-orange-500/30 hover:bg-orange-500/20' :
                                                            'bg-white/5 border-transparent hover:bg-white/10'
                                                    }`}
                                            >
                                                <div className="flex items-center justify-between">
                                                    <span className="font-medium text-white text-sm">{node.id}</span>
                                                    <span className={`text-[10px] font-bold px-1.5 py-0.5 rounded ${isReachable ? 'bg-red-500 text-white' :
                                                            isVulnerable ? 'bg-orange-500 text-white' :
                                                                'text-gray-500'
                                                        }`}>
                                                        {isReachable ? 'REACHABLE' : isVulnerable ? 'VULNERABLE' : 'SECURE'}
                                                    </span>
                                                </div>
                                                <div className="flex items-center gap-2 mt-1">
                                                    <span className="text-[10px] text-gray-500 uppercase">{node.type}</span>
                                                    <span className="text-[10px] text-gray-600">•</span>
                                                    <span className="text-[10px] text-gray-500">v{node.version}</span>
                                                </div>
                                            </div>
                                        );
                                    })}
                                </div>
                            </motion.div>
                        )}
                    </AnimatePresence>
                </div>
            </div>

            {/* Debug Console (Step 7 extension) */}
            <div className="glass-card p-4 border border-white/5 bg-black/20 font-mono text-[10px]">
                <div className="flex items-center gap-2 text-gray-500 mb-2">
                    <Terminal className="w-3 h-3" />
                    <span>SECURITY MONITOR LOG</span>
                </div>
                <div className="space-y-1">
                    <p className="text-gray-400"><span className="text-emerald-500">INIT</span>: System monitoring active...</p>
                    {securityState.lastScanId && (
                        <p className="text-gray-400">
                            <span className="text-blue-500">SCAN</span>: Finalized scan {securityState.lastScanId} with {securityState.reachableVulns.size} reachable nodes detected.
                        </p>
                    )}
                    {Array.from(securityState.reachableVulns).map(id => (
                        <p key={id} className="text-red-400">
                            <span className="text-red-500 font-bold">CRITICAL</span>: Path found from [my-app] to vulnerable package [{id}].
                        </p>
                    ))}
                </div>
            </div>
        </div>
    );
}
