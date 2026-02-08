'use client';

import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Flame, Shield, Check, X, Activity, Wifi, Radio } from 'lucide-react';
import { useSocket } from '@/hooks/useSocket';

interface FirewallDecision {
    id: number;
    timestamp: string;
    ip: string;
    protocol: string;
    action: 'ALLOW' | 'BLOCK';
    reason: string;
}

interface TrafficPacket {
    id: number;
    timestamp: string;
    sourceIP: string;
    content: string;
    protocol: string;
    type: string;
}

export default function RealTimeFirewallPage() {
    const { socket, isConnected, subscribe, unsubscribe } = useSocket();
    const [traffic, setTraffic] = useState<TrafficPacket[]>([]);
    const [decisions, setDecisions] = useState<FirewallDecision[]>([]);
    const [stats, setStats] = useState({ total: 0, allowed: 0, blocked: 0 });

    // Static rules display
    const rules = [
        { prefix: '192.168.1.*', action: 'MONITOR', reason: 'Internal network' },
        { prefix: '10.0.0.*', action: 'BLOCK', reason: 'Restricted subnet' },
        { prefix: '185.234.*', action: 'BLOCK', reason: 'Known attack source' },
        { prefix: '91.121.*', action: 'BLOCK', reason: 'Suspicious region' },
        { prefix: '8.8.8.8', action: 'ALLOW', reason: 'Google DNS' },
        { prefix: '1.1.1.1', action: 'ALLOW', reason: 'Cloudflare DNS' },
    ];

    useEffect(() => {
        // Listen for live traffic
        subscribe('traffic:packet', (packet: TrafficPacket) => {
            setTraffic(prev => [packet, ...prev].slice(0, 30));
            setStats(prev => ({ ...prev, total: prev.total + 1 }));
        });

        // Listen for firewall decisions
        subscribe('firewall:decision', (decision: FirewallDecision) => {
            setDecisions(prev => [decision, ...prev].slice(0, 30));
            if (decision.action === 'ALLOW') {
                setStats(prev => ({ ...prev, allowed: prev.allowed + 1 }));
            } else {
                setStats(prev => ({ ...prev, blocked: prev.blocked + 1 }));
            }
        });

        return () => {
            unsubscribe('traffic:packet');
            unsubscribe('firewall:decision');
        };
    }, [subscribe, unsubscribe]);

    const getProtocolColor = (protocol: string) => {
        switch (protocol) {
            case 'HTTP': return 'text-blue-400';
            case 'DNS': return 'text-purple-400';
            case 'TCP': return 'text-emerald-400';
            case 'SSH': return 'text-orange-400';
            case 'FTP': return 'text-pink-400';
            default: return 'text-gray-400';
        }
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white flex items-center gap-3">
                        <Flame className="w-8 h-8 text-emerald-400" />
                        Real-Time Firewall Engine
                    </h1>
                    <p className="text-gray-400 mt-1">Trie-based prefix matching for O(L) IP lookups</p>
                </div>
                <div className={`flex items-center gap-2 px-4 py-2 rounded-full ${isConnected ? 'bg-emerald-500/20' : 'bg-red-500/20'}`}>
                    <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                    <span className="text-sm">{isConnected ? 'FIREWALL ACTIVE' : 'OFFLINE'}</span>
                </div>
            </div>

            {/* Stats */}
            <div className="grid grid-cols-4 gap-4">
                <div className="glass-card p-4">
                    <p className="text-gray-400 text-sm">Total Requests</p>
                    <p className="text-2xl font-bold text-white">{stats.total}</p>
                </div>
                <div className="glass-card p-4 border-l-4 border-l-emerald-500">
                    <p className="text-gray-400 text-sm">Allowed</p>
                    <p className="text-2xl font-bold text-emerald-400">{stats.allowed}</p>
                </div>
                <div className="glass-card p-4 border-l-4 border-l-red-500">
                    <p className="text-gray-400 text-sm">Blocked</p>
                    <p className="text-2xl font-bold text-red-400">{stats.blocked}</p>
                </div>
                <div className="glass-card p-4">
                    <p className="text-gray-400 text-sm">Block Rate</p>
                    <p className="text-2xl font-bold text-orange-400">
                        {stats.total > 0 ? ((stats.blocked / stats.total) * 100).toFixed(1) : 0}%
                    </p>
                </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Live Traffic Stream */}
                <div className="glass-card p-6 flex flex-col h-[450px]">
                    <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                        <Radio className="w-5 h-5 text-blue-400 animate-pulse" />
                        Incoming Traffic
                    </h2>
                    <div className="flex-1 overflow-y-auto space-y-1 font-mono text-xs custom-scrollbar">
                        {traffic.map((packet) => (
                            <motion.div
                                key={packet.id}
                                initial={{ opacity: 0, x: -10 }}
                                animate={{ opacity: 1, x: 0 }}
                                className="p-2 rounded bg-white/5 flex items-center gap-2"
                            >
                                <span className="text-gray-500 text-[10px]">
                                    {new Date(packet.timestamp).toLocaleTimeString()}
                                </span>
                                <span className="text-white font-semibold">{packet.sourceIP}</span>
                                <span className="text-gray-500">→</span>
                                <span className={getProtocolColor(packet.protocol)}>{packet.protocol}</span>
                            </motion.div>
                        ))}
                        {traffic.length === 0 && (
                            <div className="text-center text-gray-500 py-12">
                                <Wifi className="w-10 h-10 mx-auto mb-2 opacity-30" />
                                <p>Waiting for traffic...</p>
                            </div>
                        )}
                    </div>
                </div>

                {/* Firewall Decisions */}
                <div className="glass-card p-6 flex flex-col h-[450px]">
                    <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                        <Activity className="w-5 h-5 text-emerald-400" />
                        Firewall Decisions
                    </h2>
                    <div className="flex-1 overflow-y-auto space-y-2 custom-scrollbar">
                        <AnimatePresence>
                            {decisions.map((decision) => (
                                <motion.div
                                    key={decision.id}
                                    initial={{ opacity: 0, scale: 0.9 }}
                                    animate={{ opacity: 1, scale: 1 }}
                                    className={`p-3 rounded-lg flex items-center gap-3 ${decision.action === 'ALLOW'
                                            ? 'bg-emerald-500/10 border border-emerald-500/30'
                                            : 'bg-red-500/10 border border-red-500/30'
                                        }`}
                                >
                                    {decision.action === 'ALLOW' ? (
                                        <Check className="w-5 h-5 text-emerald-400 flex-shrink-0" />
                                    ) : (
                                        <X className="w-5 h-5 text-red-400 flex-shrink-0" />
                                    )}
                                    <div className="flex-1 min-w-0">
                                        <div className="flex items-center gap-2">
                                            <span className={decision.action === 'ALLOW' ? 'text-emerald-400' : 'text-red-400'}>
                                                {decision.action}
                                            </span>
                                            <span className="text-white font-mono text-sm">{decision.ip}</span>
                                        </div>
                                        <div className="text-xs text-gray-500 truncate">{decision.reason}</div>
                                    </div>
                                    <span className={`text-xs ${getProtocolColor(decision.protocol)}`}>
                                        {decision.protocol}
                                    </span>
                                </motion.div>
                            ))}
                        </AnimatePresence>
                        {decisions.length === 0 && (
                            <div className="text-center text-gray-500 py-12">
                                <Shield className="w-10 h-10 mx-auto mb-2 opacity-30" />
                                <p>No decisions yet</p>
                            </div>
                        )}
                    </div>
                </div>

                {/* Firewall Rules */}
                <div className="glass-card p-6 h-[450px] flex flex-col">
                    <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                        <Shield className="w-5 h-5 text-purple-400" />
                        Active Rules (Trie)
                    </h2>
                    <div className="flex-1 overflow-y-auto space-y-2">
                        {rules.map((rule, i) => (
                            <motion.div
                                key={i}
                                initial={{ opacity: 0, x: 10 }}
                                animate={{ opacity: 1, x: 0 }}
                                transition={{ delay: i * 0.05 }}
                                className={`p-3 rounded-lg border ${rule.action === 'ALLOW' || rule.action === 'MONITOR'
                                        ? 'border-emerald-500/30 bg-emerald-500/10'
                                        : 'border-red-500/30 bg-red-500/10'
                                    }`}
                            >
                                <div className="flex items-center justify-between">
                                    <span className="font-mono text-white">{rule.prefix}</span>
                                    <span className={`text-xs font-bold ${rule.action === 'ALLOW' || rule.action === 'MONITOR' ? 'text-emerald-400' : 'text-red-400'
                                        }`}>
                                        {rule.action}
                                    </span>
                                </div>
                                <p className="text-xs text-gray-500 mt-1">{rule.reason}</p>
                            </motion.div>
                        ))}
                    </div>
                </div>
            </div>

            {/* Algorithm Info */}
            <div className="glass-card p-6">
                <h2 className="text-lg font-semibold text-white mb-4">Trie-Based Prefix Matching</h2>
                <p className="text-gray-400">
                    The firewall engine uses a Trie data structure to store IP prefix rules. When a packet arrives,
                    the IP address is traversed through the Trie octet-by-octet, achieving O(L) lookup time where L
                    is the number of octets. This simulation continuously processes traffic and makes instant
                    ALLOW/BLOCK decisions based on prefix matching rules.
                </p>
            </div>
        </div>
    );
}
