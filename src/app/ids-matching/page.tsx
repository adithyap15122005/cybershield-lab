'use client';

import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Search, AlertTriangle, Shield, Zap, Radio, Activity, Wifi } from 'lucide-react';
import { useSocket } from '@/hooks/useSocket';

interface ThreatPattern {
    name: string;
    pattern: string;
    severity: string;
    description: string;
}

interface TrafficPacket {
    id: number;
    timestamp: string;
    sourceIP: string;
    content: string;
    protocol: string;
    type: string;
}

interface IDSAlert {
    id: number;
    timestamp: string;
    type: string;
    severity: string;
    content: string;
    sourceIP: string;
    protocol: string;
}

export default function LiveIDSPage() {
    const { socket, isConnected, subscribe, unsubscribe } = useSocket();
    const [packets, setPackets] = useState<TrafficPacket[]>([]);
    const [alerts, setAlerts] = useState<IDSAlert[]>([]);
    const [stats, setStats] = useState({ total: 0, threats: 0, blocked: 0 });
    const [patterns] = useState<ThreatPattern[]>([
        { name: 'SQL_INJECTION', pattern: "' OR '1'='1", severity: 'HIGH', description: 'SQL injection attempt' },
        { name: 'XSS_SCRIPT', pattern: '<script>', severity: 'HIGH', description: 'Cross-site scripting' },
        { name: 'SHELL_EXEC', pattern: '/bin/sh', severity: 'CRITICAL', description: 'Shell execution' },
        { name: 'PATH_TRAVERSAL', pattern: '../../../', severity: 'MEDIUM', description: 'Directory traversal' },
        { name: 'CODE_INJECTION', pattern: 'eval(', severity: 'HIGH', description: 'Code injection' },
        { name: 'MALWARE_DL', pattern: 'wget http', severity: 'CRITICAL', description: 'Malware download' },
    ]);

    useEffect(() => {
        // Listen for live traffic
        subscribe('traffic:packet', (packet: TrafficPacket) => {
            setPackets(prev => [packet, ...prev].slice(0, 50));
            setStats(prev => ({ ...prev, total: prev.total + 1 }));
        });

        // Listen for IDS alerts
        subscribe('ids:alert', (alert: IDSAlert) => {
            setAlerts(prev => [alert, ...prev].slice(0, 30));
            setStats(prev => ({ ...prev, threats: prev.threats + 1 }));
        });

        return () => {
            unsubscribe('traffic:packet');
            unsubscribe('ids:alert');
        };
    }, [subscribe, unsubscribe]);

    const getSeverityColor = (severity: string) => {
        switch (severity) {
            case 'CRITICAL': return 'text-red-400 bg-red-500/10 border-red-500/30';
            case 'HIGH': return 'text-orange-400 bg-orange-500/10 border-orange-500/30';
            case 'MEDIUM': return 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30';
            default: return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
        }
    };

    const getProtocolColor = (protocol: string) => {
        switch (protocol) {
            case 'HTTP': return 'text-blue-400';
            case 'DNS': return 'text-purple-400';
            case 'TCP': return 'text-emerald-400';
            case 'SSH': return 'text-orange-400';
            default: return 'text-gray-400';
        }
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white flex items-center gap-3">
                        <Search className="w-8 h-8 text-orange-400" />
                        Live Traffic IDS Simulation
                    </h1>
                    <p className="text-gray-400 mt-1">Real-time packet inspection using KMP pattern matching</p>
                </div>
                <div className={`flex items-center gap-2 px-4 py-2 rounded-full ${isConnected ? 'bg-emerald-500/20' : 'bg-red-500/20'}`}>
                    <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                    <span className="text-sm">{isConnected ? 'MONITORING ACTIVE' : 'DISCONNECTED'}</span>
                </div>
            </div>

            {/* Stats */}
            <div className="grid grid-cols-3 gap-4">
                <div className="glass-card p-4">
                    <p className="text-gray-400 text-sm">Packets Analyzed</p>
                    <p className="text-2xl font-bold text-white">{stats.total}</p>
                </div>
                <div className="glass-card p-4 border-l-4 border-l-red-500">
                    <p className="text-gray-400 text-sm">Threats Detected</p>
                    <p className="text-2xl font-bold text-red-400">{stats.threats}</p>
                </div>
                <div className="glass-card p-4">
                    <p className="text-gray-400 text-sm">Detection Rate</p>
                    <p className="text-2xl font-bold text-emerald-400">
                        {stats.total > 0 ? ((stats.threats / stats.total) * 100).toFixed(1) : 0}%
                    </p>
                </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Live Packet Stream */}
                <div className="glass-card p-6 flex flex-col h-[500px]">
                    <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                        <Radio className="w-5 h-5 text-emerald-400 animate-pulse" />
                        Live Traffic Monitor
                    </h2>
                    <div className="flex-1 overflow-y-auto space-y-1 font-mono text-xs custom-scrollbar">
                        {packets.map((packet) => (
                            <motion.div
                                key={packet.id}
                                initial={{ opacity: 0, x: -20 }}
                                animate={{ opacity: 1, x: 0 }}
                                className={`p-2 rounded ${packet.type !== 'normal' ? 'bg-red-500/10 border border-red-500/30' : 'bg-white/5'}`}
                            >
                                <div className="flex items-center gap-2">
                                    <span className="text-gray-500">{new Date(packet.timestamp).toLocaleTimeString()}</span>
                                    <span className={getProtocolColor(packet.protocol)}>[{packet.protocol}]</span>
                                    <span className="text-gray-400">{packet.sourceIP}</span>
                                    {packet.type !== 'normal' && (
                                        <span className="text-red-400 text-xs bg-red-500/20 px-1 rounded">⚠ MALICIOUS</span>
                                    )}
                                </div>
                                <div className={`mt-1 truncate ${packet.type !== 'normal' ? 'text-red-300' : 'text-gray-300'}`}>
                                    {packet.content}
                                </div>
                            </motion.div>
                        ))}
                        {packets.length === 0 && (
                            <div className="text-center text-gray-500 py-16">
                                <Wifi className="w-12 h-12 mx-auto mb-3 opacity-30" />
                                <p>Waiting for traffic...</p>
                            </div>
                        )}
                    </div>
                </div>

                {/* IDS Alerts Panel */}
                <div className="glass-card p-6 flex flex-col h-[500px]">
                    <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                        <AlertTriangle className="w-5 h-5 text-red-400" />
                        Threat Alerts
                    </h2>
                    <div className="flex-1 overflow-y-auto space-y-2 custom-scrollbar">
                        <AnimatePresence>
                            {alerts.map((alert) => (
                                <motion.div
                                    key={alert.id}
                                    initial={{ opacity: 0, x: 20, scale: 0.95 }}
                                    animate={{ opacity: 1, x: 0, scale: 1 }}
                                    exit={{ opacity: 0 }}
                                    className={`p-3 rounded-lg border ${getSeverityColor(alert.severity)}`}
                                >
                                    <div className="flex items-center justify-between mb-2">
                                        <span className="font-bold uppercase text-sm">{alert.type.replace('_', ' ')}</span>
                                        <span className="text-xs bg-white/10 px-2 py-0.5 rounded">{alert.severity}</span>
                                    </div>
                                    <div className="text-xs opacity-70 mb-1">
                                        {new Date(alert.timestamp).toLocaleTimeString()} • {alert.sourceIP} • {alert.protocol}
                                    </div>
                                    <div className="text-xs font-mono bg-black/30 p-2 rounded truncate">
                                        {alert.content}
                                    </div>
                                </motion.div>
                            ))}
                        </AnimatePresence>
                        {alerts.length === 0 && (
                            <div className="text-center text-gray-500 py-16">
                                <Shield className="w-12 h-12 mx-auto mb-3 opacity-30" />
                                <p>No threats detected yet</p>
                            </div>
                        )}
                    </div>
                </div>
            </div>

            {/* Threat Signatures */}
            <div className="glass-card p-6">
                <h2 className="text-lg font-semibold text-white mb-4">Active Threat Signatures (KMP Engine)</h2>
                <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
                    {patterns.map((pattern) => (
                        <div key={pattern.name} className={`p-3 rounded-lg border ${getSeverityColor(pattern.severity)}`}>
                            <div className="font-semibold text-sm">{pattern.name}</div>
                            <div className="text-xs opacity-60 mt-1">{pattern.description}</div>
                        </div>
                    ))}
                </div>
            </div>

            {/* Algorithm Info */}
            <div className="glass-card p-6">
                <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                    <Zap className="w-5 h-5 text-emerald-400" />
                    Knuth-Morris-Pratt Pattern Matching
                </h2>
                <p className="text-gray-400">
                    The IDS continuously monitors network traffic using the KMP algorithm for O(n+m) pattern matching.
                    Unlike manual scanning, this simulation generates realistic traffic containing both normal requests
                    and malicious payloads, automatically detecting SQL injection, XSS, shell execution, and other attack vectors.
                </p>
            </div>
        </div>
    );
}
