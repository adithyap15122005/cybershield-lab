'use client';

import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { FileText, Shield, AlertTriangle, Link2, Check, X, RotateCcw, Activity, Lock, Users, Clock, FileJson } from 'lucide-react';
import { useSocket } from '@/hooks/useSocket';

interface LogEntry {
    index: number;
    data: string;
    actor: string;
    category: string;
    timestamp: number;
    timeSource?: string;
    prevHash: string;
    hash: string;
    signature?: string;
    signer?: string;
    tampered: boolean;
}

interface CustodyEvent {
    id: string;
    timestamp: number;
    actor: string;
    action: string;
    details: string;
}

interface IncidentEvent {
    id: string;
    timestamp: number;
    type: string;
    severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    details: string;
}

interface ForensicState {
    chain: LogEntry[];
    custodyChain: CustodyEvent[];
    incidentTimeline: IncidentEvent[];
    verificationStatus: 'VALID' | 'CORRUPTED';
    tamperDetected: boolean;
    totalLogs: number;
    isRunning: boolean;
}

export default function AutonomousLogSystemPage() {
    const { socket, isConnected, subscribe, unsubscribe } = useSocket();
    const [state, setState] = useState<ForensicState>({
        chain: [],
        custodyChain: [],
        incidentTimeline: [],
        verificationStatus: 'VALID',
        tamperDetected: false,
        totalLogs: 0,
        isRunning: true
    });
    const [lastVerification, setLastVerification] = useState<string>('');

    useEffect(() => {
        // Listen for log state updates
        subscribe('log:state', (data: ForensicState) => {
            setState(data);
        });

        subscribe('log:added', (entry: LogEntry) => {
            setState(prev => {
                if (prev.chain.some(e => e.hash === entry.hash)) return prev;
                return {
                    ...prev,
                    chain: [...prev.chain, entry].slice(-50),
                    totalLogs: prev.totalLogs + 1
                };
            });
        });

        subscribe('custody:update', (events: CustodyEvent[]) => {
            setState(prev => ({ ...prev, custodyChain: events }));
        });

        subscribe('timeline:update', (events: IncidentEvent[]) => {
            setState(prev => ({ ...prev, incidentTimeline: events }));
        });

        // Listen for tamper events
        subscribe('log:tampered', (data: { index: number; message: string }) => {
            setLastVerification(`⚠️ ${data.message}`);
        });

        // Listen for verification
        subscribe('log:verification', (data: { status: string; message: string; forensics?: any }) => {
            setLastVerification(data.message);
            setState(prev => ({
                ...prev,
                verificationStatus: data.status as 'VALID' | 'CORRUPTED',
                tamperDetected: data.status === 'CORRUPTED'
            }));
        });

        // Listen for repair
        subscribe('log:repaired', (data: { message: string }) => {
            setLastVerification(data.message);
        });

        return () => {
            unsubscribe('log:state');
            unsubscribe('log:added');
            unsubscribe('custody:update');
            unsubscribe('timeline:update');
            unsubscribe('log:tampered');
            unsubscribe('log:verification');
            unsubscribe('log:repaired');
        };
    }, [subscribe, unsubscribe]);

    const handleRepair = () => {
        socket?.emit('log:repair');
    };

    const handleExport = () => {
        const evidencePackage = {
            evidence_id: `EV-${Date.now()}`,
            timestamp: new Date().toISOString(),
            custodian: 'SYSTEM_ROOT',
            chain_integrity: state.verificationStatus,
            hash_algorithm: 'SHA-256',
            signature_algorithm: 'RSA-2048',
            log_chain: state.chain,
            custody_history: state.custodyChain,
            incident_timeline: state.incidentTimeline
        };

        const blob = new Blob([JSON.stringify(evidencePackage, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `FORENSIC_EVIDENCE_PACKAGE_${Date.now()}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    };

    const getCategoryColor = (category: string) => {
        switch (category) {
            case 'SECURITY': return 'text-red-400 bg-red-500/10 border-red-500/30';
            case 'ADMIN': return 'text-purple-400 bg-purple-500/10 border-purple-500/30';
            case 'SYSTEM': return 'text-blue-400 bg-blue-500/10 border-blue-500/30';
            default: return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
        }
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white flex items-center gap-3">
                        <FileText className="w-8 h-8 text-blue-400" />
                        Forensic Evidence Log Vault
                    </h1>
                    <p className="text-gray-400 mt-1">Court-admissible immutable logging with digital signatures</p>
                </div>
                <div className="flex items-center gap-3">
                    <button
                        onClick={handleExport}
                        className="cyber-button flex items-center gap-2"
                    >
                        <FileJson className="w-4 h-4" />
                        Export Evidence
                    </button>
                    {state.tamperDetected && (
                        <button
                            onClick={handleRepair}
                            className="cyber-button cyber-button-danger flex items-center gap-2"
                        >
                            <RotateCcw className="w-4 h-4" />
                            Repair Chain
                        </button>
                    )}
                </div>
            </div>

            {/* Forensic Status Dashboard */}
            <div className="grid grid-cols-4 gap-4">
                <div className="glass-card p-4 border-l-4 border-l-blue-500">
                    <p className="text-gray-400 text-xs uppercase tracking-wider">Storage Mode</p>
                    <div className="flex items-center gap-2 mt-1">
                        <Lock className="w-5 h-5 text-blue-400" />
                        <p className="text-xl font-bold text-white">WORM</p>
                    </div>
                    <p className="text-[10px] text-gray-500 mt-1">Write Once Read Many</p>
                </div>
                <div className="glass-card p-4 border-l-4 border-l-purple-500">
                    <p className="text-gray-400 text-xs uppercase tracking-wider">Signature Algo</p>
                    <div className="flex items-center gap-2 mt-1">
                        <Shield className="w-5 h-5 text-purple-400" />
                        <p className="text-xl font-bold text-white">RSA-2048</p>
                    </div>
                    <p className="text-[10px] text-gray-500 mt-1">PKCS#1 v1.5 Padding</p>
                </div>
                <div className="glass-card p-4 border-l-4 border-l-emerald-500">
                    <p className="text-gray-400 text-xs uppercase tracking-wider">Time Source</p>
                    <div className="flex items-center gap-2 mt-1">
                        <Activity className="w-5 h-5 text-emerald-400" />
                        <p className="text-xl font-bold text-white">Stratum 1 NTP</p>
                    </div>
                    <p className="text-[10px] text-gray-500 mt-1">Clock Drift: &lt;1ms</p>
                </div>
                <div className="glass-card p-4 border-l-4 border-l-amber-500">
                    <p className="text-gray-400 text-xs uppercase tracking-wider">Chain Status</p>
                    <div className="flex items-center gap-2 mt-1">
                        {state.verificationStatus === 'VALID' ? (
                            <Check className="w-5 h-5 text-emerald-400" />
                        ) : (
                            <AlertTriangle className="w-5 h-5 text-red-400 animate-pulse" />
                        )}
                        <p className={`text-xl font-bold ${state.verificationStatus === 'VALID' ? 'text-white' : 'text-red-400'}`}>
                            {state.verificationStatus}
                        </p>
                    </div>
                    <p className="text-[10px] text-gray-500 mt-1">{lastVerification || 'Integrity verified'}</p>
                </div>
            </div>

            <div className="grid grid-cols-12 gap-6">
                {/* Main Log Chain Visualization */}
                <div className="col-span-12 lg:col-span-8 glass-card p-6 flex flex-col h-[600px]">
                    <h2 className="text-lg font-semibold text-white mb-4 flex items-center gap-2">
                        <Link2 className="w-5 h-5 text-blue-400" />
                        Cryptographic Hash Chain (Immutable)
                    </h2>
                    <div className="flex-1 overflow-y-auto space-y-3 custom-scrollbar">
                        <AnimatePresence>
                            {state.chain.slice().reverse().map((entry, i) => (
                                <motion.div
                                    key={entry.hash}
                                    initial={{ opacity: 0, y: 20 }}
                                    animate={{ opacity: 1, y: 0 }}
                                    className={`p-4 rounded-lg border ${entry.tampered
                                        ? 'bg-red-500/20 border-red-500/50'
                                        : 'bg-white/5 border-white/10'
                                        }`}
                                >
                                    <div className="grid grid-cols-12 gap-4">
                                        <div className="col-span-8">
                                            <div className="flex items-center gap-2 mb-2">
                                                <span className="text-xs font-mono text-gray-500">BLOCK #{entry.index}</span>
                                                <span className={`text-xs px-2 py-0.5 rounded ${getCategoryColor(entry.category)}`}>
                                                    {entry.category}
                                                </span>
                                                <span className="text-xs text-gray-500 flex items-center gap-1">
                                                    <Clock className="w-3 h-3" />
                                                    {new Date(entry.timestamp).toLocaleTimeString()}
                                                </span>
                                            </div>
                                            <div className="font-medium text-white mb-2">{entry.data}</div>
                                            <div className="grid grid-cols-2 gap-2 text-[10px] font-mono text-gray-400">
                                                <div className="bg-black/30 p-1.5 rounded truncate">
                                                    <span className="text-blue-400">HASH:</span> {entry.hash}
                                                </div>
                                                <div className="bg-black/30 p-1.5 rounded truncate">
                                                    <span className="text-purple-400">PREV:</span> {entry.prevHash}
                                                </div>
                                            </div>
                                        </div>
                                        <div className="col-span-4 border-l border-white/10 pl-4 flex flex-col justify-center space-y-2">
                                            <div>
                                                <p className="text-[10px] text-gray-500 uppercase">Signed By</p>
                                                <p className="text-xs text-emerald-400 flex items-center gap-1">
                                                    <Shield className="w-3 h-3" />
                                                    {entry.signer || 'SYSTEM_ROOT'}
                                                </p>
                                            </div>
                                            <div>
                                                <p className="text-[10px] text-gray-500 uppercase">Signature</p>
                                                <p className="text-[10px] font-mono text-gray-400 truncate w-full">
                                                    {entry.signature ? entry.signature.substring(0, 16) + '...' : 'PENDING'}
                                                </p>
                                                {entry.tampered ? (
                                                    <span className="text-[10px] text-red-400 bg-red-500/10 px-1 rounded">INVALID</span>
                                                ) : (
                                                    <span className="text-[10px] text-emerald-400 bg-emerald-500/10 px-1 rounded">VERIFIED</span>
                                                )}
                                            </div>
                                        </div>
                                    </div>
                                    {entry.tampered && (
                                        <div className="mt-3 p-2 bg-red-500/20 rounded border border-red-500/50 flex items-start gap-2">
                                            <AlertTriangle className="w-4 h-4 text-red-500 mt-0.5" />
                                            <div>
                                                <p className="text-xs font-bold text-red-400">FORENSIC ALERT: INTEGRITY BREACH</p>
                                                <p className="text-[10px] text-red-300">
                                                    Digital signature mismatches content. Evidence at Block #{entry.index} is corrupted.
                                                    Break in custody chain detected.
                                                </p>
                                            </div>
                                        </div>
                                    )}
                                </motion.div>
                            ))}
                        </AnimatePresence>
                        {state.chain.length === 0 && (
                            <div className="text-center text-gray-500 py-16">
                                <Lock className="w-12 h-12 mx-auto mb-3 opacity-30" />
                                <p>Waiting for secure logs...</p>
                            </div>
                        )}
                    </div>
                </div>

                {/* Right Column: Custody & Timeline */}
                <div className="col-span-12 lg:col-span-4 space-y-6">

                    {/* Chain of Custody */}
                    <div className="glass-card p-4 h-[300px] flex flex-col">
                        <h2 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                            <Users className="w-4 h-4 text-emerald-400" />
                            Evidence Custody Chain
                        </h2>
                        <div className="flex-1 overflow-y-auto custom-scrollbar space-y-3 pl-2 border-l border-white/10">
                            {state.custodyChain.map((event) => (
                                <div key={event.id} className="relative pl-4">
                                    <div className="absolute -left-[5px] top-1.5 w-2 h-2 rounded-full bg-emerald-500"></div>
                                    <p className="text-xs text-gray-300 font-bold">{event.action}</p>
                                    <p className="text-[10px] text-gray-500">
                                        {new Date(event.timestamp).toLocaleTimeString()} - {event.actor}
                                    </p>
                                    <p className="text-[10px] text-gray-400 italic mt-0.5">{event.details}</p>
                                </div>
                            ))}
                        </div>
                    </div>

                    {/* Incident Timeline */}
                    <div className="glass-card p-4 h-[280px] flex flex-col">
                        <h2 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
                            <Activity className="w-4 h-4 text-red-400" />
                            Incident Timeline
                        </h2>
                        <div className="flex-1 overflow-y-auto custom-scrollbar space-y-2">
                            {state.incidentTimeline.map((incident) => (
                                <div key={incident.id} className={`p-2 rounded border ${incident.severity === 'CRITICAL' ? 'bg-red-500/10 border-red-500/30' :
                                        incident.severity === 'HIGH' ? 'bg-orange-500/10 border-orange-500/30' :
                                            'bg-white/5 border-white/10'
                                    }`}>
                                    <div className="flex justify-between items-center mb-1">
                                        <span className={`text-[10px] font-bold px-1.5 rounded ${incident.severity === 'CRITICAL' ? 'bg-red-500 text-white' : 'bg-gray-700 text-gray-300'
                                            }`}>
                                            {incident.type}
                                        </span>
                                        <span className="text-[10px] text-gray-500">
                                            {new Date(incident.timestamp).toLocaleTimeString()}
                                        </span>
                                    </div>
                                    <p className="text-xs text-gray-300">{incident.details}</p>
                                </div>
                            ))}
                            {state.incidentTimeline.length === 0 && (
                                <p className="text-center text-gray-500 text-xs py-4">No incidents recorded</p>
                            )}
                        </div>
                    </div>

                </div>
            </div>
        </div>
    );
}
