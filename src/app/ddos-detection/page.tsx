'use client';

import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import { Activity, Zap, RotateCcw, AlertTriangle } from 'lucide-react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, ReferenceLine } from 'recharts';
import { ddosAPI } from '@/lib/api';
import { useSocket } from '@/hooks/useSocket';

interface DDoSStatus {
    currentRequests: number;
    threshold: number;
    utilizationPercent: number;
    requestsPerSecond: number;
    baselineRPS: number;
    uniqueIPs: number;
    entropy: number;
    distribution: number[];
    topIPs: Array<{ ip: string; requests: number; ratePerSecond: number; sharePercent: number; isThreat?: boolean }>;
    status: 'NORMAL' | 'SUSPICIOUS' | 'ATTACK' | 'CONFIRMED';
    statusSince: number;
    statusEnteredAt: number;
    timeInStatus: number;
    decisionReason: string;
    autonomousMode: boolean;
    demoAttackMode: boolean;
    blockedCount: number;
    rateLimitedCount: number;
    autoActions: Array<{ action: string; ip: string; reason: string; timestamp: number }>;
}

export default function DDoSDetectionPage() {
    const [status, setStatus] = useState<DDoSStatus | null>(null);
    const [chartData, setChartData] = useState<Array<{ time: string; requests: number }>>([]);
    const [isSimulating, setIsSimulating] = useState(false);

    const { subscribe, unsubscribe, emit } = useSocket();

    useEffect(() => {
        fetchStatus();

        subscribe('ddos:update', (data: any) => {
            setStatus(data);
            updateChart(data.currentRequests);
        });

        const interval = setInterval(fetchStatus, 5000);
        return () => {
            clearInterval(interval);
            unsubscribe('ddos:update');
        };
    }, [subscribe, unsubscribe]);

    const fetchStatus = async () => {
        try {
            const data: any = await ddosAPI.getStatus();
            setStatus(data);
            updateChart(data.currentRequests);
        } catch (error) {
            console.log("Waiting for data...");
        }
    };

    const updateChart = (requests: number) => {
        const time = new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
        setChartData(prev => [...prev.slice(-20), { time, requests }]);
    };

    const toggleAttack = () => {
        if (status?.demoAttackMode) {
            emit('simulation:stop_ddos', {});
        } else {
            emit('simulation:start_ddos', {});
        }
    };

    const resetDetector = async () => {
        try {
            await ddosAPI.reset();
        } catch (error) { }
        setChartData([]);
        fetchStatus();
    };

    const getStatusColor = (s: string) => {
        switch (s) {
            case 'CONFIRMED': return 'text-red-500';
            case 'ATTACK': return 'text-red-400';
            case 'SUSPICIOUS': return 'text-amber-400';
            default: return 'text-emerald-400';
        }
    };

    const getChartColor = (s: string) => {
        switch (s) {
            case 'CONFIRMED':
            case 'ATTACK': return '#ef4444'; // red-500
            case 'SUSPICIOUS': return '#f59e0b'; // amber-500
            default: return '#10b981'; // emerald-500
        }
    };

    const getStatusBgColor = (s: string) => {
        switch (s) {
            case 'CONFIRMED': return 'bg-red-500/20 border-red-500/50';
            case 'ATTACK': return 'bg-red-500/10 border-red-500/30';
            case 'SUSPICIOUS': return 'bg-yellow-500/10 border-yellow-500/30';
            default: return 'bg-emerald-500/10 border-emerald-500/30';
        }
    };

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white flex items-center gap-3">
                        <Activity className="w-8 h-8 text-purple-400" />
                        DDoS Detection
                    </h1>
                    <div className="flex items-center gap-3 mt-1">
                        <p className="text-gray-400">Traffic spike detection using Sliding Window algorithm</p>
                        <span className="px-2 py-0.5 bg-white/5 border border-white/10 rounded text-[10px] text-gray-500 font-mono">
                            WINDOW: 60S (SLIDING)
                        </span>
                    </div>
                </div>
                <div className="flex items-center gap-3">
                    <button
                        onClick={toggleAttack}
                        className={`px-4 py-2 rounded-lg font-bold transition-all flex items-center gap-2 ${status?.demoAttackMode ? 'bg-red-500 text-white animate-pulse' : 'bg-white/10 text-white hover:bg-white/20'}`}
                    >
                        {status?.demoAttackMode ? <RotateCcw className="w-4 h-4" /> : <Zap className="w-4 h-4" />}
                        {status?.demoAttackMode ? 'STOP DDOS SIMULATION' : 'SIMULATE DDOS ATTACK'}
                    </button>
                    <div className={`flex items-center gap-2 px-4 py-2 rounded-full transition-all ${status?.autonomousMode ? 'bg-purple-500/20 text-purple-400 animate-pulse border border-purple-500/30' : 'bg-gray-500/10 text-gray-500 border border-white/5'}`}>
                        <Zap className={`w-4 h-4 ${status?.autonomousMode ? 'text-purple-400' : 'text-gray-500'}`} />
                        <span className="text-sm font-bold">{status?.autonomousMode ? 'AUTONOMOUS DEFENSE ACTIVE' : 'MANUAL MONITORING'}</span>
                    </div>
                </div>
            </div>

            {/* Stats */}
            {status && (
                <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4">
                    <div className={`glass-card p-4 border ${getStatusBgColor(status.status)}`}>
                        <p className="text-gray-400 text-sm">Status</p>
                        <p className={`text-2xl font-bold ${getStatusColor(status.status)}`}>{status.status}</p>
                    </div>
                    <div className="glass-card p-4">
                        <p className="text-gray-400 text-sm">Current RPS</p>
                        <p className="text-2xl font-bold text-blue-400">{status.requestsPerSecond}</p>
                    </div>
                    <div className="glass-card p-4">
                        <p className="text-gray-400 text-sm">Baseline RPS</p>
                        <p className="text-2xl font-bold text-gray-300">{status.baselineRPS}</p>
                    </div>
                    <div className="glass-card p-4">
                        <p className="text-gray-400 text-sm">Entropy</p>
                        <p className={`text-2xl font-bold ${status.entropy < 0.5 ? 'text-red-400' : status.entropy < 0.7 ? 'text-yellow-400' : 'text-emerald-400'}`}>
                            {status.entropy?.toFixed(2) || '0.00'}
                        </p>
                    </div>
                    <div className="glass-card p-4">
                        <p className="text-gray-400 text-sm">Unique IPs</p>
                        <p className="text-2xl font-bold text-blue-400">{status.uniqueIPs}</p>
                    </div>
                    <div className="glass-card p-4">
                        <p className="text-gray-400 text-sm">Blocked</p>
                        <p className="text-2xl font-bold text-red-400">{status.blockedCount}</p>
                    </div>
                    <div className="glass-card p-4">
                        <p className="text-gray-400 text-sm">Rate Limited</p>
                        <p className="text-2xl font-bold text-amber-400">{status.rateLimitedCount}</p>
                    </div>
                </div>
            )}

            {/* Debug Overlay */}
            {status && (
                <motion.div
                    initial={{ opacity: 0, x: 20 }}
                    animate={{ opacity: 1, x: 0 }}
                    className="glass-card p-4 border-emerald-500/30 bg-emerald-500/5 relative overflow-hidden"
                >
                    <div className="absolute top-0 right-0 p-1 bg-emerald-500/20 text-[8px] font-mono text-emerald-400 rounded-bl">DEBUG_OVERLAY</div>
                    <div className="flex flex-col md:flex-row gap-6">
                        <div className="flex-1">
                            <h3 className="text-xs font-bold text-emerald-400/70 uppercase tracking-widest mb-1">Decision Engine Status</h3>
                            <div className="flex items-baseline gap-2">
                                <span className={`text-xl font-mono font-bold ${getStatusColor(status.status)}`}>{status.status}</span>
                                <span className="text-xs text-gray-500 font-mono">since {new Date(status.statusSince).toLocaleTimeString()}</span>
                            </div>
                        </div>
                        <div className="flex-[2]">
                            <h3 className="text-xs font-bold text-emerald-400/70 uppercase tracking-widest mb-1">Authoritative Reason</h3>
                            <p className="text-sm text-gray-300 font-mono italic">"{status.decisionReason || 'Analyzing traffic patterns...'}"</p>
                        </div>
                        <div className="flex-1">
                            <h3 className="text-xs font-bold text-emerald-400/70 uppercase tracking-widest mb-1">Persistence</h3>
                            <div className="text-lg font-mono text-gray-300">{status.timeInStatus}s <span className="text-xs text-gray-500">in current state</span></div>
                        </div>
                    </div>
                </motion.div>
            )}

            {/* Alert Banner */}
            {(status?.status === 'ATTACK' || status?.status === 'CONFIRMED' || status?.status === 'SUSPICIOUS') && (
                <motion.div
                    initial={{ opacity: 0, y: -20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className={`glass-card p-4 border ${status.status === 'CONFIRMED' ? 'border-red-500 bg-red-500/20' : status.status === 'ATTACK' ? 'border-red-500/50 bg-red-500/10' : 'border-amber-500/50 bg-amber-500/10'}`}
                >
                    <div className="flex items-center gap-3">
                        <AlertTriangle className={`w-6 h-6 ${status.status === 'SUSPICIOUS' ? 'text-amber-400' : 'text-red-500'} animate-pulse`} />
                        <div className="flex-1">
                            <p className={`font-semibold ${status.status === 'SUSPICIOUS' ? 'text-amber-400' : 'text-red-400'}`}>
                                {status.status === 'CONFIRMED' ? '🚨 DDoS ATTACK CONFIRMED' : status.status === 'ATTACK' ? '⚠️ UNDER ATTACK' : '🔍 SUSPICIOUS ACTIVITY DETECTED'}
                            </p>
                            <p className="text-sm text-gray-400">
                                {status.decisionReason}
                            </p>
                        </div>
                    </div>
                </motion.div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                {/* Traffic Chart */}
                <div className="lg:col-span-2 glass-card p-6">
                    <h2 className="text-lg font-semibold text-white mb-4">Real-time Traffic</h2>
                    <div className="h-[300px]">
                        <ResponsiveContainer width="100%" height="100%">
                            <LineChart data={chartData}>
                                <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
                                <XAxis dataKey="time" stroke="#9ca3af" fontSize={10} />
                                <YAxis stroke="#9ca3af" fontSize={10} />
                                <Tooltip
                                    contentStyle={{ background: '#1f2937', border: '1px solid #374151', borderRadius: '8px' }}
                                    labelStyle={{ color: '#9ca3af' }}
                                />
                                <ReferenceLine y={(status?.baselineRPS || 5) * 3} stroke="#ef4444" strokeDasharray="3 3" label="Detection Threshold (3x Baseline)" />
                                <Line
                                    type="monotone"
                                    dataKey="requests"
                                    stroke={getChartColor(status?.status || 'NORMAL')}
                                    strokeWidth={3}
                                    dot={false}
                                    animationDuration={300}
                                />
                            </LineChart>
                        </ResponsiveContainer>
                    </div>
                </div>

                <div className="glass-card p-6">
                    <h2 className="text-lg font-semibold text-white mb-4">Top IP Sources (60s Window)</h2>
                    <div className="space-y-3">
                        {status?.topIPs?.map((item: any, i) => (
                            <div key={i} className={`p-3 bg-white/5 rounded-lg border transition-all ${item.isThreat ? 'border-red-500 bg-red-500/10 scale-[1.02]' : 'border-white/5 opacity-60'}`}>
                                <div className="flex items-center justify-between mb-1">
                                    <div className="flex items-center gap-2">
                                        {item.isThreat && <AlertTriangle className="w-3 h-3 text-red-500 animate-pulse" />}
                                        <span className={`terminal-text text-sm ${item.isThreat ? 'text-red-400 font-bold' : 'text-gray-300'}`}>
                                            {item.ip}
                                        </span>
                                    </div>
                                    <span className={`text-[10px] px-1.5 py-0.5 rounded font-bold ${item.isThreat ? 'bg-red-500 text-white' : 'bg-emerald-500/10 text-emerald-400'}`}>
                                        {item.isThreat ? 'THREAT ACTIVE' : 'MONITORING'}
                                    </span>
                                </div>
                                <div className="flex items-center justify-between">
                                    <span className="text-xs text-gray-500">{item.ratePerSecond.toFixed(2)} req/s avg</span>
                                    <span className={`font-bold ${item.isThreat ? 'text-red-400' : 'text-purple-400'}`}>{item.requests} Reqs</span>
                                </div>
                                <div className="mt-2 h-1 bg-gray-700 rounded-full overflow-hidden">
                                    <div
                                        className={`h-full transition-all ${item.isThreat ? 'bg-red-500' : 'bg-purple-500'}`}
                                        style={{ width: `${Math.min(item.sharePercent, 100)}%` }}
                                    />
                                </div>
                            </div>
                        ))}
                        {(!status?.topIPs || status.topIPs.length === 0) && (
                            <p className="text-gray-500 text-sm italic">No traffic data in current window...</p>
                        )}
                    </div>
                </div>
            </div>

            {/* Algorithm Info */}
            <div className="glass-card p-6">
                <h2 className="text-lg font-semibold text-white mb-4">Sliding Window Algorithm</h2>
                <p className="text-gray-400">
                    The sliding window maintains a fixed time window (e.g., 60 seconds) and counts requests within it.
                    As time passes, old requests expire and new ones are added. When the count exceeds the threshold,
                    a DDoS alert is triggered. This provides O(1) rate checking with automatic expiration.
                </p>
            </div>
        </div>
    );
}
