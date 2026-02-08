'use client';

import { motion, AnimatePresence } from 'framer-motion';
import { AlertTriangle, X, Shield, Bug, Flame } from 'lucide-react';
import { useState, useEffect } from 'react';

interface Alert {
    id: string;
    type: 'critical' | 'high' | 'medium' | 'low';
    title: string;
    message: string;
    timestamp: Date;
    source: string;
}

const sampleAlerts: Alert[] = [
    { id: '1', type: 'critical', title: 'Ransomware Detected', message: 'Malicious encryption behavior detected on Server-DB', timestamp: new Date(), source: '10.0.0.50' },
    { id: '2', type: 'high', title: 'SQL Injection Attempt', message: 'Attack signature matched in web traffic', timestamp: new Date(Date.now() - 120000), source: '192.168.1.105' },
    { id: '3', type: 'medium', title: 'Port Scan Detected', message: 'Sequential port scanning from external IP', timestamp: new Date(Date.now() - 300000), source: '172.16.0.22' },
    { id: '4', type: 'low', title: 'Failed Login Attempts', message: '5 failed login attempts on admin account', timestamp: new Date(Date.now() - 600000), source: '192.168.1.200' },
];

const typeConfig = {
    critical: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/30', icon: Bug },
    high: { color: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/30', icon: Flame },
    medium: { color: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/30', icon: AlertTriangle },
    low: { color: 'text-blue-400', bg: 'bg-blue-500/10', border: 'border-blue-500/30', icon: Shield },
};

export default function AlertPanel() {
    const [alerts, setAlerts] = useState<Alert[]>(sampleAlerts);
    const [mounted, setMounted] = useState(false);

    useEffect(() => {
        setMounted(true);
    }, []);

    const dismissAlert = (id: string) => {
        setAlerts(prev => prev.filter(a => a.id !== id));
    };

    const formatTime = (date: Date) => {
        if (!mounted) return '';
        const diff = Date.now() - date.getTime();
        if (diff < 60000) return 'Just now';
        if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
        return `${Math.floor(diff / 3600000)}h ago`;
    };

    return (
        <div className="glass-card p-6">
            <div className="flex items-center justify-between mb-4">
                <h2 className="text-lg font-semibold text-white flex items-center gap-2">
                    <AlertTriangle className="w-5 h-5 text-red-400" />
                    Active Threats
                </h2>
                <span className="text-xs text-gray-400">{alerts.length} alerts</span>
            </div>

            <div className="space-y-3 max-h-[400px] overflow-y-auto">
                <AnimatePresence>
                    {alerts.map((alert) => {
                        const config = typeConfig[alert.type];
                        const Icon = config.icon;

                        return (
                            <motion.div
                                key={alert.id}
                                initial={{ opacity: 0, x: -20 }}
                                animate={{ opacity: 1, x: 0 }}
                                exit={{ opacity: 0, x: 20 }}
                                className={`p-4 rounded-xl border ${config.border} ${config.bg} relative group`}
                            >
                                <div className="flex items-start gap-3">
                                    <div className={`p-2 rounded-lg ${config.bg}`}>
                                        <Icon className={`w-4 h-4 ${config.color}`} />
                                    </div>
                                    <div className="flex-1 min-w-0">
                                        <div className="flex items-center gap-2">
                                            <span className={`text-xs font-bold uppercase ${config.color}`}>
                                                {alert.type}
                                            </span>
                                            <span className="text-xs text-gray-500">{mounted ? formatTime(alert.timestamp) : '...'}</span>
                                        </div>
                                        <h4 className="text-sm font-medium text-white mt-1">{alert.title}</h4>
                                        <p className="text-xs text-gray-400 mt-1 truncate">{alert.message}</p>
                                        <p className="text-xs text-gray-500 mt-1 terminal-text">Source: {alert.source}</p>
                                    </div>
                                    <button
                                        onClick={() => dismissAlert(alert.id)}
                                        className="opacity-0 group-hover:opacity-100 transition-opacity p-1 hover:bg-white/10 rounded"
                                    >
                                        <X className="w-4 h-4 text-gray-400" />
                                    </button>
                                </div>
                            </motion.div>
                        );
                    })}
                </AnimatePresence>

                {alerts.length === 0 && (
                    <div className="text-center py-8 text-gray-500">
                        <Shield className="w-12 h-12 mx-auto mb-2 opacity-50" />
                        <p>No active threats</p>
                    </div>
                )}
            </div>
        </div>
    );
}
