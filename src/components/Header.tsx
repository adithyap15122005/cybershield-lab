'use client';

import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Search, Bell, Menu, Shield, Activity, Wifi, ChevronDown } from 'lucide-react';
import { useSocket } from '@/hooks/useSocket';
import { SCENARIO_MODES } from '@/lib/constants';

interface HeaderProps {
    toggleSidebar?: () => void;
}

export default function Header({ toggleSidebar }: HeaderProps) {
    const { socket, isConnected } = useSocket();
    const [notifications, setNotifications] = useState(0);
    const [currentMode, setCurrentMode] = useState('NORMAL');
    const [showModeMenu, setShowModeMenu] = useState(false);

    useEffect(() => {
        if (socket) {
            socket.on('threat:added', () => setNotifications(prev => prev + 1));

            // Listen for mode changes from server
            socket.on('simulation:mode', (mode: string) => {
                setCurrentMode(mode);
            });
        }
    }, [socket]);

    const handleModeSelect = (modeId: string) => {
        if (socket) {
            socket.emit('simulation:set_mode', modeId);
        }
        setShowModeMenu(false);
    };

    const getModeColor = (mode: string) => {
        switch (mode) {
            case 'ATTACK_SURGE': return 'text-orange-400 bg-orange-500/10 border-orange-500/50';
            case 'CRITICAL_FAILURE': return 'text-red-400 bg-red-500/10 border-red-500/50';
            case 'PORT_SCAN': return 'text-cyan-400 bg-cyan-500/10 border-cyan-500/50';
            default: return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/50';
        }
    };

    const currentModeInfo = SCENARIO_MODES.find(m => m.id === currentMode) || SCENARIO_MODES[0];

    return (
        <header className="h-16 border-b border-white/10 cyber-bg flex items-center justify-between px-6 sticky top-0 z-40 backdrop-blur-md bg-black/50">
            <div className="flex items-center gap-4">
                <button
                    onClick={toggleSidebar}
                    className="p-2 hover:bg-white/10 rounded-lg transition-colors md:hidden"
                >
                    <Menu className="w-5 h-5 text-gray-300" />
                </button>

                {/* Scenario Selector */}
                <div className="relative">
                    <button
                        onClick={() => setShowModeMenu(!showModeMenu)}
                        className={`hidden md:flex items-center gap-3 px-4 py-2 rounded-lg border transition-all ${getModeColor(currentMode)}`}
                    >
                        <Activity className="w-4 h-4" />
                        <span className="font-semibold">{currentModeInfo.label}</span>
                        <ChevronDown className="w-4 h-4 opacity-70" />
                    </button>

                    <AnimatePresence>
                        {showModeMenu && (
                            <motion.div
                                initial={{ opacity: 0, y: 10 }}
                                animate={{ opacity: 1, y: 0 }}
                                exit={{ opacity: 0, y: 10 }}
                                className="absolute top-full left-0 mt-2 w-64 bg-[#0a0a16] border border-white/20 rounded-xl shadow-2xl overflow-hidden z-50 backdrop-blur-xl"
                            >
                                <div className="p-2">
                                    <p className="text-xs text-gray-500 px-2 py-1 uppercase font-bold tracking-wider">Simulation Mode</p>
                                    {SCENARIO_MODES.map((mode) => (
                                        <button
                                            key={mode.id}
                                            onClick={() => handleModeSelect(mode.id)}
                                            className={`w-full text-left px-3 py-2 rounded-lg text-sm transition-all hover:bg-white/10 ${currentMode === mode.id ? 'bg-white/5 text-white' : 'text-gray-400'
                                                }`}
                                        >
                                            <div className="font-medium">{mode.label}</div>
                                            <div className="text-xs opacity-60">{mode.description}</div>
                                        </button>
                                    ))}
                                </div>
                            </motion.div>
                        )}
                    </AnimatePresence>
                </div>
            </div>

            <div className="flex items-center gap-6">
                {/* Status Indicator */}
                <div className="hidden md:flex items-center gap-2 px-3 py-1 rounded-full bg-white/5 border border-white/10">
                    <div className={`w-2 h-2 rounded-full ${isConnected ? 'bg-emerald-500 animate-pulse' : 'bg-red-500'}`} />
                    <span className="text-xs text-gray-400 font-mono">
                        {isConnected ? 'SYSTEM ONLINE' : 'DISCONNECTED'}
                    </span>
                </div>

                {/* Notifications */}
                <div className="relative">
                    <Bell className="w-5 h-5 text-gray-300 hover:text-white cursor-pointer transition-colors" />
                    {notifications > 0 && (
                        <span className="absolute -top-1 -right-1 w-4 h-4 bg-red-500 rounded-full text-[10px] flex items-center justify-center font-bold">
                            {notifications > 9 ? '9+' : notifications}
                        </span>
                    )}
                </div>

                {/* Profile */}
                <div className="flex items-center gap-3 border-l border-white/10 pl-6">
                    <div className="text-right hidden md:block">
                        <p className="text-sm font-bold text-white">Admin User</p>
                        <p className="text-xs text-gray-400">Security Analyst</p>
                    </div>
                    <div className="w-9 h-9 rounded-full bg-gradient-to-tr from-cyan-500 to-blue-600 p-[1px]">
                        <div className="w-full h-full rounded-full bg-black flex items-center justify-center">
                            <Shield className="w-4 h-4 text-cyan-400" />
                        </div>
                    </div>
                </div>
            </div>
        </header>
    );
}
