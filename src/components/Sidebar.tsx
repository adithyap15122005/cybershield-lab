'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
    Shield,
    Bug,
    FileText,
    Search,
    Flame,
    Activity,
    GitBranch,
    Package,
    Home,
    Settings
} from 'lucide-react';
import { motion } from 'framer-motion';

const navItems = [
    { href: '/', label: 'Dashboard', icon: Home },
    { href: '/malware-spread', label: 'Malware Spread', icon: Bug, dsa: 'Graph BFS/DFS' },
    { href: '/secure-logs', label: 'Secure Logs', icon: FileText, dsa: 'Hash Chain' },
    { href: '/ids-matching', label: 'IDS Matching', icon: Search, dsa: 'KMP Algorithm' },
    { href: '/firewall-trie', label: 'Firewall Filter', icon: Flame, dsa: 'Trie' },
    { href: '/ddos-detection', label: 'DDoS Detection', icon: Activity, dsa: 'Sliding Window' },
    { href: '/merkle-tree', label: 'Merkle Integrity', icon: GitBranch, dsa: 'Merkle Tree' },
    { href: '/supply-chain', label: 'Supply Chain', icon: Package, dsa: 'Directed Graph' },
];

export default function Sidebar() {
    const pathname = usePathname();

    return (
        <aside className="fixed left-0 top-0 h-screen w-64 glass-card border-r border-white/10 flex flex-col z-50">
            {/* Logo */}
            <div className="p-6 border-b border-white/10">
                <Link href="/" className="flex items-center gap-3">
                    <div className="p-2 rounded-xl bg-gradient-to-br from-emerald-500 to-cyan-500 glow-green">
                        <Shield className="w-6 h-6 text-black" />
                    </div>
                    <div>
                        <h1 className="font-bold text-lg text-white">CyberShield</h1>
                        <p className="text-xs text-emerald-400">Security Lab</p>
                    </div>
                </Link>
            </div>

            {/* Navigation */}
            <nav className="flex-1 p-4 space-y-1 overflow-y-auto">
                {navItems.map((item) => {
                    const isActive = pathname === item.href;
                    const Icon = item.icon;

                    return (
                        <Link key={item.href} href={item.href}>
                            <motion.div
                                whileHover={{ x: 4 }}
                                whileTap={{ scale: 0.98 }}
                                className={`
                  flex items-center gap-3 px-4 py-3 rounded-xl transition-all cursor-pointer
                  ${isActive
                                        ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                                        : 'text-gray-400 hover:text-white hover:bg-white/5'
                                    }
                `}
                            >
                                <Icon className={`w-5 h-5 ${isActive ? 'text-emerald-400' : ''}`} />
                                <div className="flex-1">
                                    <span className="text-sm font-medium">{item.label}</span>
                                    {item.dsa && (
                                        <p className={`text-xs ${isActive ? 'text-emerald-400/70' : 'text-gray-500'}`}>
                                            {item.dsa}
                                        </p>
                                    )}
                                </div>
                                {isActive && (
                                    <motion.div
                                        layoutId="activeIndicator"
                                        className="w-1.5 h-1.5 rounded-full bg-emerald-400 glow-green"
                                    />
                                )}
                            </motion.div>
                        </Link>
                    );
                })}
            </nav>

            {/* Footer */}
            <div className="p-4 border-t border-white/10">
                <div className="flex items-center gap-3 px-4 py-3 rounded-xl text-gray-400 hover:text-white hover:bg-white/5 transition-all cursor-pointer">
                    <Settings className="w-5 h-5" />
                    <span className="text-sm">Settings</span>
                </div>
                <div className="mt-4 px-4">
                    <div className="flex items-center gap-2">
                        <div className="w-2 h-2 rounded-full status-online animate-pulse" />
                        <span className="text-xs text-gray-500">System Online</span>
                    </div>
                </div>
            </div>
        </aside>
    );
}
