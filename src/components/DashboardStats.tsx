'use client';

import { motion } from 'framer-motion';
import { LucideIcon } from 'lucide-react';

interface StatCardProps {
    title: string;
    value: string | number;
    icon: LucideIcon;
    trend?: { value: number; isPositive: boolean };
    color: 'green' | 'red' | 'blue' | 'purple' | 'orange';
}

const colorMap = {
    green: {
        gradient: 'from-emerald-500 to-teal-500',
        glow: 'rgba(16, 185, 129, 0.3)',
        text: 'text-emerald-400',
        bg: 'bg-emerald-500/10',
    },
    red: {
        gradient: 'from-red-500 to-pink-500',
        glow: 'rgba(239, 68, 68, 0.3)',
        text: 'text-red-400',
        bg: 'bg-red-500/10',
    },
    blue: {
        gradient: 'from-blue-500 to-cyan-500',
        glow: 'rgba(59, 130, 246, 0.3)',
        text: 'text-blue-400',
        bg: 'bg-blue-500/10',
    },
    purple: {
        gradient: 'from-purple-500 to-indigo-500',
        glow: 'rgba(139, 92, 246, 0.3)',
        text: 'text-purple-400',
        bg: 'bg-purple-500/10',
    },
    orange: {
        gradient: 'from-orange-500 to-amber-500',
        glow: 'rgba(249, 115, 22, 0.3)',
        text: 'text-orange-400',
        bg: 'bg-orange-500/10',
    },
};

export default function DashboardStats({ title, value, icon: Icon, trend, color }: StatCardProps) {
    const colors = colorMap[color];

    return (
        <motion.div
            whileHover={{ y: -4, scale: 1.02 }}
            transition={{ type: 'spring', stiffness: 300 }}
            className="glass-card glass-card-hover p-6 relative overflow-hidden"
            style={{ boxShadow: `0 0 40px ${colors.glow}` }}
        >
            {/* Background Gradient */}
            <div className={`absolute inset-0 bg-gradient-to-br ${colors.gradient} opacity-5`} />

            {/* Content */}
            <div className="relative z-10">
                <div className="flex items-start justify-between">
                    <div>
                        <p className="text-gray-400 text-sm font-medium">{title}</p>
                        <h3 className={`text-3xl font-bold mt-2 ${colors.text}`}>{value}</h3>

                        {trend && (
                            <div className="flex items-center gap-1 mt-2">
                                <span className={trend.isPositive ? 'text-emerald-400' : 'text-red-400'}>
                                    {trend.isPositive ? '↑' : '↓'} {Math.abs(trend.value)}%
                                </span>
                                <span className="text-gray-500 text-xs">vs last hour</span>
                            </div>
                        )}
                    </div>

                    <div className={`p-3 rounded-xl ${colors.bg}`}>
                        <Icon className={`w-6 h-6 ${colors.text}`} />
                    </div>
                </div>
            </div>

            {/* Decorative Elements */}
            <div className={`absolute -bottom-4 -right-4 w-24 h-24 rounded-full bg-gradient-to-br ${colors.gradient} opacity-10 blur-2xl`} />
        </motion.div>
    );
}
