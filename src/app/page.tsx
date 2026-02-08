'use client';

import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { Shield, Radio, Activity, Terminal, AlertTriangle, Users, Zap, Server } from 'lucide-react';
import DashboardStats from '@/components/DashboardStats';
import AlertPanel from '@/components/AlertPanel';
import Link from 'next/link';
import { useSocket } from '@/hooks/useSocket';

interface LogEvent {
  event: string;
  user: string;
  timestamp: string;
}

export default function Home() {
  const [liveLogs, setLiveLogs] = useState<LogEvent[]>([]);

  // Custom socket hook to listen to all events
  const { subscribe, unsubscribe } = useSocket();

  useEffect(() => {
    // Subscribe to live feed events
    const handleEvent = (data: any, type: string, user: string) => {
      const newLog = {
        event: type,
        user: user,
        timestamp: new Date().toISOString()
      };
      setLiveLogs(prev => [newLog, ...prev].slice(0, 50));
    };

    subscribe('attack:infection', (d: any) => handleEvent(`Infection: ${d.nodeId}`, 'MALWARE', 'attacker'));
    subscribe('firewall:decision', (d: any) => handleEvent(`Firewall: ${d.action} ${d.ip}`, 'FIREWALL', 'network'));
    subscribe('ids:alert', (d: any) => handleEvent(`IDS Alert: ${d.threatName}`, 'IDS', 'system'));
    subscribe('ddos:alert', (d: any) => handleEvent(`DDoS Alert: ${d.message}`, 'DDOS', 'network'));
    subscribe('log:added', (d: any) => handleEvent(`Log: ${d.data}`, 'LOGS', d.actor));

    return () => {
      unsubscribe('attack:infection');
      unsubscribe('firewall:decision');
      unsubscribe('ids:alert');
      unsubscribe('ddos:alert');
      unsubscribe('log:added');
    };
  }, [subscribe, unsubscribe]);

  const modules = [
    { title: 'Malware Spread', icon: <Radio className="w-6 h-6 text-red-500" />, href: '/malware-spread', desc: 'Monitor network infection via BFS', algorithm: 'Graph BFS' },
    { title: 'Secure Logs', icon: <Terminal className="w-6 h-6 text-blue-500" />, href: '/secure-logs', desc: 'Tamper-proof audit logging', algorithm: 'Hash Chain' },
    { title: 'IDS Scanner', icon: <SearchIcon className="w-6 h-6 text-orange-500" />, href: '/ids-matching', desc: 'Deep packet inspection', algorithm: 'KMP Algo' },
    { title: 'Firewall', icon: <Shield className="w-6 h-6 text-emerald-500" />, href: '/firewall-trie', desc: 'IP Filtering & Rules', algorithm: 'Trie Tree' },
    { title: 'DDoS Defense', icon: <Activity className="w-6 h-6 text-purple-500" />, href: '/ddos-detection', desc: 'Traffic spike detection', algorithm: 'Sliding Window' },
    { title: 'Merkle Integrity', icon: <GitBranchIcon className="w-6 h-6 text-cyan-500" />, href: '/merkle-tree', desc: 'Data verification', algorithm: 'Merkle Tree' },
    { title: 'Supply Chain', icon: <PackageIcon className="w-6 h-6 text-pink-500" />, href: '/supply-chain', desc: 'Dependency analysis', algorithm: 'Directed Graph' },
  ];

  return (
    <div className="p-6 space-y-6">
      <div className="flex flex-col md:flex-row gap-6">
        {/* Main Dashboard Area */}
        <div className="flex-1 space-y-6">
          {/* Welcome / Risk Meter */}
          <div className="glass-card p-6 border-l-4 border-l-emerald-500 flex justify-between items-center">
            <div>
              <h1 className="text-2xl font-bold text-white mb-2">SOC Dashboard - Autonomous Mode</h1>
              <p className="text-gray-400">System is running autonomous simulations. Monitor threats below.</p>
            </div>
            <div className="text-right">
              <div className="text-sm text-gray-400 uppercase tracking-widest mb-1">Current Risk Level</div>
              <div className="text-3xl font-bold text-emerald-400">LOW</div>
            </div>
          </div>

          {/* Stats Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <DashboardStats title="Active Threats" value={3} icon={AlertTriangle} color="red" trend={{ value: 12, isPositive: false }} />
            <DashboardStats title="Protected Nodes" value={24} icon={Server} color="green" />
            <DashboardStats title="Packets Scanned" value="1.2k" icon={Zap} color="blue" trend={{ value: 8, isPositive: true }} />
            <DashboardStats title="Active Users" value={7} icon={Users} color="purple" />
          </div>

          {/* Module Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {modules.map((mod, i) => (
              <Link key={i} href={mod.href}>
                <motion.div
                  whileHover={{ scale: 1.02, backgroundColor: 'rgba(255,255,255,0.08)' }}
                  className="glass-card p-4 cursor-pointer hover:border-emerald-500/30 transition-colors h-full"
                >
                  <div className="flex items-start justify-between mb-3">
                    <div className="p-2 rounded-lg bg-black/40 border border-white/5">
                      {mod.icon}
                    </div>
                    <span className="text-xs font-mono text-gray-500 bg-white/5 px-2 py-1 rounded">
                      {mod.algorithm}
                    </span>
                  </div>
                  <h3 className="text-lg font-semibold text-white mb-1">{mod.title}</h3>
                  <p className="text-sm text-gray-400">{mod.desc}</p>
                </motion.div>
              </Link>
            ))}
          </div>
        </div>

        {/* Right Sidebar - Alerts & Live Feed */}
        <div className="w-full md:w-80 space-y-6">
          <AlertPanel />

          {/* Live Feed */}
          <div className="glass-card p-4 flex flex-col h-[400px]">
            <h3 className="text-md font-semibold text-white mb-4 flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-400" />
              Live System Events
            </h3>
            <div className="flex-1 overflow-y-auto space-y-2 pr-2 custom-scrollbar">
              {liveLogs.map((log, i) => (
                <motion.div
                  key={i}
                  initial={{ opacity: 0, x: 20 }}
                  animate={{ opacity: 1, x: 0 }}
                  className="p-2 rounded bg-white/5 border border-white/5 text-xs"
                >
                  <div className="flex justify-between text-gray-500 mb-1">
                    <span>{new Date(log.timestamp).toLocaleTimeString()}</span>
                    <span>@{log.user}</span>
                  </div>
                  <div className="text-gray-300 font-mono">{log.event}</div>
                </motion.div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// Icons needed for this file
function SearchIcon(props: any) {
  return (
    <svg
      {...props}
      xmlns="http://www.w3.org/2000/svg"
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <circle cx="11" cy="11" r="8" />
      <path d="m21 21-4.3-4.3" />
    </svg>
  );
}

function GitBranchIcon(props: any) {
  return <svg {...props} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><line x1="6" x2="6" y1="3" y2="15" /><circle cx="18" cy="6" r="3" /><circle cx="6" cy="18" r="3" /><path d="M18 9a9 9 0 0 1-9 9" /></svg>
}

function PackageIcon(props: any) {
  return <svg {...props} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="m7.5 4.27 9 5.15" /><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z" /><path d="m3.3 7 8.7 5 8.7-5" /><path d="M12 22v-10" /></svg>
}
