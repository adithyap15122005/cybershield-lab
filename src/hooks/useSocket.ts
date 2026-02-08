'use client';

import { useEffect, useRef, useState, useCallback } from 'react';
import { io, Socket } from 'socket.io-client';

const SOCKET_URL = process.env.NEXT_PUBLIC_SOCKET_URL || 'http://localhost:3002';

export function useSocket() {
    const socketRef = useRef<Socket | null>(null);
    const [isConnected, setIsConnected] = useState(false);
    const [lastMessage, setLastMessage] = useState<any>(null);

    useEffect(() => {
        socketRef.current = io(SOCKET_URL, {
            transports: ['websocket'],
            reconnectionAttempts: 5,
            reconnectionDelay: 1000,
        });

        socketRef.current.on('connect', () => {
            setIsConnected(true);
            console.log('🔌 Connected to CyberShield Lab server');
        });

        socketRef.current.on('disconnect', () => {
            setIsConnected(false);
            console.log('❌ Disconnected from server');
        });

        socketRef.current.on('connected', (data) => {
            console.log('✅ Server acknowledged:', data.message);
        });

        return () => {
            if (socketRef.current) {
                socketRef.current.disconnect();
            }
        };
    }, []);

    const subscribe = useCallback((event: string, callback: (data: any) => void) => {
        if (socketRef.current) {
            socketRef.current.on(event, (data) => {
                setLastMessage({ event, data, timestamp: Date.now() });
                callback(data);
            });
        }
    }, []);

    const unsubscribe = useCallback((event: string) => {
        if (socketRef.current) {
            socketRef.current.off(event);
        }
    }, []);

    const emit = useCallback((event: string, data: any) => {
        if (socketRef.current) {
            socketRef.current.emit(event, data);
        }
    }, []);

    return {
        socket: socketRef.current,
        isConnected,
        lastMessage,
        subscribe,
        unsubscribe,
        emit,
    };
}

export function useThreatData() {
    const { subscribe, unsubscribe, isConnected } = useSocket();
    const [threats, setThreats] = useState<any[]>([]);
    const [queueStatus, setQueueStatus] = useState<any>(null);

    useEffect(() => {
        subscribe('threat:detected', (data) => {
            setThreats(prev => [data, ...prev].slice(0, 50));
        });

        subscribe('threats:status', (data) => {
            setQueueStatus(data);
        });

        subscribe('threat:added', (data) => {
            setThreats(prev => [data.threat, ...prev].slice(0, 50));
        });

        return () => {
            unsubscribe('threat:detected');
            unsubscribe('threats:status');
            unsubscribe('threat:added');
        };
    }, [subscribe, unsubscribe]);

    return { threats, queueStatus, isConnected };
}
