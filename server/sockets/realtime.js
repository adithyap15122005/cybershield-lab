/**
 * Real-time WebSocket Handler
 * Handles all real-time events for CyberShield Lab
 */

const { ThreatPriorityQueue } = require('../engines/heapEngine');
const simulationService = require('../services/simulationService');

// Initialize threat queue
const threatQueue = ThreatPriorityQueue.createSampleQueue();

function initializeSocket(io, simulators = {}) {
    const { attackSimulator, logSimulator, trafficSimulator } = simulators;

    io.on('connection', (socket) => {
        console.log(`🔌 Client connected: ${socket.id}`);

        // Send initial state
        socket.emit('connected', {
            message: 'Connected to CyberShield Lab',
            timestamp: Date.now()
        });

        // Initial State Sync
        socket.emit('simulation:mode', simulationService.mode);
        if (attackSimulator) socket.emit('attack:state', attackSimulator.getState());
        if (logSimulator) socket.emit('log:state', logSimulator.getState());
        if (trafficSimulator) socket.emit('traffic:stats', trafficSimulator.getStats());

        // Send current threat queue status
        socket.emit('threats:status', threatQueue.getStatus());

        // ... existing threat handlers ...
        socket.on('threat:submit', (threat) => {
            const result = threatQueue.addThreat(threat);
            io.emit('threat:added', result);
            io.emit('threats:status', threatQueue.getStatus());
        });

        socket.on('threat:process', () => {
            const processed = threatQueue.processNextThreat();
            if (processed) {
                io.emit('threat:processed', processed);
                io.emit('threats:status', threatQueue.getStatus());
            }
        });

        socket.on('simulation:set_mode', (mode) => {
            simulationService.setMode(mode);
            io.emit('simulation:mode', mode);
        });

        if (trafficSimulator) trafficSimulator.setSocketHandlers(socket);

        // Attack Simulator Handlers
        socket.on('attack:get_state', () => {
            if (attackSimulator) socket.emit('attack:state', attackSimulator.getState());
        });

        socket.on('attack:start', () => {
            if (attackSimulator) attackSimulator.start();
        });

        socket.on('attack:stop', () => {
            if (attackSimulator) attackSimulator.stop();
        });

        socket.on('attack:reset', () => {
            if (attackSimulator) attackSimulator.reset();
        });

        socket.on('attack:set_algorithm', (algo) => {
            if (attackSimulator) attackSimulator.setAlgorithm(algo);
        });

        socket.on('attack:deploy_patch', (nodeIds) => {
            if (attackSimulator) attackSimulator.deployPatch(nodeIds);
        });

        // Log Simulator Handlers
        socket.on('log:get_state', () => {
            if (logSimulator) socket.emit('log:state', logSimulator.getState());
        });

        socket.on('log:repair', () => {
            if (logSimulator) logSimulator.repairChain();
        });

        // ... existing subscription handlers ...
        socket.on('subscribe', (channel) => {
            socket.join(channel);
            console.log(`📢 ${socket.id} subscribed to ${channel}`);
        });

        socket.on('unsubscribe', (channel) => {
            socket.leave(channel);
            console.log(`🔇 ${socket.id} unsubscribed from ${channel}`);
        });

        socket.on('ping', () => {
            socket.emit('pong', { timestamp: Date.now() });
        });

        socket.on('disconnect', () => {
            console.log(`❌ Client disconnected: ${socket.id}`);
        });
    });

    // Periodic status updates
    setInterval(() => {
        io.emit('system:heartbeat', {
            timestamp: Date.now(),
            connectedClients: io.engine.clientsCount,
            threatQueueSize: threatQueue.heap.size()
        });

        // Sync traffic stats periodically if needed
        if (trafficSimulator) {
            io.emit('traffic:stats', trafficSimulator.getStats());
        }
    }, 5000);
}

module.exports = initializeSocket;
