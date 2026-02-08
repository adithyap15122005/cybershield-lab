const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const helmet = require('helmet');
const simulationService = require('./services/simulationService');
const AttackSimulator = require('./services/attackSimulator');
const LogSimulator = require('./services/logSimulator');
const TrafficSimulator = require('./services/trafficSimulator');

// Import routes
const malwareRoutes = require('./routes/malware.routes');
const logsRoutes = require('./routes/logs.routes');
const idsRoutes = require('./routes/ids.routes');
const firewallRoutes = require('./routes/firewall.routes');
const ddosRoutes = require('./routes/ddos.routes');
const merkleRoutes = require('./routes/merkle.routes');
const supplyRoutes = require('./routes/supply.routes');

// Import socket handler
const initializeSocket = require('./sockets/realtime');

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: "http://localhost:3000",
    methods: ["GET", "POST"]
  }
});

// Initialize all simulators
const attackSimulator = new AttackSimulator(io);
const logSimulator = new LogSimulator(io);
const trafficSimulator = new TrafficSimulator(io);

// Start simulators
attackSimulator.start();
logSimulator.start();
trafficSimulator.start();

// Also keep old simulation service for compatibility
simulationService.setSocket(io);
simulationService.setDDoSEngine(trafficSimulator.ddosEngine);
// simulationService.start(); // Legacy - replaced by autonomous simulators

// Make simulators available globally
app.set('attackSimulator', attackSimulator);
app.set('logSimulator', logSimulator);
app.set('trafficSimulator', trafficSimulator);

// Middleware
app.use(helmet());
app.use(cors());
app.use(express.json());

// Make io available in routes
app.set('io', io);

// API Routes
app.use('/api/malware', malwareRoutes);
app.use('/api/logs', logsRoutes);
app.use('/api/ids', idsRoutes);
app.use('/api/firewall', firewallRoutes);

// Shared DDoS Engine initialization
const ddosDetector = trafficSimulator.ddosEngine;
ddosRoutes.setEngine(ddosDetector);
app.use('/api/ddos', ddosRoutes.router);

app.use('/api/merkle', merkleRoutes);
app.use('/api/supply', supplyRoutes);

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'CyberShield Lab Online', timestamp: new Date().toISOString() });
});

// Initialize WebSocket
initializeSocket(io, { attackSimulator, logSimulator, trafficSimulator });

const PORT = process.env.PORT || 3002;
server.listen(PORT, () => {
  console.log(`🛡️  CyberShield Lab Server running on port ${PORT}`);
});
