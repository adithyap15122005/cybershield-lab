console.log('Testing LogSimulator...');
try {
    const LogSimulator = require('./services/logSimulator');
    console.log('Required LogSimulator successfully.');

    const mockIo = { emit: (event, data) => console.log('Emit:', event) };
    console.log('Instantiating LogSimulator...');
    const sim = new LogSimulator(mockIo);
    console.log('Instantiated successfully.');

    sim.start();
    console.log('Started successfully.');
} catch (e) {
    console.error('CRASH:', e);
}
