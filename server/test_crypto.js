try {
    const crypto = require('crypto');
    console.log('Crypto loaded.');
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
    });
    console.log('Keypair generated.');
} catch (e) {
    console.error('Crypto error:', e);
}
