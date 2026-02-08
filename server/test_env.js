try {
    console.log('Testing express require...');
    require('express');
    console.log('Express loaded successfully.');
} catch (error) {
    console.error('FAILED to load express:', error);
}
