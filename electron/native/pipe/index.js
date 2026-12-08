const path = require('path');

const OWNERS = ['system', 'administrators', 'user', 'other', 'absent', 'error'];

function candidatePaths() {
    return [
        ...(process.resourcesPath ? [path.join(process.resourcesPath, 'native', 'vigil_pipe.node')] : []),
        path.join(__dirname, 'build', 'Release', 'vigil_pipe.node'),
        path.join(__dirname, 'vigil_pipe.node'),
        path.join(__dirname, 'native_modules', 'vigil_pipe.node'),
    ];
}

function loadNative() {
    if (process.platform !== 'win32') return null;
    for (const candidate of candidatePaths()) {
        try {
            return require(candidate);
        } catch {
            continue;
        }
    }
    return null;
}

const native = loadNative();

module.exports = {
    isLoaded: () => native !== null,
    pipeOwner: pipePath => {
        if (!native) return 'unavailable';
        const owner = native.pipeOwner(pipePath);
        return OWNERS.includes(owner) ? owner : 'error';
    },
};
