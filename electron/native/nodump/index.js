const path = require('path');

function candidatePaths() {
    return [
        ...(process.resourcesPath ? [path.join(process.resourcesPath, 'native', 'vigil_nodump.node')] : []),
        path.join(__dirname, 'build', 'Release', 'vigil_nodump.node'),
        path.join(__dirname, 'vigil_nodump.node'),
        path.join(__dirname, 'native_modules', 'vigil_nodump.node'),
    ];
}

function loadNative() {
    if (process.platform !== 'linux' && process.platform !== 'darwin') return null;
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
    disableSelf: () => native ? native.disableSelf() === true : false,
    disableFor: pid => native ? native.disableFor(pid) === true : false,
    coreLimit: () => native ? native.coreLimit() : null,
};
