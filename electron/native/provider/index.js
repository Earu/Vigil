// Loader for the passkey provider addon (macOS). Every call reports nothing
// usable when the binary is missing, so the import is safe everywhere

const path = require('path');

function candidatePaths() {
    return [
        ...(process.resourcesPath ? [path.join(process.resourcesPath, 'native', 'vigil_provider.node')] : []),
        path.join(__dirname, 'build', 'Release', 'vigil_provider.node'),
        path.join(__dirname, 'vigil_provider.node'),
        path.join(__dirname, 'native_modules', 'vigil_provider.node'),
    ];
}

function loadNative() {
    for (const candidate of candidatePaths()) {
        try {
            return require(candidate);
        } catch {
            // try the next location
        }
    }
    return null;
}

const native = loadNative();

function isLoaded() {
    return native !== null;
}

function groupContainerPath(group) {
    if (!native) return null;
    const result = native.groupContainerPath(group);
    return typeof result === 'string' && result.length > 0 ? result : null;
}

function peerMatches(fd, requirement) {
    if (!native || typeof fd !== 'number') return false;
    return native.peerMatches(fd, requirement) === true;
}

module.exports = { isLoaded, groupContainerPath, peerMatches };
