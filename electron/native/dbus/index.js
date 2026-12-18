const path = require('path');

function candidatePaths() {
    return [
        ...(process.resourcesPath ? [path.join(process.resourcesPath, 'native', 'vigil_dbus.node')] : []),
        path.join(__dirname, 'build', 'Release', 'vigil_dbus.node'),
        path.join(__dirname, 'vigil_dbus.node'),
        path.join(__dirname, 'native_modules', 'vigil_dbus.node'),
    ];
}

function loadNative() {
    for (const candidate of candidatePaths()) {
        try {
            return require(candidate);
        } catch {
        }
    }
    return null;
}

const native = loadNative();

function isLoaded() {
    return native !== null;
}

function start(name, objectPath, iface, trustedCallers, onEvent, watch) {
    if (!native) return { error: 'unavailable' };
    return native.start(name, objectPath, iface, trustedCallers, onEvent, watch);
}

function reply(id, fields) {
    return native ? native.reply(id, fields) === true : false;
}

function replyError(id, name, message) {
    return native ? native.replyError(id, name, message) === true : false;
}

function stop() {
    if (native) native.stop();
}

function isRunning() {
    return native ? native.isRunning() === true : false;
}

module.exports = { isLoaded, start, reply, replyError, stop, isRunning };
