// Entry point. Two modes, decided before anything else loads.
//
// The browser starts this same binary as a native messaging host for the
// KeePassXC-Browser integration. In that mode the process owns a stdio pipe
// the browser reads as pure framed protocol, and it must not become the app:
// app-main.ts takes the single-instance lock at import time, which would hand
// the launch to the running Vigil and quit.
//
// So the check is inline, dependency free, and ahead of every import: whichever
// branch is taken, the other one's module body never runs. Both are marked
// external in electron/build.mjs so they stay separate files to require rather
// than being bundled in here.
//
// The binary registers with macOS as a regular app before any of this runs, so
// the proxy would get a Dock icon and menu bar for as long as the browser keeps
// it alive. It drops that here; browser-proxy.ts itself stays free of electron.
if (process.argv.includes('--browser-proxy')) {
    if (process.platform === 'darwin') require('electron').app.setActivationPolicy('prohibited');
    require('./browser-proxy').run();
} else {
    require('./app-main');
}
