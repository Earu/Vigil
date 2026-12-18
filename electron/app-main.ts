import { app, BrowserWindow, powerMonitor, session } from 'electron';
import { refuseDebugSwitches } from './src/launch-guard';
import { registerAppScheme, installAppProtocol } from './src/app-protocol';
import { isSmokeBoot, runSmokeBoot } from './src/smoke-boot';
import { createWindow, findVaultWindow, findIdleWindow, focusWindow, lockAllWindows, revealWindows } from './src/window';
import { keepsRunningWithoutWindows, markQuitting } from './src/close-behaviour';
import { setupTray } from './src/tray';
import { refreshLoginItem } from './src/login-item';
import { setupIpcHandlers } from './src/ipc';
import { setupAutoUpdater } from './src/updater';
import { setupBrowserIntegration } from './src/browser-integration';
import { setupCredentialProvider } from './src/credential-provider';
import { setupCredentialsdProvider } from './src/credentialsd-provider';
import { applyApplicationMenu } from './src/menu';
import { handleFileOpen } from './src/file-operations';
import { clearOnQuit, getPendingSecret } from './src/clipboard';
import { hasKeysToRelease, releaseAllWindows } from './src/ssh-agent';
import { setupLogging } from './src/logger';
import { disableCoreDumps } from './src/core-dumps';
import { offerDumpCleanup } from './src/dump-cleanup';
import path from 'path';

declare global {
    namespace NodeJS {
        interface Global {
            startupFilePath: string | undefined;
        }
    }
}

// First, and it does not return when it refuses: a packaged build launched
// with a remote debugging switch must not get as far as taking the
// single-instance lock, let alone a window
refuseDebugSwitches();

// The scheme the packaged renderer loads from; registration has to precede
// app ready
registerAppScheme();

// In dev the app path has no package.json, so Electron would fall back to
// "Electron" and put userData in ~/.config/Electron; pin the name so dev and
// packaged builds share ~/.config/Vigil. setName alone is not enough:
// userData is derived before app code runs and must be re-pointed explicitly
app.setName('Vigil');
app.setPath('userData', path.join(app.getPath('appData'), 'Vigil'));

// After the userData re-point above, so the log file lands under Vigil/
// rather than an Electron default; before everything else, so setup failures
// have somewhere to go
setupLogging();
disableCoreDumps();

// One window per vault: focus the window that has the file, hand it to a
// window sitting on the unlock screen, or spawn a fresh window for it
function routeFileOpen(filePath: string) {
    const existing = findVaultWindow(filePath);
    if (existing) {
        focusWindow(existing);
        return;
    }

    const idle = findIdleWindow();
    if (idle) {
        handleFileOpen(filePath, idle);
        focusWindow(idle);
        return;
    }

    createWindow(filePath);
}

// Transparent window support (rounded corners). The --ozone-platform-hint=auto
// flag comes from the launch command (package.json script / executableArgs):
// appendSwitch is too late for ozone platform selection.
if (process.platform === 'linux') {
    // Needed for transparent windows on X11
    app.commandLine.appendSwitch('enable-transparent-visuals');
}

// Two instances writing the same vault would fight each other; route any
// second launch (e.g. opening a .kdbx from the file manager) to the first
if (!app.requestSingleInstanceLock()) {
    app.quit();
}

app.on('second-instance', (_event, argv) => {
    const filePath = argv.find(arg => arg.endsWith('.kdbx'));
    if (filePath) {
        routeFileOpen(filePath);
        return;
    }

    revealWindows();
});

// On X11 a transparent window created right at 'ready' can come up with an
// opaque visual; a short delay avoids it
function spawnFirstWindow(): Promise<BrowserWindow> {
    if (process.platform === 'linux' && !process.env.WAYLAND_DISPLAY) {
        return new Promise(resolve => setTimeout(() => resolve(createWindow()), 300));
    }
    return Promise.resolve(createWindow());
}

app.whenReady().then(() => {
    // Chromium's default grants most permission requests. The renderer needs
    // exactly two: clipboard read for the scan-QR-from-clipboard flow and
    // sanitized write for the non-electron clipboard fallback. Everything
    // else (camera, microphone, geolocation, display capture, notifications
    // from the page) is denied outright
    const allowedPermissions = new Set(['clipboard-read', 'clipboard-sanitized-write']);
    session.defaultSession.setPermissionRequestHandler((_webContents, permission, callback) => {
        callback(allowedPermissions.has(permission));
    });
    session.defaultSession.setPermissionCheckHandler((_webContents, permission) => {
        return allowedPermissions.has(permission);
    });

    // Nothing this app does authenticates by cookie. The three main-process
    // fetches (favicon, HIBP, update metadata) each pass credentials: 'omit',
    // and the renderer reaches the network not at all, so an empty jar costs
    // nothing. This is the backstop under those three: net.fetch stores a
    // Set-Cookie persistently by default, so one call site added later
    // without the option would otherwise let a third party keep a handle on
    // this install indefinitely. Cleared at every start, which also drops
    // whatever a version before this collected
    session.defaultSession.clearStorageData({ storages: ['cookies'] })
        .catch(error => console.error('Failed to clear stored cookies:', error));

    // Before the first window, so no window is ever briefly reachable from a
    // default menu that still has DevTools on it
    applyApplicationMenu();
    installAppProtocol();
    setupIpcHandlers();
    setupAutoUpdater();
    setupBrowserIntegration();
    setupCredentialProvider();
    setupCredentialsdProvider();
    setupTray();
    void refreshLoginItem();
    spawnFirstWindow().then(win => {
        if (isSmokeBoot()) runSmokeBoot(win);
        else win.webContents.once('did-finish-load', () => void offerDumpCleanup(win));
    });

    ["suspend", "lock-screen", "unlock-screen", "resume"].forEach(evName => {
        powerMonitor.on(evName as any, lockAllWindows);
    });
});

// Two things a quit must finish before the process goes: a secret copied
// out of the vault is cleared when its countdown ends, but the countdown
// lives in a renderer that quitting destroys; and SSH keys a vault pushed
// into the agent are taken out when the vault closes, but each window's
// close handler does that with a socket round trip nobody waits for, so the
// process exits with the keys still loaded. before-quit is synchronous, so
// the quit is held back for the async work and then re-issued.
//
// Keyed on what is outstanding rather than a one-shot latch: clearOnQuit
// releases clipboard ownership and releaseAllWindows empties the key
// registry, so the re-issued quit passes straight through, and a quit
// cancelled later (an unsaved-changes prompt) leaves the next quit able to
// clear whatever the vault copied since. The registry is emptied before the
// agent answers, so an agent that has stopped answering cannot hold the
// quit past the timeout below
const SSH_RELEASE_TIMEOUT_MS = 5000;

app.on('before-quit', (event) => {
    markQuitting();
    const clipboard = getPendingSecret() !== null;
    const sshKeys = hasKeysToRelease();
    if (!clipboard && !sshKeys) return;
    event.preventDefault();
    const work: Promise<unknown>[] = [];
    if (clipboard) {
        work.push(clearOnQuit()
            .catch(error => console.error('Failed to clear the clipboard on quit:', error)));
    }
    if (sshKeys) {
        work.push(Promise.race([
            releaseAllWindows(),
            new Promise<void>(resolve => setTimeout(resolve, SSH_RELEASE_TIMEOUT_MS).unref?.()),
        ]).catch(error => console.error('Failed to remove SSH keys from the agent on quit:', error)));
    }
    Promise.allSettled(work).finally(() => app.quit());
});

// The tray setting alone decides, the same on every platform. With it on,
// closing destroys the window (its renderer and whatever vault it held) and
// the app lives on in the tray, which opens a fresh window
app.on('window-all-closed', () => {
    if (!keepsRunningWithoutWindows()) app.quit();
});

app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
        createWindow();
    }
});

// Double-clicked vaults arrive as plain file paths via the OS file
// association (electron-builder fileAssociations). kdbx is a file extension,
// not a URL scheme: registering it as a protocol handler would let any web
// page deep-link kdbx:// into the argv sniffing below

// Handle file opening on Windows/Linux
if (process.platform !== 'darwin') {
    const filePath = process.argv.find(arg => arg.endsWith('.kdbx'));
    if (filePath) {
        global.startupFilePath = filePath;
    }
}

// Handle file opening on macOS
app.on('open-file', (event, filePath) => {
    event.preventDefault();
    if (app.isReady()) {
        routeFileOpen(filePath);
    } else {
        global.startupFilePath = filePath;
    }
});