import { describe, it, expect, beforeEach, vi } from 'vitest';
import { readFileSync } from 'fs';
import { join } from 'path';

// The IPC layer is where renderer input crosses into the main process, so
// what matters here is the wiring: which channels are gated behind a path
// grant, what the failure shapes look like, and that a denied call never
// reaches the module behind it.

const handlers = new Map<string, (...args: any[]) => any>();
const listeners = new Map<string, (...args: any[]) => any>();
const fromWebContents = vi.fn();

const shown: any[] = [];
vi.mock('electron', () => ({
    ipcMain: {
        handle: (channel: string, fn: (...args: any[]) => any) => { handlers.set(channel, fn); },
        on: (channel: string, fn: (...args: any[]) => any) => { listeners.set(channel, fn); },
    },
    BrowserWindow: { fromWebContents: (...args: any[]) => fromWebContents(...args) },
    Notification: class {
        constructor(public readonly options: any) { shown.push(options); }
        show(): void {}
    },
    app: {},
    desktopCapturer: { getSources: vi.fn() },
    screen: { getAllDisplays: vi.fn(() => []) },
    shell: { trashItem: vi.fn(async () => {}) },
}));

// The sender check has its own tests (ipc-guard.test.ts); here every fake
// event is the trusted renderer, so the wrapper is the bare ipcMain
vi.mock('../electron/src/ipc-guard', async () => {
    const { ipcMain } = await import('electron');
    return { handle: ipcMain.handle, on: ipcMain.on, isTrustedSender: () => true };
});

vi.mock('../electron/src/window', () => ({
    findVaultWindow: vi.fn(),
    registerVault: vi.fn(),
    unregisterWindow: vi.fn(),
    focusWindow: vi.fn(),
    setUnsavedChanges: vi.fn(),
    getVaultWindows: vi.fn(() => []),
    recycleRenderer: vi.fn(),
}));

vi.mock('../electron/src/crypto', () => ({
    hashPassword: vi.fn(),
}));

vi.mock('../electron/src/utils', () => ({
    openExternal: vi.fn(),
    getPlatform: vi.fn(() => 'linux'),
    getAppIconPath: vi.fn(() => '/icon.png'),
    isDevBuild: vi.fn(() => false),
}));

vi.mock('../electron/src/clipboard', () => ({
    clearClipboard: vi.fn(),
    copySecret: vi.fn(),
}));

vi.mock('../electron/src/file-operations', () => ({
    saveFile: vi.fn(),
    saveToFile: vi.fn(),
    saveAttachment: vi.fn(),
    saveKeyFile: vi.fn(),
    registerDroppedVault: vi.fn(),
    openFile: vi.fn(),
    readFile: vi.fn(),
    selectKeyFile: vi.fn(),
    statFile: vi.fn(),
    loadLastDatabasePath: vi.fn(),
    saveLastDatabasePath: vi.fn(),
}));

vi.mock('../electron/src/biometrics', () => ({
    isBiometricsAvailable: vi.fn(),
    getBiometricsInfo: vi.fn(),
    getBiometricsConfig: vi.fn(),
    setBiometricsConfig: vi.fn(),
    hasBiometricsEnabled: vi.fn(),
    enableBiometrics: vi.fn(),
    getBiometricPassword: vi.fn(),
    disableBiometrics: vi.fn(),
    getPinLockoutPolicy: vi.fn(),
    setAllowUnprotectedTpm: vi.fn(),
    revokeTpmAccess: vi.fn(),
    beginTpmLockout: vi.fn(),
    cancelTpmLockout: vi.fn(),
    applyTpmLockout: vi.fn(),
}));

vi.mock('../electron/src/hibp', () => ({
    checkEmailBreaches: vi.fn(),
    setHibpApiKey: vi.fn(),
    hasHibpApiKey: vi.fn(),
}));

vi.mock('../electron/src/content-protection', () => ({
    isSupported: vi.fn(() => true),
    isContentProtectionEnabled: vi.fn(() => false),
    setContentProtectionEnabled: vi.fn(),
}));

vi.mock('../electron/src/tray', () => ({
    isTrayEnabled: vi.fn(() => false),
    setTrayEnabled: vi.fn((enabled: boolean) => ({ success: true, enabled })),
}));

vi.mock('../electron/src/login-item', () => ({
    isLoginItemSupported: vi.fn(() => true),
    getOpenAtLogin: vi.fn(() => false),
    setOpenAtLogin: vi.fn((enabled: boolean) => ({ success: true, enabled })),
}));

vi.mock('../electron/src/hardware-key', () => ({
    listHardwareKeys: vi.fn(),
    hardwareKeyChallenge: vi.fn(),
    hardwareKeyPresent: vi.fn(),
}));

// A sentinel object so the defaulting tests can assert the exact reference
const DEFAULT_BACKUP_SENTINEL = { enabled: true, keep: 5, sentinel: true };
vi.mock('../electron/src/backups', () => ({
    DEFAULT_BACKUP_OPTIONS: DEFAULT_BACKUP_SENTINEL,
    getBackupInfo: vi.fn(),
    revealBackups: vi.fn(),
    purgeBackups: vi.fn(),
}));

vi.mock('../electron/src/logger', () => ({
    logRendererError: vi.fn(),
    revealLogs: vi.fn(),
}));

vi.mock('../electron/src/gesture', () => ({
    consumeRecentGesture: vi.fn(() => true),
}));

vi.mock('../electron/src/favicon', () => ({
    fetchFavicon: vi.fn(),
    isFaviconFetchingEnabled: vi.fn(() => false),
    setFaviconFetchingEnabled: vi.fn((enabled: boolean) => ({ success: true, enabled })),
}));

vi.mock('../electron/src/qr-decode', () => ({
    decodeQrFromImage: vi.fn(() => null),
}));

vi.mock('../electron/src/path-authority', () => ({
    isPathGranted: vi.fn(() => false),
    grantPath: vi.fn(),
}));

const electron = await import('electron');
const windowMod = await import('../electron/src/window');
const crypto = await import('../electron/src/crypto');
const fileOps = await import('../electron/src/file-operations');
const biometrics = await import('../electron/src/biometrics');
const hardwareKey = await import('../electron/src/hardware-key');
const backups = await import('../electron/src/backups');
const logger = await import('../electron/src/logger');
const authority = await import('../electron/src/path-authority');
const gesture = await import('../electron/src/gesture');
const qrDecode = await import('../electron/src/qr-decode');
const conflictCopies = await import('../electron/src/conflict-copies');
const utils = await import('../electron/src/utils');
const favicon = await import('../electron/src/favicon');

const { setupIpcHandlers } = await import('../electron/src/ipc');
setupIpcHandlers();

const isPathGranted = vi.mocked(authority.isPathGranted);
const hashPassword = vi.mocked(crypto.hashPassword);
const challenge = vi.mocked(hardwareKey.hardwareKeyChallenge);

function makeEvent() {
    return {
        sender: {
            isDestroyed: () => false,
            once: vi.fn(),
            off: vi.fn(),
            send: vi.fn(),
        },
    };
}

function invoke(channel: string, ...args: any[]) {
    const handler = handlers.get(channel);
    if (!handler) throw new Error(`no handler registered for ${channel}`);
    return handler(makeEvent(), ...args);
}

function deferred<T>() {
    let resolve!: (value: T) => void;
    let reject!: (reason: unknown) => void;
    const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
    return { promise, resolve, reject };
}

const flush = () => new Promise<void>(resolve => setImmediate(resolve));

const utf8 = (text: string) => new TextEncoder().encode(text);

beforeEach(() => {
    vi.clearAllMocks();
    isPathGranted.mockReturnValue(false);
    fromWebContents.mockReturnValue(null);
});

describe('path grant gating', () => {
    // Each gated channel derives a filesystem location (or a stored secret)
    // from a renderer-supplied path, so a compromised renderer must get the
    // failure shape back and the module behind the gate must never run
    const gated: Array<{
        channel: string;
        args: any[];
        denied: unknown;
        target: () => ReturnType<typeof vi.fn>;
    }> = [
        {
            channel: 'save-to-file',
            args: ['/vault.kdbx', new Uint8Array([1])],
            denied: { success: false, error: 'Failed to save file' },
            target: () => vi.mocked(fileOps.saveToFile),
        },
        {
            channel: 'get-backup-info',
            args: ['/vault.kdbx'],
            denied: { directory: '', count: 0, newest: null, totalBytes: 0 },
            target: () => vi.mocked(backups.getBackupInfo),
        },
        {
            channel: 'reveal-backups',
            args: ['/vault.kdbx'],
            denied: { success: false, error: 'Unknown database path' },
            target: () => vi.mocked(backups.revealBackups),
        },
        {
            channel: 'purge-backups',
            args: ['/vault.kdbx'],
            denied: { success: false, removed: 0, error: 'Unknown database path' },
            target: () => vi.mocked(backups.purgeBackups),
        },
        {
            channel: 'read-file',
            args: ['/etc/passwd'],
            denied: { success: false, error: 'Failed to read file' },
            target: () => vi.mocked(fileOps.readFile),
        },
        {
            channel: 'stat-file',
            args: ['/etc/passwd'],
            denied: { success: false, error: 'Failed to stat file' },
            target: () => vi.mocked(fileOps.statFile),
        },
        {
            channel: 'save-last-database-path',
            args: ['/vault.kdbx'],
            denied: false,
            target: () => vi.mocked(fileOps.saveLastDatabasePath),
        },
        {
            channel: 'has-biometrics-enabled',
            args: ['/vault.kdbx'],
            denied: { success: false, enabled: false, error: 'Unknown database path' },
            target: () => vi.mocked(biometrics.hasBiometricsEnabled),
        },
        {
            channel: 'enable-biometrics',
            args: ['/vault.kdbx', utf8('hunter2')],
            denied: { success: false, error: 'Unknown database path' },
            target: () => vi.mocked(biometrics.enableBiometrics),
        },
        {
            channel: 'get-biometric-password',
            args: ['/vault.kdbx'],
            denied: { success: false, error: 'Unknown database path' },
            target: () => vi.mocked(biometrics.getBiometricPassword),
        },
        {
            channel: 'disable-biometrics',
            args: ['/vault.kdbx'],
            denied: { success: false, error: 'Unknown database path' },
            target: () => vi.mocked(biometrics.disableBiometrics),
        },
    ];

    it.each(gated)('$channel refuses an ungranted path without touching the module', async ({ channel, args, denied, target }) => {
        expect(await invoke(channel, ...args)).toEqual(denied);
        expect(target()).not.toHaveBeenCalled();
    });

    it.each(gated)('$channel forwards a granted path', async ({ channel, args, target }) => {
        isPathGranted.mockReturnValue(true);
        const result = { forwarded: channel };
        target().mockResolvedValue(result as never);
        expect(await invoke(channel, ...args)).toBe(result);
        expect(target()).toHaveBeenCalledTimes(1);
        expect(target().mock.calls[0][0]).toBe(args[0]);
    });

    it('enable-biometrics forwards a known method and a PIN, then wipes both', async () => {
        isPathGranted.mockReturnValue(true);
        let seen = { password: '', method: '', pin: '' };
        vi.mocked(biometrics.enableBiometrics).mockClear().mockImplementation(async (_path, password, options) => {
            seen = { password: Buffer.from(password).toString(), method: options?.method ?? '', pin: options?.pin?.toString() ?? '' };
            return { success: true };
        });
        const password = utf8('hunter2');
        const pin = utf8('482915');
        await invoke('enable-biometrics', '/vault.kdbx', password, { method: 'pin', pin });
        expect(seen).toEqual({ password: 'hunter2', method: 'pin', pin: '482915' });
        expect(password.every(byte => byte === 0)).toBe(true);
        expect(pin.every(byte => byte === 0)).toBe(true);
    });

    it('enable-biometrics refuses a password that is not bytes', async () => {
        isPathGranted.mockReturnValue(true);
        vi.mocked(biometrics.enableBiometrics).mockClear();
        for (const bad of ['hunter2', 7, null, {}]) {
            expect(await invoke('enable-biometrics', '/vault.kdbx', bad))
                .toEqual({ success: false, error: 'Invalid password' });
        }
        expect(biometrics.enableBiometrics).not.toHaveBeenCalled();
    });

    it.each([
        ['an unknown method', { method: 'face-id' }],
        ['a PIN as a number', { method: 'pin', pin: 482915 }],
        ['a PIN as a string', { method: 'pin', pin: '482915' }],
        ['an oversized PIN', { method: 'pin', pin: utf8('1'.repeat(65)) }],
        ['a non-object', 'pin'],
    ])('enable-biometrics refuses %s', async (_label, options) => {
        isPathGranted.mockReturnValue(true);
        vi.mocked(biometrics.enableBiometrics).mockClear();
        expect(await invoke('enable-biometrics', '/vault.kdbx', utf8('hunter2'), options))
            .toEqual({ success: false, error: 'Invalid unlock options' });
        expect(biometrics.enableBiometrics).not.toHaveBeenCalled();
    });

    it('get-biometric-password forwards a PIN as bytes, wipes it, and refuses any other shape', async () => {
        isPathGranted.mockReturnValue(true);
        let seenPin = '';
        vi.mocked(biometrics.getBiometricPassword).mockClear().mockImplementation(async (_path, pin) => {
            seenPin = pin?.toString() ?? '';
            return { success: true, password: Buffer.from('x') };
        });
        const pin = utf8('482915');
        await invoke('get-biometric-password', '/vault.kdbx', pin);
        expect(seenPin).toBe('482915');
        expect(pin.every(byte => byte === 0)).toBe(true);

        vi.mocked(biometrics.getBiometricPassword).mockClear();
        for (const bad of ['482915', { pin: '482915' }, 482915, utf8('1'.repeat(65))]) {
            expect(await invoke('get-biometric-password', '/vault.kdbx', bad))
                .toEqual({ success: false, error: 'Invalid PIN' });
        }
        expect(biometrics.getBiometricPassword).not.toHaveBeenCalled();
    });

    it('get-biometric-password hands the password back intact and wipes it on the next turn', async () => {
        isPathGranted.mockReturnValue(true);
        const password = Buffer.from('hunter2');
        vi.mocked(biometrics.getBiometricPassword).mockClear().mockResolvedValue({ success: true, password });
        const sent = await invoke('get-biometric-password', '/vault.kdbx').then((result: any) => result.password.toString());
        expect(sent).toBe('hunter2');
        await flush();
        expect(password.every(byte => byte === 0)).toBe(true);
    });

    // Read and write grants are separate capabilities: a key file is granted
    // read-only, and neither writing to it nor persisting it as the last
    // database (which re-grants it { write: true } on the next load, so a
    // read grant would launder into a write grant) may pass
    const writeGated = [
        {
            channel: 'save-to-file',
            args: ['/unlock.keyx', new Uint8Array([1])],
            denied: { success: false, error: 'Failed to save file' },
            target: () => vi.mocked(fileOps.saveToFile),
        },
        {
            channel: 'save-last-database-path',
            args: ['/unlock.keyx'],
            denied: false,
            target: () => vi.mocked(fileOps.saveLastDatabasePath),
        },
    ];

    it.each(writeGated)('$channel refuses a path granted read-only', async ({ channel, args, denied, target }) => {
        isPathGranted.mockImplementation((_path, options) => options?.write !== true);
        expect(await invoke(channel, ...args)).toEqual(denied);
        expect(target()).not.toHaveBeenCalled();
    });
});

describe('renderer-log-error', () => {
    const log = () => vi.mocked(logger.logRendererError);
    const emit = (payload: unknown) => listeners.get('renderer-log-error')!(makeEvent(), payload);

    it('ignores anything that is not a string', () => {
        emit(42);
        emit(null);
        emit({ message: 'boom' });
        emit(undefined);
        expect(log()).not.toHaveBeenCalled();
    });

    it('caps the message at 8192 characters', () => {
        emit('x'.repeat(9000));
        expect(log()).toHaveBeenCalledWith('x'.repeat(8192));
    });

    it('passes a short message through unchanged', () => {
        emit('renderer exploded');
        expect(log()).toHaveBeenCalledWith('renderer exploded');
    });
});

describe('SSH key files', () => {
    const fixture = (name: string) => new Uint8Array(readFileSync(join(__dirname, 'fixtures', 'ssh', name)));

    it('reads the key, then wipes the file and the passphrase it was sent', async () => {
        const data = fixture('ed25519_enc');
        const passphrase = utf8('correct horse');
        const result = await invoke('ssh-agent-inspect-key', data, passphrase);
        expect(result).toMatchObject({ success: true, type: 'ssh-ed25519', encrypted: true });
        expect(result.passphraseError).toBeUndefined();
        expect(data.every(byte => byte === 0)).toBe(true);
        expect(passphrase.every(byte => byte === 0)).toBe(true);
    });

    it('takes a passphrase sent as a string for none', async () => {
        const result = await invoke('ssh-agent-inspect-key', fixture('ed25519_enc'), 'correct horse');
        expect(result).toMatchObject({ success: true, passphraseError: 'This key needs a passphrase' });
    });
});

describe('TPM recovery password', () => {
    it('hands the password to show back intact and wipes it on the next turn', async () => {
        fromWebContents.mockReturnValue({ id: 1 });
        const password = Buffer.from('abcd-efgh-jkmn-pqrs');
        vi.mocked(biometrics.beginTpmLockout).mockResolvedValueOnce({ success: true, password });
        const shown = await invoke('tpm-begin-lockout', false).then((result: any) => result.password.toString());
        expect(shown).toBe('abcd-efgh-jkmn-pqrs');
        await flush();
        expect(password.every(byte => byte === 0)).toBe(true);
    });

    it('takes the typed password only as bytes and wipes it', async () => {
        fromWebContents.mockReturnValue({ id: 1 });
        let seen = '';
        vi.mocked(biometrics.applyTpmLockout).mockClear().mockImplementation(async (typed) => {
            seen = Buffer.from(typed).toString();
            return { success: true };
        });
        const typed = utf8('abcd-efgh-jkmn-pqrs');
        expect(await invoke('tpm-apply-lockout', typed)).toEqual({ success: true });
        expect(seen).toBe('abcd-efgh-jkmn-pqrs');
        expect(typed.every(byte => byte === 0)).toBe(true);

        vi.mocked(biometrics.applyTpmLockout).mockClear();
        for (const bad of ['abcd-efgh-jkmn-pqrs', 7, utf8('a'.repeat(65))]) {
            expect(await invoke('tpm-apply-lockout', bad)).toEqual({ success: false, error: 'Invalid password' });
        }
        expect(biometrics.applyTpmLockout).not.toHaveBeenCalled();
    });
});

describe('recycle-renderer', () => {
    const getVaultWindows = vi.mocked(windowMod.getVaultWindows);
    const recycleRenderer = vi.mocked(windowMod.recycleRenderer);

    it('recycles a window with no vault, after replying', async () => {
        const mine = { id: 1 };
        fromWebContents.mockReturnValue(mine);
        getVaultWindows.mockReturnValue([]);
        expect(await invoke('recycle-renderer')).toBe(true);
        expect(recycleRenderer).not.toHaveBeenCalled();
        await flush();
        expect(recycleRenderer).toHaveBeenCalledWith(mine);
    });

    it('never recycles a window main has a vault registered to', async () => {
        const mine = { id: 1 };
        fromWebContents.mockReturnValue(mine);
        getVaultWindows.mockReturnValue([mine] as never);
        expect(await invoke('recycle-renderer')).toBe(false);
        await flush();
        expect(recycleRenderer).not.toHaveBeenCalled();
    });

    it('does nothing without a sender window', async () => {
        fromWebContents.mockReturnValue(null);
        expect(await invoke('recycle-renderer')).toBe(false);
        await flush();
        expect(recycleRenderer).not.toHaveBeenCalled();
    });
});

describe('vault-opened', () => {
    const findVaultWindow = vi.mocked(windowMod.findVaultWindow);
    const registerVault = vi.mocked(windowMod.registerVault);
    const focusWindow = vi.mocked(windowMod.focusWindow);

    // Every vault-open route grants write; the cases below start from that
    beforeEach(() => {
        isPathGranted.mockImplementation((_path, options) => options?.write === true);
    });

    it('registers nothing without a sender window', async () => {
        fromWebContents.mockReturnValue(null);
        expect(await invoke('vault-opened', '/vault.kdbx')).toEqual({ duplicate: false });
        expect(registerVault).not.toHaveBeenCalled();
    });

    // Registering starts a directory watch that hashes the file and
    // read-grants siblings named like conflict copies of it, so a path the
    // renderer made up must never reach it: neither an unknown one nor a
    // key file, which holds a read grant only
    it('registers nothing for a path that was never granted', async () => {
        isPathGranted.mockReturnValue(false);
        fromWebContents.mockReturnValue({ id: 1 });
        expect(await invoke('vault-opened', '/home/u/.config/chromium/Default/Login Data')).toEqual({ duplicate: false });
        expect(registerVault).not.toHaveBeenCalled();
        expect(findVaultWindow).not.toHaveBeenCalled();
    });

    it('registers nothing for a path granted read-only', async () => {
        isPathGranted.mockImplementation((_path, options) => options?.write !== true);
        fromWebContents.mockReturnValue({ id: 1 });
        expect(await invoke('vault-opened', '/keys/master.keyx')).toEqual({ duplicate: false });
        expect(registerVault).not.toHaveBeenCalled();
        expect(isPathGranted).toHaveBeenCalledWith('/keys/master.keyx', { write: true });
    });

    it('registers nothing for an empty path', async () => {
        isPathGranted.mockReturnValue(false);
        fromWebContents.mockReturnValue({ id: 1 });
        expect(await invoke('vault-opened', '')).toEqual({ duplicate: false });
        expect(registerVault).not.toHaveBeenCalled();
    });

    it('reports a duplicate and focuses the window that already has the vault', async () => {
        const mine = { id: 1 };
        const theirs = { id: 2 };
        fromWebContents.mockReturnValue(mine);
        findVaultWindow.mockReturnValue(theirs as never);
        expect(await invoke('vault-opened', '/vault.kdbx')).toEqual({ duplicate: true });
        expect(focusWindow).toHaveBeenCalledWith(theirs);
        expect(registerVault).not.toHaveBeenCalled();
    });

    it('re-registering from the window that owns the vault is no duplicate', async () => {
        const mine = { id: 1 };
        fromWebContents.mockReturnValue(mine);
        findVaultWindow.mockReturnValue(mine as never);
        expect(await invoke('vault-opened', '/vault.kdbx')).toEqual({ duplicate: false });
        expect(registerVault).toHaveBeenCalledWith('/vault.kdbx', mine);
    });

    it('registers a vault nobody else has open', async () => {
        const mine = { id: 1 };
        fromWebContents.mockReturnValue(mine);
        findVaultWindow.mockReturnValue(undefined);
        expect(await invoke('vault-opened', '/vault.kdbx')).toEqual({ duplicate: false });
        expect(registerVault).toHaveBeenCalledWith('/vault.kdbx', mine);
        expect(focusWindow).not.toHaveBeenCalled();
    });
});

describe('tpm-revoke-access gating', () => {
    const consume = vi.mocked(gesture.consumeRecentGesture);
    const revoke = vi.mocked(biometrics.revokeTpmAccess);

    beforeEach(() => {
        revoke.mockClear().mockResolvedValue({ success: true });
        fromWebContents.mockReturnValue({});
    });

    it('refuses without a recent gesture', async () => {
        consume.mockReturnValue(false);
        expect(await invoke('tpm-revoke-access')).toMatchObject({ success: false });
        expect(revoke).not.toHaveBeenCalled();
    });

    it('removes access after a gesture', async () => {
        consume.mockReturnValue(true);
        expect(await invoke('tpm-revoke-access')).toEqual({ success: true });
        expect(revoke).toHaveBeenCalledOnce();
    });
});

describe('set-pin-allow-unprotected gating', () => {
    const consume = vi.mocked(gesture.consumeRecentGesture);
    const setAllow = vi.mocked(biometrics.setAllowUnprotectedTpm);

    beforeEach(() => {
        setAllow.mockClear().mockResolvedValue({ success: true });
        fromWebContents.mockReturnValue({});
    });

    it('refuses to allow unprotected PIN unlock without a recent gesture', async () => {
        consume.mockReturnValue(false);
        expect(await invoke('set-pin-allow-unprotected', true)).toMatchObject({ success: false });
        expect(setAllow).not.toHaveBeenCalled();
    });

    it('allows it after a gesture', async () => {
        consume.mockReturnValue(true);
        expect(await invoke('set-pin-allow-unprotected', true)).toEqual({ success: true });
        expect(setAllow).toHaveBeenCalledWith(true);
    });

    it('turns it off without a gesture', async () => {
        consume.mockReturnValue(false);
        expect(await invoke('set-pin-allow-unprotected', false)).toEqual({ success: true });
        expect(setAllow).toHaveBeenCalledWith(false);
    });
});

describe('open-external gating', () => {
    const consume = vi.mocked(gesture.consumeRecentGesture);
    const open = vi.mocked(utils.openExternal);

    beforeEach(() => {
        open.mockClear().mockResolvedValue({ success: true });
        fromWebContents.mockReturnValue({});
    });

    it('refuses a link without a recent click or key press', async () => {
        consume.mockReturnValue(false);
        expect(await invoke('open-external', 'https://example.com')).toMatchObject({ success: false });
        expect(open).not.toHaveBeenCalled();
    });

    it('refuses a sender that is not a window', async () => {
        consume.mockReturnValue(true);
        fromWebContents.mockReturnValue(null);
        expect(await invoke('open-external', 'https://example.com')).toMatchObject({ success: false });
        expect(open).not.toHaveBeenCalled();
    });

    it('refuses something that is not a string', async () => {
        consume.mockReturnValue(true);
        expect(await invoke('open-external', { href: 'https://example.com' })).toMatchObject({ success: false });
        expect(open).not.toHaveBeenCalled();
    });

    it('opens the link after a gesture', async () => {
        consume.mockReturnValue(true);
        expect(await invoke('open-external', 'https://example.com')).toEqual({ success: true });
        expect(open).toHaveBeenCalledWith('https://example.com');
    });
});

describe('set-favicon-fetching gating', () => {
    const consume = vi.mocked(gesture.consumeRecentGesture);
    const setEnabled = vi.mocked(favicon.setFaviconFetchingEnabled);

    beforeEach(() => {
        fromWebContents.mockReturnValue({});
    });

    it('refuses to turn fetching on without a recent gesture', async () => {
        consume.mockReturnValue(false);
        expect(await invoke('set-favicon-fetching', true)).toMatchObject({ success: false, enabled: false });
        expect(setEnabled).not.toHaveBeenCalled();
    });

    it('turns it on after a gesture', async () => {
        consume.mockReturnValue(true);
        expect(await invoke('set-favicon-fetching', true)).toEqual({ success: true, enabled: true });
        expect(setEnabled).toHaveBeenCalledWith(true);
    });

    it('turns it off without a gesture', async () => {
        consume.mockReturnValue(false);
        expect(await invoke('set-favicon-fetching', false)).toEqual({ success: true, enabled: false });
        expect(setEnabled).toHaveBeenCalledWith(false);
    });

    it('refuses a value that is not a boolean', async () => {
        consume.mockReturnValue(true);
        expect(await invoke('set-favicon-fetching', 'yes')).toMatchObject({ success: false });
        expect(setEnabled).not.toHaveBeenCalled();
    });
});

describe('qr-capture-screens gating', () => {
    // Full-desktop screenshots only for a focused, visible window that just
    // saw a real click or key press: the legit path is the user clicking the
    // scan button, which guarantees all three. A compromised renderer gets
    // the failure shape and the capturer is never touched; even on the legit
    // path it gets decoded text, never the image
    const getSources = () => vi.mocked((electron as any).desktopCapturer.getSources);
    const consume = vi.mocked(gesture.consumeRecentGesture);
    const decode = vi.mocked(qrDecode.decodeQrFromImage);

    beforeEach(() => {
        consume.mockReturnValue(true);
        decode.mockReturnValue(null);
    });

    const captureWindow = (overrides: Partial<{ visible: boolean; focused: boolean }> = {}) => ({
        isVisible: () => overrides.visible ?? true,
        isFocused: () => overrides.focused ?? true,
        isDestroyed: () => false,
        hide: vi.fn(),
        show: vi.fn(),
    });

    it.each([
        ['no sender window', null],
        ['a hidden window', captureWindow({ visible: false })],
        ['an unfocused window', captureWindow({ focused: false })],
    ])('refuses %s without touching the capturer', async (_label, win) => {
        fromWebContents.mockReturnValue(win);
        const result = await invoke('qr-capture-screens');
        expect(result.success).toBe(false);
        expect(getSources()).not.toHaveBeenCalled();
    });

    it('refuses a focused, visible window with no recent gesture', async () => {
        // focus-window is an IPC any renderer can call, so visible and
        // focused is something the caller can arrange; a click is not
        consume.mockReturnValue(false);
        fromWebContents.mockReturnValue(captureWindow());
        const result = await invoke('qr-capture-screens');
        expect(result.success).toBe(false);
        expect(getSources()).not.toHaveBeenCalled();
    });

    const capture = async () => {
        vi.useFakeTimers();
        const win = captureWindow();
        fromWebContents.mockReturnValue(win);
        const thumbnail = { isEmpty: () => false };
        getSources().mockResolvedValue([{ thumbnail }] as never);
        const pending = invoke('qr-capture-screens');
        await vi.advanceTimersByTimeAsync(400);
        const result = await pending;
        vi.useRealTimers();
        return { win, thumbnail, result };
    };

    it('captures after a gesture and returns the decoded text, never the image', async () => {
        decode.mockReturnValue('otpauth://totp/x?secret=ABC');
        const { win, thumbnail, result } = await capture();

        expect(result).toEqual({ success: true, text: 'otpauth://totp/x?secret=ABC' });
        expect(decode).toHaveBeenCalledWith(thumbnail);
        expect(JSON.stringify(result)).not.toContain('image');
        expect(win.hide).toHaveBeenCalled();
        expect(win.show).toHaveBeenCalled();
    });

    it('reports no code found without handing anything back', async () => {
        const { result } = await capture();
        expect(result.success).toBe(false);
        expect(result.error).toMatch(/No QR code/);
        expect(Object.keys(result).sort()).toEqual(['error', 'success']);
    });
});

describe('hardware-key-challenge', () => {
    const handler = () => handlers.get('hardware-key-challenge')!;
    const bytes = new Uint8Array([1, 2, 3]).buffer;

    it('returns the response on success', async () => {
        const response = new Uint8Array(20);
        challenge.mockResolvedValue(response);
        expect(await handler()(makeEvent(), 123, 2, bytes)).toEqual({ success: true, response });
    });

    it('returns the error message on failure', async () => {
        challenge.mockRejectedValue(new Error('no key present'));
        expect(await handler()(makeEvent(), null, 2, bytes)).toEqual({ success: false, error: 'no key present' });
    });

    // new Uint8Array reads a number as a length, so an argument that is not
    // a buffer allocated whatever it named in the main process
    it('refuses a challenge that is not a buffer, without reaching the key', async () => {
        challenge.mockClear();
        for (const bad of [1024 * 1024 * 1024, '1073741824', null, undefined, {}, [1, 2, 3]]) {
            expect(await handler()(makeEvent(), 123, 2, bad)).toEqual({ success: false, error: 'Invalid challenge' });
        }
        expect(challenge).not.toHaveBeenCalled();
    });

    it('passes the challenge as bytes and coerces any slot but 1 to 2', async () => {
        challenge.mockResolvedValue(new Uint8Array(20));
        await handler()(makeEvent(), 123, 1, bytes);
        await handler()(makeEvent(), 123, 2, bytes);
        await handler()(makeEvent(), 123, 7, bytes);
        expect(challenge.mock.calls.map(call => call[1])).toEqual([1, 2, 2]);
        expect(challenge.mock.calls[0][2]).toEqual(new Uint8Array([1, 2, 3]));
    });

    // The touch prompt in the renderer opens on 'hardware-key-touch' and only
    // 'hardware-key-touch-done' closes it, so the pair must always balance
    it('signals touch and then touch-done on success', async () => {
        challenge.mockImplementation(async (_serial, _slot, _bytes, onTouch) => {
            onTouch?.();
            return new Uint8Array(20);
        });
        const event = makeEvent();
        await handler()(event, 123, 2, bytes);
        expect(event.sender.send.mock.calls).toEqual([
            ['hardware-key-touch'],
            ['hardware-key-touch-done'],
        ]);
    });

    it('still sends touch-done when the challenge fails after touch', async () => {
        challenge.mockImplementation(async (_serial, _slot, _bytes, onTouch) => {
            onTouch?.();
            throw new Error('touch timed out');
        });
        const event = makeEvent();
        expect(await handler()(event, 123, 2, bytes)).toEqual({ success: false, error: 'touch timed out' });
        expect(event.sender.send).toHaveBeenCalledWith('hardware-key-touch-done');
    });

    it('sends no touch-done when touch was never requested', async () => {
        challenge.mockRejectedValue(new Error('no key present'));
        const event = makeEvent();
        await handler()(event, 123, 2, bytes);
        expect(event.sender.send).not.toHaveBeenCalled();
    });
});

describe('argon2 serialization', () => {
    // One KDF at a time: N concurrent unlocks would each allocate up to the
    // per-call memory cap, so the second call must wait for the first
    const argon2 = () => handlers.get('argon2')!;
    const buf = new ArrayBuffer(8);
    const args = [buf, buf, 65536, 3, 32, 4, 2, 19] as const;
    const key = () => new Uint8Array([1, 2, 3, 4]);

    it('does not start the second hash until the first resolves', async () => {
        const first = deferred<Uint8Array>();
        const second = deferred<Uint8Array>();
        hashPassword
            .mockImplementationOnce(() => first.promise as never)
            .mockImplementationOnce(() => second.promise as never);

        const p1 = argon2()(makeEvent(), ...args);
        const p2 = argon2()(makeEvent(), ...args);
        await flush();
        expect(hashPassword).toHaveBeenCalledTimes(1);

        const key1 = key();
        first.resolve(key1);
        await flush();
        expect(hashPassword).toHaveBeenCalledTimes(2);

        const key2 = key();
        second.resolve(key2);
        expect(await p1).toBe(key1);
        expect(await p2).toBe(key2);
    });

    it('keeps the chain alive after a failed hash', async () => {
        const first = deferred<Uint8Array>();
        const second = deferred<Uint8Array>();
        hashPassword
            .mockImplementationOnce(() => first.promise as never)
            .mockImplementationOnce(() => second.promise as never);

        const p1 = argon2()(makeEvent(), ...args);
        const p2 = argon2()(makeEvent(), ...args);
        first.reject(new Error('wrong parameters'));
        await expect(p1).rejects.toThrow('wrong parameters');

        await flush();
        expect(hashPassword).toHaveBeenCalledTimes(2);
        const key2 = key();
        second.resolve(key2);
        expect(await p2).toBe(key2);
    });

    it('hands the key back intact and wipes it on the next turn', async () => {
        const derived = key();
        hashPassword.mockResolvedValueOnce(derived as never);
        const handled = argon2()(makeEvent(), ...args).then((result: Uint8Array) => [...result]);
        expect(await handled).toEqual([1, 2, 3, 4]);
        await flush();
        expect([...derived]).toEqual([0, 0, 0, 0]);
    });

    it('wipes the password it was sent, whether the hash succeeds or fails', async () => {
        const ok = new Uint8Array([9, 9, 9, 9]).buffer;
        hashPassword.mockResolvedValueOnce(key() as never);
        await argon2()(makeEvent(), ok, buf, 65536, 3, 32, 4, 2, 19);
        expect([...new Uint8Array(ok)]).toEqual([0, 0, 0, 0]);

        const failed = new Uint8Array([8, 8, 8, 8, 8, 8]);
        const view = failed.subarray(1, 5);
        hashPassword.mockRejectedValueOnce(new Error('wrong parameters'));
        await expect(argon2()(makeEvent(), view, buf, 65536, 3, 32, 4, 2, 19)).rejects.toThrow('wrong parameters');
        expect([...failed]).toEqual([8, 0, 0, 0, 0, 8]);
    });

    it('drops a queued call when its window is destroyed', async () => {
        const first = deferred<Uint8Array>();
        hashPassword.mockImplementationOnce(() => first.promise as never);

        const running = makeEvent();
        const queued = makeEvent();
        const p1 = argon2()(running, ...args);
        const p2 = argon2()(queued, ...args);
        await flush();

        // The handler parked a 'destroyed' listener on the queued sender;
        // firing it stands in for the window closing mid-queue
        const [channel, onGone] = queued.sender.once.mock.calls[0];
        expect(channel).toBe('destroyed');
        onGone();

        const key1 = key();
        first.resolve(key1);
        await expect(p2).rejects.toThrow('The window that asked for this unlock was closed');
        expect(hashPassword).toHaveBeenCalledTimes(1);
        expect(await p1).toBe(key1);
    });

    // hashPassword wraps both in new Uint8Array, which reads a number as a
    // length: unchecked, a bad argument allocated whatever it named in the
    // main process instead of failing the call
    it('refuses a password or salt that is not a buffer', () => {
        for (const bad of [4096, '4096', null, undefined, {}]) {
            expect(() => argon2()(makeEvent(), bad, buf, 65536, 3, 32, 4, 2, 19))
                .toThrow('Invalid key derivation input');
            expect(() => argon2()(makeEvent(), buf, bad, 65536, 3, 32, 4, 2, 19))
                .toThrow('Invalid key derivation input');
        }
        expect(hashPassword).not.toHaveBeenCalled();
    });

    it('takes an ArrayBuffer or a view over one', async () => {
        const derived = key();
        hashPassword.mockResolvedValue(derived as never);
        expect(await argon2()(makeEvent(), buf, buf, 65536, 3, 32, 4, 2, 19)).toBe(derived);
        const view = new Uint8Array(8);
        expect(await argon2()(makeEvent(), view, view, 65536, 3, 32, 4, 2, 19)).toBe(derived);
    });
});

describe('backup defaulting', () => {
    it('save-file falls back to DEFAULT_BACKUP_OPTIONS', async () => {
        const saveFile = vi.mocked(fileOps.saveFile);
        saveFile.mockResolvedValue({ success: true });
        const data = new Uint8Array([9]);
        await invoke('save-file', data);
        expect(saveFile).toHaveBeenCalledWith(data, DEFAULT_BACKUP_SENTINEL);
    });

    it('save-file passes an explicit backup request through', async () => {
        const saveFile = vi.mocked(fileOps.saveFile);
        saveFile.mockResolvedValue({ success: true });
        const backup = { enabled: false };
        await invoke('save-file', new Uint8Array([9]), backup);
        expect(saveFile.mock.calls[0][1]).toBe(backup);
    });

    it('save-to-file falls back to DEFAULT_BACKUP_OPTIONS', async () => {
        isPathGranted.mockReturnValue(true);
        const saveToFile = vi.mocked(fileOps.saveToFile);
        saveToFile.mockResolvedValue({ success: true });
        const data = new Uint8Array([9]);
        await invoke('save-to-file', '/vault.kdbx', data);
        expect(saveToFile).toHaveBeenCalledWith('/vault.kdbx', data, DEFAULT_BACKUP_SENTINEL);
    });
});

describe('conflict copies', () => {
    const trashItem = vi.mocked(electron.shell.trashItem);
    beforeEach(() => {
        trashItem.mockClear();
        conflictCopies.resetNominationsForTests();
    });

    it('lists nothing for a vault path that was never granted', async () => {
        isPathGranted.mockReturnValue(false);
        expect(await handlers.get('list-conflict-copies')!(makeEvent(), '/nowhere/vault.kdbx')).toEqual([]);
    });

    // Listing read-grants every copy it finds, and the folder channels take
    // the same argument, so a key file's read grant must not open any of
    // them: only the write grant a vault path holds does
    it.each([
        { channel: 'list-conflict-copies', denied: [] },
        { channel: 'vault-folder-access', denied: { listable: false, reason: 'other', code: 'UNGRANTED' } },
        { channel: 'request-vault-folder-access', denied: { granted: false, reason: 'cancelled' } },
    ])('$channel refuses a path granted read-only', async ({ channel, denied }) => {
        isPathGranted.mockImplementation((_path, options) => options?.write !== true);
        fromWebContents.mockReturnValue({ id: 1 });
        expect(await handlers.get(channel)!(makeEvent(), '/keys/master.keyx')).toEqual(denied);
        expect(isPathGranted).toHaveBeenCalledWith('/keys/master.keyx', { write: true });
    });

    it('refuses to trash a path the main process never nominated, granted or not', async () => {
        isPathGranted.mockReturnValue(true);
        const result = await handlers.get('trash-conflict-copy')!(makeEvent(), '/keys/vault.keyx');
        expect(result.success).toBe(false);
        expect(trashItem).not.toHaveBeenCalled();
    });

    it('refuses to trash a nominated copy whose grant is gone', async () => {
        fromWebContents.mockReturnValue({ id: 1 });
        conflictCopies.nominateConflictCopy(1, '/vaults/vault 2.kdbx');
        isPathGranted.mockReturnValue(false);
        const result = await handlers.get('trash-conflict-copy')!(makeEvent(), '/vaults/vault 2.kdbx');
        expect(result.success).toBe(false);
        expect(trashItem).not.toHaveBeenCalled();
    });

    it('trashes a nominated, granted copy and nothing else', async () => {
        fromWebContents.mockReturnValue({ id: 1 });
        conflictCopies.nominateConflictCopy(1, '/vaults/vault 2.kdbx');
        isPathGranted.mockReturnValue(true);
        const result = await handlers.get('trash-conflict-copy')!(makeEvent(), '/vaults/vault 2.kdbx');
        expect(result).toEqual({ success: true });
        expect(trashItem).toHaveBeenCalledWith('/vaults/vault 2.kdbx');
    });

    // The nomination belongs to the window whose vault the copy sits beside,
    // so another window asking about it is asking about somebody else's file
    it('refuses to trash a copy another window nominated', async () => {
        conflictCopies.nominateConflictCopy(1, '/vaults/vault 2.kdbx');
        isPathGranted.mockReturnValue(true);
        fromWebContents.mockReturnValue({ id: 2 });
        const result = await handlers.get('trash-conflict-copy')!(makeEvent(), '/vaults/vault 2.kdbx');
        expect(result.success).toBe(false);
        expect(trashItem).not.toHaveBeenCalled();
    });

    it('refuses to trash once the window vault has gone', async () => {
        fromWebContents.mockReturnValue({ id: 1 });
        conflictCopies.nominateConflictCopy(1, '/vaults/vault 2.kdbx');
        isPathGranted.mockReturnValue(true);
        conflictCopies.forgetNominations(1);
        const result = await handlers.get('trash-conflict-copy')!(makeEvent(), '/vaults/vault 2.kdbx');
        expect(result.success).toBe(false);
        expect(trashItem).not.toHaveBeenCalled();
    });
});

// Every other channel checks its argument; this one destructured the payload
// on trust, so a message carrying anything but an object threw inside the
// handler rather than failing the call
describe('show-notification', () => {
    beforeEach(() => { shown.length = 0; });

    it('shows a well-formed notification', async () => {
        await handlers.get('show-notification')!(makeEvent(), { title: 'Alert', body: 'Something happened' });
        expect(shown).toHaveLength(1);
        expect(shown[0]).toMatchObject({ title: 'Alert', body: 'Something happened' });
    });

    it('shows nothing for a payload that is not two strings', async () => {
        for (const bad of [undefined, null, 42, 'text', [], {}, { title: 'x' }, { title: 1, body: 2 }]) {
            await expect(handlers.get('show-notification')!(makeEvent(), bad)).resolves.toBeUndefined();
        }
        expect(shown).toHaveLength(0);
    });

    // The body names a vault path, which has no length of its own
    it('bounds what it will render', async () => {
        await handlers.get('show-notification')!(makeEvent(), { title: 'T'.repeat(500), body: 'B'.repeat(5000) });
        expect(shown[0].title).toHaveLength(128);
        expect(shown[0].body).toHaveLength(512);
    });
});

describe('zoom', () => {
    const sender = () => {
        const s = { level: 0, getZoomLevel() { return s.level; }, setZoomLevel(l: number) { s.level = l; } };
        return s;
    };

    it('steps half a level each way, resets to zero, and stays within bounds', async () => {
        const zoom = handlers.get('zoom')!;
        const s = sender();
        expect(await zoom({ sender: s }, 'in')).toBe(0.5);
        expect(await zoom({ sender: s }, 'in')).toBe(1);
        expect(await zoom({ sender: s }, 'out')).toBe(0.5);
        expect(await zoom({ sender: s }, 'reset')).toBe(0);
        for (let i = 0; i < 10; i++) await zoom({ sender: s }, 'in');
        expect(s.level).toBe(3);
        for (let i = 0; i < 20; i++) await zoom({ sender: s }, 'out');
        expect(s.level).toBe(-3);
    });
});
