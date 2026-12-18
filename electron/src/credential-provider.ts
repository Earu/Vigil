import { app, BrowserWindow } from 'electron';
import net from 'net';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { isPrivateDir } from './browser-socket';
import { askRenderer } from './browser-integration';
import { getVaultWindows, onVaultWindowsChanged, revealWindows } from './window';
import * as native from '../native/provider';

// Server side of the macOS passkey provider extension
// (credential-provider/macos). The extension is sandboxed and
// reaches Vigil over a Unix socket in the app group container, which since
// macOS 15 other apps cannot open without the user's consent.
//
// A connection is accepted only from a process signed by this team as the
// extension, checked on the socket's audit token; the extension checks this
// process's signature the same way. Past that, the browser proxy's handshake
// (browser-socket.ts) runs under its own labels and token. One request per
// connection: the extension connects, proves itself, sends one request and
// waits for its answer

export const APP_GROUP = 'group.earu.vigil.app';
export const PROVIDER_AUTH_ACTION = 'vigil-provider-auth';
export const PROVIDER_SERVER_LABEL = 'vigil-provider-server:';
export const PROVIDER_CLIENT_LABEL = 'vigil-provider-client:';
export const EXTENSION_REQUIREMENT =
    'anchor apple generic and certificate leaf[subject.OU] = "HYFL5TVM3Y" and identifier "earu.vigil.app.credential-provider"';

const AUTH_TIMEOUT_MS = 5000;
const MAX_LINE_BYTES = 1024 * 1024;
const MAX_CONNECTIONS = 16;

// The system creates the container on this call; an app cannot mkdir it
export function providerPaths(dir = native.groupContainerPath(APP_GROUP)) {
    if (!dir) return null;
    return { dir, socket: path.join(dir, 'provider.sock'), token: path.join(dir, 'provider.token') };
}

const socketFd = (socket: net.Socket): number | null => {
    const fd = (socket as any)._handle?.fd;
    return typeof fd === 'number' && fd >= 0 ? fd : null;
};

export type ProviderRequest = Record<string, unknown> & { action: string };
export type ProviderReply = Record<string, unknown>;
export type ProviderHandler = (request: ProviderRequest, signal: AbortSignal) => Promise<ProviderReply>;

let server: net.Server | null = null;
let token: string | null = null;
const connections = new Set<net.Socket>();

const hmac = (key: string, label: string, message: string) =>
    crypto.createHmac('sha256', key).update(label + message).digest();

function writeToken(file: string): string {
    const value = crypto.randomBytes(32).toString('hex');
    fs.rmSync(file, { force: true });
    fs.writeFileSync(file, value, { mode: 0o600, flag: 'wx' });
    fs.chmodSync(file, 0o600);
    return value;
}

function serve(socket: net.Socket, handle: ProviderHandler): void {
    const fd = socketFd(socket);
    if (connections.size >= MAX_CONNECTIONS || fd === null || !native.peerMatches(fd, EXTENSION_REQUIREMENT)) {
        socket.destroy();
        return;
    }
    connections.add(socket);
    const aborter = new AbortController();
    let stage: 'challenge' | 'proof' | 'request' | 'done' = 'challenge';
    let serverChallenge = '';
    let buffer = '';
    const deadline = setTimeout(() => socket.destroy(), AUTH_TIMEOUT_MS);
    const reply = (message: unknown) => {
        if (!socket.destroyed) socket.write(JSON.stringify(message) + '\n');
    };

    socket.on('close', () => {
        clearTimeout(deadline);
        connections.delete(socket);
        aborter.abort();
    });
    socket.on('error', () => { /* the extension went away */ });
    socket.setEncoding('utf8');
    socket.on('data', (chunk: string) => {
        buffer += chunk;
        if (buffer.length > MAX_LINE_BYTES) {
            socket.destroy();
            return;
        }
        let newline: number;
        while ((newline = buffer.indexOf('\n')) !== -1) {
            const line = buffer.slice(0, newline);
            buffer = buffer.slice(newline + 1);
            let message: any;
            try {
                message = JSON.parse(line);
            } catch {
                socket.destroy();
                return;
            }
            if (!message || typeof message !== 'object' || !token) {
                socket.destroy();
                return;
            }
            if (stage === 'challenge') {
                const challenge = message.challenge;
                if (message.action !== PROVIDER_AUTH_ACTION || typeof challenge !== 'string'
                    || challenge.length === 0 || challenge.length > 256) {
                    socket.destroy();
                    return;
                }
                serverChallenge = crypto.randomBytes(32).toString('base64');
                reply({
                    action: PROVIDER_AUTH_ACTION,
                    response: hmac(token, PROVIDER_SERVER_LABEL, challenge).toString('hex'),
                    challenge: serverChallenge,
                });
                stage = 'proof';
            } else if (stage === 'proof') {
                const expected = hmac(token, PROVIDER_CLIENT_LABEL, serverChallenge);
                const answer = Buffer.from(typeof message.response === 'string' ? message.response : '', 'hex');
                if (message.action !== PROVIDER_AUTH_ACTION || answer.length !== expected.length
                    || !crypto.timingSafeEqual(answer, expected)) {
                    socket.destroy();
                    return;
                }
                clearTimeout(deadline);
                stage = 'request';
            } else if (stage === 'request') {
                stage = 'done';
                if (typeof message.action !== 'string') {
                    reply({ error: 'malformed' });
                    socket.end();
                    return;
                }
                handle(message as ProviderRequest, aborter.signal)
                    .catch((error) => {
                        console.error('Credential provider request failed:', error);
                        return { error: 'failed' };
                    })
                    .then((result) => {
                        reply(result);
                        socket.end();
                    });
            } else {
                socket.destroy();
                return;
            }
        }
    });
}

export function startProviderServer(handle: ProviderHandler): Promise<{ success: boolean; error?: string }> {
    if (server) return Promise.resolve({ success: true });
    const paths = providerPaths();
    if (!paths) {
        return Promise.resolve({ success: false, error: `No app group container for ${APP_GROUP}` });
    }
    if (!isPrivateDir(paths.dir)) {
        return Promise.resolve({ success: false, error: `${paths.dir} is not private to this user` });
    }
    try {
        token = writeToken(paths.token);
        fs.rmSync(paths.socket, { force: true });
    } catch (error) {
        token = null;
        return Promise.resolve({ success: false, error: (error as Error).message });
    }
    return new Promise((resolve) => {
        const listener = net.createServer((socket) => serve(socket, handle));
        listener.on('error', (error) => {
            listener.close();
            server = null;
            resolve({ success: false, error: error.message });
        });
        listener.listen(paths.socket, () => {
            fs.chmodSync(paths.socket, 0o600);
            server = listener;
            resolve({ success: true });
        });
    });
}

export function stopProviderServer(): void {
    server?.close();
    server = null;
    for (const socket of connections) socket.destroy();
    connections.clear();
    const paths = providerPaths();
    if (paths) {
        fs.rmSync(paths.socket, { force: true });
        fs.rmSync(paths.token, { force: true });
    }
    token = null;
}

// ---- requests ----

const ACTIONS: Record<string, string> = {
    'passkey-get': 'provider-passkey-get',
    'passkey-register': 'provider-passkey-register',
};
const FIELDS = ['rpId', 'clientDataHash', 'userVerified', 'verifyUser', 'allowCredentials', 'userName', 'userHandle', 'algorithms', 'excludeCredentials'];

const UNLOCK_TIMEOUT_MS = 120000;
const READY_TIMEOUT_MS = 10000;
const CONSENT_TIMEOUT_MS = 120000;
const ERROR_DATABASE_NOT_OPENED = 1;

function sleep(ms: number, signal: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
        const done = () => {
            clearTimeout(timer);
            signal.removeEventListener('abort', done);
            resolve();
        };
        const timer = setTimeout(done, ms);
        signal.addEventListener('abort', done);
    });
}

function waitForUnlock(signal: AbortSignal): Promise<void> {
    return new Promise((resolve) => {
        const done = () => {
            clearTimeout(timer);
            unsubscribe();
            signal.removeEventListener('abort', done);
            resolve();
        };
        const timer = setTimeout(done, UNLOCK_TIMEOUT_MS);
        const unsubscribe = onVaultWindowsChanged((count) => { if (count > 0) done(); });
        signal.addEventListener('abort', done);
        if (signal.aborted || getVaultWindows().length > 0) done();
    });
}

// A window reports its vault open a moment before it starts listening for
// requests, so one sent right at unlock would be lost and sit out the whole
// consent timeout. Each window is asked something harmless until it answers
async function readyVaults(signal: AbortSignal): Promise<BrowserWindow[]> {
    const deadline = Date.now() + READY_TIMEOUT_MS;
    while (!signal.aborted && Date.now() < deadline) {
        const ready: BrowserWindow[] = [];
        for (const win of getVaultWindows()) {
            const probe = await askRenderer(win, 'get-databasehash', {}, 500, signal);
            if (!probe?.errorCode) ready.push(win);
        }
        if (ready.length > 0) return ready;
        await sleep(250, signal);
    }
    return [];
}

// Only the fields the renderer reads are passed on; it parses them again
export async function handleProviderRequest(request: ProviderRequest, signal: AbortSignal): Promise<ProviderReply> {
    const action = ACTIONS[request.action];
    if (!action) return { error: 'malformed' };
    const payload = Object.fromEntries(FIELDS.filter(field => field in request).map(field => [field, request[field]]));

    if (getVaultWindows().length === 0) {
        revealWindows();
        await waitForUnlock(signal);
    }
    const windows = await readyVaults(signal);
    if (signal.aborted) return { error: 'cancelled' };
    if (windows.length === 0) return { error: 'locked' };

    // A sign-in goes to every open vault until one holds a match; a new
    // passkey to the first, as the browser extension's does
    for (const win of action === 'provider-passkey-register' ? windows.slice(0, 1) : windows) {
        const reply = await askRenderer(win, action, payload, CONSENT_TIMEOUT_MS, signal);
        if (reply?.errorCode) return { error: reply.errorCode === ERROR_DATABASE_NOT_OPENED ? 'locked' : 'cancelled' };
        if (reply?.error === 'no-match') continue;
        return reply ?? { error: 'failed' };
    }
    return { error: 'no-match' };
}

// Signed macOS builds only: the extension ships in the packaged bundle, and
// an unsigned process touching the group container gets a consent prompt
export function setupCredentialProvider(): void {
    if (process.platform !== 'darwin' || !app.isPackaged) return;
    startProviderServer(handleProviderRequest).then((result) => {
        if (!result.success) console.error('Credential provider is not listening:', result.error);
    });
    app.on('will-quit', () => stopProviderServer());
}
