import { app, BrowserWindow } from 'electron';
import { handle, on } from './ipc-guard';
import { spawnSync } from 'child_process';
import net from 'net';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import nacl from 'tweetnacl';
import {
    getSocketPath,
    getProxyTokenPath,
    PROXY_AUTH_ACTION,
    SERVER_PROOF_LABEL,
    CLIENT_PROOF_LABEL,
    MAX_MESSAGE_BYTES,
} from './browser-socket';
import { getVaultWindows, onVaultWindowsChanged } from './window';
import {
    HOST_NAME,
    ManifestType,
    chromiumManifest,
    firefoxManifest,
    manifestTargets,
    registryTargets,
    selectTargets,
} from './browser-manifests';

// Server side of the KeePassXC-Browser protocol
// (https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md).
// The browser extension talks native messaging to a small proxy process,
// which forwards newline-delimited JSON over this Unix socket. Message
// payloads are encrypted with crypto_box (X25519-XSalsa20-Poly1305) after a
// change-public-keys handshake. Everything that needs vault data is
// forwarded to a renderer window, which owns the decrypted database.

const PROTOCOL_VERSION = '2.7.10';

const ERROR_DATABASE_NOT_OPENED = 1;
const ERROR_CANNOT_DECRYPT = 2;
const ERROR_INCORRECT_ACTION = 11;
const ERROR_ASSOCIATION_FAILED = 8;
const ERROR_NO_LOGINS_FOUND = 15;
const ERROR_DENIED = 17;

const ERROR_MESSAGES: Record<number, string> = {
    [ERROR_DATABASE_NOT_OPENED]: 'Database not opened',
    [ERROR_CANNOT_DECRYPT]: 'Cannot decrypt message',
    [ERROR_INCORRECT_ACTION]: 'Incorrect action',
    [ERROR_ASSOCIATION_FAILED]: 'Association failed',
    [ERROR_NO_LOGINS_FOUND]: 'No logins found',
    [ERROR_DENIED]: 'Action cancelled or denied',
};

export interface Session {
    clientPublicKey: Uint8Array;
    keyPair: nacl.BoxKeyPair;
    // Set once this client proves it holds a key the database knows, by way of
    // associate or test-associate. Actions whose request carries no key of its
    // own are gated on it, the way KeePassXC gates them on m_associated.
    // Scoped to the session, so it dies with the connection
    associated: boolean;
    // The database the association was proven against (its protocol hash),
    // recorded by associate and test-associate. Writes that carry no key of
    // their own (set-login) go to the vault with this hash and no other: the
    // first window to answer is not necessarily the one the browser paired
    // with. The extension re-runs test-associate before writing, so this
    // tracks whichever vault it currently holds a key for
    databaseHash?: string;
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');
const unb64 = (text: string): Uint8Array => new Uint8Array(Buffer.from(text, 'base64'));

// A base64 field off the socket, decoded only if it is a string of exactly the
// length its role requires. tweetnacl throws on a key or nonce of the wrong
// size, and a throw out of handleEnvelope reaches the connection's drain,
// which swallows it and writes nothing: the client is then left waiting for a
// reply that never comes, which is the one answer this protocol has no way to
// recover from. Every other malformed input here is answered
const decodeFixed = (value: unknown, length: number): Uint8Array | null => {
    if (typeof value !== 'string') return null;
    const bytes = unb64(value);
    return bytes.length === length ? bytes : null;
};

const incrementNonce = (nonce: Uint8Array): Uint8Array => {
    const next = new Uint8Array(nonce);
    let carry = 1;
    for (let i = 0; i < next.length && carry; i++) {
        const sum = next[i] + carry;
        next[i] = sum & 0xff;
        carry = sum >> 8;
    }
    return next;
};

let server: net.Server | null = null;
const clients = new Set<net.Socket>();
// The subset of clients that has completed the handshake; signals go only
// to these, since an unproven connection is nobody's browser yet
const authenticated = new Set<net.Socket>();
// How long a connection gets to prove itself before it is dropped
const AUTH_TIMEOUT_MS = 5000;

// Firefox and Chrome each hold one connection per browser; a handful of
// browsers is the honest ceiling, and the rest is somebody looping connect().
// Counted over proven connections only: on Windows the pipe's default DACL
// lets every local account connect, and if unproven connections counted, a
// stranger holding a few dozen idle ones open (renewed as the deadline
// dropped them) kept the user's own proxy out
const MAX_CLIENTS = 32;
// Unproven connections are bounded too, or a flood exhausts descriptors.
// A full set evicts its oldest member rather than refusing the newcomer:
// the connection that has sat unproven longest is the least likely to be
// the user's proxy, whose handshake takes milliseconds. Keeping the real
// proxy out then takes a sustained flood rather than a trickle, and the
// pipe DACL (which Node cannot set) is what would close that
const MAX_PENDING = 64;
const unproven = new Set<net.Socket>();
// Sessions belong to the connection that opened them, so they die with it and
// cannot be reached by clientID from a second connection: an association is
// something a client earned on the socket it earned it on. Within one
// connection the clientID is still whatever the client says, so the count is
// capped too, and the oldest goes first once it is reached. A real extension
// uses a handful; the rest is somebody sending change-public-keys in a loop
const MAX_SESSIONS_PER_CLIENT = 32;

// Unsolicited lock/unlock signals are plain JSON per the protocol, sent to
// every connected proxy so the extension updates its state without polling
function broadcastSignal(action: 'database-locked' | 'database-unlocked'): void {
    for (const socket of clients) {
        if (!socket.destroyed && authenticated.has(socket)) {
            socket.write(JSON.stringify({ action }) + '\n');
        }
    }
}

let requestCounter = 0;
// The webContents that was asked is recorded with each pending request:
// preload exposes browserIntegrationRespond to every window, so without the
// sender check any renderer could answer (or race-answer) a consent prompt
// belonging to another vault's window
interface PendingRendererRequest {
    senderId: number;
    resolve: (result: any) => void;
}
const pendingRendererRequests = new Map<number, PendingRendererRequest>();

// Defined in browser-socket.ts, which the proxy can import without electron
export { getSocketPath };

// Stale socket files only exist on unix; pipes vanish with their server
function removeSocketFile(): void {
    if (process.platform !== 'win32') {
        const socketPath = getSocketPath();
        if (!socketPath) return;
        try {
            fs.rmSync(socketPath, { force: true });
        } catch (err) {
            // force only covers a missing file; one owned by someone else in a
            // sticky /tmp is EPERM, and listen will say so in its own words
            console.error('Failed to remove a stale browser socket:', err);
        }
    }
}

// The secret the proxy uses to verify it reached Vigil and not a name
// squatter; regenerated on every server start. See PROXY_AUTH_ACTION in
// browser-socket.ts for the trust model
let proxyToken: string | null = null;

function writeProxyToken(): boolean {
    const tokenPath = getProxyTokenPath();
    if (!tokenPath) return false;
    try {
        proxyToken = crypto.randomBytes(32).toString('hex');
        fs.mkdirSync(path.dirname(tokenPath), { recursive: true, mode: 0o700 });
        // Removed first and created exclusively: a plain write follows
        // whatever sits at the path, so something pre-planted there (a
        // symlink into a file another user reads) would receive the token.
        // 'wx' refuses to open anything that already exists, links included
        fs.rmSync(tokenPath, { force: true });
        fs.writeFileSync(tokenPath, proxyToken, { mode: 0o600, flag: 'wx' });
        if (process.platform !== 'win32') fs.chmodSync(tokenPath, 0o600);
        return true;
    } catch (err) {
        console.error('Failed to write the browser proxy token:', err);
        proxyToken = null;
        return false;
    }
}

// Step one of the handshake: Vigil's proof to the proxy
function serverProof(challenge: unknown): string | null {
    if (!proxyToken) return null;
    if (typeof challenge !== 'string' || challenge.length === 0 || challenge.length > 256) return null;
    return crypto.createHmac('sha256', proxyToken).update(SERVER_PROOF_LABEL + challenge).digest('hex');
}

// Step two: the proxy's proof to Vigil, over the challenge Vigil posed
function clientProofValid(response: unknown, challenge: string): boolean {
    if (!proxyToken || typeof response !== 'string') return false;
    const expected = crypto.createHmac('sha256', proxyToken).update(CLIENT_PROOF_LABEL + challenge).digest();
    const answer = Buffer.from(response, 'hex');
    return answer.length === expected.length && crypto.timingSafeEqual(answer, expected);
}

const configFile = () => path.join(app.getPath('userData'), 'browser-integration.json');

export function isEnabled(): boolean {
    try {
        return JSON.parse(fs.readFileSync(configFile(), 'utf8')).enabled === true;
    } catch {
        return false;
    }
}

function persistEnabled(enabled: boolean): void {
    fs.mkdirSync(path.dirname(configFile()), { recursive: true });
    fs.writeFileSync(configFile(), JSON.stringify({ enabled }));
}

// ---- renderer bridge ----

// An abort (the credential provider extension hung up) ends the request the
// way the timeout does
export function askRenderer(win: BrowserWindow, action: string, payload: any, timeoutMs: number, signal?: AbortSignal): Promise<any> {
    return new Promise((resolve) => {
        const id = ++requestCounter;
        const giveUp = () => {
            clearTimeout(timer);
            signal?.removeEventListener('abort', giveUp);
            pendingRendererRequests.delete(id);
            // The browser hears a denial now; the dialog must go with it, or
            // a later click saves a login or mints a passkey the browser was
            // told it did not get
            if (!win.isDestroyed()) win.webContents.send('browser-integration-cancel', { id });
            resolve({ errorCode: ERROR_DENIED });
        };
        if (signal?.aborted) {
            resolve({ errorCode: ERROR_DENIED });
            return;
        }
        const timer = setTimeout(giveUp, timeoutMs);
        signal?.addEventListener('abort', giveUp);
        pendingRendererRequests.set(id, {
            senderId: win.webContents.id,
            resolve: (result) => {
                clearTimeout(timer);
                signal?.removeEventListener('abort', giveUp);
                resolve(result);
            },
        });
        win.webContents.send('browser-integration-request', { id, action, payload });
    });
}

// The open vault whose protocol hash is `hash`, found by asking each
// window; one window per vault, so at most one answers with it
async function findVaultWindow(hash: string): Promise<BrowserWindow | null> {
    for (const win of getVaultWindows()) {
        const result = await askRenderer(win, 'get-databasehash', {}, 5000);
        if (!result.errorCode && result.hash === hash) return win;
    }
    return null;
}

// Sequentially ask every vault window until one succeeds; get-logins merges
async function askVaults(action: string, payload: any, timeoutMs: number): Promise<any> {
    const windows = getVaultWindows();
    if (windows.length === 0) return { errorCode: ERROR_DATABASE_NOT_OPENED };

    if (action === 'get-logins') {
        const entries: any[] = [];
        let anyAssociated = false;
        for (const win of windows) {
            const result = await askRenderer(win, action, payload, timeoutMs);
            if (!result.errorCode) {
                anyAssociated = true;
                entries.push(...(result.entries ?? []));
            }
        }
        if (!anyAssociated) return { errorCode: ERROR_ASSOCIATION_FAILED };
        if (entries.length === 0) return { errorCode: ERROR_NO_LOGINS_FOUND };
        return { entries };
    }

    let lastError = ERROR_DATABASE_NOT_OPENED;
    let lastInner: any = null;
    for (const win of windows) {
        const result = await askRenderer(win, action, payload, timeoutMs);
        if (!result.errorCode) {
            // Passkey errors are carried inside the response object; a vault
            // with no matching credential reports no-logins-found there, so
            // keep asking the other vaults before settling for that answer
            if (action === 'passkeys-get' && result.response?.errorCode === ERROR_NO_LOGINS_FOUND) {
                lastInner = result;
                continue;
            }
            return result;
        }
        lastError = result.errorCode;
        // associate prompts the user in the first window only
        if (action === 'associate') break;
    }
    if (lastInner) return lastInner;
    return { errorCode: lastError };
}

// ---- protocol ----

// Fallback used when no vault window is open to apply the user's generator
// settings. Rejection sampling keeps the character distribution uniform
function generatePassword(): string {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+-=';
    const limit = 256 - (256 % chars.length);
    let password = '';
    while (password.length < 32) {
        for (const byte of crypto.randomBytes(32)) {
            if (byte < limit && password.length < 32) password += chars[byte % chars.length];
        }
    }
    return password;
}

// Exported for tests: this is where the association gate lives
export async function handleDecryptedMessage(action: string, rawMessage: any, session: Session): Promise<any> {
    const message: any = rawMessage && typeof rawMessage === 'object' ? rawMessage : {};
    switch (action) {
        case 'get-databasehash':
            return await askVaults('get-databasehash', {}, 5000);
        case 'associate': {
            // The key inside the message must be the one this session was
            // set up with (KeePassXC's handleAssociate checks the same):
            // a client may only pair itself, never a key it does not hold
            if (typeof message.key !== 'string' || message.key !== b64(session.clientPublicKey)) {
                return { errorCode: ERROR_ASSOCIATION_FAILED };
            }
            const result = await askVaults('associate', { key: message.key, idKey: message.idKey }, 120000);
            if (!result.errorCode) {
                session.associated = true;
                session.databaseHash = typeof result.hash === 'string' ? result.hash : undefined;
            }
            return result;
        }
        case 'test-associate': {
            const result = await askVaults('test-associate', { id: message.id, key: message.key }, 5000);
            if (!result.errorCode) {
                session.associated = true;
                session.databaseHash = typeof result.hash === 'string' ? result.hash : undefined;
            }
            return result;
        }
        case 'get-logins':
            // Long enough for the renderer's access-confirmation dialog; the
            // request only waits on it when an entry has no stored decision
            return await askVaults('get-logins', {
                url: message.url,
                submitUrl: message.submitUrl,
                httpAuth: message.httpAuth,
                keys: message.keys ?? [],
            }, 60000);
        case 'set-login':
            // Carries no key of its own, so the session is what vouches for
            // the caller. The renderer still asks the user to confirm the
            // write; KeePassXC requires both here too
            if (!session.associated || !session.databaseHash) return { errorCode: ERROR_ASSOCIATION_FAILED };
            // Only the vault the session associated with may take the write;
            // asking every window would land it in whichever answered first
            // (KeePassXC pops a database picker here instead)
            const target = await findVaultWindow(session.databaseHash);
            if (!target) return { errorCode: ERROR_DATABASE_NOT_OPENED };
            return await askRenderer(target, 'set-login', {
                url: message.url,
                submitUrl: message.submitUrl,
                login: message.login,
                password: message.password,
                uuid: message.uuid,
                group: message.group,
                groupUuid: message.groupUuid,
            }, 60000);
        case 'passkeys-register':
            return await askVaults('passkeys-register', {
                publicKey: message.publicKey,
                origin: message.origin,
                relatedOrigins: message.relatedOrigins,
                groupName: message.groupName,
                keys: message.keys ?? [],
            }, 120000);
        case 'passkeys-get':
            return await askVaults('passkeys-get', {
                publicKey: message.publicKey,
                origin: message.origin,
                relatedOrigins: message.relatedOrigins,
                keys: message.keys ?? [],
            }, 120000);
        case 'generate-password': {
            // The renderer generates with the user's saved generator
            // settings; fall back to a local default when no vault is open
            const result = await askVaults('generate-password', {}, 5000);
            if (!result.errorCode && result.password) return result;
            const password = generatePassword();
            return { password };
        }
        case 'lock-database':
            for (const win of BrowserWindow.getAllWindows()) {
                win.webContents.send('trigger-lock');
            }
            return {};
        case 'get-totp':
            // A one-time code is vault data, and the request names only a
            // UUID: no key to check per request, so the session is the gate
            // (KeePassXC's handleGetTotp does the same)
            if (!session.associated) return { errorCode: ERROR_ASSOCIATION_FAILED };
            return await askVaults('get-totp', { uuid: message.uuid }, 5000);
        default:
            return { errorCode: ERROR_INCORRECT_ACTION };
    }
}

function errorResponse(action: string, errorCode: number, nonce?: Uint8Array): any {
    return {
        action,
        errorCode: String(errorCode),
        error: ERROR_MESSAGES[errorCode] ?? 'Unknown error',
        nonce: nonce ? b64(incrementNonce(nonce)) : undefined,
    };
}

export async function handleEnvelope(envelope: any, sessions: Map<string, Session>): Promise<any> {
    // A line that parses to something other than an object (null, a number,
    // a string) is answered rather than thrown on, or the client waits for
    // a reply that never comes
    if (!envelope || typeof envelope !== 'object') {
        return errorResponse('', ERROR_CANNOT_DECRYPT);
    }
    const action = envelope.action;
    const clientId = envelope.clientID ?? '';

    if (action === 'change-public-keys') {
        // Checked before a session exists rather than after: a session built
        // around an unusable key would throw on every message sent through it
        const clientPublicKey = decodeFixed(envelope.publicKey, nacl.box.publicKeyLength);
        const handshakeNonce = decodeFixed(envelope.nonce, nacl.box.nonceLength);
        if (!clientPublicKey || !handshakeNonce) {
            return errorResponse(action, ERROR_CANNOT_DECRYPT);
        }
        const keyPair = nacl.box.keyPair();
        // Insertion order is oldest first, so the first key is the one to drop
        while (sessions.size >= MAX_SESSIONS_PER_CLIENT && !sessions.has(clientId)) {
            sessions.delete(sessions.keys().next().value as string);
        }
        // A fresh handshake starts unassociated, so a client cannot inherit
        // the standing of whoever held this clientID before it
        sessions.set(clientId, { clientPublicKey, keyPair, associated: false });
        return {
            action,
            version: PROTOCOL_VERSION,
            publicKey: b64(keyPair.publicKey),
            success: 'true',
            nonce: b64(incrementNonce(handshakeNonce)),
        };
    }

    const session = sessions.get(clientId);
    const nonce = decodeFixed(envelope.nonce, nacl.box.nonceLength);
    if (!session || !nonce || typeof envelope.message !== 'string' || envelope.message.length === 0) {
        return errorResponse(action, ERROR_CANNOT_DECRYPT);
    }

    // The handshake above admits only a key tweetnacl will take, so the throw
    // this catches has no route left through the protocol. It is caught anyway
    // because every other refusal here is a value, and this function's answer
    // is what the client is waiting on: a throw becomes silence on the socket
    let opened: Uint8Array | null;
    try {
        opened = nacl.box.open(unb64(envelope.message), nonce, session.clientPublicKey, session.keyPair.secretKey);
    } catch {
        opened = null;
    }
    if (!opened) {
        return errorResponse(action, ERROR_CANNOT_DECRYPT);
    }

    let message: any;
    try {
        message = JSON.parse(Buffer.from(opened).toString('utf8'));
    } catch {
        return errorResponse(action, ERROR_CANNOT_DECRYPT);
    }
    // Same for the decrypted payload: the handlers read fields off it
    if (!message || typeof message !== 'object') {
        return errorResponse(action, ERROR_CANNOT_DECRYPT);
    }

    const result = await handleDecryptedMessage(message.action ?? action, message, session);
    if (result.errorCode) {
        return errorResponse(action, result.errorCode, nonce);
    }

    const responseNonce = incrementNonce(nonce);
    const inner: any = {
        ...result,
        action: message.action ?? action,
        version: PROTOCOL_VERSION,
        success: 'true',
        nonce: b64(responseNonce),
    };
    if (result.entries && action === 'get-logins') {
        inner.count = result.entries.length;
    }
    const encrypted = nacl.box(
        new Uint8Array(Buffer.from(JSON.stringify(inner), 'utf8')),
        responseNonce,
        session.clientPublicKey,
        session.keyPair.secretKey
    );
    return { action, message: b64(encrypted), nonce: b64(responseNonce) };
}

// ---- socket server ----

// Resolves once the server is actually listening, or with the reason it is
// not. It used to return before listen had finished and log its failure,
// leaving `server` set: the status read as running while nothing was, which
// on Windows is exactly what a second user (or a squatted pipe name) looks like
export function startServer(): Promise<{ success: boolean; error?: string }> {
    if (server) return Promise.resolve({ success: true });
    const socketPath = getSocketPath();
    if (!socketPath) {
        return Promise.resolve({
            success: false,
            error: process.platform === 'darwin'
                ? 'No private per-user directory for the browser socket (getconf DARWIN_USER_CACHE_DIR); refusing to use a shared one'
                : 'XDG_RUNTIME_DIR is not set; refusing to place the browser socket in a world-writable directory',
        });
    }
    if (!writeProxyToken()) {
        return Promise.resolve({ success: false, error: 'Failed to write the browser proxy token' });
    }
    return new Promise((resolve) => {
    try {
        removeSocketFile();
        server = net.createServer((socket) => {
            if (unproven.size >= MAX_PENDING) {
                // Sets iterate in insertion order: the first is the oldest
                const oldest = unproven.values().next().value;
                if (oldest) {
                    unproven.delete(oldest);
                    oldest.destroy();
                }
            }
            unproven.add(socket);
            clients.add(socket);
            // Scoped to this connection and dropped with it
            const sessions = new Map<string, Session>();
            // Nothing but the handshake is read until the proxy has proved
            // it holds the token. The transport does not vouch for the
            // client: a Windows pipe's default DACL lets every local user
            // connect, and on unix the socket's 0600 is the only thing in
            // the way. A connection that says anything else first, or says
            // nothing within the deadline, is dropped
            let authed = false;
            let serverChallenge: string | null = null;
            const authDeadline = setTimeout(() => {
                if (!authed) socket.destroy();
            }, AUTH_TIMEOUT_MS);
            socket.on('close', () => {
                clearTimeout(authDeadline);
                unproven.delete(socket);
                authenticated.delete(socket);
                clients.delete(socket);
                sessions.clear();
            });
            let buffer = '';
            // One request at a time per connection. Framing below is synchronous,
            // but handleEnvelope is not: without this chain a chunk arriving
            // mid-await would start a second drain and let replies come back in
            // a different order than the requests did
            let pending: Promise<void> = Promise.resolve();
            socket.on('data', (chunk) => {
                buffer += chunk.toString('utf8');
                if (buffer.length > MAX_MESSAGE_BYTES) {
                    buffer = '';
                    socket.destroy();
                    return;
                }
                let newline;
                while ((newline = buffer.indexOf('\n')) !== -1) {
                    const line = buffer.slice(0, newline);
                    buffer = buffer.slice(newline + 1);
                    if (!line.trim()) continue;
                    pending = pending.then(async () => {
                        let envelope: any;
                        try {
                            envelope = JSON.parse(line);
                        } catch {
                            return;
                        }
                        // The mutual handshake; never a protocol message, so
                        // it does not reach the sessions
                        if (envelope?.action === PROXY_AUTH_ACTION) {
                            if (authed) return;
                            if (serverChallenge === null) {
                                const response = serverProof(envelope.challenge);
                                if (response === null) {
                                    socket.destroy();
                                    return;
                                }
                                serverChallenge = crypto.randomBytes(32).toString('base64');
                                if (!socket.destroyed) {
                                    socket.write(JSON.stringify({
                                        action: PROXY_AUTH_ACTION,
                                        response,
                                        challenge: serverChallenge,
                                    }) + '\n');
                                }
                                return;
                            }
                            if (!clientProofValid(envelope.response, serverChallenge)) {
                                socket.destroy();
                                return;
                            }
                            unproven.delete(socket);
                            if (authenticated.size >= MAX_CLIENTS) {
                                socket.destroy();
                                return;
                            }
                            authed = true;
                            clearTimeout(authDeadline);
                            authenticated.add(socket);
                            return;
                        }
                        if (!authed) {
                            socket.destroy();
                            return;
                        }
                        // Every refusal handleEnvelope knows how to phrase
                        // comes back as a value. A throw is something it did
                        // not anticipate, and dropping it silently leaves the
                        // client waiting on a reply that will never arrive, so
                        // it is answered too
                        let response: any;
                        try {
                            response = await handleEnvelope(envelope, sessions);
                        } catch (error) {
                            console.error('Browser integration request failed:', error);
                            response = errorResponse(envelope?.action ?? '', ERROR_CANNOT_DECRYPT);
                        }
                        if (!socket.destroyed) {
                            socket.write(JSON.stringify(response) + '\n');
                        }
                    }).catch(() => { /* one bad request must not stall the rest */ });
                }
            });
            socket.on('error', () => { /* client vanished; nothing to do */ });
        });
        server.listen(socketPath, () => {
            // Lock the socket to the current user. The directory is already
            // verified 0700 (browser-socket.ts isPrivateDir); this is the
            // second line, so a directory that is later opened up does not
            // open the vault with it.
            //
            // Windows named pipes are not filesystem objects and keep libuv's
            // default DACL, which measures as:
            //   Everyone                      Read, Synchronize
            //   NT AUTHORITY\ANONYMOUS LOGON  Read, Synchronize
            //   SYSTEM / Administrators       FullControl
            // Node offers no way to narrow that, so the client is
            // authenticated in the handshake instead: a connection that
            // cannot answer the server's challenge with the user-only token
            // is dropped before a protocol message is read (see the
            // connection handler above)
            if (process.platform !== 'win32') {
                try {
                    fs.chmodSync(socketPath, 0o600);
                } catch (err) {
                    console.error('Failed to restrict browser socket permissions:', err);
                }
            }
            resolve({ success: true });
        });
        server.on('error', (err) => {
            console.error('Browser integration server error:', err);
            // A listen failure (the name is taken) leaves nothing to keep.
            // The name being held is either a second Vigil or something
            // impersonating one; say so instead of a bare errno
            const taken = (err as NodeJS.ErrnoException).code === 'EADDRINUSE'
                || (err as NodeJS.ErrnoException).code === 'EACCES';
            server?.close();
            server = null;
            resolve({
                success: false,
                error: taken
                    ? 'Another process is holding the browser integration socket. If no other Vigil instance is running, another program may be impersonating it.'
                    : err.message,
            });
        });
    } catch (error) {
        server = null;
        resolve({ success: false, error: error instanceof Error ? error.message : 'Failed to start server' });
    }
    });
}

export function stopServer(): void {
    if (server) {
        server.close();
        server = null;
    }
    for (const socket of clients) socket.destroy();
    clients.clear();
    removeSocketFile();
}

// ---- native messaging manifests ----

// Mirrors electron/browser-proxy.ts run(), including the mutual handshake; a
// behavior change there must land here too. Exported so the handshake tests
// can exercise the generated script end to end
export function proxyScript(): string {
    return `#!/usr/bin/env node
// Native messaging proxy for Vigil: browser stdio <-> Vigil pipe/socket.
// The server must HMAC our challenge with the user-only token before any
// traffic flows: the pipe name is first-come-first-served and proves nothing.
// It then poses a challenge of its own, which we answer with the same token
// so it knows this proxy is the user's and not another local account's
const net = require('net');
const fs = require('fs');
const crypto = require('crypto');
const socketPath = ${JSON.stringify(getSocketPath())};
const tokenPath = ${JSON.stringify(getProxyTokenPath())};
const AUTH_ACTION = ${JSON.stringify(PROXY_AUTH_ACTION)};
const SERVER_LABEL = ${JSON.stringify(SERVER_PROOF_LABEL)};
const CLIENT_LABEL = ${JSON.stringify(CLIENT_PROOF_LABEL)};
if (!socketPath || !tokenPath) process.exit(1);
// Only a token this user wrote and nobody else can read, checked on the
// open descriptor so the bytes read are the bytes checked (see
// browser-socket.ts isPrivateTokenFile); Windows leaves it to the profile ACL
let token;
try {
    const fd = fs.openSync(tokenPath, 'r');
    try {
        if (process.platform !== 'win32') {
            const stat = fs.fstatSync(fd);
            if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) process.exit(1);
        }
        token = fs.readFileSync(fd, 'utf8').trim();
    } finally {
        fs.closeSync(fd);
    }
} catch { process.exit(1); }
const challenge = crypto.randomBytes(32).toString('base64');
const expected = crypto.createHmac('sha256', token).update(SERVER_LABEL + challenge).digest();
let authed = false;
const heldMessages = [];
const authTimer = setTimeout(() => process.exit(1), 5000);
let stdinBuffer = Buffer.alloc(0);
let socketBuffer = '';

const client = net.connect(socketPath, () => {
    client.write(JSON.stringify({ action: AUTH_ACTION, challenge }) + '\\n');
});

process.stdin.on('data', (chunk) => {
    stdinBuffer = Buffer.concat([stdinBuffer, chunk]);
    while (stdinBuffer.length >= 4) {
        const length = stdinBuffer.readUInt32LE(0);
        // Native messaging caps a message at 1 MB; a longer one is a framing
        // error, and honouring it would buffer for a length that never arrives
        if (length > ${MAX_MESSAGE_BYTES}) process.exit(1);
        if (stdinBuffer.length < 4 + length) break;
        const message = stdinBuffer.slice(4, 4 + length).toString('utf8');
        stdinBuffer = stdinBuffer.slice(4 + length);
        if (authed) client.write(message + '\\n');
        else heldMessages.push(message);
    }
});
client.on('data', (chunk) => {
    socketBuffer += chunk.toString('utf8');
    let newline;
    while ((newline = socketBuffer.indexOf('\\n')) !== -1) {
        const line = socketBuffer.slice(0, newline);
        socketBuffer = socketBuffer.slice(newline + 1);
        if (!line.trim()) continue;
        if (!authed) {
            let parsed;
            try { parsed = JSON.parse(line); } catch { continue; }
            if (!parsed || parsed.action !== AUTH_ACTION) continue;
            let answer;
            try { answer = Buffer.from(String(parsed.response || ''), 'hex'); } catch { process.exit(1); }
            if (answer.length !== expected.length || !crypto.timingSafeEqual(answer, expected)) process.exit(1);
            // Our proof goes out ahead of anything the browser sent: the
            // server reads nothing else until it has it
            if (typeof parsed.challenge !== 'string') process.exit(1);
            client.write(JSON.stringify({
                action: AUTH_ACTION,
                response: crypto.createHmac('sha256', token).update(CLIENT_LABEL + parsed.challenge).digest('hex'),
            }) + '\\n');
            authed = true;
            clearTimeout(authTimer);
            for (const message of heldMessages) client.write(message + '\\n');
            heldMessages.length = 0;
            continue;
        }
        const payload = Buffer.from(line, 'utf8');
        const header = Buffer.alloc(4);
        header.writeUInt32LE(payload.length, 0);
        process.stdout.write(Buffer.concat([header, payload]));
    }
});
client.on('error', () => process.exit(1));
client.on('close', () => process.exit(0));
process.stdin.on('end', () => process.exit(0));
`;
}

// macOS and Linux: the binary is asked for its proxy mode by a flag, so the
// wrapper carries no environment variable and the runAsNode fuse can be off
// (electron-builder.config.js). APPIMAGE points at the packaged binary when
// set. A dev run needs the app entry file as well, because there the
// executable is the bare Electron binary and has no app of its own to load.
// The entry FILE, not app.getAppPath(): in dev that is dist-electron, a bare
// output directory with no package.json or index.js, and Electron refuses to
// load it ("Unable to find Electron app") so the key exchange dies before a
// byte moves. Electron given the main.js path runs it directly.
// The browser's own arguments are forwarded: nothing reads them, but a proxy
// that quietly drops them would be the wrong thing to debug against later
// Single quotes, not double: sh expands $( ), ` ` and $VAR inside double
// quotes, and the executable is process.env.APPIMAGE when that is set, so a
// path carrying any of those became a command the browser runs on every
// proxy launch. Setting the variable already takes local code execution, so
// this closes an odd shape rather than a way in. Inside single quotes sh
// expands nothing at all; a literal quote is the usual '\'' dance
export const shellQuote = (value: string): string => `'${value.replace(/'/g, `'\\''`)}'`;

export function wrapperScript(executable: string, appEntry?: string): string {
    const appArgument = appEntry ? ` ${shellQuote(appEntry)}` : '';
    // "$@" stays double quoted: that is the idiom that forwards the browser's
    // arguments as separate words rather than as one
    return `#!/bin/sh
exec ${shellQuote(executable)}${appArgument} --browser-proxy "$@"
`;
}

// Windows cannot do the same. Electron writes a stray CRLF to stdout on
// startup there, before any application code runs (electron/electron#12578,
// still open), and stdout is the native messaging protocol stream: two bytes
// of noise ahead of the first frame and the extension reads a garbage length.
// ELECTRON_RUN_AS_NODE skips the Chromium startup that emits it, so Windows
// keeps the env var, the generated proxy script and the runAsNode fuse.
//
// The cost is a signed binary that will run a script handed to it, which is
// worth much less to an attacker here than on macOS: Windows has no TCC
// grants or keychain access groups to inherit, and anyone who can set the
// variable already has local code execution.
//
// @echo off keeps cmd's command echo out of that same stdout stream
function windowsWrapperScript(proxyJsPath: string): string {
    return `@echo off\r\nset ELECTRON_RUN_AS_NODE=1\r\n"${process.execPath}" "${proxyJsPath}"\r\n`;
}

export function installManifests(): { success: boolean; written: string[]; error?: string } {
    try {
        const baseDir = path.join(app.getPath('userData'), 'browser');
        fs.mkdirSync(baseDir, { recursive: true });

        if (process.platform === 'win32') {
            // Only Windows still runs the proxy as a separate script
            const proxyJs = path.join(baseDir, 'vigil-proxy.js');
            fs.writeFileSync(proxyJs, proxyScript());
            const wrapper = path.join(baseDir, 'vigil-proxy.cmd');
            fs.writeFileSync(wrapper, windowsWrapperScript(proxyJs));
            // One manifest file per family, pointed at from the registry
            const manifestFiles: Record<ManifestType, string> = {
                chromium: path.join(baseDir, `${HOST_NAME}.chromium.json`),
                firefox: path.join(baseDir, `${HOST_NAME}.firefox.json`),
            };
            fs.writeFileSync(manifestFiles.chromium, chromiumManifest(wrapper));
            fs.writeFileSync(manifestFiles.firefox, firefoxManifest(wrapper));

            const written: string[] = [];
            let lastError: string | undefined;
            for (const target of registryTargets()) {
                const key = `HKCU\\${target.key}`;
                const result = spawnSync('reg.exe',
                    ['add', key, '/ve', '/t', 'REG_SZ', '/d', manifestFiles[target.type], '/f'],
                    { windowsHide: true });
                if (result.status === 0) written.push(key);
                else lastError = result.stderr?.toString().trim() || `reg.exe exited with ${result.status}`;
            }
            return written.length > 0
                ? { success: true, written }
                : { success: false, written, error: lastError ?? 'No registry keys written' };
        }

        const wrapper = path.join(baseDir, 'vigil-proxy.sh');
        const executable = process.env.APPIMAGE || process.execPath;
        // __dirname is dist-electron, where esbuild puts main.js next to this
        // bundle; stable however the dev app itself was launched
        fs.writeFileSync(
            wrapper,
            wrapperScript(executable, app.isPackaged ? undefined : path.join(__dirname, 'main.js')),
            { mode: 0o755 });

        const manifests: Record<ManifestType, string> = {
            chromium: chromiumManifest(wrapper),
            firefox: firefoxManifest(wrapper),
        };

        const targets = manifestTargets(process.platform, os.homedir());
        const written: string[] = [];
        for (const target of selectTargets(targets, fs.existsSync)) {
            fs.mkdirSync(target.dir, { recursive: true });
            const file = path.join(target.dir, `${HOST_NAME}.json`);
            fs.writeFileSync(file, manifests[target.type]);
            written.push(file);
        }
        return { success: true, written };
    } catch (error) {
        return { success: false, written: [], error: error instanceof Error ? error.message : 'Failed to install manifests' };
    }
}

// ---- app wiring ----

export function setupBrowserIntegration(): void {
    // Tell connected extensions when the first vault unlocks or the last one
    // locks, so their icon state follows the app instead of lagging a poll
    let vaultCount = getVaultWindows().length;
    onVaultWindowsChanged((count) => {
        if (count > vaultCount) broadcastSignal('database-unlocked');
        else if (count === 0 && vaultCount > 0) broadcastSignal('database-locked');
        vaultCount = count;
    });

    on('browser-integration-response', (event, { id, result }: { id: number; result: any }) => {
        const pending = pendingRendererRequests.get(id);
        // Only the window that was asked may answer; a response from any
        // other renderer is dropped and the request keeps waiting for the
        // real dialog (or its timeout)
        if (!pending || pending.senderId !== event.sender.id) return;
        pendingRendererRequests.delete(id);
        pending.resolve(result ?? {});
    });

    handle('browser-integration-status', () => ({
        supported: true,
        enabled: isEnabled(),
        running: server !== null,
        socketPath: getSocketPath(),
    }));

    handle('browser-integration-set-enabled', async (_event, enabled: boolean) => {
        persistEnabled(enabled);
        if (enabled) {
            const result = await startServer();
            // Enabling means the whole thing should work: register the
            // native messaging manifests in the same step
            const manifests = installManifests();
            return { ...result, running: server !== null, written: manifests.written };
        }
        stopServer();
        return { success: true, running: false, written: [] };
    });

    handle('browser-integration-install-manifests', () => {
        return installManifests();
    });

    if (isEnabled()) {
        startServer().then(result => {
            if (!result.success) console.error('Browser integration is not listening:', result.error);
        });
        // Re-write the manifests on every start: the proxy wrapper bakes in
        // the current binary path, which changes between dev and packaged runs
        installManifests();
    }

    app.on('will-quit', () => stopServer());
}
