import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import fc from 'fast-check';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import { createHmac } from 'crypto';
import { settings, bytes, anyValue } from './fuzz';

const container = vi.hoisted(() => {
    const { mkdtempSync } = require('fs') as typeof import('fs');
    const { join } = require('path') as typeof import('path');
    const { tmpdir } = require('os') as typeof import('os');
    return mkdtempSync(join(tmpdir(), 'vigil-provider-fuzz-'));
});

vi.mock('electron', () => ({ app: {}, BrowserWindow: class {} }));
vi.mock('../../electron/native/provider', () => ({ groupContainerPath: () => container, peerMatches: () => true }));
vi.mock('../../electron/src/browser-socket', () => ({ isPrivateDir: () => true }));
vi.mock('../../electron/src/browser-integration', () => ({ askRenderer: vi.fn() }));
vi.mock('../../electron/src/window', () => ({ getVaultWindows: () => [], onVaultWindowsChanged: () => () => {}, revealWindows: () => {} }));

const provider = await import('../../electron/src/credential-provider');

const SOCKET = path.join(container, 'provider.sock');
const handled: unknown[] = [];
const handler = vi.fn(async (request: unknown) => {
    handled.push(request);
    return { ok: true };
});

const hmac = (label: string, message: string) =>
    createHmac('sha256', fs.readFileSync(path.join(container, 'provider.token'), 'utf8')).update(label + message).digest('hex');

interface Client {
    socket: net.Socket;
    received: () => string;
    closed: Promise<void>;
    nextLine: () => Promise<string>;
}

const connect = (): Promise<Client> => new Promise((resolve, reject) => {
    const socket = net.connect(SOCKET);
    let data = '';
    let waiting: ((line: string) => void) | null = null;
    const closed = new Promise<void>(done => socket.on('close', () => done()));
    socket.on('error', () => {});
    socket.on('data', chunk => {
        data += chunk.toString('utf8');
        const newline = data.indexOf('\n');
        if (waiting && newline !== -1) {
            const resolveLine = waiting;
            waiting = null;
            resolveLine(data.slice(0, newline));
        }
    });
    socket.once('connect', () => resolve({
        socket,
        received: () => data,
        closed,
        nextLine: () => new Promise(done => {
            const newline = data.indexOf('\n');
            if (newline !== -1) done(data.slice(0, newline));
            else waiting = done;
        }),
    }));
    socket.once('error', reject);
});

const send = (client: Client, text: string) => client.socket.write(text + '\n');

const handshake = async (client: Client) => {
    send(client, JSON.stringify({ action: provider.PROVIDER_AUTH_ACTION, challenge: 'fuzz-challenge' }));
    const reply = JSON.parse(await client.nextLine());
    expect(reply.response).toBe(hmac(provider.PROVIDER_SERVER_LABEL, 'fuzz-challenge'));
    send(client, JSON.stringify({ action: provider.PROVIDER_AUTH_ACTION, response: hmac(provider.PROVIDER_CLIENT_LABEL, reply.challenge) }));
};

const closesWithin = async (client: Client, ms = 3000) => {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`connection still open after ${ms}ms`)), ms); });
    try {
        await Promise.race([client.closed, timeout]);
    } finally {
        clearTimeout(timer);
    }
};

const tick = () => new Promise(resolve => setTimeout(resolve, 1));

const lineLike = fc.oneof(
    { weight: 3, arbitrary: bytes(256).map(b => Buffer.from(b)) },
    { weight: 2, arbitrary: anyValue().map(v => Buffer.from(`${JSON.stringify(v) ?? ''}\n`)) },
    { weight: 1, arbitrary: fc.constantFrom('\n', '{}\n', 'null\n', '[]\n', '{"action":"vigil-provider-auth"}\n', '{"action":"vigil-provider-auth","challenge":""}\n').map(s => Buffer.from(s)) },
    { weight: 1, arbitrary: fc.string({ maxLength: 300 }).map(s => Buffer.from(JSON.stringify({ action: 'vigil-provider-auth', response: s }) + '\n')) },
);

const authReplyShape = (line: string) => {
    const reply = JSON.parse(line);
    expect(reply.action).toBe(provider.PROVIDER_AUTH_ACTION);
    expect(reply.response).toMatch(/^[0-9a-f]{64}$/);
};

describe('credential provider socket under fuzz', () => {
    beforeAll(async () => {
        expect(await provider.startProviderServer(handler)).toEqual({ success: true });
    });
    afterAll(() => {
        provider.stopProviderServer();
        fs.rmSync(container, { recursive: true, force: true });
    });
    beforeEach(() => {
        handled.length = 0;
        handler.mockClear();
    });

    it('runs nothing for bytes sent before the handshake completes, and closes the connection', async () => {
        await fc.assert(fc.asyncProperty(fc.array(lineLike, { maxLength: 6 }), async (chunks) => {
            handler.mockClear();
            const client = await connect();
            for (const chunk of chunks) {
                client.socket.write(chunk);
                await tick();
            }
            client.socket.end();
            await closesWithin(client);
            expect(handler).not.toHaveBeenCalled();
            for (const line of client.received().split('\n').filter(Boolean)) authReplyShape(line);
        }), settings({ numRuns: Math.min(settings().numRuns!, 300) }));
    });

    it('hands at most one object with a string action to the handler, whatever follows the handshake', async () => {
        await fc.assert(fc.asyncProperty(fc.array(lineLike, { maxLength: 6 }), async (chunks) => {
            handler.mockClear();
            const client = await connect();
            await handshake(client);
            for (const chunk of chunks) {
                client.socket.write(chunk);
                await tick();
            }
            client.socket.end();
            await closesWithin(client);
            expect(handler.mock.calls.length).toBeLessThanOrEqual(1);
            for (const [request] of handler.mock.calls) {
                expect(typeof request).toBe('object');
                expect(typeof (request as { action: unknown }).action).toBe('string');
            }
        }), settings({ numRuns: Math.min(settings().numRuns!, 300) }));
    });

    it('delivers a request intact however its bytes are split', async () => {
        const request = fc.record({
            action: fc.constantFrom('passkey-get', 'passkey-register'),
            rpId: fc.domain(),
            userName: fc.string({ unit: 'grapheme', maxLength: 40 }),
            allowCredentials: fc.array(fc.string({ maxLength: 20 }), { maxLength: 3 }),
        });
        await fc.assert(fc.asyncProperty(request, fc.array(fc.nat(), { maxLength: 8 }), async (message, cuts) => {
            handler.mockClear();
            const client = await connect();
            await handshake(client);
            const wire = Buffer.from(JSON.stringify(message) + '\n');
            const offsets = [...new Set(cuts.map(cut => cut % wire.length))].sort((a, b) => a - b);
            let start = 0;
            for (const offset of [...offsets, wire.length]) {
                if (offset <= start) continue;
                client.socket.write(wire.subarray(start, offset));
                start = offset;
                await tick();
            }
            await closesWithin(client);
            expect(JSON.parse(client.received().split('\n').filter(Boolean).pop()!)).toEqual({ ok: true });
            expect(handler).toHaveBeenCalledOnce();
            expect(handler.mock.calls[0][0]).toEqual(message);
        }), settings({ numRuns: Math.min(settings().numRuns!, 300) }));
    });

    it('drops a line longer than the cap without running anything', async () => {
        const client = await connect();
        await handshake(client);
        client.socket.write(Buffer.alloc(1024 * 1024 + 1, 0x61));
        await closesWithin(client);
        expect(handler).not.toHaveBeenCalled();
    });

    it('still serves a clean exchange after all of the above', async () => {
        const client = await connect();
        await handshake(client);
        send(client, JSON.stringify({ action: 'passkey-get', rpId: 'example.com' }));
        await closesWithin(client);
        expect(handler).toHaveBeenCalledOnce();
    });
});
