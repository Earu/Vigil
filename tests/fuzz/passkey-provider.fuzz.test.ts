import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import * as kdbxweb from 'kdbxweb';
import { hashPassword } from '../../electron/src/crypto';
import {
    PasskeyService,
    b64urlDecode,
    parseProviderRequest,
    type ProviderRequest,
} from '../../src/services/PasskeyService';
import { isPublicSuffix } from '../../src/services/PublicSuffix';
import { settings, anyText, anyValue } from './fuzz';

kdbxweb.CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type, version) => {
    const hash = await hashPassword(password, salt, memory, iterations, length, parallelism, type, version);
    return hash.slice().buffer;
});

const ACTIONS = ['provider-passkey-get', 'provider-passkey-register'] as const;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');
const domain = fc.domain();
const base64Of = (minLength: number, maxLength: number) => fc.uint8Array({ minLength, maxLength }).map(b64);

const rpIdValue = fc.oneof(
    { weight: 4, arbitrary: domain },
    { weight: 1, arbitrary: domain.map(d => d.toUpperCase()) },
    { weight: 1, arbitrary: fc.constantFrom('localhost', 'app.localhost', 'com', 'co.uk', '127.0.0.1', '[::1]', 'a..b', '-a.com', 'a-.com', 'x'.repeat(64) + '.com', `${'a.'.repeat(130)}com`) },
    { weight: 1, arbitrary: anyText() },
    { weight: 1, arbitrary: anyValue() },
);

const credentialList = fc.oneof(
    { weight: 4, arbitrary: fc.array(base64Of(1, 64), { maxLength: 8 }) },
    { weight: 1, arbitrary: fc.array(base64Of(0, 1100), { maxLength: 70 }) },
    { weight: 1, arbitrary: fc.array(fc.oneof(anyText(), anyValue()), { maxLength: 4 }) },
    { weight: 1, arbitrary: anyValue() },
    { weight: 1, arbitrary: fc.constant(undefined) },
);

const message = fc.record({
    rpId: rpIdValue,
    clientDataHash: fc.oneof({ weight: 4, arbitrary: base64Of(32, 32) }, base64Of(0, 64), anyText(), anyValue()),
    userVerified: fc.oneof({ weight: 3, arbitrary: fc.boolean() }, anyValue()),
    allowCredentials: credentialList,
    excludeCredentials: credentialList,
    userHandle: fc.oneof({ weight: 4, arbitrary: base64Of(1, 64) }, base64Of(0, 100), anyText(), anyValue()),
    algorithms: fc.oneof(
        { weight: 4, arbitrary: fc.array(fc.oneof(fc.constantFrom(-7, -8, -257), fc.integer()), { maxLength: 6 }) },
        fc.array(fc.oneof(fc.integer(), fc.double(), anyValue()), { maxLength: 20 }),
        anyValue(),
    ),
    userName: fc.oneof({ weight: 3, arbitrary: anyText() }, fc.string({ maxLength: 4000 }), anyValue()),
}, { requiredKeys: [] });

const registration = fc.record({
    rpId: fc.oneof(domain, domain.map(d => d.toUpperCase())),
    clientDataHash: base64Of(32, 32),
    userVerified: fc.boolean(),
    userHandle: base64Of(1, 64),
    algorithms: fc.oneof(
        { weight: 6, arbitrary: fc.array(fc.oneof(fc.constantFrom(-7, -8, -257), fc.integer()), { maxLength: 6 }).map(list => [...list, -7]) },
        fc.array(fc.integer(), { maxLength: 6 }),
    ),
    excludeCredentials: fc.array(base64Of(1, 64), { maxLength: 4 }),
    userName: fc.oneof({ weight: 3, arbitrary: anyText() }, fc.string({ maxLength: 4000 }), anyValue()),
});

const action = fc.oneof({ weight: 6, arbitrary: fc.constantFrom(...ACTIONS) }, anyText());

async function expectWellFormed(request: ProviderRequest, from: string, allowLocalhost: boolean): Promise<void> {
    expect(request.kind).toBe(from === 'provider-passkey-get' ? 'get' : 'register');
    expect(request.rpId).toBe(request.rpId.toLowerCase());
    expect(request.rpId.length).toBeGreaterThan(0);
    expect(request.rpId.length).toBeLessThanOrEqual(253);
    expect(request.rpId.split('.').every(label => HOST_LABEL.test(label))).toBe(true);
    const local = request.rpId === 'localhost' || request.rpId.endsWith('.localhost');
    if (local) expect(allowLocalhost).toBe(true);
    else expect(await isPublicSuffix(request.rpId)).toBe(false);
    expect(request.clientDataHash).toBeInstanceOf(Uint8Array);
    expect(request.clientDataHash.length).toBe(32);
    expect(typeof request.userVerified).toBe('boolean');
    const ids = request.kind === 'get' ? request.allowCredentials : request.excludeCredentials;
    expect(ids.length).toBeLessThanOrEqual(64);
    for (const id of ids) {
        expect(id).toMatch(BASE64URL);
        const length = b64urlDecode(id).length;
        expect(length).toBeGreaterThan(0);
        expect(length).toBeLessThanOrEqual(1023);
    }
    if (request.kind === 'register') {
        expect(request.userHandle.length).toBeGreaterThan(0);
        expect(request.userHandle.length).toBeLessThanOrEqual(64);
        expect(request.algorithms.length).toBeLessThanOrEqual(16);
        expect(request.algorithms.every(Number.isSafeInteger)).toBe(true);
        expect(typeof request.userName).toBe('string');
        expect(request.userName.length).toBeLessThanOrEqual(128);
    }
}

const storedVerbatim = (text: string) => Array.from(text).every(ch => {
    const code = ch.codePointAt(0)!;
    return code === 0xa || (code >= 0x20 && code <= 0xd7ff)
        || (code >= 0xe000 && code <= 0xfffd) || code >= 0x10000;
});

const vault = () => {
    const db = kdbxweb.Kdbx.create(new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString('fuzz')), 'Vault');
    const VT = kdbxweb.VarDictionary.ValueType;
    const params = db.header.kdfParameters!;
    params.set('M', VT.UInt64, kdbxweb.Int64.from(64 * 1024));
    params.set('I', VT.UInt64, kdbxweb.Int64.from(1));
    return db;
};

const reload = async (db: kdbxweb.Kdbx) =>
    await kdbxweb.Kdbx.load(await db.save(), new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString('fuzz')));

describe('macOS passkey provider requests under fuzz', () => {
    it('parses any message into null or a request every later step can trust', async () => {
        let accepted = 0;
        await fc.assert(fc.asyncProperty(action, fc.oneof({ weight: 6, arbitrary: message }, anyValue()), fc.boolean(), async (from, raw, allowLocalhost) => {
            const request = await parseProviderRequest(from, raw, { allowLocalhost });
            if (request === null) return;
            accepted++;
            await expectWellFormed(request, from, allowLocalhost);
        }), settings());
        expect(accepted).toBeGreaterThan(0);
    });

    it('a registration it accepts stores one passkey per account that survives a save and signs a sign-in', async () => {
        let stored = 0;
        await fc.assert(fc.asyncProperty(registration, async (raw) => {
            const request = await parseProviderRequest('provider-passkey-register', raw);
            if (request === null || request.kind !== 'register') return;
            const db = vault();
            const result = await PasskeyService.providerRegister(db, request);
            if ('error' in result) {
                expect(['excluded', 'unsupported', 'failed']).toContain(result.error);
                return;
            }
            result.store();
            const again = await PasskeyService.providerRegister(db, request);
            expect('error' in again).toBe(false);
            if ('error' in again) return;
            expect(again.targets.sameAccount).toBeDefined();
            expect(again.targets.selected).toBe(again.targets.sameAccount);
            expect(again.targets.suggestions[0].passkey?.username).toBe(request.userName);
            again.store();
            stored++;
            const loaded = await reload(db);
            const get = await parseProviderRequest('provider-passkey-get', {
                rpId: request.rpId, clientDataHash: b64(request.clientDataHash), userVerified: true,
            });
            expect(get).not.toBeNull();
            const entries = PasskeyService.providerEntries(loaded, get as Extract<ProviderRequest, { kind: 'get' }>);
            expect(entries).toHaveLength(1);
            expect(typeof entries[0].username).toBe('string');
            if (storedVerbatim(request.userName)) expect(entries[0].username).toBe(request.userName);
            const assertion = await PasskeyService.providerAssert(entries[0], get as Extract<ProviderRequest, { kind: 'get' }>);
            expect(assertion).not.toBeNull();
            expect(assertion!.signature.length).toBeGreaterThan(0);
        }), settings({ numRuns: Math.min(settings().numRuns!, 60) }));
        expect(stored).toBeGreaterThan(0);
    });
});
