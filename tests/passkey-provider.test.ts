import { describe, it, expect } from 'vitest';
import * as kdbxweb from 'kdbxweb';
import { cred } from './helpers';
import {
    PasskeyService,
    PASSKEY_ATTRIBUTES,
    b64urlEncode,
    b64urlDecode,
    parseProviderRequest,
    type ProviderGetRequest,
    type ProviderRegisterRequest,
} from '../src/services/PasskeyService';
import { BrowserIntegrationService } from '../src/services/BrowserIntegrationService';

const rpId = 'example.com';
const hash = new Uint8Array(32).fill(9);
const userHandle = new Uint8Array([1, 2, 3, 4]);

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');
const unb64 = (text: string) => new Uint8Array(Buffer.from(text, 'base64'));
const sha256 = async (data: Uint8Array) => new Uint8Array(await crypto.subtle.digest('SHA-256', data.slice().buffer));

const makeDb = () => {
    const db = kdbxweb.Kdbx.create(cred(), 'Vault');
    db.setVersion(4);
    return db;
};

const registerMessage = (overrides: Record<string, unknown> = {}) => ({
    rpId,
    clientDataHash: b64(hash),
    userName: 'alice',
    userHandle: b64(userHandle),
    algorithms: [-7],
    excludeCredentials: [],
    userVerified: true,
    ...overrides,
});

const getMessage = (overrides: Record<string, unknown> = {}) => ({
    rpId,
    clientDataHash: b64(hash),
    allowCredentials: [],
    userVerified: true,
    ...overrides,
});

const parseRegister = async (overrides: Record<string, unknown> = {}) =>
    await parseProviderRequest('provider-passkey-register', registerMessage(overrides)) as ProviderRegisterRequest;

const parseGet = async (overrides: Record<string, unknown> = {}) =>
    await parseProviderRequest('provider-passkey-get', getMessage(overrides)) as ProviderGetRequest;

const parseAttestedAuthData = (attestationObject: Uint8Array) => {
    const marker = new TextEncoder().encode('authData');
    let p = -1;
    for (let i = 0; i < attestationObject.length - marker.length; i++) {
        if (marker.every((b, j) => attestationObject[i + j] === b)) { p = i + marker.length; break; }
    }
    const info = attestationObject[p++] & 0x1f;
    const length = info === 24 ? attestationObject[p++] : (attestationObject[p++] << 8) | attestationObject[p++];
    const authData = attestationObject.slice(p, p + length);
    const credentialIdLength = (authData[53] << 8) | authData[54];
    return { authData, credentialId: authData.slice(55, 55 + credentialIdLength), cose: authData.slice(55 + credentialIdLength) };
};

const importCoseKey = async (cose: Uint8Array) => {
    let x: Uint8Array | null = null;
    let y: Uint8Array | null = null;
    for (let i = 0; i < cose.length; i++) {
        if ((cose[i] === 0x21 || cose[i] === 0x22) && cose[i + 1] === 0x58 && cose[i + 2] === 0x20) {
            if (cose[i] === 0x21) x = cose.slice(i + 3, i + 35); else y = cose.slice(i + 3, i + 35);
        }
    }
    const raw = new Uint8Array(65);
    raw[0] = 0x04;
    raw.set(x!, 1);
    raw.set(y!, 33);
    return crypto.subtle.importKey('raw', raw.slice().buffer, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
};

const derToRaw = (der: Uint8Array) => {
    let p = 2;
    const readInt = () => {
        p++;
        const length = der[p++];
        let value = der.slice(p, p + length);
        p += length;
        while (value.length > 32) value = value.slice(1);
        const padded = new Uint8Array(32);
        padded.set(value, 32 - value.length);
        return padded;
    };
    const r = readInt();
    const s = readInt();
    return new Uint8Array([...r, ...s]);
};

const register = async (db: kdbxweb.Kdbx, overrides: Record<string, unknown> = {}) => {
    const result = await PasskeyService.providerRegister(db, await parseRegister(overrides));
    if ('error' in result) throw new Error(result.error);
    result.store();
    return result;
};

describe('parseProviderRequest', () => {
    it('accepts a well-formed sign-in and keeps credential ids as base64url', async () => {
        const id = new Uint8Array([0xfb, 0xff, 0x01]);
        const request = await parseGet({ allowCredentials: [b64(id)] });
        expect(request).toEqual({
            kind: 'get', rpId, clientDataHash: hash, userVerified: true, verifyUser: false, allowCredentials: [b64urlEncode(id)],
        });
    });

    it('asks for verification only when the caller did not verify', async () => {
        expect((await parseGet({ userVerified: false, verifyUser: true }))?.verifyUser).toBe(true);
        expect((await parseGet({ userVerified: true, verifyUser: true }))?.verifyUser).toBe(false);
        expect((await parseGet({ userVerified: false, verifyUser: 'yes' }))?.verifyUser).toBe(false);
    });

    it('lowercases the rpId', async () => {
        expect((await parseGet({ rpId: 'Example.COM' })).rpId).toBe('example.com');
    });

    it.each([
        ['a public suffix', 'com'],
        ['a private-section public suffix', 'github.io'],
        ['a single label', 'intranet'],
        ['an IP address', '192.168.1.1'],
        ['an empty name', ''],
        ['a name with a space', 'exa mple.com'],
        ['a label over 63 characters', `${'a'.repeat(64)}.com`],
        ['a name over 253 characters', `${'a.'.repeat(127)}com`],
        ['not a string', 42],
    ])('refuses %s as the rpId', async (_label, value) => {
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ rpId: value }))).toBeNull();
    });

    it('takes localhost only when the setting allows it', async () => {
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ rpId: 'localhost' }))).toBeNull();
        const allowed = await parseProviderRequest('provider-passkey-get', getMessage({ rpId: 'localhost' }), { allowLocalhost: true });
        expect(allowed?.rpId).toBe('localhost');
    });

    it.each([
        ['31 bytes', b64(new Uint8Array(31))],
        ['33 bytes', b64(new Uint8Array(33))],
        ['not base64', '!'.repeat(44)],
        ['missing', undefined],
    ])('refuses a client data hash of %s', async (_label, value) => {
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ clientDataHash: value }))).toBeNull();
    });

    it('refuses credential lists that are too long, empty-id or not base64', async () => {
        const many = Array.from({ length: 65 }, () => b64(new Uint8Array([1])));
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ allowCredentials: many }))).toBeNull();
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ allowCredentials: [''] }))).toBeNull();
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ allowCredentials: ['%%'] }))).toBeNull();
        expect(await parseProviderRequest('provider-passkey-get', getMessage({ allowCredentials: 'x' }))).toBeNull();
        expect(await parseProviderRequest('provider-passkey-register', registerMessage({ excludeCredentials: many }))).toBeNull();
    });

    it.each([
        ['empty', b64(new Uint8Array())],
        ['over 64 bytes', b64(new Uint8Array(65))],
        ['missing', undefined],
    ])('refuses a user handle that is %s', async (_label, value) => {
        expect(await parseProviderRequest('provider-passkey-register', registerMessage({ userHandle: value }))).toBeNull();
    });

    it('refuses algorithm lists that are not small integer lists', async () => {
        for (const algorithms of [undefined, 'x', [-7.5], ['-7'], Array(17).fill(-7)]) {
            expect(await parseProviderRequest('provider-passkey-register', registerMessage({ algorithms }))).toBeNull();
        }
    });

    it('caps the user name and refuses unknown actions', async () => {
        expect((await parseRegister({ userName: 'x'.repeat(500) })).userName).toHaveLength(128);
        expect((await parseRegister({ userName: { toString: 1 } })).userName).toBe('');
        expect(await parseProviderRequest('passkeys-get', getMessage())).toBeNull();
        expect(await parseProviderRequest('provider-passkey-get', null)).toBeNull();
    });
});

describe('provider registration and assertion', () => {
    it('registers a passkey whose assertion verifies over the OS client data hash', async () => {
        const db = makeDb();
        const result = await register(db);
        const attestation = parseAttestedAuthData(unb64(result.reply.attestationObject));
        expect([...attestation.credentialId]).toEqual([...unb64(result.reply.credentialId)]);
        expect([...attestation.authData.slice(0, 32)]).toEqual([...(await sha256(new TextEncoder().encode(rpId)))]);

        const request = await parseGet({ allowCredentials: [result.reply.credentialId] });
        const entries = PasskeyService.providerEntries(db, request);
        expect(entries).toHaveLength(1);
        const assertion = await PasskeyService.providerAssert(entries[0], request);
        expect(assertion).not.toBeNull();
        expect(assertion!.credentialId).toBe(result.reply.credentialId);
        expect([...unb64(assertion!.userHandle)]).toEqual([...userHandle]);

        const authData = unb64(assertion!.authenticatorData);
        const valid = await crypto.subtle.verify(
            { name: 'ECDSA', hash: 'SHA-256' },
            await importCoseKey(attestation.cose),
            derToRaw(unb64(assertion!.signature)).slice().buffer,
            new Uint8Array([...authData, ...hash]).slice().buffer);
        expect(valid).toBe(true);
    });

    it('stores the passkey in the same format as the browser extension path', async () => {
        const db = makeDb();
        const result = await register(db);
        const [entry] = PasskeyService.passkeyEntries(db, rpId);
        const field = (name: string) => {
            const value = entry.entry.fields.get(name);
            return value instanceof kdbxweb.ProtectedValue ? value.getText() : value;
        };
        expect(field(PASSKEY_ATTRIBUTES.relyingParty)).toBe(rpId);
        expect(field(PASSKEY_ATTRIBUTES.username)).toBe('alice');
        expect(field(PASSKEY_ATTRIBUTES.credentialId)).toBe(b64urlEncode(unb64(result.reply.credentialId)));
        expect(field(PASSKEY_ATTRIBUTES.userHandle)).toBe(b64urlEncode(userHandle));
        expect(field(PASSKEY_ATTRIBUTES.privateKeyPem)).toMatch(/^-----BEGIN PRIVATE KEY-----/);
        expect(field('Title')).toBe('example.com (Passkey)');
        expect(field('URL')).toBe('https://example.com');
        expect(entry.entry.tags).toContain('Passkey');
    });

    it('offers a passkey made through the browser extension for discoverable sign-in', async () => {
        const db = makeDb();
        const reg = await PasskeyService.register(db, {
            challenge: b64urlEncode(new Uint8Array(32).fill(7)),
            rp: { id: rpId, name: 'Example' },
            user: { id: b64urlEncode(userHandle), name: 'alice' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        }, 'https://example.com', undefined);
        reg.store!();
        const request = await parseGet();
        const entries = PasskeyService.providerEntries(db, request);
        expect(entries).toHaveLength(1);
        const assertion = await PasskeyService.providerAssert(entries[0], request);
        expect(assertion!.credentialId).toBe(b64(b64urlDecode(reg.response.id)));
        expect([...unb64(assertion!.userHandle)]).toEqual([...userHandle]);
    });

    it('refuses to register over an excluded credential', async () => {
        const db = makeDb();
        const first = await register(db);
        const second = await PasskeyService.providerRegister(db, await parseRegister({
            userHandle: b64(new Uint8Array([9])),
            excludeCredentials: [first.reply.credentialId],
        }));
        expect(second).toEqual({ error: 'excluded' });
    });

    it('preselects the entry a registration for the same account replaces', async () => {
        const db = makeDb();
        await register(db);
        const stored = PasskeyService.passkeyEntries(db, rpId)[0].entry;
        const again = await PasskeyService.providerRegister(db, await parseRegister());
        expect('error' in again).toBe(false);
        if ('error' in again) return;
        expect(again.targets.selected).toBe(stored.uuid.id);
        expect(again.targets.suggestions[0]).toMatchObject({ title: 'example.com (Passkey)', passkey: { username: 'alice' } });
        again.store();
        expect(PasskeyService.passkeyEntries(db, rpId)).toHaveLength(1);
    });

    it('sets and records backup eligibility and state, as KeePassXC does', async () => {
        const db = makeDb();
        const result = await register(db);
        expect(parseAttestedAuthData(unb64(result.reply.attestationObject)).authData[32]).toBe(0x5d);
        const [entry] = PasskeyService.passkeyEntries(db, rpId);
        expect(entry.entry.fields.get(PASSKEY_ATTRIBUTES.flagBe)).toBe('1');
        expect(entry.entry.fields.get(PASSKEY_ATTRIBUTES.flagBs)).toBe('1');
        const assertion = await PasskeyService.providerAssert(entry, await parseGet());
        expect(unb64(assertion!.authenticatorData)[32]).toBe(0x1d);
    });

    it('asserts with the backup flags the entry records, and with both set when it records none', async () => {
        const db = makeDb();
        await register(db);
        const [entry] = PasskeyService.passkeyEntries(db, rpId);
        const flags = async () => unb64((await PasskeyService.providerAssert(entry, await parseGet()))!.authenticatorData)[32];

        entry.entry.fields.set(PASSKEY_ATTRIBUTES.flagBe, '0');
        entry.entry.fields.set(PASSKEY_ATTRIBUTES.flagBs, '0');
        expect(await flags()).toBe(0x05);
        entry.entry.fields.set(PASSKEY_ATTRIBUTES.flagBe, 'true');
        expect(await flags()).toBe(0x0d);
        entry.entry.fields.delete(PASSKEY_ATTRIBUTES.flagBe);
        entry.entry.fields.delete(PASSKEY_ATTRIBUTES.flagBs);
        expect(await flags()).toBe(0x1d);
    });

    it('claims user verification only when the extension performed it', async () => {
        const db = makeDb();
        const result = await PasskeyService.providerRegister(db, await parseRegister({ userVerified: false }));
        if ('error' in result) throw new Error(result.error);
        expect(parseAttestedAuthData(unb64(result.reply.attestationObject)).authData[32]).toBe(0x59);
        result.store();
        const [entry] = PasskeyService.passkeyEntries(db, rpId);
        const unverified = await PasskeyService.providerAssert(entry, await parseGet({ userVerified: false }));
        expect(unb64(unverified!.authenticatorData)[32]).toBe(0x19);
        for (const value of ['true', 1, {}]) {
            const request = await parseGet({ userVerified: value });
            expect(request.userVerified).toBe(false);
        }
    });

    it('reports no supported algorithm', async () => {
        const db = makeDb();
        expect(await PasskeyService.providerRegister(db, await parseRegister({ algorithms: [-36] }))).toEqual({ error: 'unsupported' });
    });

    it('matches only the listed credentials, or only discoverable ones without a list', async () => {
        const db = makeDb();
        const result = await register(db);
        expect(PasskeyService.providerEntries(db, await parseGet({ allowCredentials: [b64(new Uint8Array([1]))] }))).toHaveLength(0);
        expect(PasskeyService.providerEntries(db, await parseGet({ allowCredentials: [result.reply.credentialId] }))).toHaveLength(1);
        expect(PasskeyService.providerEntries(db, await parseGet({ rpId: 'other.com' }))).toHaveLength(0);
    });
});

describe('provider requests through BrowserIntegrationService', () => {
    const context = (db: kdbxweb.Kdbx, consent: (request: any) => string | null) => {
        const asked: any[] = [];
        let saves = 0;
        return {
            asked,
            saves: () => saves,
            ctx: {
                database: {} as any,
                kdbxDb: db,
                saveDatabase: async () => { saves++; },
                requestPairing: async () => null,
                requestPasskeyConsent: async (request: any) => {
                    asked.push(request);
                    return consent(request);
                },
            },
        };
    };

    it('asks for consent, saves, and returns the new credential', async () => {
        const db = makeDb();
        const { ctx, asked, saves } = context(db, (request) => request.kind === 'register' ? request.targets.selected : null);
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-register', registerMessage(), ctx);
        expect(reply.credentialId).toBeTypeOf('string');
        expect(reply.attestationObject).toBeTypeOf('string');
        expect(asked).toEqual([{
            kind: 'register', rpId, origin: 'https://example.com', username: 'alice',
            targets: { suggestions: [], selected: 'new', sameAccount: undefined },
        }]);
        expect(saves()).toBe(1);
    });

    it('stores into the entry the user picked', async () => {
        const db = makeDb();
        const picked = db.createEntry(db.getDefaultGroup());
        picked.fields.set('Title', 'Somewhere else');
        const { ctx } = context(db, () => picked.uuid.id);
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-register', registerMessage(), ctx);
        expect(reply.credentialId).toBeTypeOf('string');
        expect(PasskeyService.passkeyEntries(db, rpId).map(e => e.entry)).toEqual([picked]);
    });

    it('fails without saving when the picked entry is gone', async () => {
        const db = makeDb();
        const { ctx, saves } = context(db, () => 'gone');
        expect(await BrowserIntegrationService.handleRequest('provider-passkey-register', registerMessage(), ctx)).toEqual({ error: 'failed' });
        expect(saves()).toBe(0);
    });

    it('stores nothing when consent is refused', async () => {
        const db = makeDb();
        const { ctx, saves } = context(db, () => null);
        expect(await BrowserIntegrationService.handleRequest('provider-passkey-register', registerMessage(), ctx)).toEqual({ error: 'cancelled' });
        expect(PasskeyService.passkeyEntries(db, rpId)).toHaveLength(0);
        expect(saves()).toBe(0);
    });

    it('signs in with the credential the user picked', async () => {
        const db = makeDb();
        const result = await register(db);
        const { ctx, asked } = context(db, request => request.entries[0].credentialId);
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-get', getMessage(), ctx);
        expect(reply.credentialId).toBe(result.reply.credentialId);
        expect(reply.signature).toBeTypeOf('string');
        expect(asked[0].kind).toBe('get');
    });

    it('answers no-match without asking, and cancelled on a refusal or a lock', async () => {
        const db = makeDb();
        const none = context(db, () => 'x');
        expect(await BrowserIntegrationService.handleRequest('provider-passkey-get', getMessage(), none.ctx)).toEqual({ error: 'no-match' });
        expect(none.asked).toHaveLength(0);

        await register(db);
        const refused = context(db, () => null);
        expect(await BrowserIntegrationService.handleRequest('provider-passkey-get', getMessage(), refused.ctx)).toEqual({ error: 'cancelled' });

        const locked = context(db, request => request.entries[0].credentialId);
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-get', getMessage(),
            { ...locked.ctx, isCurrent: () => false });
        expect(reply).toEqual({ error: 'cancelled' });
    });

    it('writes nothing when the request was cancelled before the approval landed', async () => {
        const db = makeDb();
        const { ctx, saves } = context(db, () => 'new');
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-register', registerMessage(),
            { ...ctx, isCancelled: () => true });
        expect(reply).toEqual({ error: 'cancelled' });
        expect(PasskeyService.passkeyEntries(db, rpId)).toHaveLength(0);
        expect(saves()).toBe(0);
    });

    it('has the dialog verify the user and reports the user verified', async () => {
        const db = makeDb();
        await register(db);
        const { ctx, asked } = context(db, request => request.entries[0].credentialId);
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-get',
            getMessage({ userVerified: false, verifyUser: true }),
            { ...ctx, userVerificationMethod: async () => 'pin' as const });
        expect(asked[0].verification).toBe('pin');
        expect(unb64(reply.authenticatorData)[32] & 0x04).toBe(0x04);
    });

    it('leaves the user unverified when nothing can verify them', async () => {
        const db = makeDb();
        await register(db);
        const { ctx, asked } = context(db, request => request.entries[0].credentialId);
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-get',
            getMessage({ userVerified: false, verifyUser: true }), ctx);
        expect(asked[0].verification).toBeUndefined();
        expect(unb64(reply.authenticatorData)[32] & 0x04).toBe(0);
    });

    it('marks a verified registration in its attestation', async () => {
        const db = makeDb();
        const { ctx } = context(db, () => 'new');
        const reply = await BrowserIntegrationService.handleRequest('provider-passkey-register',
            registerMessage({ userVerified: false, verifyUser: true }),
            { ...ctx, userVerificationMethod: async () => 'password' as const });
        expect(parseAttestedAuthData(unb64(reply.attestationObject)).authData[32] & 0x04).toBe(0x04);
    });

    it('refuses a malformed message before looking anything up', async () => {
        const db = makeDb();
        const { ctx, asked } = context(db, () => 'x');
        expect(await BrowserIntegrationService.handleRequest('provider-passkey-get', getMessage({ rpId: 'com' }), ctx)).toEqual({ error: 'malformed' });
        expect(asked).toHaveLength(0);
    });
});
