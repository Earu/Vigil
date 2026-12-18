import { describe, it, expect, vi } from 'vitest';

vi.mock('electron', () => ({
    app: { getPath: () => '/nonexistent', getAppPath: () => '/repo', isPackaged: false, on: () => {}, once: () => {} },
    ipcMain: { on: () => {}, handle: () => {} },
    BrowserWindow: { getAllWindows: () => [] },
}));
vi.mock('../electron/src/window', () => ({
    getVaultWindows: () => [], onVaultWindowsChanged: () => {}, revealWindows: () => {},
}));
vi.mock('../electron/src/credential-provider', () => ({ handleProviderRequest: vi.fn() }));

const {
    toProviderRequest, toBusReply, trustedCaller, serviceContents, desktopContents, originHost, credentialsdInstalled, ERRORS,
    requestDeadline, DEFAULT_DEADLINE_MS, MAX_DEADLINE_MS, describeCaller,
} = await import('../electron/src/credentialsd-provider');
const fs = await import('fs');
const os = await import('os');
const path = await import('path');

const hash = Buffer.alloc(32, 7);
const b64url = (bytes: number[]) => Buffer.from(bytes).toString('base64url');
const b64 = (bytes: number[]) => Buffer.from(bytes).toString('base64');

const createJson = (overrides: Record<string, unknown> = {}) => JSON.stringify({
    rp: { name: 'webauthn.io', id: 'webauthn.io' },
    user: { id: b64url([1, 2, 3]), name: 'alice', displayName: 'Alice' },
    challenge: b64url([9, 9, 9]),
    pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'other', alg: -7 }, { type: 'public-key', alg: -257 }],
    excludeCredentials: [{ type: 'public-key', id: b64url([4, 5]) }],
    ...overrides,
});

describe('credentialsd request mapping', () => {
    it('maps a registration to the provider request', () => {
        const request = toProviderRequest({ method: 'create', requestJson: createJson(), clientDataHash: hash, origin: 'https://webauthn.io' });
        expect(request).toEqual({
            action: 'passkey-register',
            rpId: 'webauthn.io',
            clientDataHash: hash.toString('base64'),
            userVerified: false,
            verifyUser: true,
            userName: 'alice',
            userHandle: b64([1, 2, 3]),
            algorithms: [-8, -257],
            excludeCredentials: [b64([4, 5])],
        });
    });

    it('maps a sign-in and defaults the rpId to the origin host', () => {
        const requestJson = JSON.stringify({ challenge: b64url([1]), allowCredentials: [{ type: 'public-key', id: b64url([6]) }] });
        expect(toProviderRequest({ method: 'get', requestJson, clientDataHash: hash, origin: 'https://login.example.com' })).toEqual({
            action: 'passkey-get', rpId: 'login.example.com', clientDataHash: hash.toString('base64'),
            userVerified: false, verifyUser: true, allowCredentials: [b64([6])],
        });
    });

    it('skips verification when the site discourages it', () => {
        const origin = 'https://webauthn.io';
        const get = JSON.stringify({ challenge: b64url([1]), userVerification: 'discouraged' });
        expect(toProviderRequest({ method: 'get', requestJson: get, clientDataHash: hash, origin })?.verifyUser).toBe(false);
        const create = createJson({ authenticatorSelection: { userVerification: 'discouraged' } });
        expect(toProviderRequest({ method: 'create', requestJson: create, clientDataHash: hash, origin })?.verifyUser).toBe(false);
        const preferred = createJson({ authenticatorSelection: { userVerification: 'preferred' } });
        expect(toProviderRequest({ method: 'create', requestJson: preferred, clientDataHash: hash, origin })?.verifyUser).toBe(true);
    });

    it('keeps a caller path on one log line', () => {
        expect(describeCaller('/tmp/x\nFAKE LINE\x1b[2K')).toBe('"/tmp/x\\nFAKE LINE\\u001b[2K"');
        expect(describeCaller('')).toBe('an unidentified process');
    });

    it('takes the deadline from the site timeout', () => {
        expect(requestDeadline(JSON.stringify({ timeout: 60000 }))).toBe(60000);
        expect(requestDeadline(JSON.stringify({ timeout: 10 * 60 * 60 * 1000 }))).toBe(MAX_DEADLINE_MS);
        expect(requestDeadline(JSON.stringify({}))).toBe(DEFAULT_DEADLINE_MS);
        expect(requestDeadline(JSON.stringify({ timeout: -1 }))).toBe(DEFAULT_DEADLINE_MS);
        expect(requestDeadline(JSON.stringify({ timeout: '60000' }))).toBe(DEFAULT_DEADLINE_MS);
        expect(requestDeadline('{')).toBe(DEFAULT_DEADLINE_MS);
    });

    it('accepts a registrable parent of the origin as rpId', () => {
        const requestJson = JSON.stringify({ rpId: 'Example.com', challenge: b64url([1]) });
        expect(toProviderRequest({ method: 'get', requestJson, clientDataHash: hash, origin: 'https://login.example.com' })?.rpId)
            .toBe('example.com');
    });

    it('refuses an rpId the origin does not belong to', () => {
        const json = createJson({ rp: { name: 'x', id: 'bank.com' } });
        expect(toProviderRequest({ method: 'create', requestJson: json, clientDataHash: hash, origin: 'https://evil.com' })).toBeNull();
        expect(toProviderRequest({ method: 'create', requestJson: json, clientDataHash: hash, origin: 'https://notbank.com' })).toBeNull();
    });

    it('refuses malformed input', () => {
        const ok = { method: 'create' as const, requestJson: createJson(), clientDataHash: hash, origin: 'https://webauthn.io' };
        expect(toProviderRequest({ ...ok, requestJson: '{' })).toBeNull();
        expect(toProviderRequest({ ...ok, requestJson: '[]' })).toBeNull();
        expect(toProviderRequest({ ...ok, clientDataHash: Buffer.alloc(31) })).toBeNull();
        expect(toProviderRequest({ ...ok, requestJson: createJson({ user: { id: 'no+base64url', name: 'a' } }) })).toBeNull();
        expect(toProviderRequest({ ...ok, requestJson: createJson({ excludeCredentials: [{ type: 'public-key', id: '' }] }) })).toBeNull();
        expect(toProviderRequest({ ...ok, requestJson: createJson({ pubKeyCredParams: 'x' }) })).toBeNull();
    });

    it('takes only secure origins', () => {
        expect(originHost('https://webauthn.io')).toBe('webauthn.io');
        expect(originHost('http://localhost:8080')).toBe('localhost');
        expect(originHost('http://webauthn.io')).toBeNull();
        expect(originHost('https://webauthn.io/path')).toBeNull();
        expect(originHost('not a url')).toBeNull();
    });
});

describe('credentialsd reply mapping', () => {
    it('returns the attestation object for a registration', () => {
        expect(toBusReply('create', { credentialId: b64([1]), attestationObject: b64([2, 3]) }))
            .toEqual({ fields: [['attestation_object', Buffer.from([2, 3])]] });
    });

    it('returns the assertion fields for a sign-in', () => {
        expect(toBusReply('get', { credentialId: b64([1]), userHandle: '', authenticatorData: b64([2]), signature: b64([3]) })).toEqual({
            fields: [
                ['credential_id', Buffer.from([1])],
                ['authenticator_data', Buffer.from([2])],
                ['signature', Buffer.from([3])],
                ['user_handle', Buffer.alloc(0)],
            ],
        });
    });

    it('maps provider errors to credentialsd errors', () => {
        expect(toBusReply('create', { error: 'excluded' })).toEqual({ error: ERRORS.excluded });
        expect(toBusReply('get', { error: 'no-match' })).toEqual({ error: ERRORS.noCredentials });
        expect(toBusReply('get', { error: 'cancelled' })).toEqual({ error: ERRORS.failed });
        expect(toBusReply('get', { credentialId: b64([1]) })).toEqual({ error: ERRORS.failed });
    });
});

describe('credentialsd caller and files', () => {
    it('trusts only the credentialsd binary of this user', () => {
        expect(trustedCaller({ uid: 1000, exe: '/usr/bin/credentialsd' }, 1000)).toBe(true);
        expect(trustedCaller({ uid: 1001, exe: '/usr/bin/credentialsd' }, 1000)).toBe(false);
        expect(trustedCaller({ uid: 1000, exe: '/usr/bin/gdbus' }, 1000)).toBe(false);
        expect(trustedCaller({ uid: 1000, exe: '' }, 1000)).toBe(false);
    });

    it('quotes the activation command', () => {
        expect(serviceContents(['/opt/My Apps/vigil', "it's", '--ozone-platform-hint=auto']))
            .toContain(`Exec='/opt/My Apps/vigil' 'it'\\''s' '--ozone-platform-hint=auto'\n`);
        expect(() => serviceContents(['/tmp/x\nExec=/bin/sh'])).toThrow();
    });

    it('finds credentialsd from its bus activation file', () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'credsd-'));
        try {
            expect(credentialsdInstalled(`relative:${dir}`)).toBe(false);
            fs.mkdirSync(path.join(dir, 'dbus-1', 'services'), { recursive: true });
            fs.writeFileSync(path.join(dir, 'dbus-1', 'services', 'xyz.iinuwa.credentialsd.Credentials.service'), '');
            expect(credentialsdInstalled(`relative:${dir}`)).toBe(true);
        } finally {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    });

    it('declares the provider interface for discovery', () => {
        const entry = desktopContents(['/v'], '/icon.png');
        expect(entry).toContain('Implements=xyz.iinuwa.credentialsd.CredentialManager1;\n');
        expect(entry).toContain('DBusActivatable=true\n');
        expect(entry).toContain('NoDisplay=true\n');
        expect(entry).toContain('Icon=/icon.png\n');
    });
});
