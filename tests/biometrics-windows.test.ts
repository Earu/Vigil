import { describe, it, expect, beforeEach, vi } from 'vitest';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

// Windows Hello unlock, both trust models:
// - persistent (v4): blob in Credential Manager, key = HKDF(Hello signature,
//   salt = DPAPI-wrapped entropy). Survives restarts.
// - session-scoped ("require master password after restart"): keytar holds
//   only a marker, the password lives in process memory sealed under a key
//   only a Hello signature derives, a restart disarms it until the next
//   password unlock. Nothing on disk can release it, and neither can
//   reading the process's memory.
// A vi.resetModules() plays the part of a restart: module state (the session
// map, config cache) dies, the keytar store and files survive.

const state = vi.hoisted(() => ({
    keytarStore: new Map<string, string>(),
    userData: `${process.env.TMPDIR || '/tmp'}/vigil-bio-test-${process.pid}`,
    signCalls: 0,
    signThrows: false,
    // Bumped to play a Hello reset: every signature changes
    keyEpoch: 0,
}));

// Deterministic per (account, challenge), like the real RSA PKCS#1 v1.5 one
const fakeSignature = (accountId: string, challenge: Buffer): Buffer =>
    crypto.createHash('sha512').update(`sig:${state.keyEpoch}:${accountId}:`).update(challenge).digest();

vi.mock('../electron/src/get-passport', () => ({
    VerificationResult: { Verified: 0, Canceled: 6 },
    Passport: class {
        constructor(public readonly id: string) {}
        get accountExists() { return true; }
        async createAccount() {}
        async sign(challenge: Buffer) {
            state.signCalls++;
            if (state.signThrows) throw new Error('Hello prompt dismissed');
            return fakeSignature(this.id, challenge);
        }
        async deleteAccount() {}
        static available() { return true; }
    },
}));

vi.mock('../electron/src/get-keytar', () => ({
    default: {
        getPassword: async (_s: string, account: string) => state.keytarStore.get(account) ?? null,
        setPassword: async (_s: string, account: string, value: string) => { state.keytarStore.set(account, value); },
        deletePassword: async (_s: string, account: string) => state.keytarStore.delete(account),
        findCredentials: async () => [...state.keytarStore].map(([account, password]) => ({ account, password })),
    },
}));

vi.mock('electron', () => ({
    app: { getPath: () => state.userData },
    systemPreferences: {},
    safeStorage: {
        isEncryptionAvailable: () => true,
        encryptString: (s: string) => Buffer.from('wrapped:' + s),
        decryptString: (b: Buffer) => {
            const text = b.toString();
            if (!text.startsWith('wrapped:')) throw new Error('not DPAPI-wrapped');
            return text.slice('wrapped:'.length);
        },
    },
}));

vi.mock('../electron/native/touchid', () => ({
    availability: () => ({ available: false, biometryType: 'none' }),
    getSecret: async () => ({ ok: false, code: 'unavailable' }),
    setSecret: async () => ({ ok: false, code: 'unavailable' }),
    deleteSecret: async () => {},
}));

Object.defineProperty(process, 'platform', { value: 'win32', configurable: true });
fs.mkdirSync(state.userData, { recursive: true });

const cryptoMod = await import('../electron/src/biometrics-crypto');

const DB = 'C:\\vaults\\test.kdbx';

// A restart: module state dies, disk and Credential Manager survive
const freshBiometrics = async () => {
    vi.resetModules();
    return await import('../electron/src/biometrics');
};

// The password crosses as UTF-8 bytes both ways; the release is read back
// as text for the assertions
const utf8 = (text: string) => new TextEncoder().encode(text);
async function release(m: Awaited<ReturnType<typeof freshBiometrics>>, dbPath: string, pin?: string) {
    const result = await m.getBiometricPassword(dbPath, pin);
    return result.password ? { ...result, password: result.password.toString('utf8') } : result;
}

const keytarKeyFor = (dbPath: string): string => {
    const salt = fs.readFileSync(path.join(state.userData, '.salt'), 'utf8');
    return `${dbPath}_${salt}`;
};

beforeEach(() => {
    state.keytarStore.clear();
    state.signCalls = 0;
    state.signThrows = false;
    state.keyEpoch = 0;
    for (const file of ['biometric-entropy.bin', 'biometrics-config.json']) {
        fs.rmSync(path.join(state.userData, file), { force: true });
    }
});

const entropyFile = () => path.join(state.userData, 'biometric-entropy.bin');

describe('the default', () => {
    it('is session scope: nothing that opens the password is written to disk', async () => {
        const bio = await freshBiometrics();
        expect(bio.getBiometricsConfig()).toEqual({ requirePasswordAfterRestart: true });
        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(true);
        expect(state.keytarStore.get(keytarKeyFor(DB))).toBe('v4-session:');
        expect(fs.existsSync(entropyFile())).toBe(false);
    });

    it('keeps an explicit choice of persistence', async () => {
        let bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: false });
        bio = await freshBiometrics();
        expect(bio.getBiometricsConfig()).toEqual({ requirePasswordAfterRestart: false });
    });

    // A blob written by a version whose default was persistence, met by
    // this one under the new default: retired the first time anything
    // looks, with the DPAPI entropy, and the vault stays enrolled
    it('retires persistent blobs from before the default changed', async () => {
        let bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: false });
        await bio.enableBiometrics(DB, utf8('hunter2'));
        const other = 'C:\\vaults\\other.kdbx';
        await bio.enableBiometrics(other, utf8('letmein'));
        expect(fs.existsSync(entropyFile())).toBe(true);

        // The config file goes, as for an install that never had one
        fs.rmSync(path.join(state.userData, 'biometrics-config.json'));
        bio = await freshBiometrics();
        expect(await bio.hasBiometricsEnabled(DB)).toMatchObject({ enabled: true, armed: false });
        // Every persistent blob became the marker, not just the one asked about
        expect(state.keytarStore.get(keytarKeyFor(DB))).toBe('v4-session:');
        expect(state.keytarStore.get(keytarKeyFor(other))).toBe('v4-session:');
        expect(fs.existsSync(entropyFile())).toBe(false);

        // Nothing releases either password without the master password
        const disarmed = await release(bio,DB);
        expect(disarmed).toMatchObject({ success: false, retry: true });
        expect(disarmed.password).toBeUndefined();
        // And the re-arm works as in session mode
        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(true);
        expect((await release(bio,DB)).password).toBe('hunter2');
    });
});

describe('persistent mode (v4)', () => {
    // Persistence is opt-in now; these exercise what the opt-in gets
    beforeEach(async () => {
        const bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: false });
    });

    it('enables as a v4 blob and unlocks across a restart', async () => {
        let bio = await freshBiometrics();
        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(true);
        expect(cryptoMod.isV4Blob(state.keytarStore.get(keytarKeyFor(DB))!)).toBe(true);

        bio = await freshBiometrics();
        const result = await release(bio,DB);
        expect(result).toMatchObject({ success: true, password: 'hunter2' });
        // The sign IS the Hello check: one at enable, one at unlock
        expect(state.signCalls).toBe(2);
    });

    it('cannot open the blob without the DPAPI entropy', async () => {
        let bio = await freshBiometrics();
        await bio.enableBiometrics(DB, utf8('hunter2'));

        fs.rmSync(path.join(state.userData, 'biometric-entropy.bin'), { force: true });
        bio = await freshBiometrics();
        const result = await release(bio,DB);

        expect(result.success).toBe(false);
        expect(result.retry).toBeUndefined();
        // The blob is unrecoverable and gone; the user re-enables
        expect(state.keytarStore.has(keytarKeyFor(DB))).toBe(false);
    });

    it('a cancelled Hello prompt keeps the blob', async () => {
        const bio = await freshBiometrics();
        await bio.enableBiometrics(DB, utf8('hunter2'));
        state.signThrows = true;
        const result = await release(bio,DB);
        expect(result).toMatchObject({ success: false, retry: true });
        expect(state.keytarStore.has(keytarKeyFor(DB))).toBe(true);
    });

    it('discards a blob in an outdated format with a re-enable message', async () => {
        const bio = await freshBiometrics();
        // Force salt creation so the keytar key is computable
        await bio.hasBiometricsEnabled(DB);
        // A v2-era blob (Hello signature without the entropy salt), or
        // anything older: no compatibility reader, discard and re-enable
        state.keytarStore.set(keytarKeyFor(DB), 'v2:' + Buffer.from('whatever').toString('base64'));

        const result = await release(bio,DB);
        expect(result.success).toBe(false);
        expect(result.password).toBeUndefined();
        expect(result.error).toMatch(/enable it again/);
        expect(state.keytarStore.has(keytarKeyFor(DB))).toBe(false);

        state.keytarStore.set(keytarKeyFor(DB), 'v2:' + Buffer.from('whatever').toString('base64'));
        expect(await bio.hasBiometricsEnabled(DB)).toMatchObject({ enabled: false });
        expect(state.keytarStore.has(keytarKeyFor(DB))).toBe(false);
    });
});

describe('session-scoped mode (require master password after restart)', () => {
    it('stores only the marker, releases after a Hello signature, and a restart disarms it', async () => {
        let bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });

        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(true);
        // Nothing on disk but the intent marker
        expect(state.keytarStore.get(keytarKeyFor(DB))).toBe('v4-session:');
        expect(state.signCalls).toBe(1); // the arming signature, which is the consent

        const unlocked = await release(bio,DB);
        expect(unlocked).toMatchObject({ success: true, password: 'hunter2' });
        expect(state.signCalls).toBe(2); // the release signature

        // Restart: the memory half is gone, by design
        bio = await freshBiometrics();
        expect(await bio.hasBiometricsEnabled(DB)).toMatchObject({ enabled: true, armed: false });
        const disarmed = await release(bio,DB);
        expect(disarmed.success).toBe(false);
        expect(disarmed.retry).toBe(true); // the setup must survive

        // The password unlock re-arms; the signature it takes is what seals
        // the copy, so there is one prompt (as in KeePassXC)
        const before = state.signCalls;
        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(true);
        expect(state.signCalls).toBe(before + 1);
        expect(await bio.hasBiometricsEnabled(DB)).toMatchObject({ enabled: true, armed: true });
        expect((await release(bio,DB)).password).toBe('hunter2');
    });

    it('a refused Hello prompt releases nothing and keeps the setup', async () => {
        const bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });
        await bio.enableBiometrics(DB, utf8('hunter2'));

        state.signThrows = true;
        const result = await release(bio,DB);
        expect(result).toMatchObject({ success: false, retry: true });
        expect(result.password).toBeUndefined();

        state.signThrows = false;
        expect((await release(bio,DB)).password).toBe('hunter2');
    });

    it('a refused Hello prompt while arming leaves the vault unarmed', async () => {
        const bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });

        state.signThrows = true;
        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(false);
        expect(state.keytarStore.has(keytarKeyFor(DB))).toBe(false);
    });

    it('a Hello reset disarms the session copy instead of releasing it', async () => {
        const bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });
        await bio.enableBiometrics(DB, utf8('hunter2'));

        state.keyEpoch = 1;
        const result = await release(bio,DB);
        expect(result).toMatchObject({ success: false, retry: true });
        expect(result.password).toBeUndefined();
        expect(await bio.hasBiometricsEnabled(DB)).toMatchObject({ enabled: true, armed: false });

        // The next password unlock re-arms under the new key
        expect((await bio.enableBiometrics(DB, utf8('hunter2'))).success).toBe(true);
        expect((await release(bio,DB)).password).toBe('hunter2');
    });

    it('holds no plaintext password in memory between arming and release', async () => {
        const bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });
        const secret = 'correct horse battery staple ' + crypto.randomBytes(8).toString('hex');
        await bio.enableBiometrics(DB, utf8(secret));

        // Everything the module retained, serialised: the password must
        // appear in none of it, in any of the encodings a string could take
        const retained = JSON.stringify(bio.sessionStateForTests(), (_key, value) =>
            Buffer.isBuffer(value) ? value.toString('base64') : value);
        expect(retained).not.toContain(secret);
        expect(retained).not.toContain(Buffer.from(secret).toString('base64'));
        expect(retained).not.toContain(Buffer.from(secret).toString('hex'));
        expect((await release(bio,DB)).password).toBe(secret);
    });

    // Turning the setting on is a decision about every vault, including the
    // ones not opened for weeks: their persistent blobs are retired on the
    // spot rather than left frozen for a same-user process to open with one
    // phished Hello prompt. The vault stays enrolled; the next password
    // unlock re-arms it
    it('retires every pre-existing persistent blob when switched on', async () => {
        let bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: false });
        await bio.enableBiometrics(DB, utf8('hunter2')); // persistent v4
        const dormant = 'C:\\vaults\\dormant.kdbx';
        await bio.enableBiometrics(dormant, utf8('sleepy')); // never opened again

        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });
        expect(state.keytarStore.get(keytarKeyFor(DB))).toBe('v4-session:');
        expect(state.keytarStore.get(keytarKeyFor(dormant))).toBe('v4-session:');
        expect(fs.existsSync(entropyFile())).toBe(false);
        const frozen = await release(bio,DB);
        expect(frozen).toMatchObject({ success: false, retry: true });
        expect(await bio.hasBiometricsEnabled(DB)).toMatchObject({ enabled: true, armed: false });

        // The re-arm seals a session copy; the marker stays
        await bio.enableBiometrics(DB, utf8('hunter2'));
        expect(state.keytarStore.get(keytarKeyFor(DB))).toBe('v4-session:');
        expect((await release(bio,DB)).password).toBe('hunter2');
    });

    it('turning the setting off re-seals armed vaults persistently', async () => {
        let bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });
        await bio.enableBiometrics(DB, utf8('hunter2'));

        const before = state.signCalls;
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: false });
        expect(cryptoMod.isV4Blob(state.keytarStore.get(keytarKeyFor(DB))!)).toBe(true);
        // One signature opens the session copy and seals the persistent one
        expect(state.signCalls).toBe(before + 1);

        // And it survives a restart, as persistence promises
        bio = await freshBiometrics();
        expect((await release(bio,DB)).password).toBe('hunter2');
    });

    it('disable clears the marker and the memory half', async () => {
        const bio = await freshBiometrics();
        await bio.setBiometricsConfig({ requirePasswordAfterRestart: true });
        await bio.enableBiometrics(DB, utf8('hunter2'));

        expect((await bio.disableBiometrics(DB)).success).toBe(true);
        expect(state.keytarStore.has(keytarKeyFor(DB))).toBe(false);
        const result = await release(bio,DB);
        expect(result.success).toBe(false);
        expect(result.error).toContain('No password found');
    });
});
