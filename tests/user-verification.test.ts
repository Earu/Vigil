import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as kdbxweb from 'kdbxweb';
import { KeepassDatabaseService } from '../src/services/KeepassDatabaseService';
import { userVerificationMethod, verifyUser } from '../src/services/UserVerification';

const PATH = '/vaults/test.kdbx';
const makeDb = async (password = 'hunter2') => {
    const credentials = new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(password));
    await credentials.ready;
    return kdbxweb.Kdbx.create(credentials, 'test');
};

let quick: { success: boolean; enabled: boolean; armed?: boolean; method?: string };
let released: { success: boolean; password?: Uint8Array; error?: string; retry?: boolean };
let pinsSeen: Array<string | undefined>;

beforeEach(() => {
    quick = { success: true, enabled: false };
    released = { success: false };
    pinsSeen = [];
    (globalThis as any).window = {
        electron: {
            hasBiometricsEnabled: async () => quick,
            getBiometricPassword: async (_path: string, pin?: string) => {
                pinsSeen.push(pin);
                return released;
            },
        },
    };
    vi.spyOn(KeepassDatabaseService, 'getPath').mockReturnValue(PATH);
});

afterEach(() => {
    vi.restoreAllMocks();
    delete (globalThis as any).window;
});

describe('userVerificationMethod', () => {
    it('prefers an armed quick unlock, then the master password', async () => {
        expect(await userVerificationMethod()).toBe('password');
        quick = { success: true, enabled: true, armed: true, method: 'pin' };
        expect(await userVerificationMethod()).toBe('pin');
        quick = { success: true, enabled: true, armed: false, method: 'pin' };
        expect(await userVerificationMethod()).toBe('password');
    });
});

describe('verifyUser', () => {
    it('checks the master password', async () => {
        const db = await makeDb();
        expect(await verifyUser(db, 'password', 'hunter2')).toEqual({ ok: true });
        expect((await verifyUser(db, 'password', 'wrong')).ok).toBe(false);
    });

    it('accepts a PIN only when it releases this vault password, and wipes it', async () => {
        const db = await makeDb();
        const password = new TextEncoder().encode('hunter2');
        released = { success: true, password };
        expect(await verifyUser(db, 'pin', '123456')).toEqual({ ok: true });
        expect(pinsSeen).toEqual(['123456']);
        expect(password.every(byte => byte === 0)).toBe(true);

        released = { success: true, password: new TextEncoder().encode('stale') };
        expect(await verifyUser(db, 'pin', '123456')).toMatchObject({ ok: false, switchTo: 'password' });
    });

    it('stays on the PIN after a wrong guess and falls back when it is unusable', async () => {
        const db = await makeDb();
        released = { success: false, error: 'Wrong PIN', retry: true };
        expect(await verifyUser(db, 'pin', '000000')).toEqual({ ok: false, error: 'Wrong PIN' });
        released = { success: false, error: 'Gone', retry: false };
        expect(await verifyUser(db, 'pin', '000000')).toMatchObject({ ok: false, switchTo: 'password' });
    });

    it('does not ask for a PIN with biometrics', async () => {
        released = { success: true, password: new TextEncoder().encode('hunter2') };
        expect(await verifyUser(await makeDb(), 'windows-hello', 'ignored')).toEqual({ ok: true });
        expect(pinsSeen).toEqual([undefined]);
    });
});
