import { describe, it, expect, vi } from 'vitest';
import type { PinVault } from '../electron/src/biometrics-pin';

const shared = vi.hoisted(() => [] as Buffer[]);

vi.mock('crypto', async (importOriginal) => {
    const actual = await importOriginal<typeof import('crypto')>();
    const diffieHellman = (options: Parameters<typeof actual.diffieHellman>[0]) => {
        const out = actual.diffieHellman(options);
        shared.push(out);
        return out;
    };
    return { ...actual, default: { ...actual, diffieHellman }, diffieHellman };
});

const { createPinProvider } = await import('../electron/src/biometrics-pin');

const PIN = Buffer.from('482915');
const TARGET = { account: 'vault_salt', dbPath: '/vault.kdbx', dbName: 'vault.kdbx' };

function memoryVault(): PinVault {
    const objects = new Map<string, { data: Buffer; pin: Buffer }>();
    const states = new Map<string, Buffer>();
    return {
        supported: () => true,
        refusal: async () => null,
        async seal(account, data, pin) {
            objects.set(account, { data: Buffer.from(data), pin: Buffer.from(pin) });
            return { ok: true, sealed: account };
        },
        async unseal(_account, pin, sealed) {
            const object = sealed === undefined ? undefined : objects.get(sealed);
            if (!object) return { ok: false, code: 'not-found' };
            if (!object.pin.equals(pin)) return { ok: false, code: 'wrong-pin' };
            return { ok: true, data: Buffer.from(object.data) };
        },
        async readState(account) {
            const state = states.get(account);
            return state ? { ok: true, data: Buffer.from(state) } : { ok: false, code: 'not-found' };
        },
        async writeState(account, data) {
            states.set(account, Buffer.from(data));
            return true;
        },
        async wipe(account) {
            states.delete(account);
            objects.delete(account);
        }
    };
}

describe('PIN shared secret', () => {
    it('is wiped once the key is derived from it, on arm and on release', async () => {
        const provider = createPinProvider(memoryVault());
        const armed = await provider.arm(TARGET, false, PIN);
        const released = await provider.release(TARGET, armed.binding, PIN);

        expect(shared).toHaveLength(2);
        for (const secret of shared) expect(secret.equals(Buffer.alloc(secret.length))).toBe(true);
        expect(released.equals(Buffer.alloc(released.length))).toBe(false);
        expect(released.equals(armed.secret)).toBe(true);
    });
});
