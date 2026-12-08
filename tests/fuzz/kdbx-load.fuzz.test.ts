import { describe, it, expect, beforeAll } from 'vitest';
import fc from 'fast-check';
import * as kdbxweb from 'kdbxweb';
import { hashPassword } from '../../electron/src/crypto';
import { installMockWindow } from '../helpers';
import { settings, bytes, withinMs } from './fuzz';
import type { KdfInfo } from '../../src/services/KeepassDatabaseService';

installMockWindow();
const { KeepassDatabaseService: Svc } = await import('../../src/services/KeepassDatabaseService');

kdbxweb.CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type, version) => {
    const hash = await hashPassword(password, salt, memory, iterations, length, parallelism, type, version);
    return hash.slice().buffer;
});

const PASSWORD = 'correct horse';
const credentials = (password: string) => new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString(password));

const makeVault = async (version: 3 | 4): Promise<Uint8Array> => {
    const db = kdbxweb.Kdbx.create(credentials(PASSWORD), 'Vault');
    if (version === 3) {
        db.setVersion(3);
        db.header.keyEncryptionRounds = 1000;
    } else {
        const VT = kdbxweb.VarDictionary.ValueType;
        const params = db.header.kdfParameters!;
        params.set('M', VT.UInt64, kdbxweb.Int64.from(64 * 1024));
        params.set('I', VT.UInt64, kdbxweb.Int64.from(1));
    }
    const entry = db.createEntry(db.getDefaultGroup());
    entry.fields.set('Title', 'Site');
    entry.fields.set('Password', kdbxweb.ProtectedValue.fromString('secret'));
    db.createBinary(kdbxweb.ProtectedValue.fromString('attachment'));
    return new Uint8Array(await db.save());
};

const headerLength = (vault: Uint8Array): number => {
    const stream = new kdbxweb.BinaryStream(vault.slice().buffer);
    kdbxweb.KdbxHeader.read(stream, new kdbxweb.KdbxContext({ kdbx: {} as kdbxweb.Kdbx }));
    return stream.pos;
};

type Mutation =
    | { kind: 'flip'; at: [number, number][] }
    | { kind: 'fill'; at: number; value: number; run: number }
    | { kind: 'truncate'; at: number }
    | { kind: 'insert'; at: number; data: Uint8Array };

const mutation = (size: number, header: number): fc.Arbitrary<Mutation> => {
    const flip = (max: number) => fc.array(
        fc.tuple(fc.nat({ max: max - 1 }), fc.integer({ min: 1, max: 255 })),
        { minLength: 1, maxLength: 4 },
    ).map(at => ({ kind: 'flip' as const, at }));
    return fc.oneof(
        { weight: 3, arbitrary: flip(header) },
        { weight: 2, arbitrary: flip(size) },
        {
            weight: 2,
            arbitrary: fc.record({
                kind: fc.constant('fill' as const),
                at: fc.nat({ max: header - 1 }),
                value: fc.constantFrom(0x00, 0xff, 0x7f, 0x80),
                run: fc.integer({ min: 1, max: 8 }),
            }),
        },
        { weight: 1, arbitrary: fc.record({ kind: fc.constant('truncate' as const), at: fc.nat({ max: size - 1 }) }) },
        { weight: 1, arbitrary: fc.record({ kind: fc.constant('insert' as const), at: fc.nat({ max: size }), data: bytes(64) }) },
    );
};

const apply = (vault: Uint8Array, m: Mutation): Uint8Array => {
    const out = vault.slice();
    switch (m.kind) {
        case 'flip':
            for (const [index, delta] of m.at) out[index] = (out[index] + delta) & 0xff;
            return out;
        case 'fill':
            out.fill(m.value, m.at, Math.min(m.at + m.run, out.length));
            return out;
        case 'truncate':
            return out.subarray(0, m.at);
        case 'insert': {
            const joined = new Uint8Array(out.length + m.data.length);
            joined.set(out.subarray(0, m.at), 0);
            joined.set(m.data, m.at);
            joined.set(out.subarray(m.at), m.at + m.data.length);
            return joined;
        }
    }
};

const open = async (vault: Uint8Array, password: string): Promise<kdbxweb.Kdbx> => {
    const data = vault.slice().buffer;
    Svc.assertKdfOpenable(data);
    return kdbxweb.Kdbx.load(data, credentials(password));
};

const isRefusal = (error: unknown): boolean => error instanceof Error;

const MAX_TIMED_AES_ROUNDS = 1_000_000;
const MAX_TIMED_ARGON2_MIB_PASSES = 64;

const heavyKdf = (vault: Uint8Array): KdfInfo | null => {
    let info: KdfInfo;
    try {
        info = Svc.peekKdfInfo(vault.slice().buffer);
    } catch {
        return null;
    }
    const heavy = info.type === 'aes' || info.type === 'aes-kdbx3'
        ? !(info.iterations <= MAX_TIMED_AES_ROUNDS)
        : !((info.memoryMiB ?? 0) * info.iterations <= MAX_TIMED_ARGON2_MIB_PASSES);
    return heavy ? info : null;
};

const outcome = async (vault: Uint8Array, password: string): Promise<{ db?: kdbxweb.Kdbx; error?: unknown }> => {
    try {
        return { db: await open(vault, password) };
    } catch (error) {
        return { error };
    }
};

const describeError = (error: unknown): string =>
    error instanceof Error ? `${error.constructor.name}: ${error.message}` : String(error);

const contents = (db: kdbxweb.Kdbx): string => JSON.stringify({
    name: db.meta.name,
    entries: db.getDefaultGroup().entries.map(entry => [...entry.fields].map(([key, value]) =>
        [key, value instanceof kdbxweb.ProtectedValue ? value.getText() : value])),
    binaries: Object.values(db.binaries.getAll()).map(binary =>
        binary.value instanceof kdbxweb.ProtectedValue ? binary.value.getText() : Buffer.from(binary.value as ArrayBuffer).toString('hex')),
});

const fixtures: Record<3 | 4, { vault: Uint8Array; header: number; contents: string }> = {} as any;

beforeAll(async () => {
    for (const version of [3, 4] as const) {
        const vault = await makeVault(version);
        fixtures[version] = { vault, header: headerLength(vault), contents: contents(await open(vault, PASSWORD)) };
    }
});

describe.each([3, 4] as const)('KDBX%i load under fuzz', (version) => {
    it('the unmutated fixture opens', async () => {
        const db = await open(fixtures[version].vault, PASSWORD);
        expect(db.header.versionMajor).toBe(version);
    });

    it('a mutated file is refused with an Error in bounded time, or loads the original contents; one asking for heavy key derivation gets the cap decision instead', async () => {
        const { vault, header } = fixtures[version];
        await fc.assert(fc.asyncProperty(mutation(vault.length, header), async (m) => {
            const mutated = apply(vault, m);
            const heavy = heavyKdf(mutated);
            if (heavy) {
                const verdict = () => Svc.assertKdfOpenable(mutated.slice().buffer);
                if (Svc.kdfWorkExceeded(heavy)) expect(verdict).toThrow('KDF_WORK_EXCEEDED');
                else expect(verdict).not.toThrow();
                return;
            }
            let result: Awaited<ReturnType<typeof outcome>> = {};
            await withinMs(5_000, async () => { result = await outcome(mutated, PASSWORD); });
            if (result.db) expect(contents(result.db)).toBe(fixtures[version].contents);
            else expect(isRefusal(result.error), describeError(result.error)).toBe(true);
        }), settings());
    });

    it('without the password, no mutation reaches a loaded database', async () => {
        const { vault, header } = fixtures[version];
        await fc.assert(fc.asyncProperty(mutation(vault.length, header), async (m) => {
            const result = await outcome(apply(vault, m), 'wrong');
            expect(result.db).toBeUndefined();
            expect(isRefusal(result.error), describeError(result.error)).toBe(true);
        }), settings());
    });

    it('random bytes behind a valid signature are refused', async () => {
        const signature = fixtures[version].vault.subarray(0, 12);
        await fc.assert(fc.asyncProperty(bytes(2048), async (tail) => {
            const data = new Uint8Array(signature.length + tail.length);
            data.set(signature, 0);
            data.set(tail, signature.length);
            const result = await outcome(data, PASSWORD);
            expect(result.db).toBeUndefined();
            expect(isRefusal(result.error), describeError(result.error)).toBe(true);
        }), settings());
    });
});
