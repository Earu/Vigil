import { describe, it, expect, vi, beforeAll, afterAll } from 'vitest';
import fc from 'fast-check';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { settings, anyText, anyValue } from './fuzz';

vi.mock('electron', () => ({ app: { isPackaged: true }, dialog: {}, BrowserWindow: class {} }));

const { coreProcessName, templateMatcher, journalDumpPath } = await import('../../electron/src/dump-cleanup');

const DIR = '/var/lib/systemd/coredump';
const UID = 1000;
const NAMES = ['vigil'];
const STRICT = new RegExp(`^core\\.[^/]+\\.${UID}\\.[0-9a-f]{32}\\.\\d+\\.\\d+(\\.(zst|xz|lz4))?$`);

let root: string;
let counter = 0;

beforeAll(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-core-fuzz-'));
});

afterAll(() => {
    fs.rmSync(root, { recursive: true, force: true });
});

function elfCore(comm: string): Buffer {
    const desc = Buffer.alloc(136);
    desc.write(comm, 40, 'utf8');
    const note = Buffer.alloc(12 + 8 + desc.length);
    note.writeUInt32LE(5, 0);
    note.writeUInt32LE(desc.length, 4);
    note.writeUInt32LE(3, 8);
    note.write('CORE\0', 12, 'latin1');
    desc.copy(note, 20);
    const header = Buffer.alloc(64);
    header.writeUInt32BE(0x7f454c46, 0);
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header.writeUInt16LE(4, 16);
    header.writeBigUInt64LE(64n, 32);
    header.writeUInt16LE(56, 54);
    header.writeUInt16LE(1, 56);
    const phdr = Buffer.alloc(56);
    phdr.writeUInt32LE(4, 0);
    phdr.writeBigUInt64LE(120n, 8);
    phdr.writeBigUInt64LE(BigInt(note.length), 32);
    return Buffer.concat([header, phdr, note]);
}

function parse(bytes: Uint8Array): { result: string | null; ms: number } {
    const file = path.join(root, `core.${counter++}`);
    fs.writeFileSync(file, bytes);
    const started = performance.now();
    const result = coreProcessName(file);
    const ms = performance.now() - started;
    fs.rmSync(file);
    return { result, ms };
}

const mutatedCore = fc.tuple(
    fc.constantFrom('vigil', 'bash', ''),
    fc.array(fc.tuple(fc.nat(400), fc.integer({ min: 0, max: 255 })), { maxLength: 12 }),
    fc.option(fc.nat(400)),
    fc.record({
        phoff: fc.option(fc.bigInt({ min: 0n, max: (1n << 64n) - 1n })),
        phentsize: fc.option(fc.integer({ min: 0, max: 0xffff })),
        phnum: fc.option(fc.integer({ min: 0, max: 0xffff })),
        offset: fc.option(fc.bigInt({ min: 0n, max: (1n << 64n) - 1n })),
        filesz: fc.option(fc.bigInt({ min: 0n, max: (1n << 64n) - 1n })),
        namesz: fc.option(fc.integer({ min: 0, max: 0xffffffff })),
        descsz: fc.option(fc.integer({ min: 0, max: 0xffffffff })),
    }),
).map(([comm, flips, cut, fields]) => {
    const bytes = elfCore(comm);
    if (fields.phoff !== null) bytes.writeBigUInt64LE(fields.phoff, 32);
    if (fields.phentsize !== null) bytes.writeUInt16LE(fields.phentsize, 54);
    if (fields.phnum !== null) bytes.writeUInt16LE(fields.phnum, 56);
    if (fields.offset !== null) bytes.writeBigUInt64LE(fields.offset, 72);
    if (fields.filesz !== null) bytes.writeBigUInt64LE(fields.filesz, 96);
    if (fields.namesz !== null) bytes.writeUInt32LE(fields.namesz, 120);
    if (fields.descsz !== null) bytes.writeUInt32LE(fields.descsz, 124);
    for (const [at, value] of flips) if (at < bytes.length) bytes[at] = value;
    return cut === null ? bytes : bytes.subarray(0, cut);
});

describe('coreProcessName on hostile files', () => {
    it('returns a short name or null, quickly, for arbitrary bytes', () => {
        fc.assert(fc.property(fc.uint8Array({ maxLength: 2048 }), bytes => {
            const { result, ms } = parse(bytes);
            expect(result === null || (typeof result === 'string' && result.length <= 16)).toBe(true);
            expect(ms).toBeLessThan(250);
        }), settings());
    });

    it('returns a short name or null, quickly, for corrupted core files', () => {
        fc.assert(fc.property(mutatedCore, bytes => {
            const { result, ms } = parse(bytes);
            expect(result === null || (typeof result === 'string' && result.length <= 16)).toBe(true);
            expect(ms).toBeLessThan(250);
        }), settings());
    });

    it('reads the name from an intact core', () => {
        expect(parse(elfCore('vigil')).result).toBe('vigil');
    });

    it('does not spend seconds on a small file declaring thousands of huge notes', () => {
        const phnum = 4096;
        const header = elfCore('vigil').subarray(0, 64);
        header.writeUInt16LE(phnum, 56);
        const table = Buffer.alloc(56 * phnum);
        for (let i = 0; i < phnum; i++) {
            table.writeUInt32LE(4, i * 56);
            table.writeBigUInt64LE(1n << 40n, i * 56 + 32);
        }
        const { result, ms } = parse(Buffer.concat([header, table]));
        expect(result).toBeNull();
        expect(ms).toBeLessThan(500);
    });
});

const templateText = fc.stringMatching(/^[%a-zA-Z0-9._-]{0,40}$/);
const fileName = fc.oneof(
    fc.stringMatching(/^[.%a-z0-9]{0,255}$/),
    fc.integer({ min: 0, max: 255 }).map(n => `core${'.'.repeat(n)}`.slice(0, 255)),
    anyText().map(text => text.slice(0, 255)),
);

describe('templateMatcher', () => {
    it('answers quickly and only for names starting with the fixed part', () => {
        fc.assert(fc.property(templateText, fc.boolean(), fileName, (base, usesPid, name) => {
            const fixed = base.replace(/%%/g, '\0').split('%')[0].replace(/\0/g, '%');
            const started = performance.now();
            const matched = templateMatcher(base, usesPid)(name);
            expect(performance.now() - started).toBeLessThan(50);
            if (matched) expect(name.startsWith(fixed)).toBe(true);
        }), settings());
    });

    it('stays fast on the template and name that used to backtrack for seconds', () => {
        const matcher = templateMatcher('core.%e.%p.%t.%h.%u.bin', true);
        const started = performance.now();
        matcher(`core${'.'.repeat(250)}x`);
        expect(performance.now() - started).toBeLessThan(50);
    });
});

const journalPath = fc.oneof(
    fc.tuple(fc.stringMatching(/^[a-zA-Z0-9_.!-]{1,20}$/), fc.constantFrom(UID, UID + 1, 0), fc.stringMatching(/^[0-9a-f]{32}$/), fc.nat(), fc.nat(), fc.constantFrom('', '.zst', '.xz', '.lz4', '.gz'))
        .map(([comm, uid, boot, pid, time, ext]) => `${DIR}/core.${comm}.${uid}.${boot}.${pid}.${time}${ext}`),
    fc.tuple(fc.constantFrom(`${DIR}/`, `${DIR}/../`, `${DIR}/./`, `${DIR}//`, '/etc/', '/home/user/', '', DIR), anyText())
        .map(([prefix, rest]) => prefix + rest),
    fc.integer({ min: 200, max: 100_000 }).map(n => `${DIR}/core.${'a.'.repeat(n)}${UID}.x`),
    anyText(),
);

const journalEntry = fc.oneof(
    fc.record({
        COREDUMP_FILENAME: fc.oneof(journalPath, anyValue()),
        COREDUMP_EXE: fc.oneof(fc.constantFrom('/opt/Vigil/vigil', '/tmp/.mount_Vigil.X/vigil', '/usr/bin/bash', 'vigil', ''), anyValue()),
    }, { requiredKeys: [] }),
    anyValue(),
);

describe('journalDumpPath, which decides what Vigil deletes as root', () => {
    it('only ever accepts a well-formed dump of this user directly inside the coredump folder', () => {
        fc.assert(fc.property(journalEntry, entry => {
            const started = performance.now();
            const file = journalDumpPath(entry, UID, NAMES, DIR);
            expect(performance.now() - started).toBeLessThan(50);
            if (file === null) return;
            const name = path.basename(file);
            expect(file).toBe(path.join(DIR, name));
            expect(path.dirname(file)).toBe(DIR);
            expect(name.length).toBeLessThanOrEqual(255);
            expect(STRICT.test(name)).toBe(true);
            expect(NAMES).toContain(path.basename((entry as { COREDUMP_EXE: string }).COREDUMP_EXE));
        }), settings());
    });
});
