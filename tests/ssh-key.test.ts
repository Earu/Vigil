import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { createPublicKey, createSign, createVerify, sign as signOneShot, verify as verifyOneShot, KeyObject } from 'crypto';
import { parsePrivateKey, readPublicInfo, looksLikePrivateKey, SshKeyError, WireReader, wireMpint, wireString, wireU32 } from '../electron/src/ssh-key';

// Every fixture was written by ssh-keygen (see the manifest for the
// fingerprints it printed). The parser has to reach the same public blob
// for each of them, and produce private parts that actually sign.

const FIXTURES = path.join(__dirname, 'fixtures', 'ssh');
const PASSPHRASE = 'correct horse';
const manifest: Record<string, { type: string; fingerprint: string; publicBase64: string; comment: string }> =
    JSON.parse(fs.readFileSync(path.join(FIXTURES, 'manifest.json'), 'utf8'));

const load = (name: string): Uint8Array => new Uint8Array(fs.readFileSync(path.join(FIXTURES, name)));
// Passphrases reach the parser as bytes, as they cross IPC
const utf8 = (text: string) => new TextEncoder().encode(text);

// The private parts must be the key ssh-keygen wrote: rebuild a Node key
// from them and check a signature against the .pub file
function assertSigns(name: string, parts: Buffer, type: string): void {
    const pubPem = publicKeyFromManifest(name);
    const reader = new WireReader(parts);
    const message = Buffer.from('vigil ssh key test');
    if (type === 'ssh-ed25519') {
        reader.string();
        const sk = reader.string();
        const seed = sk.subarray(0, 32);
        // PKCS#8 wrapping of a raw ed25519 seed
        const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
        const signature = signOneShot(null, message, { key: pkcs8, format: 'der', type: 'pkcs8' });
        expect(verifyOneShot(null, message, pubPem, signature)).toBe(true);
        return;
    }
    if (type === 'ssh-rsa') {
        const [n, e, d, , p, q] = Array.from({ length: 6 }, () => reader.string());
        const jwk = {
            kty: 'RSA',
            n: unsignedB64(n), e: unsignedB64(e), d: unsignedB64(d), p: unsignedB64(p), q: unsignedB64(q),
            dp: unsignedB64(modBig(d, p)), dq: unsignedB64(modBig(d, q)), qi: unsignedB64(invMod(q, p)),
        };
        const signer = createSign('sha256').update(message);
        const signature = signer.sign({ key: jwk as any, format: 'jwk' });
        expect(createVerify('sha256').update(message).verify(pubPem, signature)).toBe(true);
        return;
    }
    if (type.startsWith('ecdsa-sha2-')) {
        reader.string();
        const point = reader.string();
        const d = reader.string();
        const size = (point.length - 1) / 2;
        const crv = { 32: 'P-256', 48: 'P-384', 66: 'P-521' }[size]!;
        const jwk = {
            kty: 'EC', crv,
            x: point.subarray(1, 1 + size).toString('base64url'),
            y: point.subarray(1 + size).toString('base64url'),
            d: leftPad(stripLeadingZero(d), size).toString('base64url'),
        };
        const signer = createSign('sha256').update(message);
        const signature = signer.sign({ key: jwk as any, format: 'jwk' });
        expect(createVerify('sha256').update(message).verify(pubPem, signature)).toBe(true);
        return;
    }
    throw new Error(`no signer for ${type}`);
}

const stripLeadingZero = (b: Buffer): Buffer => (b.length > 1 && b[0] === 0 ? b.subarray(1) : b);
const leftPad = (b: Buffer, n: number): Buffer => (b.length >= n ? b : Buffer.concat([Buffer.alloc(n - b.length), b]));
const unsignedB64 = (b: Buffer): string => stripLeadingZero(b).toString('base64url');
const toBig = (b: Buffer): bigint => BigInt('0x' + (stripLeadingZero(b).toString('hex') || '0'));
const fromBig = (v: bigint): Buffer => {
    let hex = v.toString(16);
    if (hex.length % 2) hex = '0' + hex;
    return Buffer.from(hex, 'hex');
};
const modBig = (a: Buffer, m: Buffer): Buffer => fromBig(toBig(a) % (toBig(m) - 1n));
function invMod(a: Buffer, m: Buffer): Buffer {
    let [g, x, y] = [toBig(a), 1n, 0n];
    let mod = toBig(m);
    const M = mod;
    while (mod !== 0n) {
        const q = g / mod;
        [g, mod] = [mod, g - q * mod];
        [x, y] = [y, x - q * y];
    }
    return fromBig(((x % M) + M) % M);
}

// The public key ssh-keygen wrote, rebuilt from the .pub blob so the
// signature check is against the reference, never against what the parser
// itself produced
function publicKeyFromManifest(name: string): KeyObject {
    const blob = Buffer.from(manifest[name].publicBase64, 'base64');
    const reader = new WireReader(blob);
    const type = reader.text();
    if (type === 'ssh-ed25519') {
        const pk = reader.string();
        const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pk]);
        return createPublicKey({ key: spki, format: 'der', type: 'spki' });
    }
    if (type === 'ssh-rsa') {
        const e = reader.string();
        const n = reader.string();
        return createPublicKey({ key: { kty: 'RSA', n: unsignedB64(n), e: unsignedB64(e) } as any, format: 'jwk' });
    }
    const curve = reader.text();
    const point = reader.string();
    const size = (point.length - 1) / 2;
    const crv = { nistp256: 'P-256', nistp384: 'P-384', nistp521: 'P-521' }[curve]!;
    return createPublicKey({
        key: { kty: 'EC', crv, x: point.subarray(1, 1 + size).toString('base64url'), y: point.subarray(1 + size).toString('base64url') } as any,
        format: 'jwk',
    });
}

describe('private key parsing', () => {
    const cases: Array<[string, string]> = [
        ['ed25519_plain', ''],
        ['ed25519_enc', PASSPHRASE],
        ['ed25519_enc_default', PASSPHRASE],
        ['ed25519_gcm', PASSPHRASE],
        ['ed25519_cbc', PASSPHRASE],
        ['rsa_openssh', ''],
        ['rsa_pem', ''],
        ['rsa_pem_enc', PASSPHRASE],
        ['rsa_pkcs8', ''],
        ['ecdsa256_enc', PASSPHRASE],
        ['ecdsa384_pem', ''],
        ['ecdsa521_pkcs8_enc', PASSPHRASE],
        ['ed25519_pkcs8', ''],
    ];

    for (const [name, passphrase] of cases) {
        it(`reads ${name} to the public key ssh-keygen wrote, and the private half signs`, async () => {
            const key = await parsePrivateKey(load(name), utf8(passphrase));
            expect(key.type).toBe(manifest[name].type);
            expect(key.publicBlob.toString('base64')).toBe(manifest[name].publicBase64);
            expect(key.fingerprint).toBe(manifest[name].fingerprint);
            expect(key.encrypted).toBe(passphrase !== '');
            assertSigns(name, key.privateParts, key.type);
        });
    }

    it('keeps the comment from an OpenSSH file and has none for PEM', async () => {
        expect((await parsePrivateKey(load('ed25519_plain'))).comment).toBe('vigil-test');
        expect((await parsePrivateKey(load('ed25519_enc'), utf8(PASSPHRASE))).comment).toBe('vigil-enc');
        expect((await parsePrivateKey(load('rsa_pem'))).comment).toBe('');
    });

    it('tells a missing passphrase from a wrong one', async () => {
        for (const name of ['ed25519_enc', 'ed25519_gcm', 'rsa_pem_enc', 'ecdsa521_pkcs8_enc']) {
            await expect(parsePrivateKey(load(name), utf8(''))).rejects.toThrow(expect.objectContaining({ code: 'passphrase' }));
            await expect(parsePrivateKey(load(name), utf8('wrong'))).rejects.toThrow(expect.objectContaining({ code: 'passphrase' }));
        }
    });

    it('refuses what it cannot handle with a reason rather than garbage', async () => {
        await expect(parsePrivateKey(load('ed25519_chacha'), utf8(PASSPHRASE))).rejects.toThrow(expect.objectContaining({ code: 'unsupported' }));
        await expect(parsePrivateKey(Buffer.from('PuTTY-User-Key-File-3: ssh-ed25519\n'))).rejects.toThrow(expect.objectContaining({ code: 'unsupported' }));
        await expect(parsePrivateKey(Buffer.from('hello'))).rejects.toThrow(SshKeyError);
        await expect(parsePrivateKey(Buffer.from('-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n')))
            .rejects.toThrow(expect.objectContaining({ code: 'format' }));
        await expect(parsePrivateKey(load('ed25519_plain.pub'))).rejects.toThrow(expect.objectContaining({ code: 'format' }));
    });

    // The PEM extractor used to be a regex whose lazy body backtracked
    // quadratically: a file of repeated banners with no END rescanned to the
    // end of the input from each one. At the 1 MiB an attachment may be
    // (ipc.ts MAX_KEY_BYTES) that measured 19 seconds per call, in the main
    // process, and selecting the entry is enough to fire it
    it('refuses a file of repeated banners without stalling', async () => {
        const banner = '-----BEGIN OPENSSH PRIVATE KEY-----';
        const bytes = Buffer.from(banner.repeat(Math.floor((1024 * 1024) / banner.length)));
        const started = Date.now();
        await expect(parsePrivateKey(bytes)).rejects.toThrow(expect.objectContaining({ code: 'format' }));
        await expect(readPublicInfo(bytes)).rejects.toThrow(expect.objectContaining({ code: 'format' }));
        // Generous next to the 19 seconds this used to take, and far enough
        // under it that a return of the backtracking cannot pass
        expect(Date.now() - started).toBeLessThan(1000);
    });

    it('refuses a KDF round count it cannot afford, at once', async () => {
        // The bcrypt round count sits in the file's kdf options. One flipped
        // byte there (which the fuzz suite eventually produced) asks for
        // billions of rounds, and the parser would sit in the KDF for years
        const text = Buffer.from(load('ed25519_enc')).toString('latin1');
        const lines = text.split('\n');
        const raw = Buffer.from(lines.filter(l => l && !l.startsWith('-----')).join(''), 'base64');
        const reader = new WireReader(raw, 'openssh-key-v1\0'.length);
        reader.text(); reader.text(); // cipher, kdf
        // kdf options: string salt, u32 rounds
        const optionsStart = raw.length - reader.remaining + 4;
        const roundsAt = optionsStart + 4 + raw.readUInt32BE(optionsStart);
        expect(raw.readUInt32BE(roundsAt)).toBe(4);
        const withRounds = (rounds: number) => {
            const patched = Buffer.from(raw);
            patched.writeUInt32BE(rounds, roundsAt);
            const body = patched.toString('base64').match(/.{1,70}/g)!.join('\n');
            return Buffer.from(`-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----\n`);
        };
        for (const rounds of [4227858436, 1025, 0]) {
            const start = performance.now();
            await expect(parsePrivateKey(withRounds(rounds), utf8(PASSPHRASE))).rejects.toThrow(expect.objectContaining({ code: 'unsupported' }));
            expect(performance.now() - start).toBeLessThan(200);
        }
        // Rewritten with its real count, the file still opens
        expect((await parsePrivateKey(withRounds(4), utf8(PASSPHRASE))).type).toBe('ssh-ed25519');
    });

    // The derivation runs in the main process, where holding the thread for
    // its whole length stops every window, dialog, vault watcher and browser
    // socket until it finishes: a second and a half for a key written with
    // `ssh-keygen -a 100`, sixteen for one at the round cap. bcryptPbkdf hands
    // the event loop back between rounds instead, so the longest the process
    // is unavailable is one hash. This fixture carries 4 rounds over two
    // output blocks, so the derivation yields six times; a straight-through
    // one yields not at all
    it('hands the event loop back while deriving the key', async () => {
        let turns = 0;
        let deriving = true;
        const count = () => {
            if (!deriving) return;
            turns++;
            setImmediate(count);
        };
        setImmediate(count);
        await parsePrivateKey(load('ed25519_enc'), utf8(PASSPHRASE));
        deriving = false;
        expect(turns).toBeGreaterThanOrEqual(3);
    });

    // The blob in the header is outside the ciphertext, so on an encrypted key
    // anyone can rewrite it without the passphrase. It names the key in the UI
    // and is what removal sends to the agent, so a file whose halves disagree
    // would load one key and account for another
    it('refuses a file whose header names a different key than its private half', async () => {
        const text = Buffer.from(load('ed25519_enc')).toString('latin1');
        const raw = Buffer.from(text.split('\n').filter(l => l && !l.startsWith('-----')).join(''), 'base64');
        const reader = new WireReader(raw, 'openssh-key-v1\0'.length);
        reader.text(); reader.text(); reader.string(); reader.u32(); // cipher, kdf, options, nkeys
        // Last byte of the public blob: the ed25519 point the header claims
        const blobEnd = raw.length - reader.remaining + 4 + raw.readUInt32BE(raw.length - reader.remaining) - 1;
        const patched = Buffer.from(raw);
        patched[blobEnd] ^= 0x01;
        const body = patched.toString('base64').match(/.{1,70}/g)!.join('\n');
        const file = Buffer.from(`-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----\n`);

        await expect(parsePrivateKey(file, utf8(PASSPHRASE))).rejects.toThrow(expect.objectContaining({ code: 'format' }));
        // The untouched file still opens, so the check is reading the tamper
        // rather than refusing the fixture
        expect((await parsePrivateKey(load('ed25519_enc'), utf8(PASSPHRASE))).fingerprint)
            .toBe(manifest.ed25519_enc.fingerprint);
    });

    // DSA was accepted in OpenSSH form while fromKeyObject refused it in PEM
    // form, so the same key was supported or not depending on how it was
    // written. ssh-dss is capped at 1024 bits with SHA-1 by the protocol and
    // is gone from current OpenSSH entirely (`ssh -Q key` does not list it),
    // so the agent would reject whatever was handed to it. Refused in both
    // paths now, with the same words. No fixture: ssh-keygen will not make one
    it('refuses a DSA key in either format, and says the same thing for both', async () => {
        const part = (byte: number, length: number) => Buffer.alloc(length, byte);
        const [p, q, g, y, x] = [part(0x11, 32), part(0x22, 20), part(0x33, 32), part(0x44, 32), part(0x55, 20)];
        const publicBlob = Buffer.concat([wireString('ssh-dss'), ...[p, q, g, y].map(wireString)]);
        const check = Buffer.alloc(4, 0x7a);
        const privateSection = Buffer.concat([
            check, check, wireString('ssh-dss'),
            ...[p, q, g, y, x].map(wireString), wireString('vigil-test'),
        ]);
        const raw = Buffer.concat([
            Buffer.from('openssh-key-v1\0', 'latin1'),
            wireString('none'), wireString('none'), wireString(''), wireU32(1),
            wireString(publicBlob), wireString(privateSection),
        ]);
        const body = raw.toString('base64').match(/.{1,70}/g)!.join('\n');
        const file = Buffer.from(`-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----\n`);

        const refusesDsa = async (run: () => Promise<unknown>) => {
            await expect(run()).rejects.toThrow(expect.objectContaining({ code: 'unsupported' }));
            await expect(run()).rejects.toThrow('DSA keys are not supported');
        };
        await refusesDsa(() => parsePrivateKey(file));
        // The public half alone is refused too, so the panel does not name a
        // key that cannot be loaded
        await refusesDsa(() => readPublicInfo(file));
    });

    it('reads the public half of an encrypted OpenSSH key without the passphrase', async () => {
        const info = await readPublicInfo(load('ed25519_enc'));
        expect(info).toEqual({ type: 'ssh-ed25519', fingerprint: manifest.ed25519_enc.fingerprint, comment: '', encrypted: true });
        const plain = await readPublicInfo(load('ed25519_plain'));
        expect(plain).toEqual({ type: 'ssh-ed25519', fingerprint: manifest.ed25519_plain.fingerprint, comment: 'vigil-test', encrypted: false });
        // An encrypted PEM gives nothing away
        expect(await readPublicInfo(load('rsa_pem_enc'))).toEqual({ type: '', fingerprint: '', comment: '', encrypted: true });
        expect((await readPublicInfo(load('ecdsa384_pem'))).fingerprint).toBe(manifest.ecdsa384_pem.fingerprint);
    });

    it('recognises key files by their header', () => {
        for (const name of ['ed25519_plain', 'rsa_pem', 'rsa_pem_enc', 'ecdsa521_pkcs8_enc', 'ed25519_pkcs8']) {
            expect(looksLikePrivateKey(load(name))).toBe(true);
        }
        expect(looksLikePrivateKey(load('rsa_pem.pub'))).toBe(false);
        expect(looksLikePrivateKey(Buffer.from([0, 1, 2, 3]))).toBe(false);
    });

    it('encodes mpints the way the agent reads them', () => {
        expect(wireMpint(Buffer.from([0x00, 0x00, 0x7f])).toString('hex')).toBe('000000017f');
        expect(wireMpint(Buffer.from([0x80])).toString('hex')).toBe('000000020080');
        expect(wireMpint(Buffer.from([0x00])).toString('hex')).toBe('00000000');
        expect(wireString('ab').toString('hex')).toBe('000000026162');
    });
});
