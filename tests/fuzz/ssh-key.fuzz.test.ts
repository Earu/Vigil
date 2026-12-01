import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import fs from 'fs';
import path from 'path';
import { parsePrivateKey, readPublicInfo, looksLikePrivateKey, publicBlobOf, decodeBase64, SshKeyError, WireReader, wireString } from '../../electron/src/ssh-key';
import { settings, anyText, bytes } from './fuzz';

// The key parser reads attachment bytes straight out of a vault, which may
// have been written by anything. Whatever it is handed, it must answer with
// an SshKeyError or a key, never a crash or a hang, and a wrong passphrase
// must never yield a key.

const FIXTURES = path.join(__dirname, '..', 'fixtures', 'ssh');
const fixture = (name: string) => new Uint8Array(fs.readFileSync(path.join(FIXTURES, name)));
const OPENSSH = fixture('ed25519_enc');
const PEM = fixture('rsa_pem');
const PASSPHRASE = 'correct horse';
const utf8 = (text: string) => new TextEncoder().encode(text);

// The parse is async because the KDF yields between rounds (ssh-key.ts), so
// a refusal arrives as a rejection; anything else reaching here is the crash
// this suite exists to catch
const onlySshKeyErrors = async (work: () => Promise<unknown>) => {
    try {
        await work();
    } catch (error) {
        expect(error).toBeInstanceOf(SshKeyError);
    }
};

describe('private key parsing under fuzz', () => {
    it('answers arbitrary bytes and text with a key or an SshKeyError', async () => {
        await fc.assert(fc.asyncProperty(fc.oneof(bytes(2048), anyText().map(utf8)), anyText().map(utf8), async (data, passphrase) => {
            await onlySshKeyErrors(() => parsePrivateKey(data, passphrase));
            await onlySshKeyErrors(() => readPublicInfo(data));
            await onlySshKeyErrors(() => publicBlobOf(data, passphrase));
            expect(typeof looksLikePrivateKey(data)).toBe('boolean');
        }), settings());
    });

    it('survives a real key with bytes flipped, truncated or inserted', async () => {
        const mutate = fc.tuple(fc.constantFrom(OPENSSH, PEM), fc.array(fc.tuple(fc.nat(2000), fc.nat(255)), { maxLength: 8 }), fc.nat(2000))
            .map(([base, flips, cut]) => {
                const out = new Uint8Array(base.subarray(0, Math.max(1, Math.min(base.length, cut + 1))));
                for (const [at, value] of flips) if (at < out.length) out[at] = value;
                return out;
            });
        await fc.assert(fc.asyncProperty(mutate, fc.constantFrom('', PASSPHRASE, 'wrong').map(utf8), async (data, passphrase) => {
            await onlySshKeyErrors(() => parsePrivateKey(data, passphrase));
            await onlySshKeyErrors(() => readPublicInfo(data));
        }), settings());
    });

    it('never opens an encrypted key with anything but its passphrase', async () => {
        await fc.assert(fc.asyncProperty(anyText().filter(t => t !== PASSPHRASE), async (passphrase) => {
            await expect(parsePrivateKey(OPENSSH, utf8(passphrase))).rejects.toThrow(SshKeyError);
        }), settings({ numRuns: 40 }));
    });

    // The PEM body is decoded by hand so the key never becomes a string; it
    // has to agree with Node's decoder on whatever sits between the banners
    it('decodes base64 exactly as Node does on the filtered text', () => {
        const base64ish = fc.array(fc.constantFrom(
            ...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\n\r \t-_.!'.split(''),
        ), { maxLength: 300 }).map(chars => chars.join(''));
        fc.assert(fc.property(fc.oneof(base64ish, anyText()), (text) => {
            const filtered = text.replace(/[^A-Za-z0-9+/=]/g, '');
            const source = Buffer.from(text, 'utf8');
            if (!filtered) {
                expect(() => decodeBase64(source)).toThrow(SshKeyError);
                return;
            }
            expect(decodeBase64(source).equals(Buffer.from(filtered, 'base64'))).toBe(true);
        }), settings());
    });

    it('wire helpers round trip any byte string', () => {
        fc.assert(fc.property(bytes(256), (data) => {
            const reader = new WireReader(wireString(Buffer.from(data)));
            expect(Buffer.from(reader.string())).toEqual(Buffer.from(data));
            expect(reader.remaining).toBe(0);
        }), settings());
    });
});
