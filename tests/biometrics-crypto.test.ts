import { describe, it, expect } from 'vitest';
import { randomBytes } from 'crypto';
import {
    isV3Blob,
    makeChallenge,
    sealWithKeychainKey,
    openWithKeychainKey,
    isV4Blob,
    deriveKeyWithEntropy,
    sealPasswordV4,
    challengeFromV4Blob,
    openPasswordV4,
    usingKey,
} from '../electron/src/biometrics-crypto';

const utf8 = (text: string) => new TextEncoder().encode(text);

describe('usingKey', () => {
    it('wipes the key after use, and after a throw', () => {
        const key = randomBytes(32);
        expect(usingKey(key, used => used.length)).toBe(32);
        expect(key.every(byte => byte === 0)).toBe(true);

        const other = randomBytes(32);
        expect(() => usingKey(other, () => { throw new Error('boom'); })).toThrow('boom');
        expect(other.every(byte => byte === 0)).toBe(true);
    });

    // A release opens the session copy and may re-seal it persistently with
    // the same key material, so the codecs wipe only what they derive
    it('leaves the key a caller passed intact', () => {
        const keychainKey = randomBytes(32);
        const copy = Buffer.from(keychainKey);
        openWithKeychainKey(sealWithKeychainKey(utf8('pw'), keychainKey), keychainKey);
        expect(keychainKey.equals(copy)).toBe(true);
    });
});

describe('biometrics sealing (v3, Touch ID keychain)', () => {
    it('round-trips a password under the keychain key', () => {
        const keychainKey = randomBytes(32);
        const blob = sealWithKeychainKey(utf8('correct horse battery staple'), keychainKey);

        expect(isV3Blob(blob)).toBe(true);
        expect(openWithKeychainKey(blob, keychainKey).toString()).toBe('correct horse battery staple');
    });

    it('rejects a wrong key (the keychain item was replaced)', () => {
        const blob = sealWithKeychainKey(utf8('pw'), randomBytes(32));
        expect(() => openWithKeychainKey(blob, randomBytes(32))).toThrow();
    });

    it('rejects a tampered blob rather than returning garbage', () => {
        const keychainKey = randomBytes(32);
        const blob = sealWithKeychainKey(utf8('pw'), keychainKey);
        const raw = Buffer.from(blob.slice(3), 'base64');
        raw[raw.length - 1] ^= 0xff;
        expect(() => openWithKeychainKey('v3:' + raw.toString('base64'), keychainKey)).toThrow();
    });

    it('rejects a truncated blob', () => {
        expect(() => openWithKeychainKey('v3:' + randomBytes(8).toString('base64'), randomBytes(32)))
            .toThrow('Malformed biometric blob');
    });

    it('uses a fresh IV per seal, so the same password never repeats a blob', () => {
        const keychainKey = randomBytes(32);
        expect(sealWithKeychainKey(utf8('pw'), keychainKey)).not.toBe(sealWithKeychainKey(utf8('pw'), keychainKey));
    });

    // The two schemes are told apart by prefix alone, and a blob must never
    // be handed to the other platform's opener
    it('keeps the two blob formats distinguishable', () => {
        const v4 = sealPasswordV4(utf8('pw'), makeChallenge(), deriveKeyWithEntropy(randomBytes(256), randomBytes(32)));
        expect(isV3Blob(v4)).toBe(false);
        expect(isV4Blob(sealWithKeychainKey(utf8('pw'), randomBytes(32)))).toBe(false);
    });
});

describe('biometrics sealing (v4, Hello signature + DPAPI entropy)', () => {
    it('round-trips a password', () => {
        const challenge = makeChallenge();
        const key = deriveKeyWithEntropy(randomBytes(256), randomBytes(32));
        const blob = sealPasswordV4(utf8('correct horse battery staple'), challenge, key);

        expect(isV4Blob(blob)).toBe(true);
        expect(challengeFromV4Blob(blob).equals(challenge)).toBe(true);
        expect(openPasswordV4(blob, key).toString()).toBe('correct horse battery staple');
    });

    it('neither input alone derives the key', () => {
        const signature = randomBytes(256);
        const entropy = randomBytes(32);
        const key = deriveKeyWithEntropy(signature, entropy);

        // Same signature, different entropy: unrelated key (this is what the
        // DPAPI half buys over v2)
        expect(key.equals(deriveKeyWithEntropy(signature, randomBytes(32)))).toBe(false);
        // Same entropy, different signature: unrelated key
        expect(key.equals(deriveKeyWithEntropy(randomBytes(256), entropy))).toBe(false);
        // Both inputs equal: deterministic
        expect(key.equals(deriveKeyWithEntropy(Buffer.from(signature), Buffer.from(entropy)))).toBe(true);
    });

    it('rejects a wrong key', () => {
        const blob = sealPasswordV4(utf8('pw'), makeChallenge(), deriveKeyWithEntropy(randomBytes(256), randomBytes(32)));
        expect(() => openPasswordV4(blob, deriveKeyWithEntropy(randomBytes(256), randomBytes(32)))).toThrow();
    });
});

describe('session envelope', async () => {
    const c = await import('../electron/src/biometrics-crypto');
    const signature = Buffer.alloc(256, 7);
    const salt = Buffer.alloc(32, 1);

    it('round-trips under the key the signature and salt derive', () => {
        const challenge = c.makeChallenge();
        const sealed = c.sealPasswordSession(utf8('hunter2'), challenge, c.deriveSessionKey(signature, salt));
        expect(sealed.startsWith('session:')).toBe(true);
        expect(c.challengeFromSessionBlob(sealed)).toEqual(challenge);
        expect(c.openPasswordSession(sealed, c.deriveSessionKey(signature, salt)).toString()).toBe('hunter2');
    });

    it('opens under neither a different salt nor a different signature', () => {
        const sealed = c.sealPasswordSession(utf8('hunter2'), c.makeChallenge(), c.deriveSessionKey(signature, salt));
        expect(() => c.openPasswordSession(sealed, c.deriveSessionKey(signature, Buffer.alloc(32, 2)))).toThrow();
        expect(() => c.openPasswordSession(sealed, c.deriveSessionKey(Buffer.alloc(256, 8), salt))).toThrow();
    });

    it('derives a key unrelated to the persistent one from the same inputs', () => {
        expect(c.deriveSessionKey(signature, salt)).not.toEqual(c.deriveKeyWithEntropy(signature, salt));
    });
});

describe('mac-session envelope', async () => {
    const c = await import('../electron/src/biometrics-crypto');
    const keychainKey = randomBytes(32);

    it('round-trips under the key the keychain item holds', () => {
        const sealed = c.sealSessionWithKeychainKey(utf8('hunter2'), keychainKey);
        expect(sealed.startsWith('mac-session:')).toBe(true);
        expect(c.openSessionWithKeychainKey(sealed, keychainKey).toString()).toBe('hunter2');
    });

    it('rejects a wrong key (the item was regenerated by a later arming)', () => {
        const sealed = c.sealSessionWithKeychainKey(utf8('hunter2'), keychainKey);
        expect(() => c.openSessionWithKeychainKey(sealed, randomBytes(32))).toThrow();
    });

    // The two macOS scopes read the same keychain item, so the domain
    // separation in the HKDF info is what stops a session copy that somehow
    // reached disk from being opened as a persistent one, and the other way
    it('does not cross-open with the persistent scope on the same key', () => {
        const session = c.sealSessionWithKeychainKey(utf8('hunter2'), keychainKey);
        const persistent = sealWithKeychainKey(utf8('hunter2'), keychainKey);

        expect(isV3Blob(session)).toBe(false);
        expect(session.startsWith('v3:')).toBe(false);
        expect(() => openWithKeychainKey(session, keychainKey)).toThrow();
        expect(() => c.openSessionWithKeychainKey(persistent, keychainKey)).toThrow();
    });

    it('uses a fresh IV per seal, so the same password never repeats a blob', () => {
        expect(c.sealSessionWithKeychainKey(utf8('pw'), keychainKey))
            .not.toBe(c.sealSessionWithKeychainKey(utf8('pw'), keychainKey));
    });

    it('rejects a truncated blob', () => {
        expect(() => c.openSessionWithKeychainKey('mac-session:' + randomBytes(8).toString('base64'), keychainKey))
            .toThrow('Malformed biometric blob');
    });
});
