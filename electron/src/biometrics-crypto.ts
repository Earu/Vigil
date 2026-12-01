import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'crypto';

// Sealing for biometric-protected master passwords.
//
// Exactly one live format per platform; a blob in any older format is
// discarded at read and the user re-enables. These are convenience secrets
// (a sealed copy of a password the user knows), so "migration" for them is
// a reset, not a compatibility reader that lives forever.
//
// v3 (macOS, "require master password after restart" off): the AES key is
// derived from a random 32-byte value that lives in a biometry-gated keychain
// item, so releasing it costs a Touch ID (or device passcode) check enforced
// by the OS. Nothing on disk derives the key. Same envelope as v4 minus the
// challenge, because the wrapping key is stored rather than reconstructed.
//
// mac-session (macOS, "require master password after restart", the default):
// the v3 envelope held in process memory only, never written anywhere, under
// a wrapping key generated fresh at every arming. Two independent barriers
// instead of v3's one: reading the ciphertext takes a read of this process's
// memory, which task_for_pid and DYLD_INSERT_LIBRARIES both refuse against a
// hardened, notarized build carrying neither get-task-allow nor
// disable-library-validation, and the ciphertext is then still sealed to a
// keychain item no other code identity can ask for. What it closes that v3
// does not is prompt phishing: v3's blob is on disk, so a habituated Touch ID
// (or "macOS needs your password") dialog is enough on its own, at any time,
// with Vigil not even running. A restart takes the ciphertext away entirely.
// (KeePassXC's TouchID quick unlock is this model, session scope included.)
//
// session (Windows, "require master password after restart"): the same
// envelope as v4, held in process memory only, never written anywhere. The
// HKDF salt is a random value kept beside the ciphertext in memory and the
// key is the Hello signature over the challenge, so reading this process's
// memory (a debugger, a crash dump, swap) yields ciphertext and a challenge:
// releasing the password still takes a live Hello signature, and a restart
// takes even that away. This is KeePassXC's Windows Hello quick-unlock model.
// The memory read is free on Windows, so session scope buys exposure duration
// there; on macOS it is a denial as well.
//
// v4 (Windows): the AES key is HKDF of a Windows Hello signature over a
// random challenge stored alongside the ciphertext, with a DPAPI-protected
// random entropy value as the salt. The RSA PKCS#1 v1.5 signature is
// deterministic and re-derivable, but producing it requires a live Hello
// verification: the key never exists on disk. The entropy means the
// signature alone no longer derives the key either. Against
// same-user malware phishing a Hello prompt this only adds one more store to
// read; what it actually closes is every path that reaches the Credential
// Manager blob without user-context code execution (credential roaming,
// backup exfiltration, cross-user reads). The real defense against prompt
// phishing is the session-scoped mode in biometrics.ts, which writes no
// persistent blob at all.

const V3_PREFIX = 'v3:';
const V4_PREFIX = 'v4:';
const SESSION_PREFIX = 'session:';
const MAC_SESSION_PREFIX = 'mac-session:';
const CHALLENGE_LENGTH = 32;
const IV_LENGTH = 16;
const TAG_LENGTH = 16;

export function isV3Blob(blob: string): boolean {
    return blob.startsWith(V3_PREFIX);
}

export function isV4Blob(blob: string): boolean {
    return blob.startsWith(V4_PREFIX);
}

export function makeChallenge(): Buffer {
    return randomBytes(CHALLENGE_LENGTH);
}

// v4: the entropy is the HKDF salt, so the same signature under different
// entropy derives unrelated keys, and neither input alone derives anything
export function deriveKeyWithEntropy(signature: Buffer, entropy: Buffer): Buffer {
    return Buffer.from(hkdfSync('sha256', signature, entropy, 'vigil-biometric-v4', 32));
}

// The password and everything that opens it are bytes, never strings: a
// string cannot be wiped, and the main process can outlive every window
// (tray). Keys derived here are zeroed once used; a caller wipes what it
// passed in and what it got back
export function usingKey<T>(key: Buffer, use: (key: Buffer) => T): T {
    try {
        return use(key);
    } finally {
        key.fill(0);
    }
}

// GCM hands the plaintext out of update() before final() has checked the
// tag, so the output of a forged blob is wiped rather than left behind
function decrypt(key: Buffer, iv: Buffer, tag: Buffer, encrypted: Buffer): Buffer {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const plain = decipher.update(encrypted);
    try {
        decipher.final();
    } catch (error) {
        plain.fill(0);
        throw error;
    }
    return plain;
}

function sealWithPrefix(prefix: string, password: Uint8Array, challenge: Buffer, key: Buffer): string {
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(password), cipher.final()]);
    const tag = cipher.getAuthTag();
    return prefix + Buffer.concat([challenge, iv, tag, encrypted]).toString('base64');
}

function challengeWithPrefix(prefix: string, blob: string): Buffer {
    const data = Buffer.from(blob.slice(prefix.length), 'base64');
    if (data.length < CHALLENGE_LENGTH + IV_LENGTH + TAG_LENGTH) {
        throw new Error('Malformed biometric blob');
    }
    return data.subarray(0, CHALLENGE_LENGTH);
}

function openWithPrefix(prefix: string, blob: string, key: Buffer): Buffer {
    const data = Buffer.from(blob.slice(prefix.length), 'base64');
    if (data.length < CHALLENGE_LENGTH + IV_LENGTH + TAG_LENGTH) {
        throw new Error('Malformed biometric blob');
    }
    const iv = data.subarray(CHALLENGE_LENGTH, CHALLENGE_LENGTH + IV_LENGTH);
    const tag = data.subarray(CHALLENGE_LENGTH + IV_LENGTH, CHALLENGE_LENGTH + IV_LENGTH + TAG_LENGTH);
    const encrypted = data.subarray(CHALLENGE_LENGTH + IV_LENGTH + TAG_LENGTH);
    return decrypt(key, iv, tag, encrypted);
}

export function sealPasswordV4(password: Uint8Array, challenge: Buffer, key: Buffer): string {
    return sealWithPrefix(V4_PREFIX, password, challenge, key);
}

export function challengeFromV4Blob(blob: string): Buffer {
    return challengeWithPrefix(V4_PREFIX, blob);
}

export function openPasswordV4(blob: string, key: Buffer): Buffer {
    return openWithPrefix(V4_PREFIX, blob, key);
}

// session: the salt is random per arming and lives only in memory, so the
// signature alone (deterministic, re-derivable after any Hello prompt)
// derives nothing without it, and the sealed copy dies with the process
export function deriveSessionKey(signature: Buffer, salt: Buffer): Buffer {
    return Buffer.from(hkdfSync('sha256', signature, salt, 'vigil-biometric-session', 32));
}

export function sealPasswordSession(password: Uint8Array, challenge: Buffer, key: Buffer): string {
    return sealWithPrefix(SESSION_PREFIX, password, challenge, key);
}

export function challengeFromSessionBlob(blob: string): Buffer {
    return challengeWithPrefix(SESSION_PREFIX, blob);
}

export function openPasswordSession(blob: string, key: Buffer): Buffer {
    return openWithPrefix(SESSION_PREFIX, blob, key);
}

// v3 and mac-session: seal under a key that only a passed biometric check can
// produce. The keychain value is run through HKDF rather than used directly,
// so the AES key is domain separated from whatever else that secret might
// gate, and the two scopes derive different keys from the same item: a blob
// cannot be moved between them, so a session copy that somehow reached disk
// is unreadable rather than quietly persistent
function keychainAesKey(keychainKey: Buffer, info: string): Buffer {
    return Buffer.from(hkdfSync('sha256', keychainKey, Buffer.alloc(0), info, 32));
}

function sealKeychain(prefix: string, info: string, password: Uint8Array, keychainKey: Buffer): string {
    return usingKey(keychainAesKey(keychainKey, info), key => {
        const iv = randomBytes(IV_LENGTH);
        const cipher = createCipheriv('aes-256-gcm', key, iv);
        const encrypted = Buffer.concat([cipher.update(password), cipher.final()]);
        const tag = cipher.getAuthTag();
        return prefix + Buffer.concat([iv, tag, encrypted]).toString('base64');
    });
}

function openKeychain(prefix: string, info: string, blob: string, keychainKey: Buffer): Buffer {
    const data = Buffer.from(blob.slice(prefix.length), 'base64');
    if (data.length < IV_LENGTH + TAG_LENGTH) {
        throw new Error('Malformed biometric blob');
    }
    const iv = data.subarray(0, IV_LENGTH);
    const tag = data.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
    const encrypted = data.subarray(IV_LENGTH + TAG_LENGTH);
    return usingKey(keychainAesKey(keychainKey, info), key => decrypt(key, iv, tag, encrypted));
}

export function sealWithKeychainKey(password: Uint8Array, keychainKey: Buffer): string {
    return sealKeychain(V3_PREFIX, 'vigil-biometric-v3', password, keychainKey);
}

export function openWithKeychainKey(blob: string, keychainKey: Buffer): Buffer {
    return openKeychain(V3_PREFIX, 'vigil-biometric-v3', blob, keychainKey);
}

const PIN_PREFIX = 'pin1:';
const PIN_SESSION_PREFIX = 'pin-session:';

function pinKey(shared: Buffer, ephemeralPublic: Buffer, info: string): Buffer {
    return Buffer.from(hkdfSync('sha256', shared, ephemeralPublic, info, 32));
}

export function isPinBlob(blob: string): boolean {
    return blob.startsWith(PIN_PREFIX);
}

export function sealPinPassword(password: Uint8Array, ephemeralPublic: Buffer, shared: Buffer): string {
    return usingKey(pinKey(shared, ephemeralPublic, 'vigil-pin-v1'), key => sealWithPrefix(PIN_PREFIX, password, ephemeralPublic, key));
}

export function pinBindingFromBlob(blob: string): Buffer {
    return challengeWithPrefix(PIN_PREFIX, blob);
}

export function openPinPassword(blob: string, shared: Buffer): Buffer {
    return usingKey(pinKey(shared, pinBindingFromBlob(blob), 'vigil-pin-v1'), key => openWithPrefix(PIN_PREFIX, blob, key));
}

export function sealPinSession(password: Uint8Array, ephemeralPublic: Buffer, shared: Buffer): string {
    return usingKey(pinKey(shared, ephemeralPublic, 'vigil-pin-session'), key => sealWithPrefix(PIN_SESSION_PREFIX, password, ephemeralPublic, key));
}

export function pinSessionBinding(blob: string): Buffer {
    return challengeWithPrefix(PIN_SESSION_PREFIX, blob);
}

export function openPinSession(blob: string, shared: Buffer): Buffer {
    return usingKey(pinKey(shared, pinSessionBinding(blob), 'vigil-pin-session'), key => openWithPrefix(PIN_SESSION_PREFIX, blob, key));
}

export function sealSessionWithKeychainKey(password: Uint8Array, keychainKey: Buffer): string {
    return sealKeychain(MAC_SESSION_PREFIX, 'vigil-biometric-mac-session', password, keychainKey);
}

export function openSessionWithKeychainKey(blob: string, keychainKey: Buffer): Buffer {
    return openKeychain(MAC_SESSION_PREFIX, 'vigil-biometric-mac-session', blob, keychainKey);
}
