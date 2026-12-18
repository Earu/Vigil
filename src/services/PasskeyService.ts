import * as kdbxweb from 'kdbxweb';
import { KeepassDatabaseService } from './KeepassDatabaseService';
import { isPublicSuffix, loadSuffixList } from './PublicSuffix';

// WebAuthn authenticator for the KeePassXC-Browser passkeys protocol
// (passkeys-register / passkeys-get). Response shapes, entry attributes and
// crypto choices mirror KeePassXC (BrowserPasskeys.cpp) so databases stay
// interchangeable: ES256/RS256/Ed25519 keys stored as PKCS#8 PEM in
// KPEX_PASSKEY_* attributes, "none" attestation, DER ECDSA signatures,
// zero signature counter, KeePassXC's AAGUID.

export const PASSKEY_ATTRIBUTES = {
    username: 'KPEX_PASSKEY_USERNAME',
    credentialId: 'KPEX_PASSKEY_CREDENTIAL_ID',
    privateKeyPem: 'KPEX_PASSKEY_PRIVATE_KEY_PEM',
    relyingParty: 'KPEX_PASSKEY_RELYING_PARTY',
    userHandle: 'KPEX_PASSKEY_USER_HANDLE',
    // Written by StrongBox instead of credentialId; read for compatibility
    generatedUserId: 'KPEX_PASSKEY_GENERATED_USER_ID',
    flagBe: 'KPEX_PASSKEY_FLAG_BE',
    flagBs: 'KPEX_PASSKEY_FLAG_BS',
} as const;

export const PASSKEYS_GROUP_NAME = 'Passkeys';

export const NEW_ENTRY_TARGET = 'new';

export interface PasskeyTarget {
    uuid: string;
    title: string;
    username: string;
    host: string;
    passkey?: { relyingParty: string; username: string };
}

export interface PasskeyTargets {
    suggestions: PasskeyTarget[];
    selected: string;
    sameAccount?: string;
}

const MAX_SUGGESTIONS = 8;
const MAX_SEARCH_RESULTS = 20;

// KeePassXC's AAGUID, so relying parties see the same authenticator model
const AAGUID_HEX = 'fdb141b25d84443e8a354698c205a502';

export const PASSKEY_ERRORS = {
    NO_LOGINS_FOUND: 15,
    CREDENTIAL_IS_EXCLUDED: 21,
    REQUEST_CANCELED: 22,
    EMPTY_PUBLIC_KEY: 24,
    ORIGIN_NOT_ALLOWED: 26,
    DOMAIN_IS_NOT_VALID: 27,
    DOMAIN_RPID_MISMATCH: 28,
    NO_SUPPORTED_ALGORITHMS: 29,
    WAIT_FOR_LIFETIMER: 30,
    UNKNOWN_ERROR: 31,
    INVALID_CHALLENGE: 32,
    INVALID_USER_ID: 33,
} as const;

const ES256 = -7;
const EDDSA = -8;
const RS256 = -257;

// ---- encoding helpers ----

// Chunked: spreading the whole array into fromCharCode overflows the call
// stack somewhere past 130k arguments, and the clientDataJSON these encode
// carries a challenge whose length the calling page chooses. Same reason
// BreachCacheCrypto.toBase64 is written this way
const base64 = (bytes: Uint8Array): string => {
    const CHUNK = 0x8000;
    let binary = '';
    for (let i = 0; i < bytes.length; i += CHUNK) {
        binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
    }
    return btoa(binary);
};

export const b64urlEncode = (bytes: Uint8Array): string =>
    base64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');

export const b64urlDecode = (text: string): Uint8Array =>
    Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

// Every value in a ceremony's options comes from the page, which can send a
// shape String() refuses to convert: an object whose toString is not callable
// throws "Cannot convert object to primitive value" rather than returning
// anything. A hostile shape has to read as an invalid request, never as an
// exception thrown out of the middle of a ceremony
const safeString = (value: unknown): string | null => {
    try {
        return String(value);
    } catch {
        return null;
    }
};

// The page names the challenge and WebAuthn sets no maximum on it. Real ones
// are 16 to 64 bytes, so this is far above anything an RP sends, including
// the odd one that packs a signed token in there. The encoders above are what
// make a long challenge safe rather than fatal; this is what keeps a page from
// having Vigil hash, sign and base64 a megabyte on every ceremony
const MAX_CHALLENGE_CHARS = 4096;

// null for a challenge that is missing, unusable, too short or absurd. The
// minimum is the caller's, since only registration insists on one
const challengeText = (value: unknown, minimumChars = 0): string | null => {
    const text = safeString(value);
    if (text === null || text.length < minimumChars || text.length > MAX_CHALLENGE_CHARS) return null;
    return text;
};

// The display text the page supplies: the account name and the RP's name.
// Neither gates anything, so anything that is not text reads as the caller's
// fallback rather than failing the ceremony. Checked here because nothing
// downstream would refuse another shape: the consent dialog renders these,
// and the entry they are written into holds strings.
//
// Typed rather than run through safeString, which is the wrong tool for a
// value someone reads: String() turns most objects into "[object Object]",
// so coercing would title an entry with that instead of the RP it is for.
// A number is taken, as the importers take one for a text field; everything
// else is a page sending something WebAuthn says is a string, and the
// fallback says more than its coercion would. The cap bounds what reaches
// the dialog and the vault, as MAX_CHALLENGE_CHARS bounds what gets signed
const MAX_DISPLAY_CHARS = 128;

const displayText = (value: unknown, fallback = ''): string => {
    if (typeof value === 'string') return value.slice(0, MAX_DISPLAY_CHARS);
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
    return fallback;
};

const hexToBytes = (hex: string): Uint8Array =>
    new Uint8Array(hex.match(/../g)!.map(b => parseInt(b, 16)));

const concat = (...parts: Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) { out.set(part, offset); offset += part.length; }
    return out;
};

const pemEncode = (pkcs8: Uint8Array): string => {
    const body = base64(pkcs8).match(/.{1,64}/g)!.join('\n');
    return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`;
};

const pemDecode = (pem: string): Uint8Array =>
    Uint8Array.from(atob(pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, '').replace(/\s/g, '')), c => c.charCodeAt(0));

// ---- minimal CBOR encoder (definite lengths only, what WebAuthn needs) ----

const cborUint = (majorType: number, value: number): Uint8Array => {
    const mt = majorType << 5;
    if (value < 24) return new Uint8Array([mt | value]);
    if (value < 0x100) return new Uint8Array([mt | 24, value]);
    if (value < 0x10000) return new Uint8Array([mt | 25, value >> 8, value & 0xff]);
    return new Uint8Array([mt | 26, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
};

export const cbor = {
    int(value: number): Uint8Array {
        return value >= 0 ? cborUint(0, value) : cborUint(1, -value - 1);
    },
    bytes(value: Uint8Array): Uint8Array {
        return concat(cborUint(2, value.length), value);
    },
    text(value: string): Uint8Array {
        const utf8 = new TextEncoder().encode(value);
        return concat(cborUint(3, utf8.length), utf8);
    },
    // entries are pre-encoded key/value pairs
    map(entries: Array<[Uint8Array, Uint8Array]>): Uint8Array {
        return concat(cborUint(5, entries.length), ...entries.flatMap(([k, v]) => [k, v]));
    },
};

// ---- WebAuthn structures ----

const sha256 = async (data: Uint8Array): Promise<Uint8Array> =>
    new Uint8Array(await crypto.subtle.digest('SHA-256', data.slice().buffer));

// Backup eligibility and state, per credential. KeePassXC sets both on every
// new passkey and records them in the entry; an entry without the attributes
// predates that and is asserted with both set, as KeePassXC asserts it. macOS
// refuses a provider's credential without them
export interface BackupFlags {
    eligible: boolean;
    state: boolean;
}

const NEW_PASSKEY_BACKUP: BackupFlags = { eligible: true, state: true };

// UP (bit 0), UV (bit 2), BE (bit 3), BS (bit 4), AT (bit 6) when attested
// credential data follows. The browser extension path always claims UV, as
// KeePassXC does; the provider extension claims it only after Touch ID or
// the device password
const flagsByte = (attestedData: boolean, backup: BackupFlags, verified: boolean): number =>
    0x01 | (verified ? 0x04 : 0) | (backup.eligible ? 0x08 : 0) | (backup.state ? 0x10 : 0) | (attestedData ? 0x40 : 0);

const ZERO_COUNTER = new Uint8Array([0, 0, 0, 0]);

async function buildAuthenticatorData(rpId: string, backup: BackupFlags, verified: boolean): Promise<Uint8Array> {
    const rpIdHash = await sha256(new TextEncoder().encode(rpId));
    return concat(rpIdHash, new Uint8Array([flagsByte(false, backup, verified)]), ZERO_COUNTER);
}

async function buildAttestedAuthenticatorData(
    rpId: string, credentialId: Uint8Array, cosePublicKey: Uint8Array, verified: boolean
): Promise<Uint8Array> {
    const rpIdHash = await sha256(new TextEncoder().encode(rpId));
    const credLength = new Uint8Array([credentialId.length >> 8, credentialId.length & 0xff]);
    return concat(rpIdHash, new Uint8Array([flagsByte(true, NEW_PASSKEY_BACKUP, verified)]), ZERO_COUNTER,
        hexToBytes(AAGUID_HEX), credLength, credentialId, cosePublicKey);
}

const buildAttestationObject = (authData: Uint8Array): Uint8Array =>
    cbor.map([
        [cbor.text('fmt'), cbor.text('none')],
        [cbor.text('attStmt'), cbor.map([])],
        [cbor.text('authData'), cbor.bytes(authData)],
    ]);

// Same field order as KeePassXC (QJson serializes keys alphabetically)
const buildClientDataJson = (challenge: string, origin: string, get: boolean): Uint8Array =>
    new TextEncoder().encode(JSON.stringify({
        challenge,
        crossOrigin: false,
        origin,
        type: get ? 'webauthn.get' : 'webauthn.create',
    }));

// ---- key generation and signing ----

interface GeneratedKey {
    cosePublicKey: Uint8Array;
    privateKeyPem: string;
}

async function generateCredentialKey(alg: number): Promise<GeneratedKey> {
    if (alg === ES256) {
        const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
        const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
        // raw = 0x04 || x(32) || y(32)
        const x = raw.slice(1, 33);
        const y = raw.slice(33, 65);
        const cosePublicKey = cbor.map([
            [cbor.int(1), cbor.int(2)],       // kty: EC2
            [cbor.int(3), cbor.int(ES256)],   // alg
            [cbor.int(-1), cbor.int(1)],      // crv: P-256
            [cbor.int(-2), cbor.bytes(x)],
            [cbor.int(-3), cbor.bytes(y)],
        ]);
        const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
        return { cosePublicKey, privateKeyPem: pemEncode(pkcs8) };
    }
    if (alg === RS256) {
        const pair = await crypto.subtle.generateKey({
            name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256',
        }, true, ['sign']);
        const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
        const modulus = b64urlDecode(jwk.n!);
        const exponent = b64urlDecode(jwk.e!);
        const cosePublicKey = cbor.map([
            [cbor.int(1), cbor.int(3)],       // kty: RSA
            [cbor.int(3), cbor.int(RS256)],
            [cbor.int(-1), cbor.bytes(modulus)],
            [cbor.int(-2), cbor.bytes(exponent)],
        ]);
        const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
        return { cosePublicKey, privateKeyPem: pemEncode(pkcs8) };
    }
    if (alg === EDDSA) {
        // Ed25519 support depends on the runtime; callers fall back to ES256
        const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign']) as CryptoKeyPair;
        const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
        const cosePublicKey = cbor.map([
            [cbor.int(1), cbor.int(1)],       // kty: OKP
            [cbor.int(3), cbor.int(EDDSA)],
            [cbor.int(-1), cbor.int(6)],      // crv: Ed25519
            [cbor.int(-2), cbor.bytes(raw)],
        ]);
        const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
        return { cosePublicKey, privateKeyPem: pemEncode(pkcs8) };
    }
    throw new Error(`Unsupported algorithm ${alg}`);
}

// WebCrypto ECDSA signatures are raw r||s; WebAuthn wants an ASN.1 DER sequence
export function ecdsaRawToDer(raw: Uint8Array): Uint8Array {
    const encodeInt = (bytes: Uint8Array): Uint8Array => {
        let start = 0;
        while (start < bytes.length - 1 && bytes[start] === 0) start++;
        let body = bytes.slice(start);
        if (body[0] & 0x80) body = concat(new Uint8Array([0]), body);
        return concat(new Uint8Array([0x02, body.length]), body);
    };
    const half = raw.length / 2;
    const r = encodeInt(raw.slice(0, half));
    const s = encodeInt(raw.slice(half));
    return concat(new Uint8Array([0x30, r.length + s.length]), r, s);
}

async function importPrivateKey(pem: string): Promise<{ key: CryptoKey; alg: number }> {
    const pkcs8 = pemDecode(pem);
    const buffer = pkcs8.slice().buffer;
    try {
        const key = await crypto.subtle.importKey('pkcs8', buffer, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
        return { key, alg: ES256 };
    } catch { /* not P-256 */ }
    try {
        const key = await crypto.subtle.importKey('pkcs8', buffer, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
        return { key, alg: RS256 };
    } catch { /* not RSA */ }
    const key = await crypto.subtle.importKey('pkcs8', buffer, 'Ed25519', false, ['sign']);
    return { key, alg: EDDSA };
}

async function signWebAuthn(pem: string, authData: Uint8Array, clientDataHash: Uint8Array): Promise<Uint8Array> {
    const toSign = concat(authData, clientDataHash).slice().buffer;
    const { key, alg } = await importPrivateKey(pem);
    if (alg === ES256) {
        const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toSign));
        return ecdsaRawToDer(raw);
    }
    if (alg === RS256) {
        return new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, toSign));
    }
    return new Uint8Array(await crypto.subtle.sign('Ed25519', key, toSign));
}

// ---- rpId and origin validation ----

// A DNS name cannot exceed 253 characters, and neither an origin nor an rpId
// that names a real site comes near this. The bound is here because both
// reach the consent dialog as text: the URL parser is happy to give back a
// hostname of any length, so without it a caller can grow the dialog until
// what it asks has scrolled off the top and only the sender's text sits above
// the buttons. Same reason BrowserIntegrationService caps the get-logins url
// and the set-login name
const MAX_HOST_CHARS = 253;

export function effectiveDomain(origin: string): string | null {
    try {
        const host = new URL(origin).hostname.toLowerCase();
        return host && host.length <= MAX_HOST_CHARS ? host : null;
    } catch {
        return null;
    }
}

// Scheme, host and port: what identifies the caller, without the path the
// consent dialog has no use for and no bound on
export const normalizeOrigin = (origin: string): string | null => {
    try {
        return new URL(origin).origin.toLowerCase();
    } catch {
        return null;
    }
};

// The RP ID must equal the origin's domain or be a registrable suffix of it
// (HTML's "is a registrable domain suffix of or is equal to"). A suffix that
// is itself a public suffix is refused: otherwise a site could register a
// credential under "com" and have it offered to every other .com site, and
// the extension intercepts the WebAuthn call before Chromium's own check
// runs, so this is the only place the check happens. KeePassXC does the
// same with its bundled suffix list. Failing that, an rpId is still accepted
// when the caller's origin appears in the RP's related-origins list
// (https://<rpId>/.well-known/webauthn, fetched and validated by the browser
// extension)
export async function validateRpId(
    rpId: string | undefined,
    domain: string,
    origin?: string,
    relatedOrigins?: string[],
): Promise<string | null> {
    if (!rpId) return domain;
    // Bounded like the domain above. The related-origins branch below returns
    // the rpId without it ever having to be a suffix of the caller's domain,
    // so this is the only thing keeping its length to a name's
    if (rpId.length > MAX_HOST_CHARS) return null;
    const suffix = rpId.toLowerCase();
    if (suffix === domain) return suffix;
    // Neither a public suffix nor the tail of an IP address is a
    // relationship, whatever the related-origins list says
    const { parse } = await loadSuffixList();
    if (await isPublicSuffix(suffix) || parse(domain).isIp) return null;
    if (domain.endsWith('.' + suffix)) return suffix;
    if (origin && Array.isArray(relatedOrigins) && relatedOrigins.length > 0) {
        const caller = normalizeOrigin(origin);
        if (caller && relatedOrigins.some(o => normalizeOrigin(safeString(o) ?? '') === caller)) {
            return suffix;
        }
    }
    return null;
}

// Whether the rpId is the caller's own domain or a parent of it, which is the
// ordinary relationship and the one validateRpId's first two branches accept.
// False means the pairing was only allowed by the related-origins branch: the
// site asking is not part of the relying party it is asking for, which is the
// one case where naming the rpId alone does not describe the request. The
// consent dialog shows the origin when this says no
export function originMatchesRpId(origin: string, rpId: string): boolean {
    const domain = effectiveDomain(origin);
    if (!domain) return false;
    const suffix = rpId.toLowerCase();
    return domain === suffix || domain.endsWith('.' + suffix);
}

export function originAllowed(origin: string, allowLocalhost: boolean): boolean {
    if (origin.startsWith('https://')) return true;
    if (!allowLocalhost) return false;
    const host = effectiveDomain(origin);
    return host === 'localhost' || (host?.endsWith('.localhost') ?? false);
}

// ---- requests from the macOS passkey provider extension ----

// The extension forwards what macOS hands it: the browser has already
// checked the rpId against the page's origin and hashed the client data, so
// there is no origin or challenge here. What arrives is still parsed as
// hostile, since the parse is the last thing between a malformed message and
// a signature

export interface ProviderGetRequest {
    kind: 'get';
    rpId: string;
    clientDataHash: Uint8Array;
    // Whether the extension ran Touch ID or the device password
    userVerified: boolean;
    verifyUser: boolean;
    // base64url, as credential ids are stored
    allowCredentials: string[];
}

export interface ProviderRegisterRequest {
    kind: 'register';
    rpId: string;
    clientDataHash: Uint8Array;
    userVerified: boolean;
    verifyUser: boolean;
    userName: string;
    userHandle: Uint8Array;
    algorithms: number[];
    excludeCredentials: string[];
}

export type ProviderRequest = ProviderGetRequest | ProviderRegisterRequest;

const MAX_CREDENTIAL_LIST = 64;
const MAX_CREDENTIAL_ID_BYTES = 1023;
const MAX_ALGORITHMS = 16;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

const decodeBase64 = (value: unknown, maxBytes: number): Uint8Array | null => {
    if (typeof value !== 'string' || value.length > Math.ceil(maxBytes / 3) * 4 || !BASE64.test(value)) return null;
    const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
    return bytes.length <= maxBytes ? bytes : null;
};

const credentialIds = (value: unknown): string[] | null => {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.length > MAX_CREDENTIAL_LIST) return null;
    const ids: string[] = [];
    for (const item of value) {
        const bytes = decodeBase64(item, MAX_CREDENTIAL_ID_BYTES);
        if (!bytes || bytes.length === 0) return null;
        ids.push(b64urlEncode(bytes));
    }
    return ids;
};

async function providerRpId(value: unknown, allowLocalhost: boolean): Promise<string | null> {
    if (typeof value !== 'string') return null;
    const rpId = value.toLowerCase();
    if (rpId.length === 0 || rpId.length > MAX_HOST_CHARS || !rpId.split('.').every(label => HOST_LABEL.test(label))) {
        return null;
    }
    if (rpId === 'localhost' || rpId.endsWith('.localhost')) return allowLocalhost ? rpId : null;
    const { parse } = await loadSuffixList();
    if (parse(rpId).isIp || await isPublicSuffix(rpId)) return null;
    return rpId;
}

export async function parseProviderRequest(
    action: string,
    raw: unknown,
    opts: { allowLocalhost?: boolean } = {},
): Promise<ProviderRequest | null> {
    if (!raw || typeof raw !== 'object') return null;
    const message = raw as Record<string, unknown>;
    const rpId = await providerRpId(message.rpId, opts.allowLocalhost ?? false);
    const clientDataHash = decodeBase64(message.clientDataHash, 32);
    if (!rpId || !clientDataHash || clientDataHash.length !== 32) return null;
    const userVerified = message.userVerified === true;
    const verifyUser = !userVerified && message.verifyUser === true;

    if (action === 'provider-passkey-get') {
        const allowCredentials = credentialIds(message.allowCredentials);
        return allowCredentials ? { kind: 'get', rpId, clientDataHash, userVerified, verifyUser, allowCredentials } : null;
    }
    if (action === 'provider-passkey-register') {
        const userHandle = decodeBase64(message.userHandle, 64);
        const excludeCredentials = credentialIds(message.excludeCredentials);
        const algorithms = message.algorithms;
        if (!userHandle || userHandle.length === 0 || !excludeCredentials) return null;
        if (!Array.isArray(algorithms) || algorithms.length > MAX_ALGORITHMS || !algorithms.every(Number.isSafeInteger)) {
            return null;
        }
        return {
            kind: 'register', rpId, clientDataHash, userVerified, verifyUser, userHandle, algorithms, excludeCredentials,
            userName: displayText(message.userName),
        };
    }
    return null;
}

// Stored ids and handles are base64url; the extension takes standard base64
const storedToBase64 = (value: string): string => {
    try {
        return base64(b64urlDecode(value));
    } catch {
        return '';
    }
};

// ---- entry handling ----

export interface PasskeyEntryInfo {
    entry: kdbxweb.KdbxEntry;
    title: string;
    username: string;
    credentialId: string;
    userHandle: string;
    relyingParty: string;
}

const attr = (entry: kdbxweb.KdbxEntry, name: string): string => {
    const value = entry.fields.get(name);
    if (value === undefined) return '';
    return value instanceof kdbxweb.ProtectedValue ? value.getText() : String(value);
};

// KeePassXC's reading: "1" or "true" when present, set when absent
const flagAttr = (entry: kdbxweb.KdbxEntry, name: string): boolean => {
    if (!entry.fields.has(name)) return true;
    const value = attr(entry, name);
    return value === '1' || value === 'true';
};

const backupFlags = (entry: kdbxweb.KdbxEntry): BackupFlags => ({
    eligible: flagAttr(entry, PASSKEY_ATTRIBUTES.flagBe),
    state: flagAttr(entry, PASSKEY_ATTRIBUTES.flagBs),
});

function* allEntries(group: kdbxweb.KdbxGroup, recycleBinUuid?: string): Generator<kdbxweb.KdbxEntry> {
    if (recycleBinUuid && group.uuid.id === recycleBinUuid) return;
    for (const entry of group.entries) yield entry;
    for (const child of group.groups) yield* allEntries(child, recycleBinUuid);
}

const liveEntries = (kdbxDb: kdbxweb.Kdbx): Generator<kdbxweb.KdbxEntry> =>
    allEntries(kdbxDb.getDefaultGroup(), kdbxDb.meta.recycleBinEnabled ? kdbxDb.meta.recycleBinUuid?.id : undefined);

const entryHost = (url: string): string => {
    const text = url.trim();
    if (!text) return '';
    for (const candidate of [text, `https://${text}`]) {
        try {
            const host = new URL(candidate).hostname.toLowerCase().replace(/^www\./, '');
            if (host) return host;
        } catch {
            continue;
        }
    }
    return '';
};

const hasPasskey = (entry: kdbxweb.KdbxEntry): boolean =>
    !!(attr(entry, PASSKEY_ATTRIBUTES.generatedUserId) || attr(entry, PASSKEY_ATTRIBUTES.credentialId))
    && !!attr(entry, PASSKEY_ATTRIBUTES.privateKeyPem);

const toTarget = (entry: kdbxweb.KdbxEntry): PasskeyTarget => ({
    uuid: entry.uuid.id,
    title: attr(entry, 'Title'),
    username: attr(entry, 'UserName'),
    host: entryHost(attr(entry, 'URL')),
    passkey: hasPasskey(entry)
        ? {
            relyingParty: attr(entry, PASSKEY_ATTRIBUTES.relyingParty),
            username: attr(entry, PASSKEY_ATTRIBUTES.username) || attr(entry, 'UserName'),
        }
        : undefined,
});

const byTitle = (a: kdbxweb.KdbxEntry, b: kdbxweb.KdbxEntry): number =>
    attr(a, 'Title').localeCompare(attr(b, 'Title'), undefined, { sensitivity: 'base' });

export class PasskeyService {
    static isPasskeyFieldKey(key: string): boolean {
        return Object.values(PASSKEY_ATTRIBUTES).includes(key as any);
    }

    // Summary for UI, from the app's custom-field list; null when the entry
    // holds no passkey
    static passkeyFromFields(
        fields: Array<{ key: string; value: string | kdbxweb.ProtectedValue }>,
    ): { relyingParty: string; username: string } | null {
        const get = (name: string): string => {
            const field = fields.find(f => f.key === name);
            if (!field) return '';
            return field.value instanceof kdbxweb.ProtectedValue ? field.value.getText() : String(field.value);
        };
        const credentialId = get(PASSKEY_ATTRIBUTES.generatedUserId) || get(PASSKEY_ATTRIBUTES.credentialId);
        if (!credentialId || !get(PASSKEY_ATTRIBUTES.privateKeyPem)) return null;
        return {
            relyingParty: get(PASSKEY_ATTRIBUTES.relyingParty),
            username: get(PASSKEY_ATTRIBUTES.username),
        };
    }

    static passkeyEntries(kdbxDb: kdbxweb.Kdbx, rpId: string): PasskeyEntryInfo[] {
        const recycleBinUuid = kdbxDb.meta.recycleBinEnabled ? kdbxDb.meta.recycleBinUuid?.id : undefined;
        const result: PasskeyEntryInfo[] = [];
        for (const entry of allEntries(kdbxDb.getDefaultGroup(), recycleBinUuid)) {
            if (attr(entry, PASSKEY_ATTRIBUTES.relyingParty) !== rpId) continue;
            const credentialId = attr(entry, PASSKEY_ATTRIBUTES.generatedUserId) || attr(entry, PASSKEY_ATTRIBUTES.credentialId);
            if (!credentialId) continue;
            result.push({
                entry,
                title: attr(entry, 'Title'),
                username: attr(entry, PASSKEY_ATTRIBUTES.username) || attr(entry, 'UserName'),
                credentialId,
                userHandle: attr(entry, PASSKEY_ATTRIBUTES.userHandle),
                relyingParty: rpId,
            });
        }
        return result;
    }

    static passkeyTargets(kdbxDb: kdbxweb.Kdbx, rpId: string, username: string, sameAccount?: kdbxweb.KdbxEntry): PasskeyTargets {
        const wanted = username.trim().toLowerCase();
        const scored: Array<{ entry: kdbxweb.KdbxEntry; score: number }> = [];
        for (const entry of liveEntries(kdbxDb)) {
            if (entry === sameAccount) continue;
            const host = entryHost(attr(entry, 'URL'));
            if (!host || (host !== rpId && !host.endsWith('.' + rpId))) continue;
            const sameUser = !!wanted && attr(entry, 'UserName').trim().toLowerCase() === wanted;
            scored.push({ entry, score: (sameUser ? 2 : 0) + (hasPasskey(entry) ? 0 : 1) });
        }
        scored.sort((a, b) => b.score - a.score || byTitle(a.entry, b.entry));
        const entries = [...(sameAccount ? [sameAccount] : []), ...scored.map(s => s.entry)].slice(0, MAX_SUGGESTIONS);
        const best = sameAccount ?? scored.find(s => s.score === 3)?.entry;
        return {
            suggestions: entries.map(toTarget),
            selected: best ? best.uuid.id : NEW_ENTRY_TARGET,
            sameAccount: sameAccount?.uuid.id,
        };
    }

    static searchTargets(kdbxDb: kdbxweb.Kdbx, query: string): PasskeyTarget[] {
        const needle = query.trim().toLowerCase();
        if (!needle) return [];
        const matches: kdbxweb.KdbxEntry[] = [];
        for (const entry of liveEntries(kdbxDb)) {
            if (['Title', 'UserName', 'URL'].some(field => attr(entry, field).toLowerCase().includes(needle))) {
                matches.push(entry);
            }
        }
        return matches.sort(byTitle).slice(0, MAX_SEARCH_RESULTS).map(toTarget);
    }

    // Ed25519 in WebCrypto depends on the runtime; probe once
    private static ed25519Support: boolean | null = null;
    static async supportsEd25519(): Promise<boolean> {
        if (this.ed25519Support === null) {
            try {
                await crypto.subtle.generateKey('Ed25519', false, ['sign']);
                this.ed25519Support = true;
            } catch {
                this.ed25519Support = false;
            }
        }
        return this.ed25519Support;
    }

    // First supported algorithm in the RP's preference order wins, ES256 if
    // the list is absent (KeePassXC order)
    static async pickAlgorithm(pubKeyCredParams: Array<{ type: string; alg: number }> | undefined): Promise<number | null> {
        if (!Array.isArray(pubKeyCredParams) || pubKeyCredParams.length === 0) return ES256;
        for (const param of pubKeyCredParams) {
            if (!param || param.type !== 'public-key') continue;
            if (param.alg === EDDSA && !(await this.supportsEd25519())) continue;
            if ([ES256, RS256, EDDSA].includes(param.alg)) return param.alg;
        }
        return null;
    }

    private static writePasskey(kdbxDb: kdbxweb.Kdbx, target: string, passkey: {
        groupName?: string;
        title: string;
        url: string;
        username: string;
        credentialIdB64: string;
        privateKeyPem: string;
        rpId: string;
        userHandle: string;
    }): boolean {
        let entry: kdbxweb.KdbxEntry;
        if (target !== NEW_ENTRY_TARGET) {
            let found: kdbxweb.KdbxEntry | undefined;
            for (const candidate of liveEntries(kdbxDb)) {
                if (candidate.uuid.id === target) {
                    found = candidate;
                    break;
                }
            }
            if (!found) return false;
            entry = found;
            entry.pushHistory();
            // Values rewritten outside any UI model: a save from a model
            // built before this write must not push them back
            KeepassDatabaseService.registerUnmodeledEdits([entry.uuid.toString()]);
        } else {
            const root = kdbxDb.getDefaultGroup();
            const name = passkey.groupName || PASSKEYS_GROUP_NAME;
            let group = root.groups.find(g => g.name === name);
            if (!group) {
                group = kdbxDb.createGroup(root, name);
                KeepassDatabaseService.registerUnmodeledUuids([group.uuid.toString()]);
            }
            entry = kdbxDb.createEntry(group);
            // Created outside any UI model: without this a save from a
            // model built before this write would tombstone the passkey
            KeepassDatabaseService.registerUnmodeledUuids([entry.uuid.toString()]);
            entry.fields.set('Title', passkey.title);
            entry.fields.set('UserName', passkey.username);
            entry.fields.set('URL', passkey.url);
        }
        entry.fields.delete(PASSKEY_ATTRIBUTES.generatedUserId);
        entry.fields.set(PASSKEY_ATTRIBUTES.username, passkey.username);
        entry.fields.set(PASSKEY_ATTRIBUTES.credentialId, kdbxweb.ProtectedValue.fromString(passkey.credentialIdB64));
        entry.fields.set(PASSKEY_ATTRIBUTES.privateKeyPem, kdbxweb.ProtectedValue.fromString(passkey.privateKeyPem));
        entry.fields.set(PASSKEY_ATTRIBUTES.relyingParty, passkey.rpId);
        entry.fields.set(PASSKEY_ATTRIBUTES.userHandle, kdbxweb.ProtectedValue.fromString(passkey.userHandle));
        entry.fields.set(PASSKEY_ATTRIBUTES.flagBe, NEW_PASSKEY_BACKUP.eligible ? '1' : '0');
        entry.fields.set(PASSKEY_ATTRIBUTES.flagBs, NEW_PASSKEY_BACKUP.state ? '1' : '0');
        if (!entry.tags.includes('Passkey')) entry.tags.push('Passkey');
        entry.times.lastModTime = new Date();
        return true;
    }

    static async register(
        kdbxDb: kdbxweb.Kdbx,
        options: any,
        origin: string,
        groupName: string | undefined,
        opts: { allowLocalhost?: boolean; relatedOrigins?: string[] } = {},
    ): Promise<{ response: any; store?: (target?: string) => boolean; rpId?: string; username?: string; targets?: PasskeyTargets }> {
        const error = (errorCode: number) => ({ response: { errorCode } });

        if (!options || !options.challenge) return error(PASSKEY_ERRORS.EMPTY_PUBLIC_KEY);
        if (!originAllowed(origin, opts.allowLocalhost ?? false)) return error(PASSKEY_ERRORS.ORIGIN_NOT_ALLOWED);
        const challenge = challengeText(options.challenge, 16);
        if (challenge === null) return error(PASSKEY_ERRORS.INVALID_CHALLENGE);

        // The page chooses the user id; one that is not base64url is as
        // invalid as one of the wrong length
        let userId: Uint8Array;
        try {
            userId = options.user?.id ? b64urlDecode(String(options.user.id)) : new Uint8Array();
        } catch {
            return error(PASSKEY_ERRORS.INVALID_USER_ID);
        }
        if (userId.length < 1 || userId.length > 64) return error(PASSKEY_ERRORS.INVALID_USER_ID);

        const domain = effectiveDomain(origin);
        if (!domain) return error(PASSKEY_ERRORS.DOMAIN_IS_NOT_VALID);
        const rpId = await validateRpId(options.rp?.id, domain, origin, opts.relatedOrigins);
        if (!rpId) return error(PASSKEY_ERRORS.DOMAIN_RPID_MISMATCH);

        const alg = await this.pickAlgorithm(options.pubKeyCredParams);
        if (alg === null) return error(PASSKEY_ERRORS.NO_SUPPORTED_ALGORITHMS);

        // A credential the RP already knows must not be re-registered
        const existing = this.passkeyEntries(kdbxDb, rpId);
        const excludeIds: string[] = (Array.isArray(options.excludeCredentials) ? options.excludeCredentials : [])
            .filter((c: any) => c && c.id !== undefined)
            .map((c: any) => safeString(c.id))
            .filter((id: string | null): id is string => id !== null);
        if (excludeIds.length > 0 && existing.some(e => excludeIds.includes(e.credentialId))) {
            return error(PASSKEY_ERRORS.CREDENTIAL_IS_EXCLUDED);
        }

        const credentialId = crypto.getRandomValues(new Uint8Array(32));
        const credentialIdB64 = b64urlEncode(credentialId);
        let generated: GeneratedKey;
        try {
            generated = await generateCredentialKey(alg);
        } catch {
            return error(PASSKEY_ERRORS.UNKNOWN_ERROR);
        }

        const attestedAuthData = await buildAttestedAuthenticatorData(rpId, credentialId, generated.cosePublicKey, true);
        const authenticatorData = await buildAuthenticatorData(rpId, NEW_PASSKEY_BACKUP, true);
        const clientDataJson = buildClientDataJson(challenge, origin, false);

        const username = displayText(options.user?.name);
        const rpName = displayText(options.rp?.name, rpId);
        const userHandle = String(options.user?.id ?? '');

        const updatable = existing.find(e => e.userHandle === userHandle);
        const targets = this.passkeyTargets(kdbxDb, rpId, username, updatable?.entry);

        const store = (target: string = targets.selected) => this.writePasskey(kdbxDb, target, {
            groupName, title: `${rpName} (Passkey)`, url: origin,
            username, credentialIdB64, privateKeyPem: generated.privateKeyPem, rpId, userHandle,
        });

        return {
            store,
            rpId,
            username,
            targets,
            response: {
                authenticatorAttachment: options.authenticatorSelection?.authenticatorAttachment || 'platform',
                id: credentialIdB64,
                type: 'public-key',
                response: {
                    attestationObject: b64urlEncode(buildAttestationObject(attestedAuthData)),
                    clientDataJSON: b64urlEncode(clientDataJson),
                    clientExtensionResults: {},
                    // KeePassXC returns the short (non-attested) form here
                    authenticatorData: b64urlEncode(authenticatorData),
                    publicKeyAlgorithm: alg,
                },
            },
        };
    }

    // Entries eligible for an assertion; the consent dialog picks from these
    static async allowedEntries(
        kdbxDb: kdbxweb.Kdbx,
        options: any,
        origin: string,
        opts: { allowLocalhost?: boolean; relatedOrigins?: string[] } = {},
    ): Promise<{ errorCode: number } | { rpId: string; entries: PasskeyEntryInfo[] }> {
        if (!options || !options.challenge) return { errorCode: PASSKEY_ERRORS.EMPTY_PUBLIC_KEY };
        if (challengeText(options.challenge) === null) return { errorCode: PASSKEY_ERRORS.INVALID_CHALLENGE };
        if (!originAllowed(origin, opts.allowLocalhost ?? false)) return { errorCode: PASSKEY_ERRORS.ORIGIN_NOT_ALLOWED };

        const domain = effectiveDomain(origin);
        if (!domain) return { errorCode: PASSKEY_ERRORS.DOMAIN_IS_NOT_VALID };
        const rpId = await validateRpId(options.rpId, domain, origin, opts.relatedOrigins);
        if (!rpId) return { errorCode: PASSKEY_ERRORS.DOMAIN_RPID_MISMATCH };

        // A page can send anything here; a non-list reads as an empty one
        const allowedIds: string[] = (Array.isArray(options.allowCredentials) ? options.allowCredentials : [])
            .filter((c: any) => c && c.type === 'public-key' && c.id)
            .map((c: any) => safeString(c.id))
            .filter((id: string | null): id is string => id !== null);

        const entries = this.passkeyEntries(kdbxDb, rpId).filter(e =>
            allowedIds.length > 0 ? allowedIds.includes(e.credentialId) : !!e.userHandle);
        if (entries.length === 0) return { errorCode: PASSKEY_ERRORS.NO_LOGINS_FOUND };
        return { rpId, entries };
    }

    static providerEntries(kdbxDb: kdbxweb.Kdbx, request: ProviderGetRequest): PasskeyEntryInfo[] {
        return this.passkeyEntries(kdbxDb, request.rpId).filter(e =>
            request.allowCredentials.length > 0 ? request.allowCredentials.includes(e.credentialId) : !!e.userHandle);
    }

    static async providerAssert(selected: PasskeyEntryInfo, request: ProviderGetRequest): Promise<{
        credentialId: string; userHandle: string; authenticatorData: string; signature: string;
    } | null> {
        const privateKeyPem = attr(selected.entry, PASSKEY_ATTRIBUTES.privateKeyPem);
        const credentialId = storedToBase64(selected.credentialId);
        if (!privateKeyPem || !credentialId) return null;
        const authenticatorData = await buildAuthenticatorData(request.rpId, backupFlags(selected.entry), request.userVerified);
        let signature: Uint8Array;
        try {
            signature = await signWebAuthn(privateKeyPem, authenticatorData, request.clientDataHash);
        } catch {
            return null;
        }
        return {
            credentialId,
            userHandle: storedToBase64(selected.userHandle),
            authenticatorData: base64(authenticatorData),
            signature: base64(signature),
        };
    }

    static async providerRegister(kdbxDb: kdbxweb.Kdbx, request: ProviderRegisterRequest, groupName?: string): Promise<
        | { error: 'excluded' | 'unsupported' | 'failed' }
        | {
            store: (target?: string) => boolean;
            targets: PasskeyTargets;
            reply: { credentialId: string; attestationObject: string };
        }
    > {
        const alg = await this.pickAlgorithm(request.algorithms.map(alg => ({ type: 'public-key', alg })));
        if (alg === null) return { error: 'unsupported' };

        const existing = this.passkeyEntries(kdbxDb, request.rpId);
        if (existing.some(e => request.excludeCredentials.includes(e.credentialId))) return { error: 'excluded' };

        const credentialId = crypto.getRandomValues(new Uint8Array(32));
        let generated: GeneratedKey;
        try {
            generated = await generateCredentialKey(alg);
        } catch {
            return { error: 'failed' };
        }
        const attestedAuthData = await buildAttestedAuthenticatorData(
            request.rpId, credentialId, generated.cosePublicKey, request.userVerified);
        const userHandle = b64urlEncode(request.userHandle);
        const updatable = existing.find(e => e.userHandle === userHandle);
        const targets = this.passkeyTargets(kdbxDb, request.rpId, request.userName, updatable?.entry);

        return {
            store: (target: string = targets.selected) => this.writePasskey(kdbxDb, target, {
                groupName, title: `${request.rpId} (Passkey)`, url: `https://${request.rpId}`,
                username: request.userName, credentialIdB64: b64urlEncode(credentialId),
                privateKeyPem: generated.privateKeyPem, rpId: request.rpId, userHandle,
            }),
            targets,
            reply: {
                credentialId: base64(credentialId),
                attestationObject: base64(buildAttestationObject(attestedAuthData)),
            },
        };
    }

    static async assert(selected: PasskeyEntryInfo, options: any, origin: string, rpId: string): Promise<any> {
        const privateKeyPem = attr(selected.entry, PASSKEY_ATTRIBUTES.privateKeyPem);
        if (!privateKeyPem) return { errorCode: PASSKEY_ERRORS.UNKNOWN_ERROR };

        const challenge = challengeText(options.challenge);
        if (challenge === null) return { errorCode: PASSKEY_ERRORS.INVALID_CHALLENGE };

        const authenticatorData = await buildAuthenticatorData(rpId, backupFlags(selected.entry), true);
        const clientDataJson = buildClientDataJson(challenge, origin, true);
        let signature: Uint8Array;
        try {
            signature = await signWebAuthn(privateKeyPem, authenticatorData, await sha256(clientDataJson));
        } catch {
            return { errorCode: PASSKEY_ERRORS.UNKNOWN_ERROR };
        }

        return {
            authenticatorAttachment: 'platform',
            id: selected.credentialId,
            type: 'public-key',
            response: {
                authenticatorData: b64urlEncode(authenticatorData),
                clientDataJSON: b64urlEncode(clientDataJson),
                clientExtensionResults: {},
                signature: b64urlEncode(signature),
                userHandle: selected.userHandle,
            },
        };
    }
}
