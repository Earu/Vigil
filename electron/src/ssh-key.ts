import { createHash, createDecipheriv, createPrivateKey, createPublicKey, KeyObject } from 'crypto';
import { bcryptPbkdf } from './bcrypt-pbkdf';

// Private key files as they arrive from an entry attachment, turned into the
// wire form the agent protocol takes (draft-miller-ssh-agent). Two routes:
//
//   OpenSSH format ("openssh-key-v1"): the file already holds the key in
//   wire form, encrypted under a bcrypt_pbkdf-derived key when it has a
//   passphrase. Parsed here by hand, since Node's crypto does not read it.
//
//   PEM (PKCS#1, SEC1, PKCS#8, encrypted or not): handed to Node's crypto,
//   which reads every one of them; the private values come back out of a DER
//   export.
//
// The result carries the public blob (what the agent lists and what removal
// names), the private parts (what add-identity sends), and the comment.
//
// The file, the passphrase and every private value stay bytes throughout and
// are wiped once used: a string cannot be, and this runs in the main process,
// which can outlive every window (tray). Hence the file is never decoded as
// text, the base64 is decoded by hand, and no JWK export (whose values are
// strings) carries anything private. The caller wipes what it passed in and
// the privateParts it gets back

export type SshKeyErrorCode = 'format' | 'passphrase' | 'unsupported';

export class SshKeyError extends Error {
    constructor(message: string, readonly code: SshKeyErrorCode) {
        super(message);
        this.name = 'SshKeyError';
    }
}

export interface SshKeyInfo {
    // Wire type name: ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256, ...
    type: string;
    // SHA256:<base64, no padding> over the public blob, as ssh-keygen -l prints
    fingerprint: string;
    comment: string;
    // The file is passphrase protected
    encrypted: boolean;
}

export interface ParsedSshKey extends SshKeyInfo {
    publicBlob: Buffer;
    // Everything add-identity sends after the type string: the key parts in
    // wire order, without the comment
    privateParts: Buffer;
}

// Wire encoding helpers

export function wireString(value: Buffer | string): Buffer {
    const bytes = typeof value === 'string' ? Buffer.from(value, 'utf8') : value;
    const out = Buffer.alloc(4 + bytes.length);
    out.writeUInt32BE(bytes.length, 0);
    bytes.copy(out, 4);
    return out;
}

export function wireU32(value: number): Buffer {
    const out = Buffer.alloc(4);
    out.writeUInt32BE(value >>> 0, 0);
    return out;
}

// An unsigned big-endian integer as an mpint: no leading zero bytes, and a
// zero byte in front when the high bit is set so it reads as positive.
// Written straight into its output, with no intermediate copy of the value
export function wireMpint(unsigned: Buffer): Buffer {
    let start = 0;
    while (start < unsigned.length && unsigned[start] === 0) start++;
    const length = unsigned.length - start;
    const pad = length > 0 && unsigned[start] & 0x80 ? 1 : 0;
    const out = Buffer.alloc(4 + pad + length);
    out.writeUInt32BE(pad + length, 0);
    unsigned.copy(out, 4 + pad, start);
    return out;
}

export class WireReader {
    private pos: number;

    constructor(private readonly buf: Buffer, start = 0) {
        this.pos = start;
    }

    get remaining(): number {
        return this.buf.length - this.pos;
    }

    u32(): number {
        if (this.remaining < 4) throw new SshKeyError('Truncated key data', 'format');
        const value = this.buf.readUInt32BE(this.pos);
        this.pos += 4;
        return value;
    }

    byte(): number {
        if (this.remaining < 1) throw new SshKeyError('Truncated key data', 'format');
        return this.buf[this.pos++];
    }

    bytes(length: number): Buffer {
        if (length < 0 || this.remaining < length) throw new SshKeyError('Truncated key data', 'format');
        const out = this.buf.subarray(this.pos, this.pos + length);
        this.pos += length;
        return out;
    }

    string(): Buffer {
        return this.bytes(this.u32());
    }

    text(): string {
        return this.string().toString('utf8');
    }
}

export function fingerprintOf(publicBlob: Buffer): string {
    return 'SHA256:' + createHash('sha256').update(publicBlob).digest('base64').replace(/=+$/, '');
}

// How many wire strings follow the type in a private key of each type. The
// sk- types carry a byte flag among their parts and need an sk provider on
// the agent side, so they are refused rather than mis-parsed
const PRIVATE_PARTS: Record<string, number> = {
    'ssh-rsa': 6,       // n e d iqmp p q
    'ecdsa-sha2-nistp256': 3, // curve Q d
    'ecdsa-sha2-nistp384': 3,
    'ecdsa-sha2-nistp521': 3,
    'ssh-ed25519': 2,   // pk sk
};

// Which of those parts make up the public blob, and in what order. The public
// half appears twice in an OpenSSH file: once in the header, in the clear,
// and once inside the private section, which on an encrypted key is under the
// cipher. Only the second has been vouched for by the passphrase, so the two
// are checked against each other rather than the header being taken on trust
const PUBLIC_PART_ORDER: Record<string, number[]> = {
    'ssh-rsa': [1, 0],             // e, n
    'ecdsa-sha2-nistp256': [0, 1], // curve, Q
    'ecdsa-sha2-nistp384': [0, 1],
    'ecdsa-sha2-nistp521': [0, 1],
    'ssh-ed25519': [0],            // pk
};

function typeOfPublicBlob(blob: Buffer): string {
    return new WireReader(blob).text();
}

function requireSupportedType(type: string): void {
    if (PRIVATE_PARTS[type]) return;
    if (type.startsWith('sk-')) {
        throw new SshKeyError('Security key backed (sk-) keys are not supported', 'unsupported');
    }
    // Refused here as well as in fromKeyObject, which said the same thing for
    // a DSA key in PEM form while this path quietly took one. ssh-dss is
    // capped at 1024 bits with SHA-1 by the protocol, was off by default from
    // OpenSSH 7.0 and is gone from the supported types entirely in current
    // releases, so the agent would reject whatever this handed it
    if (type === 'ssh-dss') {
        throw new SshKeyError('DSA keys are not supported; OpenSSH itself no longer accepts them', 'unsupported');
    }
    throw new SshKeyError(`Unsupported key type ${type}`, 'unsupported');
}

// OpenSSH format

const OPENSSH_MAGIC = Buffer.from('openssh-key-v1\0', 'latin1');
const MAX_KDF_ROUNDS = 1024;

interface CipherSpec {
    node: string;
    keyLength: number;
    ivLength: number;
    // Authentication tag appended after the private section in the file
    tagLength: number;
}

const CIPHERS: Record<string, CipherSpec> = {
    'aes128-ctr': { node: 'aes-128-ctr', keyLength: 16, ivLength: 16, tagLength: 0 },
    'aes192-ctr': { node: 'aes-192-ctr', keyLength: 24, ivLength: 16, tagLength: 0 },
    'aes256-ctr': { node: 'aes-256-ctr', keyLength: 32, ivLength: 16, tagLength: 0 },
    'aes128-cbc': { node: 'aes-128-cbc', keyLength: 16, ivLength: 16, tagLength: 0 },
    'aes192-cbc': { node: 'aes-192-cbc', keyLength: 24, ivLength: 16, tagLength: 0 },
    'aes256-cbc': { node: 'aes-256-cbc', keyLength: 32, ivLength: 16, tagLength: 0 },
    'aes256-gcm@openssh.com': { node: 'aes-256-gcm', keyLength: 32, ivLength: 12, tagLength: 16 },
};

// Two indexOf scans rather than a regex. `-----BEGIN L-----([\s\S]*?)-----END L-----`
// reads well and backtracks quadratically: on a file of repeated banners with
// no END, the lazy group rescans to the end of the input from every banner,
// which measured 19 seconds on the 1 MiB an attachment is allowed to be
// (ipc.ts MAX_KEY_BYTES). This runs in the main process, so that is every
// window frozen, and the entry only has to be selected for it (EntryDetails
// inspects the key on selection). Same result as the regex: it could only ever
// match at the first BEGIN, since an END that follows a later one follows that
// one too
function pemBody(file: Buffer, label: string): Buffer {
    const begin = `-----BEGIN ${label}-----`;
    const end = `-----END ${label}-----`;
    const start = file.indexOf(begin);
    const stop = start === -1 ? -1 : file.indexOf(end, start + begin.length);
    if (start === -1 || stop === -1) throw new SshKeyError('Malformed key file', 'format');
    return decodeBase64(file.subarray(start + begin.length, stop));
}

function sextet(byte: number): number {
    if (byte >= 0x41 && byte <= 0x5a) return byte - 0x41;
    if (byte >= 0x61 && byte <= 0x7a) return byte - 0x61 + 26;
    if (byte >= 0x30 && byte <= 0x39) return byte - 0x30 + 52;
    if (byte === 0x2b) return 62;
    if (byte === 0x2f) return 63;
    return -1;
}

// Buffer.from(text, 'base64') without the text: anything outside the
// alphabet is skipped, decoding stops at the first '=', and a trailing
// partial group yields what whole bytes it holds, as Node's decoder does
export function decodeBase64(source: Buffer): Buffer {
    let count = 0;
    let anyAlphabet = false;
    for (const byte of source) {
        if (byte === 0x3d) {
            anyAlphabet = true;
            break;
        }
        if (sextet(byte) >= 0) count++;
    }
    if (count === 0 && !anyAlphabet) throw new SshKeyError('Malformed key file', 'format');
    const out = Buffer.alloc(Math.floor(count * 6 / 8));
    let accumulator = 0;
    let bits = 0;
    let at = 0;
    for (const byte of source) {
        if (byte === 0x3d) break;
        const value = sextet(byte);
        if (value < 0) continue;
        accumulator = ((accumulator << 6) | value) & 0xffffff;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (at < out.length) out[at++] = (accumulator >> bits) & 0xff;
        }
    }
    return out;
}

interface OpenSshHeader {
    cipherName: string;
    kdfName: string;
    kdfOptions: Buffer;
    publicBlob: Buffer;
    privateSection: Buffer;
    tag: Buffer;
}

// The private section is copied out and the decoded file wiped: on an
// unencrypted key it is the private key in the clear
function readOpenSshHeader(file: Buffer): OpenSshHeader {
    const raw = pemBody(file, 'OPENSSH PRIVATE KEY');
    try {
        if (raw.length < OPENSSH_MAGIC.length || !raw.subarray(0, OPENSSH_MAGIC.length).equals(OPENSSH_MAGIC)) {
            throw new SshKeyError('Malformed OpenSSH key', 'format');
        }
        const reader = new WireReader(raw, OPENSSH_MAGIC.length);
        const cipherName = reader.text();
        const kdfName = reader.text();
        const kdfOptions = Buffer.from(reader.string());
        const keyCount = reader.u32();
        // The format allows several; nothing writes more than one and the agent
        // takes one at a time
        if (keyCount !== 1) throw new SshKeyError(`Expected one key in the file, found ${keyCount}`, 'unsupported');
        const publicBlob = Buffer.from(reader.string());
        const privateSection = Buffer.from(reader.string());
        const spec = CIPHERS[cipherName];
        const tag = spec && spec.tagLength ? Buffer.from(reader.bytes(spec.tagLength)) : Buffer.alloc(0);
        return { cipherName, kdfName, kdfOptions, publicBlob, privateSection, tag };
    } finally {
        raw.fill(0);
    }
}

// Async for one reason: bcryptPbkdf hands the event loop back between rounds
// rather than holding the main process for the whole derivation (see the
// comment on tick() there). Everything from here up to parsePrivateKey is
// async to carry that, and nothing else about the parse waits on anything
// The caller wipes what comes back, which for an unencrypted key is the
// header's own private section
async function decryptPrivateSection(header: OpenSshHeader, passphrase: Uint8Array): Promise<Buffer> {
    if (header.cipherName === 'none') return header.privateSection;
    const spec = CIPHERS[header.cipherName];
    if (!spec) {
        throw new SshKeyError(`Unsupported cipher ${header.cipherName}; re-encrypt the key with aes256-ctr`, 'unsupported');
    }
    if (header.kdfName !== 'bcrypt') throw new SshKeyError(`Unsupported KDF ${header.kdfName}`, 'unsupported');
    if (passphrase.length === 0) throw new SshKeyError('This key needs a passphrase', 'passphrase');

    const options = new WireReader(header.kdfOptions);
    const salt = options.string();
    const rounds = options.u32();
    // The count comes from the file and each round costs about 16ms here,
    // so a flipped or crafted header asking for billions would hang the
    // main process for years. ssh-keygen defaults to 16; -a 100 is common
    if (rounds < 1 || rounds > MAX_KDF_ROUNDS) {
        throw new SshKeyError(`Unsupported KDF rounds ${rounds}; re-encrypt the key with -a ${MAX_KDF_ROUNDS} or fewer`, 'unsupported');
    }
    const derived = await bcryptPbkdf(passphrase, salt, spec.keyLength + spec.ivLength, rounds);
    const key = derived.subarray(0, spec.keyLength);
    const iv = derived.subarray(spec.keyLength);

    const pieces: Buffer[] = [];
    try {
        const decipher = createDecipheriv(spec.node, key, iv);
        decipher.setAutoPadding(false);
        if (spec.tagLength) (decipher as unknown as { setAuthTag(tag: Buffer): void }).setAuthTag(header.tag);
        pieces.push(decipher.update(header.privateSection));
        pieces.push(decipher.final());
        return Buffer.concat(pieces);
    } catch {
        // The AEAD refuses outright; the others produce garbage that the
        // check words below catch
        throw new SshKeyError('Wrong passphrase', 'passphrase');
    } finally {
        derived.fill(0);
        for (const piece of pieces) piece.fill(0);
    }
}

async function parseOpenSsh(file: Buffer, passphrase: Uint8Array): Promise<ParsedSshKey> {
    const header = readOpenSshHeader(file);
    const type = typeOfPublicBlob(header.publicBlob);
    requireSupportedType(type);
    const encrypted = header.cipherName !== 'none';
    const plain = await decryptPrivateSection(header, passphrase);
    try {
        return openSshParts(header, type, encrypted, plain);
    } finally {
        plain.fill(0);
    }
}

function openSshParts(header: OpenSshHeader, type: string, encrypted: boolean, plain: Buffer): ParsedSshKey {
    const reader = new WireReader(plain);
    if (reader.u32() !== reader.u32()) throw new SshKeyError('Wrong passphrase', 'passphrase');
    const privateType = reader.text();
    if (privateType !== type) throw new SshKeyError('Malformed OpenSSH key', 'format');
    const partsStart = plain.length - reader.remaining;
    const parts: Buffer[] = [];
    for (let i = 0; i < PRIVATE_PARTS[type]; i++) parts.push(reader.string());
    const partsEnd = plain.length - reader.remaining;
    const comment = reader.text();

    // Nothing has vouched for the blob in the header: on an encrypted key it
    // sits outside the ciphertext, so it can be rewritten without knowing the
    // passphrase. It is what the UI shows as the key's fingerprint and what
    // removal sends to the agent, so a file whose two halves name different
    // keys would load one key and account for another. Rebuilt from the half
    // the passphrase opened and compared
    const derived = Buffer.concat([
        wireString(type),
        ...PUBLIC_PART_ORDER[type].map(index => wireString(parts[index])),
    ]);
    if (!derived.equals(header.publicBlob)) {
        throw new SshKeyError('The public half of this key file does not match its private half', 'format');
    }

    return {
        type,
        fingerprint: fingerprintOf(header.publicBlob),
        comment,
        encrypted,
        publicBlob: header.publicBlob,
        privateParts: Buffer.from(plain.subarray(partsStart, partsEnd)),
    };
}

// PEM formats, through Node's crypto

// Public values only: a JWK holds them as strings, which is fine for these
const b64url = (value: string | undefined): Buffer => {
    if (typeof value !== 'string') throw new SshKeyError('Malformed key', 'format');
    return Buffer.from(value, 'base64url');
};

const EC_CURVES: Record<string, { name: string; bytes: number }> = {
    'P-256': { name: 'nistp256', bytes: 32 },
    'P-384': { name: 'nistp384', bytes: 48 },
    'P-521': { name: 'nistp521', bytes: 66 },
};

const leftPad = (value: Buffer, length: number): Buffer =>
    value.length >= length ? value : Buffer.concat([Buffer.alloc(length - value.length), value]);

// Just enough DER to take the private values out of the exports Node writes:
// the elements of a constructed value, as views into the buffer the caller
// wipes. Single-byte tags, definite lengths
function derElements(der: Buffer, start = 0, end = der.length): { tag: number; value: Buffer }[] {
    const malformed = () => new SshKeyError('Malformed key', 'format');
    const elements: { tag: number; value: Buffer }[] = [];
    let at = start;
    while (at < end) {
        if (end - at < 2) throw malformed();
        const tag = der[at++];
        let length = der[at++];
        if (length & 0x80) {
            const octets = length & 0x7f;
            if (octets === 0 || octets > 4 || end - at < octets) throw malformed();
            length = 0;
            for (let i = 0; i < octets; i++) length = length * 256 + der[at++];
        }
        if (length > end - at) throw malformed();
        elements.push({ tag, value: der.subarray(at, at + length) });
        at += length;
    }
    return elements;
}

function derSequence(der: Buffer): { tag: number; value: Buffer }[] {
    const [outer] = derElements(der);
    if (!outer || outer.tag !== 0x30) throw new SshKeyError('Malformed key', 'format');
    return derElements(outer.value);
}

const DER_INTEGER = 0x02;
const DER_OCTET_STRING = 0x04;

function derValue(element: { tag: number; value: Buffer } | undefined, tag: number): Buffer {
    if (!element || element.tag !== tag) throw new SshKeyError('Malformed key', 'format');
    return element.value;
}

// RSAPrivateKey (PKCS#1): version, n, e, d, p, q, dp, dq, qi
function rsaParts(der: Buffer): { publicParts: Buffer[]; privateParts: Buffer[] } {
    const fields = derSequence(der);
    const [n, e, d, p, q, , , qi] = fields.slice(1, 9).map(field => derValue(field, DER_INTEGER));
    if (!qi) throw new SshKeyError('Malformed key', 'format');
    return {
        publicParts: [wireMpint(e), wireMpint(n)],
        privateParts: [wireMpint(n), wireMpint(e), wireMpint(d), wireMpint(qi), wireMpint(p), wireMpint(q)],
    };
}

// ECPrivateKey (SEC1): version, d, then the optional curve and point
function ecScalar(der: Buffer): Buffer {
    return derValue(derSequence(der)[1], DER_OCTET_STRING);
}

// PrivateKeyInfo (PKCS#8): version, algorithm, then an OCTET STRING holding
// the 32-byte seed as an OCTET STRING of its own (RFC 8410)
function ed25519Seed(der: Buffer): Buffer {
    const wrapped = derValue(derSequence(der)[2], DER_OCTET_STRING);
    const seed = derValue(derElements(wrapped)[0], DER_OCTET_STRING);
    if (seed.length !== 32) throw new SshKeyError('Malformed key', 'format');
    return seed;
}

function fromKeyObject(key: KeyObject, encrypted: boolean): ParsedSshKey {
    let type: string;
    let publicParts: Buffer[];
    let privateParts: Buffer[];
    let der: Buffer | null = null;

    try {
        switch (key.asymmetricKeyType) {
            case 'rsa': {
                type = 'ssh-rsa';
                der = key.export({ type: 'pkcs1', format: 'der' }) as Buffer;
                ({ publicParts, privateParts } = rsaParts(der));
                break;
            }
            case 'ec': {
                const jwk = createPublicKey(key).export({ format: 'jwk' }) as Record<string, string | undefined>;
                const curve = EC_CURVES[jwk.crv ?? ''];
                if (!curve) throw new SshKeyError(`Unsupported curve ${jwk.crv}`, 'unsupported');
                type = `ecdsa-sha2-${curve.name}`;
                const point = Buffer.concat([
                    Buffer.from([0x04]),
                    leftPad(b64url(jwk.x), curve.bytes),
                    leftPad(b64url(jwk.y), curve.bytes),
                ]);
                der = key.export({ type: 'sec1', format: 'der' }) as Buffer;
                publicParts = [wireString(curve.name), wireString(point)];
                privateParts = [wireString(curve.name), wireString(point), wireMpint(ecScalar(der))];
                break;
            }
            case 'ed25519': {
                type = 'ssh-ed25519';
                const jwk = createPublicKey(key).export({ format: 'jwk' }) as Record<string, string | undefined>;
                const pk = b64url(jwk.x);
                der = key.export({ type: 'pkcs8', format: 'der' }) as Buffer;
                const seed = ed25519Seed(der);
                // seed || pk, written straight into its wire string
                const secret = Buffer.alloc(4 + seed.length + pk.length);
                secret.writeUInt32BE(seed.length + pk.length, 0);
                seed.copy(secret, 4);
                pk.copy(secret, 4 + seed.length);
                publicParts = [wireString(pk)];
                privateParts = [wireString(pk), secret];
                break;
            }
            case 'dsa':
                throw new SshKeyError('DSA keys are not supported; OpenSSH itself no longer accepts them', 'unsupported');
            default:
                throw new SshKeyError(`Unsupported key type ${key.asymmetricKeyType}`, 'unsupported');
        }
    } finally {
        der?.fill(0);
    }

    const publicBlob = Buffer.concat([wireString(type), ...publicParts]);
    const joined = Buffer.concat(privateParts);
    for (const part of privateParts) part.fill(0);
    return {
        type,
        fingerprint: fingerprintOf(publicBlob),
        comment: '',
        encrypted,
        publicBlob,
        privateParts: joined,
    };
}

// ASCII case-insensitive search, for the markers the PEM checks used to find
// with /i regexes on the decoded text
function asciiLower(byte: number): number {
    return byte >= 0x41 && byte <= 0x5a ? byte | 0x20 : byte;
}

function indexOfAsciiInsensitive(file: Buffer, needle: string, from = 0): number {
    const lowered = Buffer.from(needle.toLowerCase(), 'latin1');
    outer: for (let at = from; at + lowered.length <= file.length; at++) {
        for (let i = 0; i < lowered.length; i++) {
            if (asciiLower(file[at + i]) !== lowered[i]) continue outer;
        }
        return at;
    }
    return -1;
}

// -----BEGIN ENCRYPTED PRIVATE KEY----- or Proc-Type:\s*4,ENCRYPTED, any case
function pemEncrypted(file: Buffer): boolean {
    if (indexOfAsciiInsensitive(file, '-----BEGIN ENCRYPTED PRIVATE KEY-----') !== -1) return true;
    const label = 'proc-type:';
    for (let at = indexOfAsciiInsensitive(file, label); at !== -1; at = indexOfAsciiInsensitive(file, label, at + 1)) {
        let next = at + label.length;
        while (next < file.length && (file[next] === 0x20 || (file[next] >= 0x09 && file[next] <= 0x0d))) next++;
        if (indexOfAsciiInsensitive(file.subarray(next, next + 11), '4,encrypted') === 0) return true;
    }
    return false;
}

function parsePem(file: Buffer, passphrase: Uint8Array): ParsedSshKey {
    const encrypted = pemEncrypted(file);
    if (encrypted && passphrase.length === 0) throw new SshKeyError('This key needs a passphrase', 'passphrase');
    let key: KeyObject;
    try {
        key = createPrivateKey({
            key: file,
            format: 'pem',
            passphrase: encrypted ? Buffer.from(passphrase.buffer, passphrase.byteOffset, passphrase.byteLength) : undefined,
        });
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (encrypted || /passphrase|bad decrypt/i.test(message)) {
            throw new SshKeyError('Wrong passphrase', 'passphrase');
        }
        throw new SshKeyError('Malformed key file', 'format');
    }
    return fromKeyObject(key, encrypted);
}

// Entry points

const NO_PASSPHRASE = new Uint8Array(0);
const OPENSSH_BEGIN = '-----BEGIN OPENSSH PRIVATE KEY-----';
const PEM_BEGINS = ['RSA ', 'EC ', 'DSA ', 'ENCRYPTED ', ''].map(kind => `-----BEGIN ${kind}PRIVATE KEY-----`);
const PUTTY_MAGIC = Buffer.from('PuTTY-User-Key-File', 'latin1');

const view = (data: Uint8Array): Buffer => Buffer.from(data.buffer, data.byteOffset, data.byteLength);
const isPutty = (file: Buffer) => file.subarray(0, PUTTY_MAGIC.length).equals(PUTTY_MAGIC);
const isOpenSsh = (file: Buffer) => file.includes(OPENSSH_BEGIN);
const isPem = (file: Buffer) => PEM_BEGINS.some(begin => file.includes(begin));

export function looksLikePrivateKey(data: Uint8Array): boolean {
    const head = view(data).subarray(0, 128);
    return isOpenSsh(head) || isPem(head) || isPutty(head);
}

export async function parsePrivateKey(data: Uint8Array, passphrase: Uint8Array = NO_PASSPHRASE): Promise<ParsedSshKey> {
    const file = view(data);
    if (isPutty(file)) {
        throw new SshKeyError('PuTTY keys are not supported; export the key in OpenSSH format from PuTTYgen', 'unsupported');
    }
    if (isOpenSsh(file)) return await parseOpenSsh(file, passphrase);
    if (isPem(file)) return parsePem(file, passphrase);
    throw new SshKeyError('Not a private key file', 'format');
}

// The public blob, which removal from the agent is keyed on. An OpenSSH file
// gives it up without the passphrase; a PEM file has to be opened
export async function publicBlobOf(data: Uint8Array, passphrase: Uint8Array = NO_PASSPHRASE): Promise<Buffer> {
    const file = view(data);
    if (isOpenSsh(file)) {
        const header = readOpenSshHeader(file);
        header.privateSection.fill(0);
        return header.publicBlob;
    }
    const key = await parsePrivateKey(data, passphrase);
    key.privateParts.fill(0);
    return key.publicBlob;
}

// What can be said about the key without its passphrase. An OpenSSH file
// carries the public half in the clear; a PEM file gives nothing away until
// it is opened, so it reads as encrypted with no type
export async function readPublicInfo(data: Uint8Array): Promise<SshKeyInfo> {
    const file = view(data);
    if (isOpenSsh(file)) {
        const header = readOpenSshHeader(file);
        header.privateSection.fill(0);
        const type = typeOfPublicBlob(header.publicBlob);
        requireSupportedType(type);
        let comment = '';
        if (header.cipherName === 'none') {
            try {
                const key = await parseOpenSsh(file, NO_PASSPHRASE);
                key.privateParts.fill(0);
                comment = key.comment;
            } catch { /* the public half still stands */ }
        }
        return { type, fingerprint: fingerprintOf(header.publicBlob), comment, encrypted: header.cipherName !== 'none' };
    }
    if (pemEncrypted(file)) return { type: '', fingerprint: '', comment: '', encrypted: true };
    const key = await parsePrivateKey(data, NO_PASSPHRASE);
    key.privateParts.fill(0);
    return { type: key.type, fingerprint: key.fingerprint, comment: key.comment, encrypted: false };
}
