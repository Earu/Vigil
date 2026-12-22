import { net, WebContents } from 'electron';
import { randomBytes, randomInt } from 'crypto';

// Throwaway mailboxes on mail.tm (docs.mail.tm). The renderer never talks to
// mail.tm itself: it hands over the address and mailbox password stored on
// the entry, and gets back plain data. Message bodies come back as text only;
// HTML is reduced to text here and never reaches a document.
//
// mail.tm's terms ask for a visible link back, which the inbox panel carries.
// Its rate limit is 8 requests per second per IP.

const API_URL = 'https://api.mail.tm';
const MERCURE_URL = 'https://mercure.mail.tm/.well-known/mercure';
const FETCH_TIMEOUT_MS = 15_000;
const MAX_TEXT_CHARS = 100_000;
const MAX_SUBJECT_CHARS = 300;

const ADDRESS_PATTERN = /^[a-z0-9._-]{1,64}@[a-z0-9.-]{1,190}$/i;
const ID_PATTERN = /^[a-z0-9]{1,64}$/i;

export interface InboxCredentials {
    address: string;
    password: string;
}

export interface CreatedInbox {
    success: true;
    address: string;
    password: string;
    id: string;
}

export interface InboxMessageSummary {
    id: string;
    from: string;
    subject: string;
    intro: string;
    seen: boolean;
    createdAt: string;
}

export interface InboxMessage {
    id: string;
    from: string;
    subject: string;
    createdAt: string;
    text: string;
}

export type Failure = { success: false; error: string };

export function isCredentials(value: unknown): value is InboxCredentials {
    if (!value || typeof value !== 'object') return false;
    const { address, password } = value as { address?: unknown; password?: unknown };
    return typeof address === 'string' && ADDRESS_PATTERN.test(address)
        && typeof password === 'string' && password.length > 0 && password.length <= 256;
}

export function isMessageId(value: unknown): value is string {
    return typeof value === 'string' && ID_PATTERN.test(value);
}

class ApiError extends Error {
    constructor(readonly status: number) {
        super(`mail.tm answered ${status}`);
    }
}

// Every request to mail.tm goes through here. The token is in Authorization,
// which fetch drops on a cross-origin redirect, but neither host redirects,
// so one is a failure
function mailTmFetch(url: string, init: { method?: string; headers: Record<string, string>; body?: string; signal: AbortSignal }): Promise<Response> {
    return net.fetch(url, { ...init, redirect: 'error', credentials: 'omit' });
}

async function request(path: string, init: { method?: string; token?: string; body?: unknown } = {}): Promise<any> {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (init.token) headers.Authorization = `Bearer ${init.token}`;
    if (init.body !== undefined) headers['Content-Type'] = 'application/json';
    const response = await mailTmFetch(`${API_URL}${path}`, {
        method: init.method ?? 'GET',
        headers,
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!response.ok) throw new ApiError(response.status);
    if (response.status === 204) return null;
    return await response.json();
}

const members = (body: any): any[] => {
    const list = body?.['hydra:member'] ?? body;
    return Array.isArray(list) ? list : [];
};

function describe(error: unknown): string {
    if (error instanceof ApiError) {
        if (error.status === 401) return 'Wrong inbox credentials';
        if (error.status === 404) return 'Inbox not found';
        if (error.status === 429) return 'Too many requests, try again shortly';
        return error.message;
    }
    if (error instanceof Error && error.name === 'TimeoutError') return 'mail.tm timed out';
    return "Can't reach mail.tm";
}

// Tokens are kept in memory only, per address. The token lifetime is not
// documented, so a 401 gets one fresh token and a retry
const sessions = new Map<string, { password: string; token: string; id: string }>();

async function session(creds: InboxCredentials, fresh = false): Promise<{ token: string; id: string }> {
    const known = sessions.get(creds.address);
    if (!fresh && known && known.password === creds.password) return known;
    const body = await request('/token', { method: 'POST', body: { address: creds.address, password: creds.password } });
    if (typeof body?.token !== 'string' || typeof body?.id !== 'string') throw new Error('Unexpected token response');
    const entry = { password: creds.password, token: body.token, id: body.id };
    sessions.set(creds.address, entry);
    return entry;
}

async function authed<T>(creds: InboxCredentials, run: (s: { token: string; id: string }) => Promise<T>): Promise<T> {
    try {
        return await run(await session(creds));
    } catch (error) {
        if (!(error instanceof ApiError) || error.status !== 401) throw error;
        return await run(await session(creds, true));
    }
}

const LOCAL_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';

function randomLocalPart(): string {
    let out = '';
    for (let i = 0; i < 12; i++) out += LOCAL_ALPHABET[randomInt(LOCAL_ALPHABET.length)];
    return out;
}

export async function createInbox(): Promise<CreatedInbox | Failure> {
    try {
        const domains = members(await request('/domains'))
            .filter(d => d?.isActive === true && d?.isPrivate !== true && typeof d?.domain === 'string');
        if (domains.length === 0) return { success: false, error: 'No mail.tm domain available' };
        const domain = domains[randomInt(domains.length)].domain as string;
        const address = `${randomLocalPart()}@${domain}`.toLowerCase();
        const password = randomBytes(24).toString('base64url');
        const account = await request('/accounts', { method: 'POST', body: { address, password } });
        if (typeof account?.id !== 'string') return { success: false, error: 'Unexpected response from mail.tm' };
        return { success: true, address, password, id: account.id };
    } catch (error) {
        return { success: false, error: describe(error) };
    }
}

const sender = (from: any): string => {
    const address = typeof from?.address === 'string' ? from.address : '';
    const name = typeof from?.name === 'string' ? from.name.trim() : '';
    return name && name !== address ? `${name} <${address}>` : address;
};

const clip = (value: unknown, max: number): string => typeof value === 'string' ? value.slice(0, max) : '';

export async function listMessages(creds: InboxCredentials): Promise<{ success: true; messages: InboxMessageSummary[] } | Failure> {
    try {
        const body = await authed(creds, s => request('/messages?page=1', { token: s.token }));
        const messages = members(body)
            .filter(m => isMessageId(m?.id))
            .map(m => ({
                id: m.id,
                from: sender(m.from),
                subject: clip(m.subject, MAX_SUBJECT_CHARS),
                intro: clip(m.intro, 300),
                seen: m.seen === true,
                createdAt: clip(m.createdAt, 64),
            }));
        return { success: true, messages };
    } catch (error) {
        return { success: false, error: describe(error) };
    }
}

export async function readMessage(creds: InboxCredentials, id: string): Promise<{ success: true; message: InboxMessage } | Failure> {
    try {
        const m = await authed(creds, s => request(`/messages/${id}`, { token: s.token }));
        const html = Array.isArray(m?.html) ? m.html.filter((part: unknown) => typeof part === 'string').join('\n') : '';
        const plain = typeof m?.text === 'string' && m.text.trim() ? m.text.replace(INVISIBLE, '') : htmlToText(html);
        return {
            success: true,
            message: {
                id,
                from: sender(m?.from),
                subject: clip(m?.subject, MAX_SUBJECT_CHARS),
                createdAt: clip(m?.createdAt, 64),
                text: plain.slice(0, MAX_TEXT_CHARS),
            },
        };
    } catch (error) {
        return { success: false, error: describe(error) };
    }
}

export async function deleteInbox(creds: InboxCredentials): Promise<{ success: true } | Failure> {
    try {
        await authed(creds, s => request(`/accounts/${s.id}`, { method: 'DELETE', token: s.token }));
        sessions.delete(creds.address);
        return { success: true };
    } catch (error) {
        if (error instanceof ApiError && error.status === 404) {
            sessions.delete(creds.address);
            return { success: true };
        }
        return { success: false, error: describe(error) };
    }
}

const ENTITIES: Record<string, string> = {
    amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ',
    ensp: ' ', emsp: ' ', thinsp: ' ', zwnj: '', zwj: '', shy: '', lrm: '', rlm: '',
    lsquo: '\u2018', rsquo: '\u2019', sbquo: '\u201a', ldquo: '\u201c', rdquo: '\u201d', bdquo: '\u201e',
    laquo: '\u00ab', raquo: '\u00bb', lsaquo: '\u2039', rsaquo: '\u203a',
    ndash: '\u2013', mdash: '\u2014', hellip: '\u2026', bull: '\u2022', middot: '\u00b7', prime: '\u2032',
    copy: '\u00a9', reg: '\u00ae', trade: '\u2122', deg: '\u00b0', sect: '\u00a7', para: '\u00b6',
    euro: '\u20ac', pound: '\u00a3', yen: '\u00a5', cent: '\u00a2',
    times: '\u00d7', divide: '\u00f7', plusmn: '\u00b1', iexcl: '\u00a1', iquest: '\u00bf',
    rarr: '\u2192', larr: '\u2190', uarr: '\u2191', darr: '\u2193',
    szlig: '\u00df', aelig: '\u00e6', AElig: '\u00c6', oelig: '\u0153', OElig: '\u0152',
    oslash: '\u00f8', Oslash: '\u00d8', aring: '\u00e5', Aring: '\u00c5',
    eth: '\u00f0', ETH: '\u00d0', thorn: '\u00fe', THORN: '\u00de',
};

const ACCENTS: Record<string, string> = { grave: '\u0300', acute: '\u0301', circ: '\u0302', tilde: '\u0303', uml: '\u0308', cedil: '\u0327' };

const ACCENTED_LETTERS = /^([aeiouyncAEIOUYNC])(grave|acute|circ|tilde|uml|cedil)$/;

const INVISIBLE = /[\u00ad\u200b-\u200f\u2060\ufeff]/g;

function namedEntity(name: string): string | undefined {
    if (Object.hasOwn(ENTITIES, name)) return ENTITIES[name];
    const lower = name.toLowerCase();
    if (name === name.toUpperCase() && Object.hasOwn(ENTITIES, lower)) return ENTITIES[lower];
    const accented = ACCENTED_LETTERS.exec(name);
    return accented ? (accented[1] + ACCENTS[accented[2]]).normalize('NFC') : undefined;
}

function decodeEntities(text: string): string {
    return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, code: string) => {
        if (code[0] === '#') {
            const n = code[1] === 'x' || code[1] === 'X' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
            return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : whole;
        }
        return namedEntity(code) ?? whole;
    });
}

// Enough to read a verification mail, never meant to reproduce the layout.
// Link targets are kept next to their text, since the link is usually the
// point of the message
const RAW_TEXT_ENDS: Record<string, RegExp> = {
    script: /<\/script[\s/>]/gi,
    style: /<\/style[\s/>]/gi,
    title: /<\/title[\s/>]/gi,
};

const BLOCK_ENDS = new Set(['p', 'div', 'tr', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'table', 'blockquote']);

const TAG_OPEN = /<(\/?)([a-z][a-z0-9]*)/iy;

const HREF = /\shref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/i;

function tagEnd(html: string, from: number): number {
    let quote = '';
    let previous = '';
    for (let i = from; i < html.length; i++) {
        const c = html[i];
        if (quote) {
            if (c === quote) quote = '';
        } else if (c === '>') {
            return i;
        } else if ((c === '"' || c === "'") && previous === '=') {
            quote = c;
        }
        if (!/\s/.test(c)) previous = c;
    }
    return -1;
}

export function htmlToText(html: string): string {
    const parts: string[] = [];
    let link: { href: string; start: number } | null = null;
    const closeLink = () => {
        if (!link) return;
        const label = parts.splice(link.start).join('').trim();
        parts.push(label && label !== link.href ? `${label} (${link.href})` : link.href);
        link = null;
    };

    let i = 0;
    while (i < html.length) {
        const lt = html.indexOf('<', i);
        if (lt < 0) {
            parts.push(decodeEntities(html.slice(i)));
            break;
        }
        if (lt > i) parts.push(decodeEntities(html.slice(i, lt)));

        if (html.startsWith('<!--', lt)) {
            const end = html.indexOf('-->', lt + 4);
            i = end < 0 ? html.length : end + 3;
            continue;
        }

        TAG_OPEN.lastIndex = lt;
        const tag = TAG_OPEN.exec(html);
        if (!tag) {
            if (/[!?/]/.test(html[lt + 1] ?? '')) {
                const end = html.indexOf('>', lt);
                i = end < 0 ? html.length : end + 1;
            } else {
                parts.push('<');
                i = lt + 1;
            }
            continue;
        }

        const end = tagEnd(html, TAG_OPEN.lastIndex);
        if (end < 0) break;
        i = end + 1;
        const closing = tag[1] === '/';
        const name = tag[2].toLowerCase();

        if (!closing && Object.hasOwn(RAW_TEXT_ENDS, name)) {
            const close = RAW_TEXT_ENDS[name];
            close.lastIndex = i;
            const found = close.exec(html);
            const closeEnd = found ? tagEnd(html, found.index + 2) : -1;
            i = closeEnd < 0 ? html.length : closeEnd + 1;
        } else if (name === 'a') {
            closeLink();
            const attr = closing ? null : HREF.exec(html.slice(lt, end));
            const href = attr ? decodeEntities(attr[1] ?? attr[2] ?? attr[3]).trim() : '';
            if (/^https?:/i.test(href)) link = { href, start: parts.length };
        } else if (name === 'br' || (closing && BLOCK_ENDS.has(name))) {
            parts.push('\n');
        }
    }
    closeLink();

    return parts.join('')
        .replace(INVISIBLE, '')
        .replace(/[ \t\f\v\r]+/g, ' ')
        .replace(/ *\n */g, '\n')
        .replace(/\n{3,}/g, '\n\n')
        .trim();
}

// New-mail notifications over mail.tm's Mercure hub. An event says only that
// the account changed, so the renderer reloads the list when it hears one.
// One watch per window at a time: opening another entry's inbox replaces it
const watches = new Map<number, () => void>();

const sleep = (ms: number, signal: AbortSignal) => new Promise<void>(resolve => {
    const timer = setTimeout(done, ms);
    function done() {
        clearTimeout(timer);
        signal.removeEventListener('abort', done);
        resolve();
    }
    signal.addEventListener('abort', done);
});

export function watchInbox(contents: WebContents, creds: InboxCredentials, channel: string): void {
    unwatchInbox(contents);
    const id = contents.id;
    const abort = new AbortController();
    const stop = () => {
        abort.abort();
        if (watches.get(id) === stop) watches.delete(id);
        if (!contents.isDestroyed()) {
            contents.removeListener('destroyed', stop);
            contents.removeListener('render-process-gone', stop);
        }
    };
    watches.set(id, stop);
    contents.once('destroyed', stop);
    contents.once('render-process-gone', stop);

    void (async () => {
        let delay = 5_000;
        let refreshed = false;
        while (!abort.signal.aborted) {
            try {
                const s = await session(creds, refreshed);
                const response = await mailTmFetch(`${MERCURE_URL}?topic=${encodeURIComponent(`/accounts/${s.id}`)}`, {
                    headers: { Authorization: `Bearer ${s.token}`, Accept: 'text/event-stream' },
                    signal: abort.signal,
                });
                if (response.status === 401 && !refreshed) {
                    refreshed = true;
                    continue;
                }
                refreshed = false;
                if (!response.ok || !response.body) throw new ApiError(response.status);
                delay = 5_000;
                const reader = response.body.getReader();
                const decoder = new TextDecoder();
                let buffer = '';
                for (;;) {
                    const { done, value } = await reader.read();
                    if (done) break;
                    buffer += decoder.decode(value, { stream: true });
                    let cut: number;
                    while ((cut = buffer.indexOf('\n\n')) !== -1) {
                        const event = buffer.slice(0, cut);
                        buffer = buffer.slice(cut + 2);
                        if (/^data:/m.test(event) && !contents.isDestroyed()) contents.send(channel);
                    }
                    if (buffer.length > 1_000_000) buffer = '';
                }
            } catch {
                refreshed = false;
                if (abort.signal.aborted) return;
            }
            await sleep(delay, abort.signal);
            delay = Math.min(delay * 2, 60_000);
        }
    })();
}

export function unwatchInbox(contents: WebContents): void {
    watches.get(contents.id)?.();
}

export function forgetInboxSessions(): void {
    sessions.clear();
}
