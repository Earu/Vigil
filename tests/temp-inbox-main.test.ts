import { describe, it, expect, beforeEach, vi } from 'vitest';

type Call = { url: string; init: RequestInit };
let calls: Call[];
let respond: (url: string, init: RequestInit) => Response | Promise<Response>;

vi.mock('electron', () => ({
    net: {
        fetch: async (url: string, init: RequestInit) => {
            calls.push({ url, init });
            return respond(url, init);
        },
    },
}));

const { createInbox, listMessages, readMessage, deleteInbox, htmlToText, isCredentials, isMessageId } =
    await import('../electron/src/temp-inbox');

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

let counter = 0;
const creds = () => ({ address: `user${++counter}@example.test`, password: 'secret' });

beforeEach(() => {
    calls = [];
    respond = () => { throw new Error('no stub'); };
});

describe('createInbox', () => {
    it('picks an active public domain and creates the account with a generated password', async () => {
        respond = (url, init) => {
            if (url.endsWith('/domains')) return json({ 'hydra:member': [
                { domain: 'private.test', isActive: true, isPrivate: true },
                { domain: 'off.test', isActive: false, isPrivate: false },
                { domain: 'mail.test', isActive: true, isPrivate: false },
            ] });
            if (url.endsWith('/accounts') && init.method === 'POST') return json({ id: 'acc1' }, 201);
            throw new Error(`unexpected ${url}`);
        };
        const result = await createInbox();
        expect(result.success).toBe(true);
        if (!result.success) return;
        expect(result.address).toMatch(/^[a-z0-9]{12}@mail\.test$/);
        expect(result.password.length).toBeGreaterThanOrEqual(24);
        expect(result.id).toBe('acc1');
        const body = JSON.parse(calls[1].init.body as string);
        expect(body).toEqual({ address: result.address, password: result.password });
    });

    it('fails when no domain is usable', async () => {
        respond = () => json({ 'hydra:member': [] });
        expect(await createInbox()).toEqual({ success: false, error: 'No mail.tm domain available' });
    });

    it('reports a rate limit in words', async () => {
        respond = () => new Response('', { status: 429 });
        const result = await createInbox();
        expect(result.success).toBe(false);
        if (!result.success) expect(result.error).toContain('Too many requests');
    });

    it('never follows redirects and sends no cookies', async () => {
        respond = () => json({ 'hydra:member': [] });
        await createInbox();
        expect(calls[0].init.redirect).toBe('error');
        expect(calls[0].init.credentials).toBe('omit');
    });
});

describe('authenticated calls', () => {
    it('gets a token once and reuses it', async () => {
        const c = creds();
        let tokens = 0;
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: `t${++tokens}` });
            return json({ 'hydra:member': [] });
        };
        await listMessages(c);
        await listMessages(c);
        expect(tokens).toBe(1);
        expect((calls[1].init.headers as Record<string, string>).Authorization).toBe('Bearer t1');
    });

    it('takes a fresh token and retries once after a 401', async () => {
        const c = creds();
        let tokens = 0;
        let listed = 0;
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: `t${++tokens}` });
            listed++;
            return listed === 1 ? new Response('', { status: 401 }) : json({ 'hydra:member': [] });
        };
        const result = await listMessages(c);
        expect(result.success).toBe(true);
        expect(tokens).toBe(2);
    });

    it('keeps only the fields it needs from the list', async () => {
        const c = creds();
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: 't' });
            return json({ 'hydra:member': [
                { id: 'abc123', from: { name: 'Site', address: 'no-reply@site.test' }, subject: 'Verify', intro: 'Click', seen: false, createdAt: '2026-12-19T10:00:00Z', downloadUrl: '/x' },
                { id: '../evil', subject: 'dropped' },
            ] });
        };
        const result = await listMessages(c);
        expect(result).toEqual({ success: true, messages: [
            { id: 'abc123', from: 'Site <no-reply@site.test>', subject: 'Verify', intro: 'Click', seen: false, createdAt: '2026-12-19T10:00:00Z' },
        ] });
    });

    it('returns the text part, or text made from the HTML when there is none', async () => {
        const c = creds();
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: 't' });
            return json({ id: 'm1', from: { address: 'a@b.test' }, subject: 'Hi', text: '', html: ['<p>Go to <a href="https://site.test/v?x=1&amp;y=2">verify</a></p><script>alert(1)</script>'] });
        };
        const result = await readMessage(c, 'm1');
        expect(result.success).toBe(true);
        if (result.success) expect(result.message.text).toBe('Go to verify (https://site.test/v?x=1&y=2)');
    });

    it('treats an already deleted mailbox as deleted', async () => {
        const c = creds();
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: 't' });
            return new Response('', { status: 404 });
        };
        expect(await deleteInbox(c)).toEqual({ success: true });
    });

    it('deletes the account the token belongs to', async () => {
        const c = creds();
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc42', token: 't' });
            return new Response(null, { status: 204 });
        };
        expect(await deleteInbox(c)).toEqual({ success: true });
        expect(calls[1].url).toBe('https://api.mail.tm/accounts/acc42');
        expect(calls[1].init.method).toBe('DELETE');
    });
});

describe('htmlToText', () => {
    it('drops head, style and script content', () => {
        expect(htmlToText('<head><title>T</title><style>p{}</style></head><body>Hello<script>x()</script></body>')).toBe('Hello');
    });

    it('keeps only web links as targets', () => {
        expect(htmlToText('<a href="javascript:alert(1)">click</a>')).toBe('click');
        expect(htmlToText('<a href="https://a.test">https://a.test</a>')).toBe('https://a.test');
    });

    it('turns block ends and breaks into new lines and decodes entities', () => {
        expect(htmlToText('<div>one</div><div>two<br>three &lt;4&gt; &#233;</div>')).toBe('one\ntwo\nthree <4> é');
    });
});

describe('input checks', () => {
    it('accepts stored credentials and refuses anything else', () => {
        expect(isCredentials({ address: 'a@b.test', password: 'p' })).toBe(true);
        expect(isCredentials({ address: 'not an address', password: 'p' })).toBe(false);
        expect(isCredentials({ address: 'a@b.test', password: '' })).toBe(false);
        expect(isCredentials('a@b.test')).toBe(false);
    });

    it('only takes plain ids, so a message id cannot rewrite the path', () => {
        expect(isMessageId('64f1a2b3c4d5e6f7a8b9c0d1')).toBe(true);
        expect(isMessageId('../accounts/x')).toBe(false);
        expect(isMessageId('a?b')).toBe(false);
    });
});
