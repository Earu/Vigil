import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { EventEmitter } from 'events';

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

const { createInbox, listMessages, readMessage, deleteInbox, htmlToText, isCredentials, isMessageId, watchInbox, unwatchInbox, forgetInboxSessions } =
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

    it('decodes the named entities mail templates use', () => {
        expect(htmlToText('It&rsquo;s &ldquo;done&rdquo; &mdash; 5&euro; &copy; &hellip;')).toBe('It\u2019s \u201cdone\u201d \u2014 5\u20ac \u00a9 \u2026');
        expect(htmlToText('R&eacute;initialiser &agrave; &ccedil;a &Eacute;t&eacute; &ntilde; &uuml;ber &szlig;')).toBe('Réinitialiser à ça Été ñ über ß');
        expect(htmlToText('&AMP; &LT;b&GT;')).toBe('& <b>');
        expect(htmlToText('&unknown; &constructor;')).toBe('&unknown; &constructor;');
    });

    it('drops markup the browser would not show', () => {
        expect(htmlToText('Hi<script>steal()')).toBe('Hi');
        expect(htmlToText('<!-- <script> -->Hello<!DOCTYPE html><?xml x?>')).toBe('Hello');
        expect(htmlToText('<style>a{}</STYLE >one<title/>two</title>')).toBe('one');
        expect(htmlToText('Hello<div class="x')).toBe('Hello');
    });

    it('keeps text a bare less-than sign starts', () => {
        expect(htmlToText('1 < 2 <b>bold</b> 3 > 2 <3')).toBe('1 < 2 bold 3 > 2 <3');
    });

    it('reads links whose attributes hold a greater-than sign or no quotes', () => {
        expect(htmlToText('<a title="a>b" href="https://a.test/?x=1&amp;y=2">go</a>')).toBe('go (https://a.test/?x=1&y=2)');
        expect(htmlToText("<a data-href='https://no.test' href=https://a.test>go</a> after")).toBe('go (https://a.test) after');
        expect(htmlToText('<a href="https://a.test">one<a href="https://b.test">two')).toBe('one (https://a.test)two (https://b.test)');
    });

    it('drops invisible preheader padding', () => {
        expect(htmlToText('<div>Code: 1234</div><div>&zwnj;&nbsp;&zwnj;&nbsp;&#8203;&shy;</div><p>Thanks</p>')).toBe('Code: 1234\n\nThanks');
    });
});

describe('readMessage text part', () => {
    it('drops zero-width characters from the text part', async () => {
        const c = creds();
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: 't' });
            return json({ id: 'm1', text: 'Code\u200c\u200b 42\ufeff' });
        };
        const result = await readMessage(c, 'm1');
        expect(result.success && result.message.text).toBe('Code 42');
    });
});

class FakeContents extends EventEmitter {
    static next = 1;
    id = FakeContents.next++;
    destroyed = false;
    sent: string[] = [];
    isDestroyed() { return this.destroyed; }
    send(channel: string) { this.sent.push(channel); }
}

function eventStream(signal: AbortSignal | null | undefined) {
    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const stream = new ReadableStream<Uint8Array>({ start(c) { controller = c; } });
    const state = { aborted: false, push: (chunk: string) => controller.enqueue(new TextEncoder().encode(chunk)) };
    signal?.addEventListener('abort', () => {
        state.aborted = true;
        controller.error(new DOMException('aborted', 'AbortError'));
    });
    return { response: new Response(stream, { status: 200 }), state };
}

const flush = async () => {
    for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve));
};

const isMercure = (url: string) => url.startsWith('https://mercure.mail.tm/');

describe('watchInbox', () => {
    beforeEach(() => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    it('subscribes to the account topic and announces each event, not keep-alive comments', async () => {
        const c = creds();
        const contents = new FakeContents();
        let stream!: ReturnType<typeof eventStream>;
        respond = (url, init) => {
            if (url.endsWith('/token')) return json({ id: 'acc7', token: 'tok' });
            stream = eventStream(init.signal);
            return stream.response;
        };
        watchInbox(contents as any, c, 'changed');
        await flush();

        const mercure = calls.find(call => isMercure(call.url))!;
        expect(mercure.url).toBe('https://mercure.mail.tm/.well-known/mercure?topic=%2Faccounts%2Facc7');
        expect((mercure.init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
        expect(mercure.init.redirect).toBe('error');

        stream.state.push(': keep-alive\n\n');
        stream.state.push('id: 1\ndata: {"a"');
        await flush();
        expect(contents.sent).toEqual([]);
        stream.state.push(':1}\n\ndata: {}\n\n');
        await flush();
        expect(contents.sent).toEqual(['changed', 'changed']);

        unwatchInbox(contents as any);
        await flush();
        expect(stream.state.aborted).toBe(true);
    });

    it('takes one fresh token after a 401, then backs off instead of looping', async () => {
        const c = creds();
        const contents = new FakeContents();
        let tokens = 0;
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: `t${++tokens}` });
            return new Response('', { status: 401 });
        };
        watchInbox(contents as any, c, 'changed');
        await flush();
        expect(calls.filter(call => isMercure(call.url))).toHaveLength(2);
        expect(tokens).toBe(2);

        await vi.advanceTimersByTimeAsync(4_999);
        await flush();
        expect(calls.filter(call => isMercure(call.url))).toHaveLength(2);

        await vi.advanceTimersByTimeAsync(1);
        await flush();
        expect(calls.filter(call => isMercure(call.url)).length).toBeGreaterThan(2);
        unwatchInbox(contents as any);
    });

    it('stops when the renderer dies without unmounting the panel', async () => {
        const c = creds();
        const contents = new FakeContents();
        let stream!: ReturnType<typeof eventStream>;
        respond = (url, init) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: 't' });
            stream = eventStream(init.signal);
            return stream.response;
        };
        watchInbox(contents as any, c, 'changed');
        await flush();
        contents.emit('render-process-gone');
        await flush();
        expect(stream.state.aborted).toBe(true);
        expect(contents.listenerCount('destroyed')).toBe(0);
        expect(contents.listenerCount('render-process-gone')).toBe(0);

        await vi.advanceTimersByTimeAsync(120_000);
        await flush();
        expect(calls.filter(call => isMercure(call.url))).toHaveLength(1);
    });

    it('keeps one pair of listeners however many times an inbox is opened', async () => {
        const c = creds();
        const contents = new FakeContents();
        respond = (url, init) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: 't' });
            return eventStream(init.signal).response;
        };
        for (let i = 0; i < 15; i++) watchInbox(contents as any, c, 'changed');
        await flush();
        expect(contents.listenerCount('destroyed')).toBe(1);
        expect(contents.listenerCount('render-process-gone')).toBe(1);
        unwatchInbox(contents as any);
        expect(contents.listenerCount('destroyed')).toBe(0);
    });
});

describe('forgetInboxSessions', () => {
    it('drops cached tokens so the next call logs in again', async () => {
        const c = creds();
        let tokens = 0;
        respond = (url) => {
            if (url.endsWith('/token')) return json({ id: 'acc', token: `t${++tokens}` });
            return json({ 'hydra:member': [] });
        };
        await listMessages(c);
        forgetInboxSessions();
        await listMessages(c);
        expect(tokens).toBe(2);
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
