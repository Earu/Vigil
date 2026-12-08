import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const userData = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-favicon-'));
const fetch = vi.fn(async () => new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { 'content-type': 'image/png' } }));

vi.mock('electron', () => ({
    app: { getPath: () => userData },
    net: { fetch: (...args: unknown[]) => (fetch as any)(...args) },
}));

const { fetchFavicon, isFaviconFetchingEnabled, setFaviconFetchingEnabled } = await import('../electron/src/favicon');

describe('the favicon opt-in, held by the main process', () => {
    afterAll(() => fs.rmSync(userData, { recursive: true, force: true }));
    beforeEach(() => {
        fetch.mockClear();
        fs.rmSync(path.join(userData, 'favicon-config.json'), { force: true });
    });

    it('is off until it is turned on', () => {
        expect(isFaviconFetchingEnabled()).toBe(false);
    });

    it('sends nothing for any host while off', async () => {
        expect(await fetchFavicon('example.com')).toMatchObject({ success: false });
        expect(fetch).not.toHaveBeenCalled();
    });

    it('fetches once turned on, and stops again once turned off', async () => {
        expect(setFaviconFetchingEnabled(true)).toEqual({ success: true, enabled: true });
        expect(await fetchFavicon('example.com')).toMatchObject({ success: true });
        expect(fetch).toHaveBeenCalledOnce();

        setFaviconFetchingEnabled(false);
        expect(await fetchFavicon('example.com')).toMatchObject({ success: false });
        expect(fetch).toHaveBeenCalledOnce();
    });

    it.skipIf(process.platform === 'win32')('stores the setting owner-only', () => {
        setFaviconFetchingEnabled(true);
        expect(fs.statSync(path.join(userData, 'favicon-config.json')).mode & 0o777).toBe(0o600);
    });

    it('reads an unreadable config as off', async () => {
        fs.writeFileSync(path.join(userData, 'favicon-config.json'), '{not json');
        expect(isFaviconFetchingEnabled()).toBe(false);
        expect(await fetchFavicon('example.com')).toMatchObject({ success: false });
        expect(fetch).not.toHaveBeenCalled();
    });
});
