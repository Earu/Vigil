// @vitest-environment jsdom
import { describe, it, expect } from 'vitest';
import { installMockWindow } from './helpers';

installMockWindow();
const { buildCredentials } = await import('../src/services/VaultCredentials');

const hex = (buffer: ArrayBuffer) => Buffer.from(buffer).toString('hex');

describe('buildCredentials', () => {
    // A quick unlock releases the password as bytes; any drift from the typed
    // string's key would lock the vault for everyone using biometrics
    it('derives the same key from UTF-8 bytes as from the typed string', async () => {
        for (const password of ['hunter2', 'pässwörd ✓ 🔑', '']) {
            const typed = await buildCredentials(password, null, null);
            const released = await buildCredentials(new TextEncoder().encode(password), null, null);
            expect(hex(await released.getHash())).toBe(hex(await typed.getHash()));
        }
    });

    it('masks a copy and leaves the bytes it was given for the caller to wipe', async () => {
        const bytes = new TextEncoder().encode('hunter2');
        await buildCredentials(bytes, null, null);
        expect(Buffer.from(bytes).toString()).toBe('hunter2');
    });
});
