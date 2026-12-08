import { describe, it, expect, vi, beforeEach, afterAll } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';

const send = vi.fn();
const fakeWindow = {
    isDestroyed: () => false,
    webContents: { isLoading: () => false, send, once: vi.fn() },
};

vi.mock('electron', () => ({
    app: { getPath: () => os.tmpdir() },
    dialog: {},
    BrowserWindow: { getAllWindows: () => [fakeWindow] },
}));

const { handleFileOpen } = await import('../electron/src/file-operations');
const { MAX_VAULT_BYTES } = await import('../electron/src/conflict-copies');

describe('a vault opened from outside the app', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-open-'));
    afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));
    beforeEach(() => send.mockClear());

    it('is delivered when it is a regular file within the bound', async () => {
        const file = path.join(dir, 'vault.kdbx');
        fs.writeFileSync(file, 'kdbx');
        await handleFileOpen(file, fakeWindow as any);
        expect(send).toHaveBeenCalledWith('file-opened', { data: Buffer.from('kdbx'), path: file });
    });

    it('is not read whole when it is larger than any vault', async () => {
        const file = path.join(dir, 'huge.kdbx');
        const handle = fs.openSync(file, 'w');
        fs.ftruncateSync(handle, MAX_VAULT_BYTES + 1);
        fs.closeSync(handle);
        await handleFileOpen(file, fakeWindow as any);
        expect(send).not.toHaveBeenCalled();
    });

    it.skipIf(process.platform === 'win32')('does not wait on a named pipe', async () => {
        const fifo = path.join(dir, 'pipe.kdbx');
        execFileSync('mkfifo', [fifo]);
        await handleFileOpen(fifo, fakeWindow as any);
        expect(send).not.toHaveBeenCalled();
    }, 2000);
});
