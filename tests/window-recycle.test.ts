import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'events';

vi.mock('electron', () => ({ BrowserWindow: class {}, app: { getPath: () => '/tmp/fake', isPackaged: true }, dialog: {} }));
vi.mock('../electron/src/file-operations', () => ({ handleFileOpen: vi.fn() }));
vi.mock('../electron/src/content-protection', () => ({ applyContentProtection: vi.fn() }));
vi.mock('../electron/src/app-protocol', () => ({ APP_INDEX_URL: 'vigil://app/index.html' }));
vi.mock('../electron/src/gesture', () => ({ trackGestures: vi.fn() }));
vi.mock('../electron/src/vault-watcher', () => ({ watchVault: vi.fn(), unwatchWindow: vi.fn() }));
vi.mock('../electron/src/conflict-copies', () => ({
    forgetNominations: vi.fn(), nominateConflictCopy: vi.fn(), probeVaultFolder: vi.fn(), resolveVaultFile: vi.fn(),
}));
vi.mock('../electron/src/path-authority', () => ({ grantPath: vi.fn() }));
vi.mock('../electron/src/ssh-agent', () => ({ releaseWindow: vi.fn() }));
vi.mock('../electron/src/close-behaviour', () => ({ cancelQuit: vi.fn(), isQuitting: () => false }));

const { recycleRenderer } = await import('../electron/src/window');

function fakeWindow(pid: number) {
    const contents = Object.assign(new EventEmitter(), {
        getOSProcessId: () => pid,
        reload: vi.fn(),
    });
    let destroyed = false;
    const win = { webContents: contents, isDestroyed: () => destroyed, destroy: () => { destroyed = true; } };
    return { win, contents };
}

let kill: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
    kill = vi.spyOn(process, 'kill').mockImplementation(() => true);
});

afterEach(() => {
    kill.mockRestore();
});

describe('recycleRenderer', () => {
    it('kills the renderer and reloads only once it is gone', () => {
        const { win, contents } = fakeWindow(4242);
        recycleRenderer(win as never);
        expect(kill).toHaveBeenCalledWith(4242, 'SIGKILL');
        expect(contents.reload).not.toHaveBeenCalled();
        contents.emit('render-process-gone');
        expect(contents.reload).toHaveBeenCalledOnce();
        contents.emit('render-process-gone');
        expect(contents.reload).toHaveBeenCalledOnce();
    });

    it('never signals pid 0 or below, which would reach the whole process group', () => {
        for (const pid of [0, -1]) {
            const { win, contents } = fakeWindow(pid);
            recycleRenderer(win as never);
            expect(contents.reload).toHaveBeenCalledOnce();
            expect(contents.listenerCount('render-process-gone')).toBe(0);
        }
        expect(kill).not.toHaveBeenCalled();
    });

    it('still reloads when the kill fails, and leaves no listener behind', () => {
        kill.mockImplementation(() => { throw Object.assign(new Error('gone'), { code: 'ESRCH' }); });
        const { win, contents } = fakeWindow(4242);
        recycleRenderer(win as never);
        expect(contents.reload).toHaveBeenCalledOnce();
        expect(contents.listenerCount('render-process-gone')).toBe(0);
    });

    it('does not reload a window destroyed before its renderer went', () => {
        const { win, contents } = fakeWindow(4242);
        recycleRenderer(win as never);
        win.destroy();
        contents.emit('render-process-gone');
        expect(contents.reload).not.toHaveBeenCalled();
    });

    it('leaves a destroyed window alone', () => {
        const { win, contents } = fakeWindow(4242);
        win.destroy();
        recycleRenderer(win as never);
        expect(kill).not.toHaveBeenCalled();
        expect(contents.reload).not.toHaveBeenCalled();
    });
});
