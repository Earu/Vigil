import { describe, it, expect, vi } from 'vitest';

let packaged = true;
const disableSelf = vi.fn(() => true);
const disableFor = vi.fn(() => true);

vi.mock('electron', () => ({ app: { get isPackaged() { return packaged; } } }));
vi.mock('../electron/native/nodump', () => ({ isLoaded: () => true, disableSelf, disableFor }));

const { parentOf, descendantsOf, disableCoreDumps } = await import('../electron/src/core-dumps');

describe('parentOf', () => {
    it('reads the parent pid', () => {
        expect(parentOf('1234 (electron) S 1200 1234 1234 0 -1')).toBe(1200);
    });

    it('is not fooled by spaces and parentheses in the process name', () => {
        expect(parentOf('1234 (a ) S 9 (b) R 77 1 1 0')).toBe(77);
    });

    it('rejects a malformed line', () => {
        expect(parentOf('garbage')).toBeNull();
    });
});

describe('descendantsOf', () => {
    it('walks the whole tree under the root and nothing else', () => {
        const parents = new Map([[10, 1], [11, 10], [12, 10], [13, 12], [20, 1], [21, 20]]);
        expect(descendantsOf(10, parents).sort()).toEqual([11, 12, 13]);
    });

    it('finds nothing for a leaf', () => {
        expect(descendantsOf(13, new Map([[13, 12]]))).toEqual([]);
    });
});

describe.runIf(process.platform === 'linux' || process.platform === 'darwin')('disableCoreDumps', () => {
    it('leaves a dev build alone', () => {
        packaged = false;
        vi.stubEnv('NODE_ENV', 'development');
        disableSelf.mockClear();
        disableCoreDumps();
        expect(disableSelf).not.toHaveBeenCalled();
        vi.unstubAllEnvs();
        packaged = true;
    });

    it.runIf(process.platform === 'linux')('covers the main process and its children', () => {
        disableSelf.mockClear();
        disableFor.mockClear();
        disableCoreDumps();
        expect(disableSelf).toHaveBeenCalledOnce();
        for (const [pid] of disableFor.mock.calls) expect(pid).not.toBe(process.pid);
    });

    it('only limits the main process on macOS', () => {
        const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
        Object.defineProperty(process, 'platform', { value: 'darwin' });
        disableSelf.mockClear();
        disableFor.mockClear();
        try {
            disableCoreDumps();
        } finally {
            Object.defineProperty(process, 'platform', platform);
        }
        expect(disableSelf).toHaveBeenCalledOnce();
        expect(disableFor).not.toHaveBeenCalled();
    });

    it('stops at the children when the main process could not be covered', () => {
        disableSelf.mockReturnValueOnce(false);
        disableFor.mockClear();
        const error = vi.spyOn(console, 'error').mockImplementation(() => {});
        disableCoreDumps();
        expect(disableFor).not.toHaveBeenCalled();
        expect(error).toHaveBeenCalled();
        error.mockRestore();
    });
});
