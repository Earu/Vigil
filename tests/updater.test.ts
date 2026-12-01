import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

// The platform the module reads is process.platform, so each case sets it
// before importing anything that branches on it
const setPlatform = (value: string) =>
    Object.defineProperty(process, 'platform', { value, configurable: true });

const realPlatform = process.platform;

vi.mock('electron', () => ({
    app: { isPackaged: true, getPath: () => '/tmp' },
    ipcMain: { handle: () => {} },
    BrowserWindow: { getAllWindows: () => [] },
}));
vi.mock('electron-updater', () => ({ autoUpdater: { on: () => {} } }));

const { codeSignatureFailure, updatesSupported } = await import('../electron/src/updater');

beforeEach(() => setPlatform(realPlatform));

describe('macOS auto-updates', () => {
    it('are supported on a packaged mac build', () => {
        setPlatform('darwin');
        expect(updatesSupported()).toBe(true);
    });

    it('read a signing failure as "not available in this build", not an error', () => {
        setPlatform('darwin');
        // Wordings Squirrel.Mac and electron-updater have used for the same thing
        for (const message of [
            'Could not get code signature for running application',
            'Code signing is required for macOS updates',
            'The app is not signed',
            'Signature validation failed',
        ]) {
            expect(codeSignatureFailure(message)).toBe(true);
        }
    });

    it('still reports a real failure as an error', () => {
        setPlatform('darwin');
        for (const message of [
            'net::ERR_INTERNET_DISCONNECTED',
            'HttpError: 404 Not Found',
            'ENOSPC: no space left on device',
        ]) {
            expect(codeSignatureFailure(message)).toBe(false);
        }
    });

    it('never mistakes a signing message for one on other platforms', () => {
        setPlatform('win32');
        expect(codeSignatureFailure('Could not get code signature')).toBe(false);
    });
});

describe('other platforms', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-appimage-'));
    const image = path.join(dir, 'Vigil.AppImage');
    const notImage = path.join(dir, 'Other.bin');
    fs.writeFileSync(image, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0x41, 0x49, 0x02, 0]));
    fs.writeFileSync(notImage, Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0, 0, 0, 0, 0]));
    const ownMount = path.dirname(fs.realpathSync(process.execPath));

    afterEach(() => {
        delete process.env.APPIMAGE;
        delete process.env.APPDIR;
    });

    it('leaves Linux updates to the AppImage build', () => {
        setPlatform('linux');
        expect(updatesSupported()).toBe(false);
        process.env.APPIMAGE = image;
        process.env.APPDIR = ownMount;
        expect(updatesSupported()).toBe(true);
    });

    it('ignores an APPIMAGE inherited from another AppImage', () => {
        setPlatform('linux');
        process.env.APPIMAGE = image;
        expect(updatesSupported()).toBe(false);
        process.env.APPDIR = dir;
        expect(updatesSupported()).toBe(false);
    });

    it('ignores an APPIMAGE that is not an AppImage', () => {
        setPlatform('linux');
        process.env.APPDIR = ownMount;
        process.env.APPIMAGE = notImage;
        expect(updatesSupported()).toBe(false);
        process.env.APPIMAGE = path.join(dir, 'missing.AppImage');
        expect(updatesSupported()).toBe(false);
        process.env.APPIMAGE = 'Vigil.AppImage';
        expect(updatesSupported()).toBe(false);
    });
});

describe('update metadata key', () => {
    it('turns updates off when the build carries no key', async () => {
        const { updateKeyConfigured } = await import('../electron/src/updater');
        expect(updateKeyConfigured('')).toBe(false);
    });

    it('turns updates off rather than trusting a key it cannot parse', async () => {
        const { updateKeyConfigured } = await import('../electron/src/updater');
        expect(updateKeyConfigured('bm90IGEga2V5')).toBe(false);
    });

    it('accepts an ed25519 public key as the generator prints it', async () => {
        const { updateKeyConfigured } = await import('../electron/src/updater');
        const { generateKeyPairSync } = await import('crypto');
        const spki = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
        expect(updateKeyConfigured(spki)).toBe(true);
    });
});
