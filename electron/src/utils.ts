import { app, shell } from 'electron';
import fs from 'fs';
import path from 'path';

const APPIMAGE_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0, 0, 0, 0, 0x41, 0x49, 0x02]);

function hasAppImageMagic(file: string): boolean {
    let fd: number | null = null;
    try {
        fd = fs.openSync(file, 'r');
        const header = Buffer.alloc(APPIMAGE_MAGIC.length);
        if (fs.readSync(fd, header, 0, header.length, 0) !== header.length) return false;
        return header.subarray(0, 4).equals(APPIMAGE_MAGIC.subarray(0, 4))
            && header.subarray(8).equals(APPIMAGE_MAGIC.subarray(8));
    } catch {
        return false;
    } finally {
        if (fd !== null) fs.closeSync(fd);
    }
}

export function runningAppImage(): string | null {
    if (process.platform !== 'linux') return null;
    const image = process.env.APPIMAGE;
    const mount = process.env.APPDIR;
    if (!image || !mount || !path.isAbsolute(image) || !path.isAbsolute(mount)) return null;
    try {
        const relative = path.relative(fs.realpathSync(mount), fs.realpathSync(process.execPath));
        if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) return null;
        if (!fs.statSync(image).isFile()) return null;
    } catch {
        return null;
    }
    return hasAppImageMagic(image) ? image : null;
}

// Whether this is a development checkout: the renderer served by Vite on
// localhost under a relaxed CSP, dev tools open, native modules resolved
// from the working tree. Keyed on isPackaged as well as the environment
// variable: an installed build must never take these branches, since setting
// NODE_ENV on it would point the signed bundle's preload bridge at a page
// served from localhost, with every gated IPC channel behind it
export function isDevBuild(): boolean {
    return !app.isPackaged && process.env.NODE_ENV === 'development';
}

// shell.openExternal hands whatever it is given to the OS handler for that
// scheme, and entry URLs are untrusted: they arrive from imported vaults and
// from anyone the user shares a database with. Without this, a crafted entry
// could launch file://, smb:// or any registered application protocol with one
// click on the open button
const ALLOWED_PROTOCOLS = new Set(['http:', 'https:', 'mailto:']);

// A URL field holding a bare host ("example.com") is normal and used to work,
// since the platform openers guess a scheme. Guess the same one here rather
// than start refusing those
function withScheme(url: string): string {
    return /^[a-z][a-z0-9+.-]*:/i.test(url) ? url : `https://${url}`;
}

export async function openExternal(url: string): Promise<{ success: boolean; error?: string }> {
    let parsed: URL;
    try {
        parsed = new URL(withScheme(url.trim()));
    } catch {
        return { success: false, error: 'That does not look like a link' };
    }

    if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
        return {
            success: false,
            error: `Refused to open a ${parsed.protocol.replace(':', '')} link; only web and mail links are opened`
        };
    }

    try {
        await shell.openExternal(parsed.href);
        return { success: true };
    } catch (error) {
        console.error('Failed to open external URL:', error);
        return { success: false, error: 'Failed to open the link' };
    }
}

export function getPlatform(): string {
    return process.platform;
}

export function iconPath(name: string): string {
    return app.isPackaged
        ? path.join(process.resourcesPath, 'icons', name)
        : path.join(process.cwd(), 'build', 'icons', name);
}

export function getAppIconPath(): string {
    return iconPath(process.platform === 'win32' ? 'icon.ico' : 'icon_256x256.png');
}