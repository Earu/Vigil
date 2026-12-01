import { app } from 'electron';
import { execFile } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { promisify } from 'util';
import { runningAppImage } from './utils';

const execFileAsync = promisify(execFile);

export function isLoginItemSupported(): boolean {
    return app.isPackaged;
}

export function autostartFile(): string {
    const configHome = process.env.XDG_CONFIG_HOME;
    const base = configHome && path.isAbsolute(configHome) ? configHome : path.join(os.homedir(), '.config');
    return path.join(base, 'autostart', 'vigil.desktop');
}

export function desktopExec(args: string[]): string {
    if (args.some(arg => /[\x00-\x1f\x7f]/.test(arg))) throw new Error('Launch path contains control characters');
    return args
        .map(arg => `"${arg.replace(/[\\"`$]/g, '\\$&')}"`)
        .join(' ')
        .replace(/\\/g, '\\\\')
        .replace(/%/g, '%%');
}

export function autostartContents(executable: string): string {
    return [
        '[Desktop Entry]',
        'Type=Application',
        'Name=Vigil',
        `Exec=${desktopExec([executable, '--ozone-platform-hint=auto'])}`,
        'Terminal=false',
        'X-GNOME-Autostart-enabled=true',
        '',
    ].join('\n');
}

function linuxExecutable(): string {
    return runningAppImage() ?? process.execPath;
}

function readAutostart(): string | null {
    try {
        return fs.readFileSync(autostartFile(), 'utf8');
    } catch {
        return null;
    }
}

export function autostartActive(contents: string | null): boolean {
    if (contents === null) return false;
    const lines = contents.split(/\r?\n/).map(line => line.trim());
    return !lines.includes('Hidden=true') && !lines.includes('X-GNOME-Autostart-enabled=false');
}

function writeAutostart(): void {
    const file = autostartFile();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, autostartContents(linuxExecutable()), { mode: 0o644 });
    fs.renameSync(tmp, file);
}

const RUN_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';
const APPROVED_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run';
export const RUN_VALUE = 'Vigil';

export function windowsCommand(executable: string): string {
    if (/["\x00-\x1f]/.test(executable)) throw new Error('Launch path contains characters a Run entry cannot hold');
    return `"${executable}"`;
}

export function parseRunValue(output: string): string | null {
    return output.match(new RegExp(`^\\s*${RUN_VALUE}\\s+REG_(?:EXPAND_)?SZ\\s+(.*?)\\s*$`, 'm'))?.[1] ?? null;
}

export function disabledByUser(output: string): boolean {
    const first = output.match(/REG_BINARY\s+([0-9A-Fa-f]{2})/)?.[1];
    return first !== undefined && (parseInt(first, 16) & 1) === 1;
}

async function reg(args: string[]): Promise<string> {
    const regExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'reg.exe');
    const { stdout } = await execFileAsync(regExe, args, { windowsHide: true, encoding: 'utf8' });
    return stdout;
}

async function regValue(key: string): Promise<string | null> {
    try {
        return await reg(['query', key, '/v', RUN_VALUE]);
    } catch {
        return null;
    }
}

async function windowsRunCommand(): Promise<string | null> {
    const output = await regValue(RUN_KEY);
    return output === null ? null : parseRunValue(output);
}

async function windowsOpenAtLogin(): Promise<boolean> {
    if (await windowsRunCommand() === null) return false;
    const approved = await regValue(APPROVED_KEY);
    return approved === null || !disabledByUser(approved);
}

async function writeWindowsRunEntry(): Promise<void> {
    await reg(['add', RUN_KEY, '/v', RUN_VALUE, '/t', 'REG_SZ', '/d', windowsCommand(process.execPath), '/f']);
}

async function deleteRegValue(key: string): Promise<void> {
    if (await regValue(key) !== null) await reg(['delete', key, '/v', RUN_VALUE, '/f']);
}

async function setWindowsOpenAtLogin(enabled: boolean): Promise<void> {
    if (enabled) {
        await writeWindowsRunEntry();
        await deleteRegValue(APPROVED_KEY);
    } else {
        await deleteRegValue(RUN_KEY);
        await deleteRegValue(APPROVED_KEY);
    }
}

export async function getOpenAtLogin(): Promise<boolean> {
    if (!isLoginItemSupported()) return false;
    if (process.platform === 'linux') return autostartActive(readAutostart());
    if (process.platform === 'win32') return windowsOpenAtLogin();
    return app.getLoginItemSettings().openAtLogin;
}

export async function setOpenAtLogin(enabled: boolean): Promise<{ success: boolean; enabled: boolean; error?: string }> {
    if (!isLoginItemSupported()) return { success: false, enabled: false, error: 'Not available in this build' };
    try {
        if (process.platform === 'linux') {
            if (enabled) writeAutostart();
            else fs.rmSync(autostartFile(), { force: true });
        } else if (process.platform === 'win32') {
            await setWindowsOpenAtLogin(enabled);
        } else {
            app.setLoginItemSettings({ openAtLogin: enabled });
        }
    } catch (error) {
        console.error('Failed to change the login item:', error);
        return { success: false, enabled: await getOpenAtLogin(), error: 'Failed to change the setting' };
    }
    if (enabled && process.platform === 'darwin' && app.getLoginItemSettings().status === 'requires-approval') {
        return { success: false, enabled: false, error: 'Allow Vigil in System Settings, under General > Login Items' };
    }
    return { success: true, enabled: await getOpenAtLogin() };
}

export async function refreshLoginItem(): Promise<void> {
    if (!isLoginItemSupported()) return;
    try {
        if (process.platform === 'linux') {
            const current = readAutostart();
            if (autostartActive(current) && current !== autostartContents(linuxExecutable())) writeAutostart();
        } else if (process.platform === 'win32') {
            const current = await windowsRunCommand();
            if (current !== null && current !== windowsCommand(process.execPath)) await writeWindowsRunEntry();
        }
    } catch (error) {
        console.error('Failed to update the login item:', error);
    }
}
