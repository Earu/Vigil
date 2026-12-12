import { BrowserWindow, dialog } from 'electron';
import { execFile } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { isDevBuild } from './utils';

interface Locations {
    systemd: string;
    apportReports: string;
    apportCores: string;
    windows: string | null;
    corePattern: string;
    coreUsesPid: string;
    templateBases: string[] | null;
    pkexec: string[];
    rm: string[];
    journalctl: string[];
    busctl: string[];
}

const DEFAULT_LOCATIONS: Locations = {
    systemd: '/var/lib/systemd/coredump',
    apportReports: '/var/crash',
    apportCores: '/var/lib/apport/coredump',
    windows: process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'CrashDumps') : null,
    corePattern: '/proc/sys/kernel/core_pattern',
    coreUsesPid: '/proc/sys/kernel/core_uses_pid',
    templateBases: null,
    pkexec: ['/usr/bin/pkexec', '/run/wrappers/bin/pkexec'],
    rm: ['/usr/bin/rm', '/bin/rm', '/run/current-system/sw/bin/rm'],
    journalctl: ['/usr/bin/journalctl', '/bin/journalctl', '/run/current-system/sw/bin/journalctl'],
    busctl: ['/usr/bin/busctl', '/bin/busctl', '/run/current-system/sw/bin/busctl'],
};

let locations: Locations = DEFAULT_LOCATIONS;

export function setDumpLocationsForTests(overrides: Partial<Locations> | null): void {
    locations = overrides ? { ...DEFAULT_LOCATIONS, ...overrides } : DEFAULT_LOCATIONS;
}

const COREDUMP_MESSAGE_ID = 'fc2e22bc6ee647b6b90729ab34a250b1';
const COMMAND_TIMEOUT_MS = 10_000;
const MAX_NOTES_BYTES = 8 * 1024 * 1024;

export interface FoundDumps {
    elevated: string[];
    owned: string[];
    abrt: string[];
}

function escapeRegExp(text: string): string {
    return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function exeNames(): string[] {
    return [...new Set(['vigil', path.basename(process.execPath)])];
}

function namePattern(names: string[]): string {
    return `(?:${names.map(escapeRegExp).join('|')})`;
}

function list(dir: string | null): string[] {
    if (!dir) return [];
    try {
        return fs.readdirSync(dir);
    } catch {
        return [];
    }
}

function regularFileOwner(file: string): number | null {
    try {
        const stats = fs.lstatSync(file);
        return stats.isFile() ? stats.uid : null;
    } catch {
        return null;
    }
}

function readText(file: string): string | null {
    try {
        return fs.readFileSync(file, 'utf8').trim();
    } catch {
        return null;
    }
}

function findTool(candidates: string[]): string | undefined {
    return candidates.find(candidate => fs.existsSync(candidate));
}

function run(file: string, args: string[]): Promise<string | null> {
    return new Promise(resolve => {
        execFile(file, args, { timeout: COMMAND_TIMEOUT_MS, maxBuffer: 16 * 1024 * 1024 }, (error, stdout) => {
            resolve(error ? null : String(stdout));
        });
    });
}

function systemdName(uid: number, names: string): RegExp {
    return new RegExp(`^core\\.${names}\\.${uid}\\.[0-9a-f]{32}\\.\\d+\\.\\d+(\\.(zst|xz|lz4))?$`);
}

async function systemdDumps(uid: number, names: string[]): Promise<string[]> {
    const found = new Set<string>();
    const byName = systemdName(uid, namePattern(names));
    for (const name of list(locations.systemd)) {
        if (byName.test(name)) found.add(path.join(locations.systemd, name));
    }

    const journalctl = findTool(locations.journalctl);
    if (!journalctl) return [...found];
    const output = await run(journalctl, [
        '--no-pager', '-o', 'json', '--output-fields=COREDUMP_FILENAME,COREDUMP_EXE',
        `MESSAGE_ID=${COREDUMP_MESSAGE_ID}`, `COREDUMP_UID=${uid}`,
    ]);
    for (const line of (output ?? '').split('\n')) {
        let entry: unknown;
        try {
            entry = JSON.parse(line);
        } catch {
            continue;
        }
        const file = journalDumpPath(entry, uid, names, locations.systemd);
        if (file !== null && regularFileOwner(file) !== null) found.add(file);
    }
    return [...found];
}

export function journalDumpPath(entry: unknown, uid: number, names: string[], dir: string): string | null {
    if (!entry || typeof entry !== 'object') return null;
    const { COREDUMP_FILENAME: file, COREDUMP_EXE: exe } = entry as Record<string, unknown>;
    if (typeof file !== 'string' || typeof exe !== 'string') return null;
    if (!names.includes(path.basename(exe))) return null;
    const name = path.basename(file);
    if (name.length > 255 || file !== path.join(dir, name) || !systemdName(uid, '[^/]+').test(name)) return null;
    return file;
}

function apportDumps(uid: number, names: string[], found: FoundDumps): void {
    const sources: [string, RegExp][] = [
        [locations.apportReports, new RegExp(`^_.*_${namePattern(names)}\\.${uid}\\.crash$`)],
        [locations.apportCores, new RegExp(`^core\\._.*_${namePattern(names)}\\.${uid}\\.[^./]+\\.\\d+\\.\\d+$`)],
    ];
    for (const [dir, pattern] of sources) {
        for (const name of list(dir)) {
            if (!pattern.test(name)) continue;
            const file = path.join(dir, name);
            const owner = regularFileOwner(file);
            if (owner === uid) found.owned.push(file);
            else if (owner === 0) found.elevated.push(file);
        }
    }
}

async function abrtDumps(uid: number, names: string[]): Promise<string[]> {
    const busctl = findTool(locations.busctl);
    if (!busctl) return [];
    const call = (...args: string[]) => run(busctl, [
        '--system', '--json=short', 'call',
        'org.freedesktop.problems', '/org/freedesktop/problems', 'org.freedesktop.problems', ...args,
    ]);
    const parse = (output: string | null): unknown => {
        try {
            return output ? JSON.parse(output).data?.[0] : undefined;
        } catch {
            return undefined;
        }
    };
    const problems = parse(await call('GetProblems'));
    if (!Array.isArray(problems)) return [];
    const found: string[] = [];
    for (const dir of problems) {
        if (typeof dir !== 'string') continue;
        const info = parse(await call('GetInfo', 'sas', dir, '2', 'executable', 'uid')) as Record<string, unknown> | undefined;
        if (!info || info.uid !== String(uid) || typeof info.executable !== 'string') continue;
        if (names.includes(path.basename(info.executable))) found.push(dir);
    }
    return found;
}

export function coreProcessName(file: string): string | null {
    let fd: number;
    try {
        fd = fs.openSync(file, 'r');
    } catch {
        return null;
    }
    try {
        const fileSize = fs.fstatSync(fd).size;
        const header = Buffer.alloc(64);
        if (fs.readSync(fd, header, 0, 64, 0) < 64) return null;
        if (header.readUInt32BE(0) !== 0x7f454c46 || header[4] !== 2 || header[5] !== 1) return null;
        if (header.readUInt16LE(16) !== 4) return null;
        const phoff = header.readBigUInt64LE(32);
        const phentsize = header.readUInt16LE(54);
        const phnum = header.readUInt16LE(56);
        if (phentsize < 56 || phoff + BigInt(phnum) * BigInt(phentsize) > BigInt(fileSize)) return null;
        const table = Buffer.alloc(phnum * phentsize);
        if (fs.readSync(fd, table, 0, table.length, Number(phoff)) < table.length) return null;
        let budget = MAX_NOTES_BYTES;
        for (let i = 0; i < phnum && budget > 0; i++) {
            const phdr = table.subarray(i * phentsize, i * phentsize + 56);
            if (phdr.readUInt32LE(0) !== 4) continue;
            const offset = phdr.readBigUInt64LE(8);
            if (offset >= BigInt(fileSize)) continue;
            const size = Number([phdr.readBigUInt64LE(32), BigInt(fileSize) - offset, BigInt(budget)]
                .reduce((smallest, value) => value < smallest ? value : smallest));
            budget -= size;
            const notes = Buffer.alloc(size);
            const read = fs.readSync(fd, notes, 0, size, Number(offset));
            let at = 0;
            while (at + 12 <= read) {
                const namesz = notes.readUInt32LE(at);
                const descsz = notes.readUInt32LE(at + 4);
                const type = notes.readUInt32LE(at + 8);
                const descAt = at + 12 + Math.ceil(namesz / 4) * 4;
                if (descAt + descsz > read) break;
                if (type === 3 && descsz >= 56 && notes.toString('latin1', at + 12, at + 16) === 'CORE') {
                    const fname = notes.subarray(descAt + 40, descAt + 56);
                    const end = fname.indexOf(0);
                    return fname.toString('utf8', 0, end === -1 ? 16 : end);
                }
                at = descAt + Math.ceil(descsz / 4) * 4;
            }
        }
        return null;
    } catch {
        return null;
    } finally {
        fs.closeSync(fd);
    }
}

export function templateMatcher(base: string, usesPid: boolean): (name: string) => boolean {
    let prefix = '';
    let i = 0;
    for (; i < base.length; i++) {
        if (base[i] !== '%') {
            prefix += base[i];
        } else if (base[i + 1] === '%') {
            prefix += '%';
            i++;
        } else {
            break;
        }
    }
    if (i < base.length) return name => name.startsWith(prefix) && name.length > prefix.length;
    return name => name === prefix || (usesPid && name.startsWith(`${prefix}.`) && /^\d+$/.test(name.slice(prefix.length + 1)));
}

function templateDumps(uid: number, names: string[]): string[] {
    const pattern = readText(locations.corePattern);
    if (!pattern || pattern.startsWith('|')) return [];
    const dir = path.dirname(pattern);
    if (dir.includes('%')) return [];
    const matcher = templateMatcher(path.basename(pattern), readText(locations.coreUsesPid) === '1');
    const comms = new Set(names.map(name => name.slice(0, 15)));
    const dirs = path.isAbsolute(pattern)
        ? [dir]
        : [...new Set((locations.templateBases ?? [os.homedir(), process.cwd()]).map(root => path.resolve(root, dir)))];
    const found: string[] = [];
    for (const folder of dirs) {
        for (const name of list(folder)) {
            if (!matcher(name)) continue;
            const file = path.join(folder, name);
            if (regularFileOwner(file) !== uid) continue;
            const comm = coreProcessName(file);
            if (comm !== null && comms.has(comm)) found.push(file);
        }
    }
    return found;
}

export async function findDumps(platform: NodeJS.Platform = process.platform): Promise<FoundDumps> {
    const found: FoundDumps = { elevated: [], owned: [], abrt: [] };
    if (platform === 'linux') {
        const uid = process.getuid!();
        const names = exeNames();
        found.elevated.push(...await systemdDumps(uid, names));
        apportDumps(uid, names, found);
        found.owned.push(...templateDumps(uid, names));
        found.abrt.push(...await abrtDumps(uid, names));
    } else if (platform === 'win32') {
        for (const name of list(locations.windows)) {
            if (/^vigil\.exe\.\d+\.dmp$/i.test(name)) found.owned.push(path.join(locations.windows!, name));
        }
    }
    found.owned = [...new Set(found.owned)];
    found.elevated = [...new Set(found.elevated)];
    return found;
}

type Elevated = 'done' | 'cancelled' | 'failed' | 'unavailable';

function removeElevated(files: string[]): Promise<Elevated> {
    const pkexec = findTool(locations.pkexec);
    const rm = findTool(locations.rm);
    if (!pkexec || !rm) return Promise.resolve('unavailable');
    return new Promise(resolve => {
        execFile(pkexec, [rm, '-f', '--', ...files], error => {
            if (!error) resolve('done');
            else resolve(error.code === 126 ? 'cancelled' : 'failed');
        });
    });
}

function removeOwned(files: string[]): void {
    for (const file of files) {
        try {
            fs.unlinkSync(file);
        } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== 'ENOENT') console.error('Could not delete a crash file:', error);
        }
    }
}

async function removeAbrt(dirs: string[]): Promise<void> {
    const busctl = findTool(locations.busctl);
    if (!busctl || dirs.length === 0) return;
    const output = await run(busctl, [
        '--system', 'call', 'org.freedesktop.problems', '/org/freedesktop/problems', 'org.freedesktop.problems',
        'DeleteProblem', 'as', String(dirs.length), ...dirs,
    ]);
    if (output === null) console.error('Could not delete crash reports through ABRT');
}

function quote(file: string): string {
    return `'${file.replace(/'/g, `'\\''`)}'`;
}

function manualSteps(left: FoundDumps): string {
    if (process.platform === 'win32') return `Delete the Vigil files in this folder:\n${locations.windows}`;
    const lines: string[] = [];
    if (left.elevated.length > 0) lines.push(`sudo rm -- ${left.elevated.map(quote).join(' ')}`);
    if (left.owned.length > 0) lines.push(`rm -- ${left.owned.map(quote).join(' ')}`);
    if (left.abrt.length > 0) lines.push(`sudo rm -r -- ${left.abrt.map(quote).join(' ')}`);
    return `Run this in a terminal:\n${lines.join('\n')}`;
}

function total(found: FoundDumps): number {
    return found.elevated.length + found.owned.length + found.abrt.length;
}

export async function offerDumpCleanup(win: BrowserWindow | null): Promise<void> {
    if (isDevBuild()) return;
    const found = await findDumps();
    const count = total(found);
    if (count === 0) return;

    const parent = win && !win.isDestroyed() && win.isVisible() ? win : null;
    const options: Electron.MessageBoxOptions = {
        type: 'warning',
        buttons: ['Delete', 'Not now'],
        defaultId: 0,
        cancelId: 1,
        title: 'Vigil',
        message: count === 1 ? 'Delete a leftover crash file?' : `Delete ${count} leftover crash files?`,
        detail: `${count === 1 ? 'It' : 'They'} may contain passwords from your vault.`
            + (found.elevated.length > 0 ? ' You will be asked for your password.' : ''),
    };
    const { response } = parent ? await dialog.showMessageBox(parent, options) : await dialog.showMessageBox(options);
    if (response !== 0) return;

    removeOwned(found.owned);
    await removeAbrt(found.abrt);
    const elevated = found.elevated.length > 0 ? await removeElevated(found.elevated) : 'done';
    if (elevated === 'cancelled') return;
    if (elevated === 'failed') console.error('Deleting crash files as administrator failed');

    const left = await findDumps();
    const remaining = total(left);
    if (remaining === 0) return;
    const error: Electron.MessageBoxOptions = {
        type: 'error',
        title: 'Vigil',
        message: remaining === 1 ? 'A crash file could not be deleted.' : `${remaining} crash files could not be deleted.`,
        detail: manualSteps(left),
    };
    if (parent && !parent.isDestroyed()) await dialog.showMessageBox(parent, error);
    else await dialog.showMessageBox(error);
}
