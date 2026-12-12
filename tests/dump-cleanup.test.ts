import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

const showMessageBox = vi.fn();
const execFile = vi.fn();

vi.mock('electron', () => ({ app: { isPackaged: true }, dialog: { showMessageBox }, BrowserWindow: class {} }));
vi.mock('child_process', () => ({ execFile }));

const { findDumps, offerDumpCleanup, setDumpLocationsForTests, coreProcessName } = await import('../electron/src/dump-cleanup');

type Reply = { error?: { code: number } | Error; stdout?: string };
let handler: (file: string, args: string[]) => Reply;

let root: string;
let dirs: Record<'systemd' | 'apportReports' | 'apportCores' | 'windows' | 'home', string>;
let tools: Record<'pkexec' | 'rm' | 'journalctl' | 'busctl', string>;
let corePattern: string;
let coreUsesPid: string;

function touch(file: string, content: string | Buffer = 'x'): string {
    fs.writeFileSync(file, content);
    return file;
}

function elfCore(comm: string): Buffer {
    const desc = Buffer.alloc(136);
    desc.write(comm, 40, 'utf8');
    const note = Buffer.alloc(12 + 8 + desc.length);
    note.writeUInt32LE(5, 0);
    note.writeUInt32LE(desc.length, 4);
    note.writeUInt32LE(3, 8);
    note.write('CORE\0', 12, 'latin1');
    desc.copy(note, 20);
    const header = Buffer.alloc(64);
    header.writeUInt32BE(0x7f454c46, 0);
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    header.writeUInt16LE(4, 16);
    header.writeBigUInt64LE(64n, 32);
    header.writeUInt16LE(56, 54);
    header.writeUInt16LE(1, 56);
    const phdr = Buffer.alloc(56);
    phdr.writeUInt32LE(4, 0);
    phdr.writeBigUInt64LE(120n, 8);
    phdr.writeBigUInt64LE(BigInt(note.length), 32);
    return Buffer.concat([header, phdr, note]);
}

beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-dumps-'));
    dirs = {
        systemd: path.join(root, 'coredump'),
        apportReports: path.join(root, 'crash'),
        apportCores: path.join(root, 'apport-coredump'),
        windows: path.join(root, 'CrashDumps'),
        home: path.join(root, 'home'),
    };
    for (const dir of Object.values(dirs)) fs.mkdirSync(dir);
    tools = {
        pkexec: touch(path.join(root, 'pkexec')),
        rm: touch(path.join(root, 'rm')),
        journalctl: touch(path.join(root, 'journalctl')),
        busctl: touch(path.join(root, 'busctl')),
    };
    corePattern = touch(path.join(root, 'core_pattern'), '|/usr/lib/systemd/systemd-coredump %P %u');
    coreUsesPid = touch(path.join(root, 'core_uses_pid'), '0');
    setDumpLocationsForTests({
        systemd: dirs.systemd,
        apportReports: dirs.apportReports,
        apportCores: dirs.apportCores,
        windows: dirs.windows,
        corePattern,
        coreUsesPid,
        templateBases: [dirs.home],
        pkexec: [tools.pkexec],
        rm: [tools.rm],
        journalctl: [tools.journalctl],
        busctl: [tools.busctl],
    });
    showMessageBox.mockReset();
    execFile.mockReset();
    handler = (file, args) => {
        if (file === tools.pkexec) {
            for (const target of args.slice(3)) fs.rmSync(target, { force: true });
            return {};
        }
        return { error: new Error('not available') };
    };
    execFile.mockImplementation((file: string, args: string[], optionsOrCallback: unknown, maybeCallback?: unknown) => {
        const callback = (typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback) as
            (error: unknown, stdout: string, stderr: string) => void;
        const reply = handler(file, args);
        callback(reply.error ?? null, reply.stdout ?? '', '');
    });
});

afterEach(() => {
    setDumpLocationsForTests(null);
    fs.rmSync(root, { recursive: true, force: true });
});

describe('findDumps on Windows', () => {
    it('matches only Vigil dumps', async () => {
        const mine = touch(path.join(dirs.windows, 'Vigil.exe.4242.dmp'));
        touch(path.join(dirs.windows, 'chrome.exe.4242.dmp'));
        touch(path.join(dirs.windows, 'Vigil.exe.dmp'));
        expect(await findDumps('win32')).toEqual({ elevated: [], owned: [mine], abrt: [] });
    });
});

describe('offerDumpCleanup on Windows', () => {
    it('deletes the dumps directly, without asking for a password', async () => {
        const platform = Object.getOwnPropertyDescriptor(process, 'platform')!;
        Object.defineProperty(process, 'platform', { value: 'win32' });
        const dump = touch(path.join(dirs.windows, 'Vigil.exe.4242.dmp'));
        const other = touch(path.join(dirs.windows, 'chrome.exe.4242.dmp'));
        showMessageBox.mockResolvedValueOnce({ response: 0 });
        try {
            await offerDumpCleanup(null);
        } finally {
            Object.defineProperty(process, 'platform', platform);
        }
        expect(showMessageBox.mock.calls[0][0].message).toBe('Delete a leftover crash file?');
        expect(showMessageBox.mock.calls[0][0].detail).toBe('It may contain passwords from your vault.');
        expect(execFile).not.toHaveBeenCalled();
        expect(fs.existsSync(dump)).toBe(false);
        expect(fs.existsSync(other)).toBe(true);
        expect(showMessageBox).toHaveBeenCalledOnce();
    });
});

describe('coreProcessName', () => {
    it('reads the process name from an ELF core', () => {
        expect(coreProcessName(touch(path.join(root, 'core'), elfCore('vigil')))).toBe('vigil');
    });

    it('rejects anything that is not a core file', () => {
        expect(coreProcessName(touch(path.join(root, 'notes.txt'), 'hello'))).toBeNull();
        const executable = elfCore('vigil');
        executable.writeUInt16LE(2, 16);
        expect(coreProcessName(touch(path.join(root, 'exe'), executable))).toBeNull();
    });
});

describe.runIf(process.platform === 'linux')('on Linux', () => {
    const uid = process.getuid?.() ?? 0;
    const boot = 'e3c84a45bf024ccfb0603655311fda22';
    const systemdFile = (comm: string, pid = 1, owner = uid) => path.join(dirs.systemd, `core.${comm}.${owner}.${boot}.${pid}.1797077773000000.zst`);

    it('matches this user\'s Vigil dumps by name', async () => {
        const zst = touch(systemdFile('vigil', 97271));
        const plain = touch(path.join(dirs.systemd, `core.vigil.${uid}.${boot}.97272.1797077773000000`));
        touch(systemdFile('vigil', 3, uid + 1));
        touch(systemdFile('electron'));
        touch(systemdFile('vigilant'));
        const report = touch(path.join(dirs.apportReports, `_opt_Vigil_vigil.${uid}.crash`));
        touch(path.join(dirs.apportReports, `_usr_bin_bash.${uid}.crash`));
        const apportCore = touch(path.join(dirs.apportCores, `core._opt_Vigil_vigil.${uid}.${boot}.12.1797077773`));
        const found = await findDumps('linux');
        expect(found.elevated.sort()).toEqual([plain, zst].sort());
        expect(found.owned.sort()).toEqual([apportCore, report].sort());
        expect(found.abrt).toEqual([]);
    });

    it('takes the journal\'s word for renamed dumps, but only inside the coredump folder', async () => {
        const renamed = touch(systemdFile('ThreadPoolForeg', 7));
        touch(systemdFile('bash', 8));
        const outside = touch(path.join(root, 'precious'));
        const entries = [
            { COREDUMP_FILENAME: renamed, COREDUMP_EXE: '/tmp/.mount_Vigil.X/vigil' },
            { COREDUMP_FILENAME: systemdFile('bash', 8), COREDUMP_EXE: '/usr/bin/bash' },
            { COREDUMP_FILENAME: outside, COREDUMP_EXE: '/opt/Vigil/vigil' },
            { COREDUMP_FILENAME: path.join(dirs.systemd, '..', 'precious'), COREDUMP_EXE: '/opt/Vigil/vigil' },
            { COREDUMP_FILENAME: systemdFile('vigil', 9, uid + 1), COREDUMP_EXE: '/opt/Vigil/vigil' },
            { COREDUMP_EXE: '/opt/Vigil/vigil' },
        ];
        handler = (file, args) => file === tools.journalctl
            ? (expect(args).toContain(`COREDUMP_UID=${uid}`), { stdout: entries.map(entry => JSON.stringify(entry)).join('\n') })
            : { error: new Error('not available') };
        expect((await findDumps('linux')).elevated).toEqual([renamed]);
    });

    it('finds plain core files and checks whose they are', async () => {
        fs.writeFileSync(corePattern, 'core');
        fs.writeFileSync(coreUsesPid, '1');
        const mine = touch(path.join(dirs.home, 'core.1234'), elfCore('vigil'));
        touch(path.join(dirs.home, 'core.1235'), elfCore('bash'));
        touch(path.join(dirs.home, 'core.1236'), 'not a core');
        touch(path.join(dirs.home, 'corefile'), elfCore('vigil'));
        expect((await findDumps('linux')).owned).toEqual([mine]);
    });

    it('looks in the template\'s folder for names with its fixed start', async () => {
        const cores = path.join(root, 'cores');
        fs.mkdirSync(cores);
        fs.writeFileSync(corePattern, `${cores}/%%core.%e.%p`);
        const mine = touch(path.join(cores, '%core.vigil.77'), elfCore('vigil'));
        touch(path.join(cores, '%core.bash.78'), elfCore('bash'));
        touch(path.join(cores, 'core.vigil.79'), elfCore('vigil'));
        expect((await findDumps('linux')).owned).toEqual([mine]);
    });

    it('asks ABRT for its reports', async () => {
        handler = (file, args) => {
            if (file !== tools.busctl) return { error: new Error('not available') };
            if (args.includes('GetProblems')) return { stdout: JSON.stringify({ type: 'as', data: [['/var/spool/abrt/a', '/var/spool/abrt/b', '/var/spool/abrt/c']] }) };
            const dir = args[args.indexOf('sas') + 1];
            const info = {
                '/var/spool/abrt/a': { executable: '/opt/Vigil/vigil', uid: String(uid) },
                '/var/spool/abrt/b': { executable: '/usr/bin/bash', uid: String(uid) },
                '/var/spool/abrt/c': { executable: '/opt/Vigil/vigil', uid: String(uid + 1) },
            }[dir];
            return { stdout: JSON.stringify({ type: 'a{ss}', data: [info] }) };
        };
        expect((await findDumps('linux')).abrt).toEqual(['/var/spool/abrt/a']);
    });

    it('lists a dump found by name and by the journal once', async () => {
        const dump = touch(systemdFile('vigil'));
        handler = (file) => file === tools.journalctl
            ? { stdout: JSON.stringify({ COREDUMP_FILENAME: dump, COREDUMP_EXE: '/opt/Vigil/vigil' }) }
            : { error: new Error('not available') };
        expect((await findDumps('linux')).elevated).toEqual([dump]);
    });

    it('shrugs off malformed journal and D-Bus output', async () => {
        const dump = touch(systemdFile('vigil'));
        handler = (file) => {
            if (file === tools.journalctl) {
                return { stdout: ['not json', '[]', 'null', '42', JSON.stringify({ COREDUMP_FILENAME: [1, 2], COREDUMP_EXE: { x: 1 } }), '{"COREDUMP_FILENAME":'].join('\n') };
            }
            if (file === tools.busctl) return { stdout: '{"type":"as","data":[[1,{"x":2},null]]}' };
            return { error: new Error('not available') };
        };
        expect(await findDumps('linux')).toEqual({ elevated: [dump], owned: [], abrt: [] });
        handler = (file) => file === tools.busctl ? { stdout: '<html>' } : { error: new Error('not available') };
        expect((await findDumps('linux')).abrt).toEqual([]);
    });

    it('attaches the dialog to the window only while it is visible', async () => {
        touch(systemdFile('vigil'));
        showMessageBox.mockResolvedValue({ response: 1 });
        const window = (visible: boolean, destroyed = false) => ({ isVisible: () => visible, isDestroyed: () => destroyed });
        const shown = window(true);
        await offerDumpCleanup(shown as never);
        expect(showMessageBox.mock.calls[0][0]).toBe(shown);
        for (const parent of [window(false), window(true, true)]) {
            showMessageBox.mockClear();
            await offerDumpCleanup(parent as never);
            expect(showMessageBox.mock.calls[0]).toHaveLength(1);
        }
    });

    it('quotes paths in the terminal command', async () => {
        const quoted = path.join(root, "core'dump");
        fs.mkdirSync(quoted);
        setDumpLocationsForTests({
            systemd: quoted, apportReports: dirs.apportReports, apportCores: dirs.apportCores, corePattern, coreUsesPid,
            templateBases: [dirs.home], pkexec: [tools.pkexec], rm: [tools.rm], journalctl: [], busctl: [],
        });
        const dump = touch(path.join(quoted, `core.vigil.${uid}.${boot}.1.1.zst`));
        showMessageBox.mockResolvedValue({ response: 0 });
        handler = () => ({ error: { code: 127 } });
        const error = vi.spyOn(console, 'error').mockImplementation(() => {});
        await offerDumpCleanup(null);
        error.mockRestore();
        expect(showMessageBox.mock.calls[1][0].detail).toContain(`sudo rm -- '${dump.replace("'", `'\\''`)}'`);
    });

    it('asks nothing when there is nothing to delete', async () => {
        await offerDumpCleanup(null);
        expect(showMessageBox).not.toHaveBeenCalled();
    });

    it('deletes nothing when the user declines', async () => {
        const dump = touch(systemdFile('vigil'));
        showMessageBox.mockResolvedValueOnce({ response: 1 });
        await offerDumpCleanup(null);
        expect(execFile).not.toHaveBeenCalledWith(tools.pkexec, expect.anything(), expect.anything());
        expect(fs.existsSync(dump)).toBe(true);
    });

    it('deletes the user\'s files directly and the system ones through pkexec', async () => {
        const dump = touch(systemdFile('vigil'));
        const report = touch(path.join(dirs.apportReports, `_opt_Vigil_vigil.${uid}.crash`));
        showMessageBox.mockResolvedValueOnce({ response: 0 });
        await offerDumpCleanup(null);
        expect(showMessageBox.mock.calls[0][0].message).toBe('Delete 2 leftover crash files?');
        expect(showMessageBox.mock.calls[0][0].detail).toBe('They may contain passwords from your vault. You will be asked for your password.');
        expect(execFile).toHaveBeenCalledWith(tools.pkexec, [tools.rm, '-f', '--', dump], expect.any(Function));
        expect(fs.existsSync(dump)).toBe(false);
        expect(fs.existsSync(report)).toBe(false);
        expect(showMessageBox).toHaveBeenCalledOnce();
    });

    it('says nothing more when the password prompt is dismissed', async () => {
        const dump = touch(systemdFile('vigil'));
        showMessageBox.mockResolvedValueOnce({ response: 0 });
        handler = () => ({ error: { code: 126 } });
        await offerDumpCleanup(null);
        expect(fs.existsSync(dump)).toBe(true);
        expect(showMessageBox).toHaveBeenCalledOnce();
    });

    it('gives the terminal command when deleting fails', async () => {
        const dump = touch(systemdFile('vigil'));
        showMessageBox.mockResolvedValue({ response: 0 });
        handler = () => ({ error: { code: 127 } });
        const error = vi.spyOn(console, 'error').mockImplementation(() => {});
        await offerDumpCleanup(null);
        error.mockRestore();
        expect(showMessageBox).toHaveBeenCalledTimes(2);
        expect(showMessageBox.mock.calls[1][0].detail).toContain(`sudo rm -- '${dump}'`);
    });

    it('gives the terminal command when there is no way to ask for the password', async () => {
        setDumpLocationsForTests({
            systemd: dirs.systemd, apportReports: dirs.apportReports, apportCores: dirs.apportCores, corePattern, coreUsesPid,
            templateBases: [dirs.home], pkexec: [path.join(root, 'missing')], rm: [tools.rm], journalctl: [], busctl: [],
        });
        touch(systemdFile('vigil'));
        showMessageBox.mockResolvedValue({ response: 0 });
        await offerDumpCleanup(null);
        expect(showMessageBox).toHaveBeenCalledTimes(2);
    });

    it('deletes ABRT reports through ABRT', async () => {
        let deleted = false;
        handler = (file, args) => {
            if (file !== tools.busctl) return { error: new Error('not available') };
            if (args.includes('DeleteProblem')) {
                expect(args.slice(args.indexOf('DeleteProblem') + 1)).toEqual(['as', '1', '/var/spool/abrt/a']);
                deleted = true;
                return { stdout: '' };
            }
            if (args.includes('GetProblems')) return { stdout: JSON.stringify({ type: 'as', data: [deleted ? [] : ['/var/spool/abrt/a']] }) };
            return { stdout: JSON.stringify({ type: 'a{ss}', data: [{ executable: '/opt/Vigil/vigil', uid: String(uid) }] }) };
        };
        showMessageBox.mockResolvedValueOnce({ response: 0 });
        await offerDumpCleanup(null);
        expect(deleted).toBe(true);
        expect(showMessageBox).toHaveBeenCalledOnce();
    });
});
