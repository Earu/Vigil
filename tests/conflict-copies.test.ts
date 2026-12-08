import { describe, it, expect, vi, afterAll, beforeEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { execFileSync } from 'child_process';
import {
    isConflictCopyName,
    scanConflictCopies,
    probeVaultFolder,
    nominateConflictCopy,
    isNominatedConflictCopy,
    resetNominationsForTests,
    forgetNominations,
    readBoundedFile,
    hashFile,
    MAX_VAULT_BYTES,
    VaultTooLargeError,
    NotAFileError,
} from '../electron/src/conflict-copies';

// A sync client that cannot merge keeps both versions under a name of its
// own. These names nominate a file for the renderer to open and compare; a
// wrong nomination costs one key derivation, a missed one leaves the copy
// where it is, so the patterns lean towards matching.

describe('names sync clients give conflict copies', () => {
    const vault = 'vault.kdbx';
    const copies: Array<[string, string]> = [
        ['iCloud Drive', 'vault 2.kdbx'],
        ['iCloud Drive, later', 'vault 13.kdbx'],
        ['Google Drive', 'vault (1).kdbx'],
        ['Google Drive, conflicted copy', "vault (Ryan's conflicted copy 2026-09-05).kdbx"],
        ['Dropbox', "vault (Ryan's conflicted copy 2026-09-05).kdbx"],
        ['Dropbox, unnamed', 'vault (conflicted copy 2026-09-05).kdbx'],
        ['Nextcloud', 'vault (conflicted copy 2026-09-05 143012).kdbx'],
        ['OneDrive', 'vault-DESKTOP-4K2J9P1.kdbx'],
        ['OneDrive, hyphenated machine', 'vault-Ryans-MacBook.kdbx'],
        ['Syncthing', 'vault.sync-conflict-20260905-143012-ABCDEFG.kdbx'],
    ];
    for (const [client, name] of copies) {
        it(`${client}: ${name}`, () => {
            expect(isConflictCopyName(vault, name)).toBe(true);
        });
    }

    it('is case insensitive, as the filesystems these clients target mostly are', () => {
        expect(isConflictCopyName(vault, 'Vault 2.KDBX')).toBe(true);
    });

    it('anchors on the vault stem: another vault with a longer name is not a copy', () => {
        expect(isConflictCopyName(vault, 'vaults 2.kdbx')).toBe(false);
        expect(isConflictCopyName(vault, 'myvault 2.kdbx')).toBe(false);
        expect(isConflictCopyName('work.kdbx', 'vault 2.kdbx')).toBe(false);
    });

    // The OneDrive suffix used to be "anything without a slash", so every
    // sibling named after the vault was nominated: read-granted, opened with
    // the vault's credentials and merged in whenever it shared the root UUID,
    // which a vault forked by copying this one does. Held to a machine name
    // now. A short word is the same shape as one, so vault-work.kdbx is still
    // claimed; what went is everything longer, punctuated or spaced
    it('holds the OneDrive suffix to something that could be a machine name', () => {
        expect(isConflictCopyName(vault, 'vault-personal-backup-2024.kdbx')).toBe(false);
        expect(isConflictCopyName(vault, 'vault-archive 2024.kdbx')).toBe(false);
        expect(isConflictCopyName(vault, 'vault-my.other.kdbx')).toBe(false);
        expect(isConflictCopyName(vault, 'vault-.kdbx')).toBe(false);
        expect(isConflictCopyName(vault, 'vault--x.kdbx')).toBe(false);
        // A bare number is no client's conflict name; the ones that count
        // from 2 write "vault 2.kdbx" or "vault (2).kdbx"
        expect(isConflictCopyName(vault, 'vault-2.kdbx')).toBe(false);
        // 15 characters is the Windows limit, and the boundary is inclusive
        expect(isConflictCopyName(vault, 'vault-DESKTOP-4K2J9P1.kdbx')).toBe(true);
        expect(isConflictCopyName(vault, 'vault-DESKTOP-4K2J9P12.kdbx')).toBe(false);
    });

    it('never nominates the vault itself, its backups or other extensions', () => {
        expect(isConflictCopyName(vault, 'vault.kdbx')).toBe(false);
        expect(isConflictCopyName(vault, 'vault.kdbx.bak')).toBe(false);
        expect(isConflictCopyName(vault, 'vault 2.txt')).toBe(false);
        expect(isConflictCopyName(vault, '.vault.kdbx.tmp-0123abcd')).toBe(false);
        expect(isConflictCopyName(vault, 'vault.kdbx.tmp-0123abcd')).toBe(false);
    });

    it('treats regex metacharacters in the vault name as text', () => {
        expect(isConflictCopyName('my (main) vault.kdbx', 'my (main) vault 2.kdbx')).toBe(true);
        expect(isConflictCopyName('my (main) vault.kdbx', 'my Xmain) vault 2.kdbx')).toBe(false);
        expect(isConflictCopyName('a+b.kdbx', 'a+b (1).kdbx')).toBe(true);
        expect(isConflictCopyName('a+b.kdbx', 'aab (1).kdbx')).toBe(false);
    });
});

describe('scanning the vault directory', () => {
    // Resolved up front: the scan works on the real path, and macOS reaches
    // its temp directory through a symlink
    const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-copies-')));
    afterAll(() => fs.rmSync(tmpRoot, { recursive: true, force: true }));
    const sha256 = (data: string) => crypto.createHash('sha256').update(data).digest('hex');

    it('returns each named copy with the hash of its bytes, and nothing else', async () => {
        const dir = fs.mkdtempSync(path.join(tmpRoot, 'scan-'));
        const vault = path.join(dir, 'vault.kdbx');
        fs.writeFileSync(vault, 'main');
        fs.writeFileSync(path.join(dir, 'vault 2.kdbx'), 'icloud');
        fs.writeFileSync(path.join(dir, 'vault-LAPTOP.kdbx'), 'onedrive');
        fs.writeFileSync(path.join(dir, 'other.kdbx'), 'unrelated');
        fs.writeFileSync(path.join(dir, 'vault.kdbx.bak'), 'backup');

        const found = await scanConflictCopies(vault);
        found.sort((a, b) => a.copyPath.localeCompare(b.copyPath));
        expect(found).toEqual([
            { copyPath: path.join(dir, 'vault 2.kdbx'), hash: sha256('icloud') },
            { copyPath: path.join(dir, 'vault-LAPTOP.kdbx'), hash: sha256('onedrive') },
        ]);
    });

    it('scans beside the file a symlinked vault points at', async () => {
        const dir = fs.mkdtempSync(path.join(tmpRoot, 'target-'));
        const target = path.join(dir, 'vault.kdbx');
        fs.writeFileSync(target, 'main');
        fs.writeFileSync(path.join(dir, 'vault (1).kdbx'), 'gdrive');
        const linkDir = fs.mkdtempSync(path.join(tmpRoot, 'link-'));
        const link = path.join(linkDir, 'vault.kdbx');
        fs.symlinkSync(target, link);

        const found = await scanConflictCopies(link);
        expect(found).toEqual([{ copyPath: path.join(dir, 'vault (1).kdbx'), hash: sha256('gdrive') }]);
    });

    it('asks iCloud for an evicted copy and reports nothing until it lands', async () => {
        const dir = fs.mkdtempSync(path.join(tmpRoot, 'evicted-'));
        const vault = path.join(dir, 'vault.kdbx');
        fs.writeFileSync(vault, 'main');
        fs.writeFileSync(path.join(dir, '.vault 2.kdbx.icloud'), '<plist/>');
        fs.writeFileSync(path.join(dir, '.other.kdbx.icloud'), '<plist/>');
        const download = vi.fn(async () => {});

        const found = await scanConflictCopies(vault, { download });
        expect(found).toEqual([]);
        expect(download).toHaveBeenCalledTimes(1);
        expect(download).toHaveBeenCalledWith(path.join(dir, 'vault 2.kdbx'));
    });

    it('yields nothing for a directory that cannot be listed', async () => {
        expect(await scanConflictCopies(path.join(tmpRoot, 'missing', 'vault.kdbx'))).toEqual([]);
    });

    it('skips a candidate that vanishes between the listing and the read', async () => {
        const dir = fs.mkdtempSync(path.join(tmpRoot, 'gone-'));
        const vault = path.join(dir, 'vault.kdbx');
        fs.writeFileSync(vault, 'main');
        const found = await scanConflictCopies(vault, {
            readdir: async () => ['vault.kdbx', 'vault 2.kdbx', 'vault 3.kdbx'],
            hash: async (file) => {
                if (file.endsWith('vault 2.kdbx')) throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
                return 'h3';
            },
        });
        expect(found).toEqual([{ copyPath: path.join(dir, 'vault 3.kdbx'), hash: 'h3' }]);
    });
});

describe('nominations', () => {
    beforeEach(() => resetNominationsForTests());

    it('remember a copy by resolved path and nothing else', () => {
        nominateConflictCopy(1, '/vaults/./vault 2.kdbx');
        expect(isNominatedConflictCopy(1, '/vaults/vault 2.kdbx')).toBe(true);
        expect(isNominatedConflictCopy(1, '/vaults/vault 3.kdbx')).toBe(false);
        expect(isNominatedConflictCopy(1, '/keys/vault.keyx')).toBe(false);
        expect(isNominatedConflictCopy(1, undefined)).toBe(false);
        expect(isNominatedConflictCopy(1, 42)).toBe(false);
    });

    // A nomination says "a copy of the vault open in that window", so it is
    // that window's alone: another window holds its own vault, and the copies
    // beside it are not the same claim
    it('belong to the window that made them', () => {
        nominateConflictCopy(1, '/vaults/vault 2.kdbx');
        expect(isNominatedConflictCopy(2, '/vaults/vault 2.kdbx')).toBe(false);
    });

    // The claim lasts exactly as long as the vault does. removeWindow calls
    // this on a lock, a close, a crash, and on another vault opening in the
    // window's place (window.ts)
    it('go when the window vault does', () => {
        nominateConflictCopy(1, '/vaults/vault 2.kdbx');
        nominateConflictCopy(2, '/other/vault 2.kdbx');
        forgetNominations(1);
        expect(isNominatedConflictCopy(1, '/vaults/vault 2.kdbx')).toBe(false);
        // Another window's are untouched
        expect(isNominatedConflictCopy(2, '/other/vault 2.kdbx')).toBe(true);
    });
});

describe('whether the vault folder can be listed', () => {
    const eperm = async () => { throw Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' }); };

    it('says so for a directory that lists', async () => {
        const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-probe-')));
        try {
            const vault = path.join(dir, 'vault.kdbx');
            fs.writeFileSync(vault, 'v1');
            expect(await probeVaultFolder(vault)).toEqual({ listable: true });
        } finally {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    });

    it('reads a macOS EPERM as the folder lacking its grant', async () => {
        expect(await probeVaultFolder('/somewhere/vault.kdbx', { readdir: eperm, platform: 'darwin' }))
            .toEqual({ listable: false, reason: 'permission', code: 'EPERM' });
    });

    it('calls every other refusal a plain failure', async () => {
        expect(await probeVaultFolder('/somewhere/vault.kdbx', { readdir: eperm, platform: 'linux' }))
            .toMatchObject({ listable: false, reason: 'other', code: 'EPERM' });
        const enoent = async () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); };
        expect(await probeVaultFolder('/somewhere/vault.kdbx', { readdir: enoent, platform: 'darwin' }))
            .toMatchObject({ listable: false, reason: 'other', code: 'ENOENT' });
    });
});

// A vault normally sits in a folder a sync client writes to, so the set of
// things that can put a file beside it is larger than the set of things that
// can run code here. Every path that follows a vault reads the file whole to
// hash or open it, and the watcher does that again on every change, so the
// size has to be looked at before the bytes are
describe('the bound on what counts as a vault-sized file', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-bound-'));
    afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

    it('reads a file within the bound', async () => {
        const file = path.join(dir, 'small.kdbx');
        fs.writeFileSync(file, 'hello');
        expect((await readBoundedFile(file)).toString()).toBe('hello');
    });

    it('refuses one past it rather than allocating for it', async () => {
        const file = path.join(dir, 'big.kdbx');
        fs.writeFileSync(file, Buffer.alloc(2048));
        await expect(readBoundedFile(file, 1024)).rejects.toBeInstanceOf(VaultTooLargeError);
    });

    it.skipIf(process.platform === 'win32')('refuses a named pipe without waiting for a writer', async () => {
        const fifo = path.join(dir, 'pipe.kdbx');
        execFileSync('mkfifo', [fifo]);
        await expect(readBoundedFile(fifo)).rejects.toBeInstanceOf(NotAFileError);
    }, 2000);

    it.skipIf(process.platform === 'win32')('refuses a device behind a link, which reports no size', async () => {
        const link = path.join(dir, 'zero.kdbx');
        fs.symlinkSync('/dev/zero', link);
        await expect(readBoundedFile(link)).rejects.toBeInstanceOf(NotAFileError);
    }, 2000);

    it('refuses a directory', async () => {
        const folder = path.join(dir, 'folder.kdbx');
        fs.mkdirSync(folder);
        await expect(readBoundedFile(folder)).rejects.toBeInstanceOf(NotAFileError);
    });

    it('hashes through the same bound', async () => {
        const file = path.join(dir, 'huge.kdbx');
        // Sparse, so the test does not write half a gigabyte to say so
        const handle = fs.openSync(file, 'w');
        fs.ftruncateSync(handle, MAX_VAULT_BYTES + 1);
        fs.closeSync(handle);
        expect(fs.statSync(file).size).toBe(MAX_VAULT_BYTES + 1);
        await expect(hashFile(file)).rejects.toBeInstanceOf(VaultTooLargeError);
    });

    // scanConflictCopies skips a candidate it cannot read rather than failing
    // the scan, so an oversized one beside the vault costs the others nothing
    it('drops an oversized copy from a scan and keeps the rest', async () => {
        const vaultDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vigil-scan-'));
        fs.writeFileSync(path.join(vaultDir, 'vault.kdbx'), 'v');
        fs.writeFileSync(path.join(vaultDir, 'vault 2.kdbx'), 'ok');
        const oversized = path.join(vaultDir, 'vault 3.kdbx');
        const handle = fs.openSync(oversized, 'w');
        fs.ftruncateSync(handle, MAX_VAULT_BYTES + 1);
        fs.closeSync(handle);

        const found = await scanConflictCopies(path.join(vaultDir, 'vault.kdbx'));
        expect(found.map(c => path.basename(c.copyPath))).toEqual(['vault 2.kdbx']);
        fs.rmSync(vaultDir, { recursive: true, force: true });
    });
});
