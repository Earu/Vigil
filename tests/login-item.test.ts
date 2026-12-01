import { describe, it, expect, vi } from 'vitest';

vi.mock('electron', () => ({ app: { isPackaged: true } }));

const { desktopExec, autostartContents, autostartActive, windowsCommand, parseRunValue, disabledByUser } = await import('../electron/src/login-item');

describe('Windows Run entry', () => {
    it('quotes the executable so a path with spaces cannot be hijacked', () => {
        expect(windowsCommand('C:\\Users\\A B\\AppData\\Local\\Programs\\Vigil\\Vigil.exe'))
            .toBe('"C:\\Users\\A B\\AppData\\Local\\Programs\\Vigil\\Vigil.exe"');
        expect(() => windowsCommand('C:\\a"b\\Vigil.exe')).toThrow();
    });

    it('reads the command back from reg query output', () => {
        const output = '\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\r\n    Vigil    REG_SZ    "C:\\A B\\Vigil.exe"\r\n\r\n';
        expect(parseRunValue(output)).toBe('"C:\\A B\\Vigil.exe"');
        expect(parseRunValue('\r\nHKEY_CURRENT_USER\\...\\Run\r\n    Other    REG_SZ    x\r\n')).toBeNull();
    });

    it('treats a Task Manager disable as off', () => {
        const approved = (bytes: string) => `\r\nHKEY_CURRENT_USER\\...\\StartupApproved\\Run\r\n    Vigil    REG_BINARY    ${bytes}\r\n`;
        expect(disabledByUser(approved('030000000000000000000000'))).toBe(true);
        expect(disabledByUser(approved('07000000A1B2C3D4E5F60708'))).toBe(true);
        expect(disabledByUser(approved('020000000000000000000000'))).toBe(false);
        expect(disabledByUser(approved('060000000000000000000000'))).toBe(false);
        expect(disabledByUser('')).toBe(false);
    });
});

describe('XDG autostart entry', () => {
    it('quotes every argument and escapes what the Exec key reserves', () => {
        expect(desktopExec(['/opt/My Apps/vigil', '--flag'])).toBe('"/opt/My Apps/vigil" "--flag"');
        expect(desktopExec(['/a/$HOME/`x`/"q"'])).toBe('"/a/\\\\$HOME/\\\\`x\\\\`/\\\\"q\\\\""');
        expect(desktopExec(['/a\\b'])).toBe('"/a\\\\\\\\b"');
        expect(desktopExec(['/100%/vigil'])).toBe('"/100%%/vigil"');
    });

    it('refuses a path that would break out of the Exec line', () => {
        expect(() => desktopExec(['/tmp/x\nExec=/bin/sh'])).toThrow();
    });

    it('launches with the same platform hint as the packaged launcher', () => {
        expect(autostartContents('/home/u/Vigil.AppImage')).toContain('Exec="/home/u/Vigil.AppImage" "--ozone-platform-hint=auto"\n');
    });

    it('treats an entry the desktop disabled as off', () => {
        const entry = autostartContents('/v');
        expect(autostartActive(entry)).toBe(true);
        expect(autostartActive(null)).toBe(false);
        expect(autostartActive(`${entry}Hidden=true\n`)).toBe(false);
        expect(autostartActive(entry.replace('X-GNOME-Autostart-enabled=true', 'X-GNOME-Autostart-enabled=false'))).toBe(false);
    });
});
