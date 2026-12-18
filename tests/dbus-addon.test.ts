import { describe, it, expect } from 'vitest';
import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';

const addon = path.resolve(__dirname, '../electron/native/dbus/build/Release/vigil_dbus.node');
const which = (name: string): string | null => {
    try {
        return fs.realpathSync(execFileSync('which', [name], { encoding: 'utf8' }).trim());
    } catch {
        return null;
    }
};
const gdbus = which('gdbus');
const runnable = process.platform === 'linux' && fs.existsSync(addon) && !!which('dbus-run-session') && !!gdbus;

const script = `
const { spawn } = require('child_process');
const bus = require(${JSON.stringify(addon)});
const NAME = 'earu.vigil.test.Provider';
const PATH = '/xyz/iinuwa/credentialsd';
const IFACE = 'xyz.iinuwa.credentialsd.CredentialManager1';
const events = [];
const report = { badArgs: [
    bus.start(NAME, PATH, IFACE, [], () => {}),
    bus.start(NAME, PATH, IFACE, ['gdbus'], () => {}),
    bus.start(NAME, PATH, IFACE, () => {}),
] };
report.started = bus.start(NAME, PATH, IFACE, JSON.parse(process.argv[1]), (event) => {
    events.push(event);
    if (event.method === 'get') bus.replyError(event.id, 'xyz.iinuwa.credentialsd.CredentialManager.Failed', 'answered');
});
const call = () => new Promise((resolve) => {
    const child = spawn('gdbus', ['call', '--session', '--dest', NAME, '--object-path', PATH, '--method', IFACE + '.GetPublicKeyCredential',
        '{}', '[byte 1, 2, 3]', 'https://example.com', '@a{sv} {}']);
    let out = '';
    child.stdout.on('data', d => out += d);
    child.stderr.on('data', d => out += d);
    child.on('close', () => resolve(out.trim()));
});
(async () => {
    report.replies = await Promise.all(Array.from({ length: 8 }, call));
    await new Promise(r => setTimeout(r, 300));
    report.events = events.map(e => ({ method: e.method, exe: e.exe, uid: e.uid, origin: e.origin }));
    bus.stop();
    process.stdout.write(JSON.stringify(report));
})();
`;

const run = (trusted: string[]) => JSON.parse(execFileSync('dbus-run-session', ['--', process.execPath, '-e', script, JSON.stringify(trusted)], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
    timeout: 30000,
}));

describe.runIf(runnable)('dbus addon caller check', () => {
    it('refuses an untrusted caller before JS sees the request', () => {
        const report = run(['/usr/bin/credentialsd']);
        expect(report.started.ok).toBe(true);
        expect(report.badArgs.every((result: { error?: string }) => typeof result.error === 'string')).toBe(true);
        expect(report.replies).toHaveLength(8);
        for (const reply of report.replies) expect(reply).toContain('org.freedesktop.DBus.Error.AccessDenied');
        expect(report.events.length).toBeGreaterThan(0);
        for (const event of report.events) expect(event).toEqual({ method: 'refused', exe: gdbus });
    });

    it('hands a trusted caller to JS with its uid and executable', () => {
        const report = run([gdbus!]);
        expect(report.started.ok).toBe(true);
        for (const reply of report.replies) expect(reply).toMatch(/CredentialManager\.Failed: answered|LimitsExceeded/);
        expect(report.events.length).toBeGreaterThan(0);
        for (const event of report.events) {
            expect(event).toEqual({ method: 'get', exe: gdbus, uid: process.getuid!(), origin: 'https://example.com' });
        }
    });
});
