import { describe, it, expect } from 'vitest';
import { spawn } from 'child_process';
import fs from 'fs';
import path from 'path';
import readline from 'readline';

const addonDir = path.resolve(__dirname, '../electron/native/nodump');
const built = fs.existsSync(path.join(addonDir, 'build', 'Release', 'vigil_nodump.node'));

const script = `
const fs = require('fs');
const { spawn } = require('child_process');
const nodump = require(${JSON.stringify(addonDir)});
const coreLine = pid => fs.readFileSync('/proc/' + pid + '/limits', 'utf8').match(/Max core file size\\s+(\\S+)\\s+(\\S+)/).slice(1);
const earlier = spawn('sh', ['-c', 'ulimit -S -c 4096 2>/dev/null; exec sleep 30']);
require('child_process').execFileSync('sleep', ['0.2']);
const report = { loaded: nodump.isLoaded(), before: nodump.coreLimit() };
report.disabled = nodump.disableSelf();
report.after = nodump.coreLimit();
report.earlierBefore = coreLine(earlier.pid);
report.disableForEarlier = nodump.disableFor(earlier.pid);
report.earlierAfter = coreLine(earlier.pid);
const later = spawn('sleep', ['30']);
report.later = coreLine(later.pid);
report.zero = nodump.disableFor(0);
report.negative = nodump.disableFor(-1);
report.notANumber = nodump.disableFor('1');
earlier.kill();
later.kill();
process.stdout.write(JSON.stringify(report) + '\\n');
process.stdin.resume();
process.stdin.on('end', () => process.exit(0));
`;

describe.runIf(process.platform === 'linux' && built)('nodump addon', () => {
    it('makes the process non-dumpable and covers its children', async () => {
        const child = spawn(process.execPath, ['-e', script], { stdio: ['pipe', 'pipe', 'inherit'] });
        const line = await new Promise<string>(resolve => readline.createInterface({ input: child.stdout! }).once('line', resolve));
        const report = JSON.parse(line);
        let environ: string;
        try {
            fs.readFileSync(`/proc/${child.pid}/environ`);
            environ = 'readable';
        } catch (error) {
            environ = (error as NodeJS.ErrnoException).code ?? 'error';
        }
        child.stdin!.end();
        await new Promise(resolve => child.once('exit', resolve));

        expect(report.loaded).toBe(true);
        expect(report.disabled).toBe(true);
        expect(report.after).toEqual([0, 0]);
        expect(environ).toBe('EACCES');
        expect(report.disableForEarlier).toBe(true);
        expect(report.earlierAfter).toEqual(['0', '0']);
        expect(report.later).toEqual(['0', '0']);
        expect([report.zero, report.negative, report.notANumber]).toEqual([false, false, false]);
    });
});
