import fs from 'fs';
import * as nodump from '../native/nodump';
import { isDevBuild } from './utils';

export function parentOf(stat: string): number | null {
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
    const ppid = Number(fields[1]);
    return Number.isInteger(ppid) ? ppid : null;
}

export function descendantsOf(root: number, parents: Map<number, number>): number[] {
    const children = new Map<number, number[]>();
    for (const [pid, ppid] of parents) {
        children.set(ppid, [...(children.get(ppid) ?? []), pid]);
    }
    const found: number[] = [];
    const queue = [root];
    while (queue.length > 0) {
        for (const child of children.get(queue.shift()!) ?? []) {
            found.push(child);
            queue.push(child);
        }
    }
    return found;
}

function readStat(pid: number): string | null {
    try {
        return fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    } catch {
        return null;
    }
}

function processParents(): Map<number, number> {
    const parents = new Map<number, number>();
    for (const name of fs.readdirSync('/proc')) {
        const pid = Number(name);
        if (!Number.isInteger(pid) || pid <= 0) continue;
        const stat = readStat(pid);
        const ppid = stat === null ? null : parentOf(stat);
        if (ppid !== null) parents.set(pid, ppid);
    }
    return parents;
}

export function disableCoreDumps(): void {
    if ((process.platform !== 'linux' && process.platform !== 'darwin') || isDevBuild()) return;
    if (!nodump.disableSelf()) {
        console.error('Could not disable core dumps for the main process');
        return;
    }
    if (process.platform !== 'linux') return;
    for (const pid of descendantsOf(process.pid, processParents())) {
        if (!nodump.disableFor(pid) && readStat(pid) !== null) {
            console.error(`Could not disable core dumps for process ${pid}`);
        }
    }
}
