// Every lock request counts here, whether or not a vault is open. An unlock
// takes a mark before it derives the key and checks it before the vault
// opens: a lock that landed in between (sleep, screen lock, the browser's
// lock-database) found nothing open to lock and would otherwise be lost,
// leaving the vault open when the user comes back
let requests = 0;

export class LockedDuringUnlockError extends Error {
    constructor() {
        super('Vigil was locked before the unlock finished. Unlock again.');
    }
}

export const LockSignal = {
    note(): void {
        requests++;
    },
    mark(): number {
        return requests;
    },
    lockedSince(mark: number): boolean {
        return requests !== mark;
    },
    assertNoneSince(mark: number): void {
        if (requests !== mark) throw new LockedDuringUnlockError();
    },
};
