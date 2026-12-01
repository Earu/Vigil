import { describe, it, expect } from 'vitest';
import { LockSignal, LockedDuringUnlockError } from '../src/services/LockSignal';

describe('LockSignal', () => {
    it('lets an unlock through when no lock arrived', () => {
        const mark = LockSignal.mark();
        expect(() => LockSignal.assertNoneSince(mark)).not.toThrow();
    });

    it('stops an unlock that a lock landed during', () => {
        const mark = LockSignal.mark();
        LockSignal.note();
        expect(() => LockSignal.assertNoneSince(mark)).toThrow(LockedDuringUnlockError);
    });

    it('reports a lock since the mark without throwing', () => {
        const mark = LockSignal.mark();
        expect(LockSignal.lockedSince(mark)).toBe(false);
        LockSignal.note();
        expect(LockSignal.lockedSince(mark)).toBe(true);
    });

    it('does not hold an earlier lock against a later unlock', () => {
        LockSignal.note();
        const mark = LockSignal.mark();
        expect(() => LockSignal.assertNoneSince(mark)).not.toThrow();
    });
});
