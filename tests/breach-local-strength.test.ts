import { describe, it, expect, vi, afterEach } from 'vitest';

const store = new Map<string, string>();
(globalThis as any).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => store.set(k, v),
    removeItem: (k: string) => store.delete(k),
};

const { BreachCheckService } = await import('../src/services/BreachCheckService');
const { BreachStatusStore } = await import('../src/services/BreachStatusStore');
const { HaveIBeenPwnedService } = await import('../src/services/HaveIBeenPwnedService');
const { KeepassDatabaseService } = await import('../src/services/KeepassDatabaseService');

const entry = (id: string, password: string) => ({
    id, title: id, username: 'bob', password,
    created: new Date(), modified: new Date(),
    attachments: [], history: [], expires: false, customFields: [], tags: [],
} as any);

afterEach(() => {
    vi.restoreAllMocks();
    BreachStatusStore.clearAll();
});

describe('breach sweep with the HIBP check off', () => {
    it('rates strength without contacting HIBP', async () => {
        const lookup = vi.spyOn(HaveIBeenPwnedService, 'checkPassword');
        const root = { id: 'root', name: 'Root', groups: [], entries: [entry('weak', 'password'), entry('strong', 'v7#Qm2!xLp9@Rt4z')] } as any;

        await BreachCheckService.checkGroup('/db.kdbx', root, false);

        expect(lookup).not.toHaveBeenCalled();
        const weak = BreachStatusStore.getEntryStatus('/db.kdbx', 'weak');
        expect(weak?.pwnedChecked).toBe(false);
        expect(weak?.isPwned).toBe(false);
        expect(weak?.strength?.score).toBeLessThan(3);
        expect(BreachStatusStore.getEntryStatus('/db.kdbx', 'strong')?.strength?.score).toBeGreaterThanOrEqual(3);

        vi.spyOn(KeepassDatabaseService, 'getPath').mockReturnValue('/db.kdbx');
        expect(BreachCheckService.findBreachedAndWeakEntries(root).weak.map(w => w.entry.id)).toEqual(['weak']);
        expect(BreachCheckService.findBreachedAndWeakEntries(root, root, false).allEntriesCached).toBe(true);
        expect(BreachCheckService.findBreachedAndWeakEntries(root, root, true).allEntriesCached).toBe(false);
    });

    it('looks the password up once the check is turned back on', async () => {
        const lookup = vi.spyOn(HaveIBeenPwnedService, 'checkPassword').mockResolvedValue({
            isPwned: true, pwnedCount: 5, strength: { score: 0, feedback: { warning: '', suggestions: [] } },
        });
        const e = entry('weak', 'password');

        await BreachCheckService.checkEntry('/db.kdbx', e, undefined, false);
        await BreachCheckService.checkEntry('/db.kdbx', e, undefined, true);

        expect(lookup).toHaveBeenCalledTimes(1);
        const status = BreachStatusStore.getEntryStatus('/db.kdbx', 'weak');
        expect(status?.isPwned).toBe(true);
        expect(status?.pwnedChecked).toBeUndefined();
    });

    it('reports the sweep as running until it ends', async () => {
        let release!: () => void;
        vi.spyOn(HaveIBeenPwnedService, 'checkPassword').mockImplementation(() => new Promise(resolve => {
            release = () => resolve({ isPwned: false, pwnedCount: 0, strength: { score: 4, feedback: { warning: '', suggestions: [] } } });
        }));
        const root = { id: 'root', name: 'Root', groups: [], entries: [entry('a', 'pw')] } as any;

        const sweep = BreachCheckService.checkGroup('/db.kdbx', root);
        expect(BreachCheckService.getSweeps().passwords).toBe(true);
        await vi.waitFor(() => expect(release).toBeDefined());
        release();
        await sweep;
        expect(BreachCheckService.getSweeps().passwords).toBe(false);
    });
});
