import * as kdbxweb from 'kdbxweb';
import { Database, Group, Entry, EntryVersion, Attachment, CustomField } from '../types/database';
import { userSettingsService } from './UserSettingsService';
import { HistoryNotesService } from './HistoryNotesService';
import { BreachStatusStore } from './BreachStatusStore';
import { TotpService } from './TotpService';

interface SaveResult {
    success: boolean;
    filePath?: string;
    error?: string;
}

interface LoadLastDatabaseResult {
    file: File | null;
    databasePath: string | null;
    biometricsEnabled: boolean;
    // Why a remembered vault could not be read, when there was one
    error?: string;
}

// Lookup tables for one save pass; see indexDatabase
interface KdbxIndex {
    entries: Map<string, kdbxweb.KdbxEntry>;
    groups: Map<string, kdbxweb.KdbxGroup>;
}

export type SearchField = 'any' | 'title' | 'username' | 'url' | 'notes' | 'tag';

export interface SearchTerm {
    field: SearchField;
    value: string;
}

// Why a vault's key derivation is too weak to leave alone: the old format,
// which has no Argon2 at all, an Argon2-less kdbx4, or Argon2 tuned too low
// to cost an attacker anything
export type KdfWeakness =
    | { code: 'old-format' }
    | { code: 'aes-kdf' }
    | { code: 'low-memory'; memoryMiB: number }
    | { code: 'low-work'; memoryMiB: number; iterations: number };

export interface KdfInfo {
    type: 'argon2d' | 'argon2id' | 'aes' | 'aes-kdbx3';
    iterations: number;
    memoryMiB?: number;
    parallelism?: number;
}

// What a merge did to the vault: entries by kind of change, and groups as one
// count, since a renamed or moved folder is not worth spelling out
export interface MergeSummary {
    added: number;
    updated: number;
    removed: number;
    groups: number;
}

export type ConflictCopyOutcome =
    | { outcome: 'seen' | 'locked' | 'foreign' | 'failed' }
    | { outcome: 'merged'; changes: MergeSummary };

// See KeepassDatabaseService.saveContext
interface SaveContext {
    path: string | undefined;
    generation: number;
    unseen: Map<string, number | undefined>;
    unmodeledEdits: Map<string, number | undefined>;
    stagedIcons: Map<string, Uint8Array>;
    // A credential change riding along with this save. It is applied inside
    // performSave, after the on-disk version has been read and merged, so the
    // credentials never disagree with the file they are used to open
    rekeyTo?: PendingCredentialChange;
}

// What a save should make the vault's credentials become, applied only once
// the file has been read. An absent field is left as it is; keyFile and
// challengeResponse null remove that part of the key, which is why their
// absence and null differ
export interface PendingCredentialChange {
    password?: kdbxweb.ProtectedValue;
    keyFile?: ArrayBuffer | null;
    // The hardware key's challenge-response callback; see
    // VaultCredentials.hardwareKeyChallengeCallback
    challengeResponse?: kdbxweb.KdbxChallengeResponseFn | null;
}

// What an attempt to fold the on-disk version into the live one came to.
// 'rekeyed' means the file is sound and our key is simply no longer the
// right one; see mergeExternalChanges
type MergeOutcome = 'merged' | 'failed' | 'rekeyed';

export class KeepassDatabaseService {
    // Fields with dedicated UI; everything else on a kdbx entry is a custom field
    static readonly STANDARD_FIELDS = ['Title', 'UserName', 'Password', 'URL', 'Notes'];

    private static currentPath: string | undefined;
    // mtime of the database file when we last read or wrote it; the cheap
    // first check for edits made outside Vigil before overwriting the file
    private static lastKnownMtimeMs: number | undefined;
    // Digest of those same bytes. A changed mtime is a hint, not evidence:
    // sync clients, backup tools and editors all touch a file without
    // changing it, and merging on that alone means merging the file with
    // itself and telling the user their database changed when it did not
    private static lastKnownHash: string | undefined;
    // Bumped by every setPath, so a slow stat belonging to a previous vault
    // cannot land on the current one
    private static pathGeneration = 0;
    // Objects in the kdbx that no applied UI model may delete yet: brought in
    // by a merge from disk, or written directly by the browser integration.
    // The save walk rebuilds every group from the model, so anything the
    // model lacks is dropped and tombstoned as a deletion; a model built
    // before the object existed lacks it through no choice of the user.
    //
    // The value is the generation of the first model built after the object
    // appeared (undefined while no model has been built since). Every model
    // carries the generation it was built at, so a save can tell "this model
    // predates the object" (protect it) from "this model knew the object and
    // the user removed it" (a deletion to honour). Submission order cannot
    // stand in for this: a save queued from stale React state arrives after
    // a fresher one
    private static unseenUuids = new Map<string, number | undefined>();
    private static modelGeneration = 0;

    // Whether the loaded file holds changes no UI model has been built from
    static hasUnseenMergedChanges(): boolean {
        for (const seenAt of this.unseenUuids.values()) {
            if (seenAt === undefined) return true;
        }
        return false;
    }

    // Called by writers that put objects into the kdbx without going through
    // a UI model (browser integration set-login, passkey registration), so a
    // save applying an older model does not tombstone what they created
    static registerUnmodeledUuids(uuids: string[]): void {
        for (const uuid of uuids) {
            if (!this.unseenUuids.has(uuid)) this.unseenUuids.set(uuid, undefined);
        }
    }

    // Asks the user whether an unmergeable external change may be overwritten.
    // App registers a dialog-backed resolver; without one the answer is no
    static conflictResolver: ((message: string) => Promise<boolean>) | undefined;
    // Asks the user for the credentials the file on disk now wants, after a
    // re-key was detected. Returns null when they cancel
    static rekeyResolver: (() => Promise<kdbxweb.Credentials | null>) | undefined;

    // Same ledger idea for VALUES of existing entries: the browser updating a
    // stored login rewrites fields on the kdbx object directly, and a save
    // applying a model built before that write would push the old values back
    // (archiving the new ones into history and telling nobody). An entry
    // listed here is written out as the kdbx holds it whenever the model is
    // older than the first one that carried the new values. The cost, taken
    // deliberately: a user edit to the SAME entry racing the browser's update
    // loses to it; the alternative silently undoes a write the extension was
    // told succeeded whenever any UI save races it
    private static unmodeledEditUuids = new Map<string, number | undefined>();

    // Set when reloadExternalChanges merged a version of the file Vigil did
    // not write. The save path backs up such a version before overwriting
    // it, and finds out by seeing the file's hash differ from its baseline;
    // the live merge moves the baseline to the merged version, so without
    // this the next save would see no difference and skip that backup
    private static externalVersionMerged = false;

    // Conflict copies (by content hash) already looked at this session: the
    // opening scan and the watcher can both report the same file
    private static examinedConflictCopies = new Set<string>();

    // Converted entry models keyed by their kdbx object; see convertEntry in
    // convertKdbxToDatabase. WeakMap: closing a vault drops the entries and
    // their models with them
    private static convertedEntryCache = new WeakMap<kdbxweb.KdbxEntry, { key: string; model: Entry }>();

    static registerUnmodeledEdits(uuids: string[]): void {
        for (const uuid of uuids) {
            this.unmodeledEditUuids.set(uuid, undefined);
        }
    }

    private static async hashBytes(bytes: Uint8Array): Promise<string> {
        const digest = await crypto.subtle.digest('SHA-256', bytes.slice().buffer);
        return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
    }

    static setPath(path: string | undefined, loadedBytes?: Uint8Array) {
        const generation = ++this.pathGeneration;
        this.currentPath = path;
        this.lastKnownMtimeMs = undefined;
        this.lastKnownHash = undefined;
        this.externalVersionMerged = false;
        this.examinedConflictCopies = new Set();
        // Closing the vault: the unmodeled-object ledgers belong to it. New
        // maps rather than clear(): a save still in flight for the vault
        // being closed holds the old ones (see SaveContext) and finishes
        // on them
        if (path === undefined) {
            this.unseenUuids = new Map();
            this.unmodeledEditUuids = new Map();
            this.stagedCustomIcons = new Map();
        }
        if (!path || !window.electron) return;

        // The bytes the vault was opened from are the content baseline; when
        // the caller hands them over there is no second read to race or fail
        if (loadedBytes) {
            this.hashBytes(loadedBytes).then(hash => {
                if (this.pathGeneration === generation && this.lastKnownHash === undefined) {
                    this.lastKnownHash = hash;
                }
            }).catch(() => {});
        }

        // A save can complete before these land. When it does its baseline is
        // the newer one, so these only ever fill in a blank, never overwrite
        window.electron.statFile(path).then(stat => {
            if (stat.success && this.pathGeneration === generation && this.lastKnownMtimeMs === undefined) {
                this.lastKnownMtimeMs = stat.mtimeMs;
            }
        }).catch(() => {});

        if (loadedBytes) return;
        window.electron.readFile(path).then(async result => {
            if (!result.success || !result.data) return;
            const hash = await this.hashBytes(new Uint8Array(result.data));
            if (this.pathGeneration === generation && this.lastKnownHash === undefined) {
                this.lastKnownHash = hash;
            }
        }).catch(() => {});
    }

    static getPath(): string | undefined {
        return this.currentPath;
    }

    // Title, UserName, URL and Notes are plain strings in the UI model, but the
    // file may hold any of them as a ProtectedValue: KeePass has a database
    // wide memory-protection setting for each. ProtectedValue.toString()
    // returns base64 of the obfuscated bytes rather than the text, so reading
    // one that way shows ciphertext in the UI and writes it back as the value
    // on the next save. getText() is the accessor; undefined stays undefined
    // so a field the entry does not have is not created as an empty one
    private static standardField(entry: kdbxweb.KdbxEntry, name: string): string | undefined {
        const value = entry.fields.get(name);
        if (value === undefined) return undefined;
        return value instanceof kdbxweb.ProtectedValue ? value.getText() : String(value);
    }

    // Which of those four the file protects, so the save can put them back the
    // way they came in. Password is excluded: it is always written protected
    private static protectedStandardFields(entry: kdbxweb.KdbxEntry): string[] {
        return this.STANDARD_FIELDS.filter(name =>
            name !== 'Password' && entry.fields.get(name) instanceof kdbxweb.ProtectedValue
        );
    }

    // What a brand new entry should protect, from the database's own memory
    // protection settings. kdbxweb's createEntry seeds its fields from these,
    // and the save below overwrites every one of them, so without this a new
    // entry in a vault that protects Notes would come out unprotected
    private static defaultProtectedFields(kdbxDb: kdbxweb.Kdbx): Set<string> {
        const protection = kdbxDb.meta.memoryProtection ?? {};
        const names = new Set<string>();
        if (protection.title) names.add('Title');
        if (protection.userName) names.add('UserName');
        if (protection.url) names.add('URL');
        if (protection.notes) names.add('Notes');
        return names;
    }

    static convertKdbxToDatabase(kdbxDb: kdbxweb.Kdbx): Database {
        // The model built here carries everything in the file, merged and
        // browser-written objects included; from this generation onward their
        // absence from a model is a choice. Models still in flight from
        // before this generation keep protecting them
        const generation = ++this.modelGeneration;
        for (const [uuid, seenAt] of this.unseenUuids) {
            if (seenAt === undefined) this.unseenUuids.set(uuid, generation);
        }
        for (const [uuid, seenAt] of this.unmodeledEditUuids) {
            if (seenAt === undefined) this.unmodeledEditUuids.set(uuid, generation);
        }

        const convertAttachments = (entry: kdbxweb.KdbxEntry): Attachment[] =>
            [...entry.binaries].map(([name, binary]) => ({
                name,
                // kdbx4 wraps binaries as { hash, value }, kdbx3 stores them raw
                data: (binary as kdbxweb.KdbxBinaryWithHash).value ?? binary,
            }));

        const convertCustomFields = (entry: kdbxweb.KdbxEntry): CustomField[] =>
            [...entry.fields]
                .filter(([key]) => !KeepassDatabaseService.STANDARD_FIELDS.includes(key))
                .map(([key, value]) => ({
                    key,
                    value,
                    protected: value instanceof kdbxweb.ProtectedValue,
                }));

        const convertVersion = (entry: kdbxweb.KdbxEntry): EntryVersion => ({
            title: KeepassDatabaseService.standardField(entry, 'Title') || '',
            username: KeepassDatabaseService.standardField(entry, 'UserName') || '',
            password: entry.fields.get('Password') || '',
            url: KeepassDatabaseService.standardField(entry, 'URL'),
            notes: KeepassDatabaseService.standardField(entry, 'Notes'),
            protectedFields: KeepassDatabaseService.protectedStandardFields(entry),
            modified: entry.times.lastModTime as Date,
            attachments: convertAttachments(entry),
            expires: !!entry.times.expires,
            expiryTime: entry.times.expiryTime as Date | undefined,
            customFields: convertCustomFields(entry),
            tags: [...entry.tags],
        });

        const recycleBinId = kdbxDb.meta.recycleBinUuid?.toString();

        // Rebuilding a model used to convert every entry and every history
        // revision on every save. Unchanged entries (nearly all of them, on a
        // typical save) reuse their previous model object instead: any write
        // path bumps lastModTime, pushHistory grows history, and a move bumps
        // locationChanged, so this key changes whenever the model would.
        // Reused models are shared across converts and must never be mutated
        // in place, which the model-mutating helpers already honour by
        // copying
        const entryCacheKey = (entry: kdbxweb.KdbxEntry): string =>
            `${entry.times.lastModTime?.getTime() ?? 0}:${entry.history.length}:${entry.times.locationChanged?.getTime() ?? 0}:${entry.previousParentGroup ?? ''}:${entry.icon ?? ''}:${entry.customIcon?.id ?? ''}:${KeepassDatabaseService.readSuppressFavicon(entry) ? 1 : 0}`;

        const convertEntry = (entry: kdbxweb.KdbxEntry): Entry => {
            const key = entryCacheKey(entry);
            const cached = KeepassDatabaseService.convertedEntryCache.get(entry);
            if (cached && cached.key === key) return cached.model;
            const model: Entry = {
                ...convertVersion(entry),
                id: entry.uuid.toString(),
                // The file stores the default key icon as an explicit index 0;
                // the model's canonical form for "no choice made" is undefined,
                // so every consumer has one representation to test
                icon: entry.icon || undefined,
                customIcon: entry.customIcon?.toString(),
                suppressFavicon: KeepassDatabaseService.readSuppressFavicon(entry) || undefined,
                previousParentGroup: entry.previousParentGroup?.toString(),
                created: entry.times.creationTime as Date,
                history: entry.history.map(convertVersion),
            };
            KeepassDatabaseService.convertedEntryCache.set(entry, { key, model });
            return model;
        };

        const convertGroup = (group: kdbxweb.KdbxGroup): Group => {
            return {
                id: group.uuid.toString(),
                isRecycleBin: !!recycleBinId && group.uuid.toString() === recycleBinId,
                name: group.name as string,
                // Same normalization as entries: the folder default reads as
                // "no choice made"
                icon: group.icon === kdbxweb.Consts.Icons.Folder ? undefined : group.icon,
                customIcon: group.customIcon?.toString(),
                groups: group.groups.map(g => convertGroup(g)),
                entries: group.entries.map(convertEntry),
            };
        };

        this.rebuildCustomIconUrls(kdbxDb);

        const root = convertGroup(kdbxDb.getDefaultGroup());
        return {
            name: kdbxDb.meta.name || 'KeePass Database',
            groups: root.groups,
            root: {
                ...root,
                name: 'All Entries'
            },
            generation,
        };
    }

    // Custom icon bitmaps as data URLs, keyed the way kdbxweb keys
    // meta.customIcons (base64 uuid). Rebuilt on every convert so the UI can
    // look icons up without holding the kdbx; URLs for unchanged icons are
    // reused so <img> elements keep stable srcs across saves
    private static customIconUrls = new Map<string, string>();

    // Custom icons added in the UI (an image picked for an entry or group)
    // but not yet written to any kdbx. Components reference them by uuid
    // right away; the next save writes the ones the model references into
    // meta.customIcons
    private static stagedCustomIcons = new Map<string, Uint8Array>();

    private static rebuildCustomIconUrls(kdbxDb: kdbxweb.Kdbx): void {
        // Always from the bytes, never reused by id: a merge can replace the
        // bitmap stored under an existing uuid (kdbx4.1 tracks per-icon
        // lastModified for exactly that), and a stale URL would both render
        // the old image and mislead the byte dedup below. Icons are small
        // and few; re-encoding per convert is noise
        const next = new Map<string, string>();
        for (const [id, icon] of kdbxDb.meta.customIcons) {
            next.set(id, this.iconDataUrl(new Uint8Array(icon.data)));
        }
        // Staged icons stay renderable until a save carries them into meta
        for (const [id, bytes] of this.stagedCustomIcons) {
            next.set(id, this.iconDataUrl(bytes));
        }
        this.customIconUrls = next;
    }

    private static iconDataUrl(bytes: Uint8Array): string {
        return `data:${this.sniffImageMime(bytes)};base64,${kdbxweb.ByteUtils.bytesToBase64(bytes)}`;
    }

    // Registers image bytes as a custom icon and returns its id; the bytes
    // reach the file with the next save whose model references the id.
    // Byte-identical icons collapse onto the id they already have
    static stageCustomIcon(bytes: Uint8Array): string {
        const url = this.iconDataUrl(bytes);
        for (const [id, existing] of this.customIconUrls) {
            if (existing === url) return id;
        }
        const id = kdbxweb.KdbxUuid.random().toString();
        this.stagedCustomIcons.set(id, bytes);
        this.customIconUrls.set(id, url);
        return id;
    }

    static listCustomIcons(): Array<{ id: string; url: string }> {
        return [...this.customIconUrls].map(([id, url]) => ({ id, url }));
    }

    // The one dedup for image bytes becoming a custom icon, shared by the
    // picker's staging and favicon promotion. Unlike stageCustomIcon, the
    // icon lands in meta right away, for writers (the promotion sweep) whose
    // model does not reference the id yet and so cannot ride the staged path
    static ensureCustomIcon(kdbxDb: kdbxweb.Kdbx, bytes: Uint8Array): string {
        const url = this.iconDataUrl(bytes);
        for (const [id, existing] of this.customIconUrls) {
            if (existing !== url) continue;
            // A staged match graduates to meta now; both callers end up
            // sharing one id whichever registered the bytes first
            if (this.stagedCustomIcons.delete(id)) {
                kdbxDb.meta.customIcons.set(id, { data: bytes.slice().buffer, lastModified: new Date() });
            }
            return id;
        }
        const id = kdbxweb.KdbxUuid.random().toString();
        kdbxDb.meta.customIcons.set(id, { data: bytes.slice().buffer, lastModified: new Date() });
        this.customIconUrls.set(id, url);
        return id;
    }

    // Staged icons the model references are written into meta; the rest stay
    // staged (a picked image whose edit was cancelled writes nothing)
    private static applyStagedCustomIcons(database: Database, kdbxDb: kdbxweb.Kdbx, staged: Map<string, Uint8Array>): void {
        if (staged.size === 0) return;
        const referenced = new Set<string>();
        const walk = (group: Group) => {
            if (group.customIcon) referenced.add(group.customIcon);
            group.entries.forEach(e => { if (e.customIcon) referenced.add(e.customIcon); });
            group.groups.forEach(walk);
        };
        walk(database.root);
        for (const [id, bytes] of staged) {
            if (!referenced.has(id)) continue;
            kdbxDb.meta.customIcons.set(id, { data: bytes.slice().buffer, lastModified: new Date() });
            staged.delete(id);
        }
    }

    // Data URLs get no content sniffing, so the declared type has to be right
    private static sniffImageMime(bytes: Uint8Array): string {
        if (bytes.length >= 4 && bytes[0] === 0x89 && bytes[1] === 0x50) return 'image/png';
        if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) return 'image/jpeg';
        if (bytes.length >= 4 && bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46) return 'image/gif';
        if (bytes.length >= 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46
            && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) return 'image/webp';
        if (bytes.length >= 2 && bytes[0] === 0x42 && bytes[1] === 0x4d) return 'image/bmp';
        if (bytes.length >= 4 && bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0x01 && bytes[3] === 0x00) return 'image/x-icon';
        if (bytes.length >= 1 && (bytes[0] === 0x3c || bytes[0] === 0xef)) return 'image/svg+xml';
        return 'image/png';
    }

    static getCustomIconUrl(id: string | undefined): string | undefined {
        return id ? this.customIconUrls.get(id) : undefined;
    }

    // "The user removed a favicon-derived icon here": no website favicon is
    // shown for the entry and promotion leaves it alone. Lives in entry
    // customData so it rides along with syncs; kdbxweb writes it for kdbx3
    // files too, though other apps may strip nonstandard elements there
    private static readonly SUPPRESS_FAVICON_KEY = 'Vigil_NoFavicon';

    private static readSuppressFavicon(entry: kdbxweb.KdbxEntry): boolean {
        return entry.customData?.get(this.SUPPRESS_FAVICON_KEY)?.value === 'true';
    }

    private static writeSuppressFavicon(entry: kdbxweb.KdbxEntry, suppress: boolean): void {
        if (suppress === this.readSuppressFavicon(entry)) return;
        if (suppress) {
            if (!entry.customData) entry.customData = new Map();
            entry.customData.set(this.SUPPRESS_FAVICON_KEY, { value: 'true', lastModified: new Date() });
        } else {
            entry.customData?.delete(this.SUPPRESS_FAVICON_KEY);
        }
    }

    static createNewEntry(): Entry {
        return {
            id: '',
            title: '',
            username: '',
            password: '',
            url: '',
            notes: '',
            created: new Date(),
            modified: new Date(),
            attachments: [],
            history: [],
            expires: false,
            customFields: [],
            tags: [],
        };
    }

    // kdbx keeps tags as one string split on /\s*[;,:]\s*/, so a tag carrying
    // any of those delimiters would come back as two after a reload. Trimmed,
    // stripped, emptied and de-duplicated case-insensitively, first spelling wins
    static normalizeTags(tags: string[]): string[] {
        const seen = new Set<string>();
        const result: string[] = [];
        for (const raw of tags) {
            const tag = raw.replace(/[;,:]/g, '').trim();
            if (!tag) continue;
            const key = tag.toLowerCase();
            if (seen.has(key)) continue;
            seen.add(key);
            result.push(tag);
        }
        return result;
    }

    // Every tag in use, for the suggestion list on the entry form
    static collectTags(root: Group): string[] {
        const seen = new Map<string, string>();
        const walk = (group: Group) => {
            if (group.isRecycleBin) return;
            for (const entry of group.entries) {
                for (const tag of entry.tags ?? []) {
                    const key = tag.toLowerCase();
                    if (!seen.has(key)) seen.set(key, tag);
                }
            }
            group.groups.forEach(walk);
        };
        walk(root);
        return [...seen.values()].sort((a, b) => a.localeCompare(b));
    }

    static getFieldString(value: string | kdbxweb.ProtectedValue): string {
        return typeof value === 'string' ? value : value.getText();
    }

    static isEntryExpired(entry: { expires: boolean; expiryTime?: Date }): boolean {
        return entry.expires && !!entry.expiryTime && entry.expiryTime.getTime() <= Date.now();
    }

    static findExpiredEntries(root: Group): Array<{ entry: Entry; group: Group }> {
        const expired: Array<{ entry: Entry; group: Group }> = [];
        const walk = (group: Group) => {
            if (group.isRecycleBin) return;
            group.entries.forEach(entry => {
                if (this.isEntryExpired(entry)) {
                    expired.push({ entry, group });
                }
            });
            group.groups.forEach(walk);
        };
        walk(root);
        return expired;
    }

    static getAttachmentBytes(attachment: Attachment): Uint8Array {
        if (attachment.data instanceof kdbxweb.ProtectedValue) {
            return attachment.data.getBinary();
        }
        return new Uint8Array(attachment.data);
    }

    static getAttachmentSize(attachment: Attachment): number {
        return attachment.data.byteLength;
    }

    static formatAttachmentSize(bytes: number): string {
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    }

    static getPasswordString(password: string | kdbxweb.ProtectedValue): string {
        if (typeof password === 'string') {
            return password;
        }
        return password.getText();
    }

    static prepareEntryForSave(entry: Entry): Entry {
        return {
            ...entry,
            modified: new Date(),
            password: typeof entry.password === 'string'
                ? kdbxweb.ProtectedValue.fromString(entry.password)
                : entry.password
        };
    }

    static getAllEntriesFromGroup(group: Group): Entry[] {
        let entries = [...group.entries];
        group.groups.forEach(subgroup => {
            // Deleted entries stay out of aggregate views; the bin's own
            // contents show only when the bin itself is selected
            if (subgroup.isRecycleBin) return;
            entries = entries.concat(this.getAllEntriesFromGroup(subgroup));
        });
        return entries;
    }

    // Prefixes that scope a search term to one field. A tag can hold no colon
    // (see normalizeTags), so "tag:x" is never ambiguous, and an unknown prefix
    // falls through to a plain term, which is what keeps a pasted "https://host"
    // searching for the URL rather than for nothing
    private static readonly SEARCH_FIELDS: Record<string, SearchField> = {
        title: 'title',
        user: 'username',
        username: 'username',
        url: 'url',
        notes: 'notes',
        note: 'notes',
        tag: 'tag',
    };

    // Whitespace separated, with double quotes holding a phrase together so
    // tags and titles with spaces are reachable: tag:"home lab", "acme corp"
    private static tokenizeQuery(query: string): string[] {
        const tokens: string[] = [];
        let current = '';
        let quoted = false;
        for (const char of query) {
            if (char === '"') {
                quoted = !quoted;
                continue;
            }
            if (!quoted && /\s/.test(char)) {
                if (current) tokens.push(current);
                current = '';
                continue;
            }
            current += char;
        }
        if (current) tokens.push(current);
        return tokens;
    }

    static parseSearchQuery(query: string): SearchTerm[] {
        return this.tokenizeQuery(query).map(token => {
            const colon = token.indexOf(':');
            if (colon > 0) {
                const field = this.SEARCH_FIELDS[token.slice(0, colon).toLowerCase()];
                const value = token.slice(colon + 1).trim().toLowerCase();
                if (field && value) return { field, value };
            }
            return { field: 'any' as const, value: token.toLowerCase() };
        });
    }

    // Assigned by PlaceholderService at module load, so search can match the
    // resolved text a {REF:...} field shows without a circular import
    static displayResolver: ((text: string, entry: Entry) => string) | undefined;

    private static matchesTerm(entry: Entry, term: SearchTerm): boolean {
        const has = (value: string | undefined) => {
            if (!value) return false;
            if (value.toLowerCase().includes(term.value)) return true;
            // A field holding {REF:...} or a placeholder matches on what the
            // user sees in the list, not just the token text
            if (value.includes('{') && this.displayResolver) {
                const resolved = this.displayResolver(value, entry);
                return resolved !== value && resolved.toLowerCase().includes(term.value);
            }
            return false;
        };
        const taggedWith = () => (entry.tags ?? []).some(tag => tag.toLowerCase().includes(term.value));

        switch (term.field) {
            case 'title': return has(entry.title);
            case 'username': return has(entry.username);
            case 'url': return has(entry.url);
            case 'notes': return has(entry.notes);
            case 'tag': return taggedWith();
            default:
                if (has(entry.title) || has(entry.username) || has(entry.url) || has(entry.notes)) return true;
                if (taggedWith()) return true;
                // Field names always, values only when they are not protected:
                // a bare word should not quietly match somebody's stored secret
                return (entry.customFields ?? []).some(field =>
                    has(field.key) || (!field.protected && has(this.getFieldString(field.value))));
        }
    }

    static filterEntries(entries: Entry[], searchQuery: string): Entry[] {
        if (!searchQuery.trim()) return entries;

        const terms = this.parseSearchQuery(searchQuery);
        if (terms.length === 0) return entries;

        return entries.filter(entry => terms.every(term => this.matchesTerm(entry, term)));
    }

    static sortEntriesByTitle(entries: Entry[]): Entry[] {
        return [...entries].sort((a, b) =>
            a.title.toLowerCase().localeCompare(b.title.toLowerCase())
        );
    }

    static getEntriesForDisplay(group: Group, _database: Database | undefined, searchQuery: string): Entry[] {
        const baseEntries = this.getAllEntriesFromGroup(group);
        const filteredEntries = this.filterEntries(baseEntries, searchQuery);
        return this.sortEntriesByTitle(filteredEntries);
    }

    static getUrlHostname(url: string): string {
        try {
            return new URL(url).hostname;
        } catch {
            return url;
        }
    }

    // Deep copy helper that preserves Date objects and ProtectedValue objects
    static deepCopyWithDates(obj: any): any {
        if (obj === null || typeof obj !== 'object') return obj;
        if (obj instanceof Date) return new Date(obj);
        if (obj instanceof kdbxweb.ProtectedValue) return obj;
        if (obj instanceof ArrayBuffer || ArrayBuffer.isView(obj)) return obj;
        if (Array.isArray(obj)) {
            return obj.map(item => this.deepCopyWithDates(item));
        }

        const copy: any = {};
        Object.entries(obj).forEach(([key, value]) => {
            copy[key] = this.deepCopyWithDates(value);
        });
        return copy;
    }

    static findGroupInDatabase(groupId: string, root: Group): Group | null {
        if (root.id === groupId) {
            return root;
        }

        for (const subgroup of root.groups) {
            const found = this.findGroupInDatabase(groupId, subgroup);
            if (found) {
                return found;
            }
        }

        return null;
    }

    static countEntriesInGroup(group: Group): number {
        let count = group.entries.length;
        group.groups.forEach(subgroup => {
            if (subgroup.isRecycleBin) return;
            count += this.countEntriesInGroup(subgroup);
        });
        return count;
    }

    static isGroupInHierarchy(targetGroup: Group, potentialParent: Group): boolean {
        if (targetGroup.id === potentialParent.id) return true;
        return potentialParent.groups.some(g => this.isGroupInHierarchy(targetGroup, g));
    }

    static findGroupContainingEntry(entryId: string, root: Group): Group | null {
        if (root.entries.some(e => e.id === entryId)) {
            return root;
        }
        for (const subgroup of root.groups) {
            const found = this.findGroupContainingEntry(entryId, subgroup);
            if (found) return found;
        }
        return null;
    }

    static findEntry(entryId: string, root: Group): [Entry | null, Group | null] {
        const group = this.findGroupContainingEntry(entryId, root);
        if (!group) return [null, null];

        const entry = group.entries.find(e => e.id === entryId);
        return entry ? [entry, group] : [null, null];
    }

    // Key presence decides what changes: { icon: undefined } clears the icon
    // back to the default, an absent key leaves the field alone
    static updateGroupMeta(database: Database, group: Group, changes: { name?: string; icon?: number; customIcon?: string }): Database {
        const updatedDatabase: Database = this.deepCopyWithDates(database);
        const apply = (searchGroup: Group): boolean => {
            if (searchGroup.id === group.id) {
                if (changes.name !== undefined) searchGroup.name = changes.name;
                if ('icon' in changes) searchGroup.icon = changes.icon;
                if ('customIcon' in changes) searchGroup.customIcon = changes.customIcon;
                return true;
            }
            return searchGroup.groups.some(apply);
        };

        apply(updatedDatabase.root);
        return updatedDatabase;
    }

    static updateGroupName(database: Database, group: Group, newName: string): Database {
        return this.updateGroupMeta(database, group, { name: newName });
    }

    static addNewGroup(database: Database, parentGroup: Group): Database {
        const newGroup: Group = {
            id: '',
            name: "New Group",
            groups: [],
            entries: [],
        };

        const updatedDatabase: Database = this.deepCopyWithDates(database);
        const findAndUpdateGroup = (group: Group): boolean => {
            if (group.id === parentGroup.id) {
                group.groups.push(newGroup);
                return true;
            }
            for (const subgroup of group.groups) {
                if (findAndUpdateGroup(subgroup)) return true;
            }
            return false;
        };

        findAndUpdateGroup(updatedDatabase.root);
        return updatedDatabase;
    }

    static removeGroup(database: Database, groupToRemove: Group): Database {
        if (groupToRemove.id === database.root.id) return database;

        const updatedDatabase: Database = this.deepCopyWithDates(database);
        // The bin itself, or anything inside it, is deleted for real;
        // everything else moves into the bin
        const permanent = this.isGroupInRecycleBin(updatedDatabase, groupToRemove);

        let removedGroup: Group | null = null;
        const removeGroupFromParent = (group: Group): boolean => {
            const index = group.groups.findIndex(g => g.id === groupToRemove.id);
            if (index !== -1) {
                [removedGroup] = group.groups.splice(index, 1);
                return true;
            }
            for (const subgroup of group.groups) {
                if (removeGroupFromParent(subgroup)) return true;
            }
            return false;
        };

        removeGroupFromParent(updatedDatabase.root);
        updatedDatabase.groups = updatedDatabase.groups.filter((g: Group) => g.id !== groupToRemove.id);

        if (!permanent && removedGroup) {
            this.getOrCreateRecycleBin(updatedDatabase.root).groups.push(removedGroup);
        }

        return updatedDatabase;
    }

    static moveGroup(database: Database, groupToMove: Group, newParent: Group): Database {
        // Don't allow moving to itself, a descendant, or where it already is.
        // Root is a valid parent: that is where top-level groups live
        if (groupToMove.id === newParent.id ||
            this.isGroupInHierarchy(newParent, groupToMove) ||
            newParent.groups.some(g => g.id === groupToMove.id)) {
            return database;
        }

        const updatedDatabase: Database = this.deepCopyWithDates(database);

        const removeFromCurrentParent = (searchGroup: Group): boolean => {
            const index = searchGroup.groups.findIndex(g => g.id === groupToMove.id);
            if (index !== -1) {
                searchGroup.groups.splice(index, 1);
                return true;
            }
            for (const subgroup of searchGroup.groups) {
                if (removeFromCurrentParent(subgroup)) return true;
            }
            return false;
        };

        const findNewParent = (searchGroup: Group): Group | null => {
            if (searchGroup.id === newParent.id) {
                return searchGroup;
            }
            for (const subgroup of searchGroup.groups) {
                const found = findNewParent(subgroup);
                if (found) return found;
            }
            return null;
        };

        removeFromCurrentParent(updatedDatabase.root);
        const targetParent = findNewParent(updatedDatabase.root);
        if (targetParent) {
            targetParent.groups.push(groupToMove);
        }

        return updatedDatabase;
    }

    static saveEntry(database: Database, entry: Entry, selectedGroup: Group, isCreatingNew: boolean): [Database, Entry, boolean] {
        // Copies only the path from the root down to the changed group. This
        // used to deep-copy the entire model (every entry, every history
        // revision) per save; untouched entries and groups now keep their
        // object identity, which the convert cache and the identity checks in
        // the save path lean on
        let savedEntry = entry;
        if (isCreatingNew) {
            // Assign the entry its definitive kdbx UUID up front so later
            // edits and saves address the same entry
            savedEntry = { ...entry, id: kdbxweb.KdbxUuid.random().toString() };
        }

        const rebuild = (group: Group, isTarget: (g: Group) => boolean, applyTo: (g: Group) => Group): Group | null => {
            if (isTarget(group)) return applyTo(group);
            for (let i = 0; i < group.groups.length; i++) {
                const child = rebuild(group.groups[i], isTarget, applyTo);
                if (child) {
                    const groups = group.groups.slice();
                    groups[i] = child;
                    return { ...group, groups };
                }
            }
            return null;
        };
        const addEntry = (group: Group): Group => ({ ...group, entries: [...group.entries, savedEntry] });
        const replaceEntry = (group: Group): Group => ({ ...group, entries: group.entries.map(e => (e.id === entry.id ? savedEntry : e)) });

        let root = isCreatingNew
            ? rebuild(database.root, group => group.id === selectedGroup.id, addEntry)
            : rebuild(database.root, group => group.entries.some(e => e.id === entry.id), replaceEntry);

        // An update whose entry is gone from the tree: a merge from another
        // replica deleted it while the editor was open. The open editor is
        // the newer intent, so the edit is re-added under its old id instead
        // of being silently dropped. Its modification time is newer than the
        // tombstone's deletion time, which is what makes the save drop the
        // tombstone (reconcileTombstones) rather than the entry
        const resurrected = !root && !isCreatingNew;
        if (resurrected) {
            root = rebuild(database.root, group => group.id === selectedGroup.id, addEntry);
        }
        // The target group is not in the tree either: land at the root, as
        // the deep-copy version did for new entries
        if (!root) root = addEntry(database.root);
        return [{ ...database, root, groups: root.groups }, savedEntry, resurrected];
    }

    static findRecycleBin(root: Group): Group | null {
        if (root.isRecycleBin) return root;
        for (const subgroup of root.groups) {
            const found = this.findRecycleBin(subgroup);
            if (found) return found;
        }
        return null;
    }

    static isEntryInRecycleBin(database: Database, entryId: string): boolean {
        const bin = this.findRecycleBin(database.root);
        if (!bin) return false;
        return !!this.findGroupContainingEntry(entryId, bin);
    }

    static isGroupInRecycleBin(database: Database, group: Group): boolean {
        const bin = this.findRecycleBin(database.root);
        if (!bin) return false;
        return this.isGroupInHierarchy(group, bin);
    }

    // Where an entry sitting in the recycle bin goes when it is restored: the
    // group it was moved out of, as long as that group is still there and is
    // not itself in the bin. Anything else falls back to the root, which is
    // where every restore used to land
    static restoreTargetGroup(database: Database, entry: Entry): Group {
        const previousId = entry.previousParentGroup;
        if (!previousId || previousId === database.root.id) return database.root;

        const previous = this.findGroupInDatabase(previousId, database.root);
        if (!previous || this.isGroupInRecycleBin(database, previous)) return database.root;
        return previous;
    }

    private static getOrCreateRecycleBin(root: Group): Group {
        const existing = this.findRecycleBin(root);
        if (existing) return existing;

        const bin: Group = {
            id: '',
            name: 'Recycle Bin',
            groups: [],
            entries: [],
            isRecycleBin: true,
        };
        root.groups.push(bin);
        return bin;
    }

    static emptyRecycleBin(database: Database): Database {
        const updatedDatabase: Database = this.deepCopyWithDates(database);
        const bin = this.findRecycleBin(updatedDatabase.root);
        if (bin) {
            bin.entries = [];
            bin.groups = [];
        }
        return updatedDatabase;
    }

    static removeEntry(database: Database, entryToRemove: Entry): Database {
        const updatedDatabase: Database = this.deepCopyWithDates(database);
        // Already in the recycle bin: delete for real, otherwise move it there
        const permanent = this.isEntryInRecycleBin(updatedDatabase, entryToRemove.id);

        let removedEntry: Entry | null = null;
        const removeEntryFromGroup = (group: Group): boolean => {
            const index = group.entries.findIndex(e => e.id === entryToRemove.id);
            if (index !== -1) {
                [removedEntry] = group.entries.splice(index, 1);
                return true;
            }
            for (const subgroup of group.groups) {
                if (removeEntryFromGroup(subgroup)) return true;
            }
            return false;
        };

        removeEntryFromGroup(updatedDatabase.root);

        if (!permanent && removedEntry) {
            this.getOrCreateRecycleBin(updatedDatabase.root).entries.push(removedEntry);
        }

        return updatedDatabase;
    }

    static moveEntry(database: Database, entryToMove: Entry, targetGroup: Group): Database {
        // Don't move to the same group
        const sourceGroup = this.findGroupContainingEntry(entryToMove.id, database.root);
        if (!sourceGroup || sourceGroup.id === targetGroup.id) {
            return database;
        }

        const updatedDatabase: Database = this.deepCopyWithDates(database);

        const removeEntryFromGroup = (group: Group): boolean => {
            const index = group.entries.findIndex(e => e.id === entryToMove.id);
            if (index !== -1) {
                group.entries.splice(index, 1);
                return true;
            }
            for (const subgroup of group.groups) {
                if (removeEntryFromGroup(subgroup)) return true;
            }
            return false;
        };

        const findTargetGroup = (group: Group): Group | null => {
            if (group.id === targetGroup.id) {
                return group;
            }
            for (const subgroup of group.groups) {
                const found = findTargetGroup(subgroup);
                if (found) return found;
            }
            return null;
        };

        removeEntryFromGroup(updatedDatabase.root);
        const target = findTargetGroup(updatedDatabase.root);
        if (target) {
            target.entries.push(entryToMove);
        }

        return updatedDatabase;
    }

    static async loadLastDatabase(): Promise<LoadLastDatabaseResult> {
        if (!window.electron) {
            return { file: null, databasePath: null, biometricsEnabled: false };
        }

        try {
            const lastPath = await window.electron.getLastDatabasePath();
            if (!lastPath) {
                return { file: null, databasePath: null, biometricsEnabled: false };
            }

            const result = await window.electron.readFile(lastPath);
            if (!result.success || !result.data) {
                return { file: null, databasePath: null, biometricsEnabled: false, error: result.error || 'Failed to read file' };
            }

            const file = new File([result.data], lastPath.split('/').pop() || 'database.kdbx');
            let biometricsEnabled = false;

            const available = await window.electron.isBiometricsAvailable();
            if (available) {
                const biometricsResult = await window.electron.hasBiometricsEnabled(lastPath);
                if (biometricsResult.success) {
                    biometricsEnabled = biometricsResult.enabled || false;
                }
            }

            return {
                file,
                databasePath: lastPath,
                biometricsEnabled
            };
        } catch (err) {
            console.error('Failed to load last database:', err);
            return { file: null, databasePath: null, biometricsEnabled: false };
        }
    }

    static async checkBiometricsForFile(filePath: string): Promise<boolean> {
        if (!window.electron) return false;

        try {
            const available = await window.electron.isBiometricsAvailable();
            if (!available) return false;

            const biometricsResult = await window.electron.hasBiometricsEnabled(filePath);
            return biometricsResult.success ? (biometricsResult.enabled || false) : false;
        } catch (err) {
            console.error('Failed to check biometrics status:', err);
            return false;
        }
    }

    private static attachmentsChanged(kdbxEntry: kdbxweb.KdbxEntry, attachments: Attachment[]): boolean {
        if (kdbxEntry.binaries.size !== attachments.length) return true;

        for (const attachment of attachments) {
            const existing = kdbxEntry.binaries.get(attachment.name);
            if (!existing) return true;

            const existingData = (existing as kdbxweb.KdbxBinaryWithHash).value ?? existing;
            // Untouched attachments keep their object identity through the UI model
            if (existingData === attachment.data) continue;

            const a = this.getAttachmentBytes(attachment);
            const b = existingData instanceof kdbxweb.ProtectedValue
                ? existingData.getBinary()
                : new Uint8Array(existingData as ArrayBuffer);
            if (a.length !== b.length) return true;
            for (let i = 0; i < a.length; i++) {
                if (a[i] !== b[i]) return true;
            }
        }

        return false;
    }

    // existingCustomFields stands in for the kdbx entry's own custom fields
    // when the caller wants to compare against an adjusted view of them
    private static entryChanged(
        kdbxEntry: kdbxweb.KdbxEntry,
        entry: Entry,
        existingCustomFields: CustomField[] = this.kdbxCustomFields(kdbxEntry)
    ): boolean {
        // Through standardField, so a protected field is compared as its text
        // rather than as the base64 of its obfuscated bytes; comparing the
        // latter against the model would call every such entry changed on
        // every save and push a history revision for nothing
        const field = (name: string) => this.standardField(kdbxEntry, name) ?? '';
        if (field('Title') !== entry.title) return true;
        if (field('UserName') !== entry.username) return true;
        if (field('URL') !== (entry.url ?? '')) return true;
        if (field('Notes') !== (entry.notes ?? '')) return true;

        // Turning protection on or off is an edit even when the text is equal
        const wasProtected = this.protectedStandardFields(kdbxEntry);
        const nowProtected = (entry.protectedFields ?? []).filter(name => name !== 'Password');
        if (wasProtected.length !== nowProtected.length) return true;
        if (wasProtected.some(name => !nowProtected.includes(name))) return true;

        if (this.passwordChanged(kdbxEntry, entry)) return true;

        if (!!kdbxEntry.times.expires !== !!entry.expires) return true;
        if ((kdbxEntry.times.expiryTime?.getTime() ?? 0) !== (entry.expiryTime?.getTime() ?? 0)) return true;

        if ((kdbxEntry.icon ?? kdbxweb.Consts.Icons.Key) !== (entry.icon ?? kdbxweb.Consts.Icons.Key)) return true;
        if ((kdbxEntry.customIcon?.toString() ?? '') !== (entry.customIcon ?? '')) return true;
        if (this.readSuppressFavicon(kdbxEntry) !== !!entry.suppressFavicon) return true;

        if (this.customFieldsChanged(existingCustomFields, entry.customFields ?? [])) return true;

        const tags = this.normalizeTags(entry.tags ?? []);
        if (kdbxEntry.tags.length !== tags.length) return true;
        if (kdbxEntry.tags.some((tag, i) => tag !== tags[i])) return true;

        return this.attachmentsChanged(kdbxEntry, entry.attachments ?? []);
    }

    private static passwordChanged(kdbxEntry: kdbxweb.KdbxEntry, entry: Entry): boolean {
        const existingPassword = kdbxEntry.fields.get('Password');
        // The model's ProtectedValue is the very object read out of the kdbx
        // unless the entry was edited (prepareEntryForSave wraps a fresh one),
        // so identity equality is an unchanged password with no decrypt. This
        // is what keeps a full-vault save from decrypting every password
        if (existingPassword === entry.password) return false;
        const oldPassword = existingPassword ? this.getPasswordString(existingPassword as string | kdbxweb.ProtectedValue) : '';
        return oldPassword !== this.getPasswordString(entry.password);
    }

    private static kdbxCustomFields(kdbxEntry: kdbxweb.KdbxEntry): CustomField[] {
        return [...kdbxEntry.fields]
            .filter(([key]) => !this.STANDARD_FIELDS.includes(key))
            .map(([key, value]) => ({ key, value, protected: value instanceof kdbxweb.ProtectedValue }));
    }

    private static customFieldsChanged(existing: CustomField[], customFields: CustomField[]): boolean {
        if (existing.length !== customFields.length) return true;

        for (let i = 0; i < customFields.length; i++) {
            const { key, value, protected: wasProtected } = existing[i];
            const field = customFields[i];
            if (key !== field.key) return true;
            if (wasProtected !== field.protected) return true;
            // Identity first: unchanged protected values compare without a
            // decrypt (see the password check in entryChanged)
            if (value !== field.value && this.getFieldString(value) !== this.getFieldString(field.value)) return true;
        }

        return false;
    }

    // A HOTP generation moves the counter and nothing else. That is use, not
    // an edit: with retention trimming the oldest revisions, a run of codes
    // would push the real edits out of the history, so it records none
    private static onlyCounterMoved(kdbxEntry: kdbxweb.KdbxEntry, entry: Entry): boolean {
        const target = TotpService.getConfig(entry.customFields ?? []);
        if (target?.type !== 'hotp') return false;
        const existing = this.kdbxCustomFields(kdbxEntry);
        const aligned = TotpService.withCounter(existing, target.counter);
        if (aligned === existing) return false;
        return !this.entryChanged(kdbxEntry, entry, aligned);
    }

    // Every entry and group in the file, by UUID. The save walk resolves
    // against this rather than against the group it is currently writing, so
    // an object the user dragged elsewhere (or deleted into the recycle bin)
    // is found where it used to live and moved, instead of being rebuilt from
    // the UI model and losing everything the model does not carry
    private static indexDatabase(root: kdbxweb.KdbxGroup): KdbxIndex {
        const index: KdbxIndex = { entries: new Map(), groups: new Map() };
        const walk = (kdbxGroup: kdbxweb.KdbxGroup) => {
            index.groups.set(kdbxGroup.uuid.toString(), kdbxGroup);
            for (const entry of kdbxGroup.entries) {
                index.entries.set(entry.uuid.toString(), entry);
            }
            for (const child of kdbxGroup.groups) walk(child);
        };
        walk(root);
        return index;
    }

    private static collectUuids(root: kdbxweb.KdbxGroup): Set<string> {
        const uuids = new Set<string>();
        const walk = (group: kdbxweb.KdbxGroup) => {
            uuids.add(group.uuid.toString());
            group.entries.forEach(e => uuids.add(e.uuid.toString()));
            group.groups.forEach(walk);
        };
        walk(root);
        return uuids;
    }

    // After the save walk the index holds what the model did not claim. Those
    // among them that a merge brought in and no model has carried yet are put
    // back where the file has them, instead of being written out as deleted.
    // Without this, a save that merged and then failed (or a save queued
    // behind the merging one) applies its pre-merge model to the merged file
    // and tombstones every merged object; the tombstone then travels to the
    // replica that made the change and deletes it there too
    private static keepUnseenMerged(root: kdbxweb.KdbxGroup, index: KdbxIndex, unseen: Set<string>): void {
        if (unseen.size === 0) return;

        // Membership, not parentGroup: a dropped object still points at its
        // old parent, it is just no longer in that parent's list
        const inTree = (object: kdbxweb.KdbxEntry | kdbxweb.KdbxGroup): boolean => {
            let node: kdbxweb.KdbxEntry | kdbxweb.KdbxGroup = object;
            while (node !== root) {
                const parent = node.parentGroup;
                if (!parent) return false;
                const siblings: (kdbxweb.KdbxEntry | kdbxweb.KdbxGroup)[] = node instanceof kdbxweb.KdbxGroup ? parent.groups : parent.entries;
                if (!siblings.includes(node)) return false;
                node = parent;
            }
            return true;
        };
        const homeFor = (object: kdbxweb.KdbxEntry | kdbxweb.KdbxGroup): kdbxweb.KdbxGroup =>
            object.parentGroup && inTree(object.parentGroup) ? object.parentGroup : root;

        // Groups first, in file order, so a merged subtree comes back whole
        // and its entries are found inside it
        for (const [uuid, group] of index.groups) {
            if (!unseen.has(uuid) || inTree(group)) continue;
            const parent = homeFor(group);
            this.reparent(group, parent);
            parent.groups.push(group);
        }
        for (const [uuid, entry] of index.entries) {
            if (!unseen.has(uuid) || inTree(entry)) continue;
            const parent = homeFor(entry);
            this.reparent(entry, parent);
            parent.entries.push(entry);
        }
    }

    // Same bookkeeping kdbxweb's own move() does. previousParentGroup is what
    // KeePass uses to restore an item out of the recycle bin, and
    // locationChanged is what a merge compares to decide which parent wins
    private static reparent(object: kdbxweb.KdbxEntry | kdbxweb.KdbxGroup, newParent: kdbxweb.KdbxGroup): void {
        if (object.parentGroup === newParent) return;
        object.previousParentGroup = object.parentGroup?.uuid;
        object.parentGroup = newParent;
        object.times.locationChanged = new Date();
        // Timestamps have millisecond resolution: two moves inside one
        // millisecond would leave the converted-model cache key unchanged, so
        // the writer invalidates explicitly instead of trusting the clock
        if (object instanceof kdbxweb.KdbxEntry) this.convertedEntryCache.delete(object);
    }

    private static async updateGroup(group: Group, kdbxGroup: kdbxweb.KdbxGroup, kdbxDb: kdbxweb.Kdbx, index: KdbxIndex, isRoot = false, frozen: Set<string> = new Set()): Promise<void> {
        // The UI labels the root group "All Entries"; never write that label
        // over the real group name stored in the file
        if (!isRoot && kdbxGroup.name !== group.name) {
            kdbxGroup.name = group.name;
            // A merge settles a name conflict by comparing lastModTime, and
            // nothing else here moves a group's clock. Without this a rename
            // keeps the timestamp it had before, so an older rename from
            // another replica outranks it and silently wins. Only on an
            // actual change: bumping every save would make this replica win
            // every conflict instead
            kdbxGroup.times.lastModTime = new Date();
        }

        // Group icons follow the same only-on-change rule as the name
        const groupIconChanged =
            (kdbxGroup.icon ?? kdbxweb.Consts.Icons.Folder) !== (group.icon ?? kdbxweb.Consts.Icons.Folder)
            || (kdbxGroup.customIcon?.toString() ?? '') !== (group.customIcon ?? '');
        if (groupIconChanged) {
            kdbxGroup.icon = group.icon ?? kdbxweb.Consts.Icons.Folder;
            kdbxGroup.customIcon = group.customIcon ? new kdbxweb.KdbxUuid(group.customIcon) : undefined;
            kdbxGroup.times.lastModTime = new Date();
        }

        // Process all entries in one pass
        const updatedEntries: kdbxweb.KdbxEntry[] = [];
        for (const entry of group.entries) {
            let kdbxEntry = entry.id ? index.entries.get(entry.id) : undefined;
            if (kdbxEntry) {
                // Claimed, so a UUID appearing twice in the model cannot put
                // one kdbx object into two groups
                index.entries.delete(entry.id);
                // The entry may have come from another group. Reparenting the
                // existing object keeps its history, tags and everything else
                // the UI model does not carry; recreating it would drop them
                this.reparent(kdbxEntry, kdbxGroup);
                // The kdbx holds values written outside any model (browser
                // set-login on an existing entry) and this model predates
                // them: keep the entry as the file has it
                if (frozen.has(entry.id)) {
                    updatedEntries.push(kdbxEntry);
                    continue;
                }
                // Untouched entries keep their kdbx object as-is: no field
                // rewrites, no attachment re-hashing, no history snapshot.
                // A move is a location change, not a field change, so it
                // records no revision of its own
                if (!this.entryChanged(kdbxEntry, entry)) {
                    updatedEntries.push(kdbxEntry);
                    continue;
                }
                // A rotated password invalidates the cached breach/strength
                // verdict, or the old one (up to its 24h TTL) keeps flagging
                // a fixed entry as breached, and vice versa. The email flag
                // is rebuilt from its own store at the next check
                if (this.passwordChanged(kdbxEntry, entry)) {
                    const databasePath = this.getPath();
                    if (databasePath) BreachStatusStore.clearStatus(databasePath, entry.id);
                }
                if (!this.onlyCounterMoved(kdbxEntry, entry)) kdbxEntry.pushHistory();
                // Same reasoning as in reparent: a rewrite inside the same
                // millisecond as the last one (retention can hold history
                // length constant too) must not leave a stale cached model
                this.convertedEntryCache.delete(kdbxEntry);
            } else {
                kdbxEntry = kdbxDb.createEntry(kdbxGroup);
                if (entry.id) {
                    // Keep the UUID assigned when the entry was created in the UI
                    kdbxEntry.uuid = new kdbxweb.KdbxUuid(entry.id);
                }
            }

            // Update entry fields. A standard field the file protected goes
            // back protected: the model carries the text, protectedFields
            // carries the flag it arrived with
            // An entry read out of the file says what it protects. One created
            // in the UI says nothing, and takes the database's defaults
            const protectedNames = entry.protectedFields
                ? new Set(entry.protectedFields)
                : KeepassDatabaseService.defaultProtectedFields(kdbxDb);
            const standard = (name: string, text: string): string | kdbxweb.ProtectedValue =>
                protectedNames.has(name) ? kdbxweb.ProtectedValue.fromString(text) : text;

            kdbxEntry.fields.set('Title', standard('Title', entry.title));
            kdbxEntry.fields.set('UserName', standard('UserName', entry.username));
            kdbxEntry.fields.set('Password', typeof entry.password === 'string'
                ? kdbxweb.ProtectedValue.fromString(entry.password)
                : entry.password
            );
            if (entry.url) kdbxEntry.fields.set('URL', standard('URL', entry.url));
            else kdbxEntry.fields.delete('URL');
            if (entry.notes) kdbxEntry.fields.set('Notes', standard('Notes', entry.notes));
            else kdbxEntry.fields.delete('Notes');

            // Sync custom fields: drop the ones removed in the UI, write the rest
            const modelKeys = new Set((entry.customFields ?? []).map(f => f.key));
            for (const key of [...kdbxEntry.fields.keys()]) {
                if (!this.STANDARD_FIELDS.includes(key) && !modelKeys.has(key)) {
                    kdbxEntry.fields.delete(key);
                }
            }
            for (const field of entry.customFields ?? []) {
                kdbxEntry.fields.set(field.key, field.protected
                    ? (typeof field.value === 'string' ? kdbxweb.ProtectedValue.fromString(field.value) : field.value)
                    : this.getFieldString(field.value)
                );
            }
            kdbxEntry.tags = this.normalizeTags(entry.tags ?? []);
            // A UI-created entry carries no icon and keeps createEntry's
            // default; entries read from the file carry the file's values
            kdbxEntry.icon = entry.icon ?? kdbxweb.Consts.Icons.Key;
            kdbxEntry.customIcon = entry.customIcon ? new kdbxweb.KdbxUuid(entry.customIcon) : undefined;
            this.writeSuppressFavicon(kdbxEntry, !!entry.suppressFavicon);
            kdbxEntry.times.creationTime = entry.created;
            kdbxEntry.times.lastModTime = entry.modified;
            kdbxEntry.times.expires = !!entry.expires;
            kdbxEntry.times.expiryTime = entry.expiryTime;

            // Sync attachments: registering through createBinary puts the data in
            // the database binary pool and dedupes identical content by hash
            kdbxEntry.binaries.clear();
            for (const attachment of entry.attachments ?? []) {
                kdbxEntry.binaries.set(attachment.name, await kdbxDb.createBinary(attachment.data));
            }

            updatedEntries.push(kdbxEntry);
        }

        // Replace all entries at once
        kdbxGroup.entries = updatedEntries;

        // Process all groups in one pass
        const updatedGroups: kdbxweb.KdbxGroup[] = [];
        for (const subgroup of group.groups) {
            let kdbxSubgroup = subgroup.id ? index.groups.get(subgroup.id) : undefined;
            if (kdbxSubgroup) {
                index.groups.delete(subgroup.id);
                // Reparent rather than recreate: a recreated group would take
                // a fresh UUID, which reads as a delete plus an unrelated
                // insert to any replica merging this file
                this.reparent(kdbxSubgroup, kdbxGroup);
            } else {
                kdbxSubgroup = kdbxDb.createGroup(kdbxGroup, subgroup.name);
                subgroup.id = kdbxSubgroup.uuid.toString();
                if (subgroup.isRecycleBin) {
                    kdbxSubgroup.icon = kdbxweb.Consts.Icons.TrashBin;
                    // Into the model too, or the icon sync below would read
                    // the model's blank icon as a change back to the default
                    subgroup.icon = kdbxweb.Consts.Icons.TrashBin;
                    kdbxDb.meta.recycleBinUuid = kdbxSubgroup.uuid;
                    kdbxDb.meta.recycleBinEnabled = true;
                }
            }
            await this.updateGroup(subgroup, kdbxSubgroup, kdbxDb, index, false, frozen);
            updatedGroups.push(kdbxSubgroup);
        }

        // Replace all groups at once
        kdbxGroup.groups = updatedGroups;
    }

    // A different mtime only means something touched the file. Read it and
    // compare the bytes against what we last wrote before believing the
    // contents actually changed, so a touch alone never triggers a merge or
    // the notice that goes with it
    private static async readIfChanged(filePath: string, knownHash: string | undefined): Promise<{ changed: boolean; data?: Uint8Array }> {
        const result = await window.electron!.readFile(filePath);
        // Unreadable: assume the worst and let the merge path handle it
        if (!result.success || !result.data) return { changed: true };

        const bytes = new Uint8Array(result.data);
        if (knownHash !== undefined && await this.hashBytes(bytes) === knownHash) {
            return { changed: false };
        }
        return { changed: true, data: bytes };
    }

    // A tombstone against an object modified after the deletion loses: the
    // edit was made on purpose, on a replica that had not seen the deletion,
    // and it survives with the tombstone dropped. KeePass and KeePassXC merge
    // by this rule; kdbxweb's merge has none and drops every object whose
    // uuid carries a tombstone, from either side, however recent its edit.
    // A synced folder has no master copy to arbitrate, so the tie-break has
    // to be symmetric, and a timestamp is: whichever replica wrote later
    // wins, the same way conflicting edits to one entry are settled.
    //
    // Groups count their contents: a group survives its tombstone when it or
    // anything inside it was modified after the deletion, so a deleted group
    // holding a later edit is kept for that edit rather than taking it down
    private static reconcileTombstones(...dbs: kdbxweb.Kdbx[]): void {
        const modified = new Map<string, number>();
        const note = (uuid: kdbxweb.KdbxUuid, time: number) => {
            modified.set(uuid.id, Math.max(modified.get(uuid.id) ?? 0, time));
        };
        const walk = (group: kdbxweb.KdbxGroup): number => {
            let newest = group.times.lastModTime?.getTime() ?? 0;
            for (const entry of group.entries) {
                const time = entry.times.lastModTime?.getTime() ?? 0;
                note(entry.uuid, time);
                newest = Math.max(newest, time);
            }
            for (const sub of group.groups) newest = Math.max(newest, walk(sub));
            note(group.uuid, newest);
            return newest;
        };
        for (const db of dbs) {
            const root = db.getDefaultGroup();
            if (root) walk(root);
        }
        const outlived = (tomb: kdbxweb.KdbxDeletedObject): boolean => {
            if (!tomb.uuid || !tomb.deletionTime) return false;
            const time = modified.get(tomb.uuid.id);
            return time !== undefined && time > tomb.deletionTime.getTime();
        };
        for (const db of dbs) {
            db.deletedObjects = db.deletedObjects.filter(tomb => !outlived(tomb));
        }
    }

    // kdbxweb applies tombstones while merging a group's collections and
    // never enters a group the other file lacks. A group kept on this side
    // (deleted there, holding a later edit here) still has the rest of its
    // contents to answer for: whatever inside it a surviving tombstone names
    // goes, so the other replica's deletion is honoured for everything the
    // later edit does not vouch for
    private static applyTombstones(kdbxDb: kdbxweb.Kdbx): void {
        const deleted = new Set<string>();
        for (const tomb of kdbxDb.deletedObjects) {
            if (tomb.uuid) deleted.add(tomb.uuid.id);
        }
        if (deleted.size === 0) return;
        const walk = (group: kdbxweb.KdbxGroup) => {
            group.entries = group.entries.filter(e => !deleted.has(e.uuid.id));
            group.groups = group.groups.filter(g => !deleted.has(g.uuid.id));
            group.groups.forEach(walk);
        };
        const root = kdbxDb.getDefaultGroup();
        if (root) walk(root);
    }

    // Every group and entry by uuid, with what a merge can change about it:
    // its modification time, where it sits (a move to another group or to the
    // recycle bin changes the location, not the modification time), and for
    // entries the history length (a merge that settles two edits archives the
    // loser as a revision)
    private static fingerprint(kdbxDb: kdbxweb.Kdbx): Map<string, string> {
        const out = new Map<string, string>();
        const walk = (group: kdbxweb.KdbxGroup) => {
            out.set(group.uuid.id, `g:${group.times.lastModTime?.getTime() ?? 0}:${group.parentGroup?.uuid.id ?? ''}`);
            for (const entry of group.entries) {
                out.set(entry.uuid.id, `e:${entry.times.lastModTime?.getTime() ?? 0}:${entry.history.length}:${group.uuid.id}`);
            }
            group.groups.forEach(walk);
        };
        const root = kdbxDb.getDefaultGroup();
        if (root) walk(root);
        return out;
    }

    private static summarizeMerge(before: Map<string, string>, after: Map<string, string>): MergeSummary {
        const summary: MergeSummary = { added: 0, updated: 0, removed: 0, groups: 0 };
        const isGroup = (print: string) => print.startsWith('g:');
        for (const [uuid, print] of after) {
            const previous = before.get(uuid);
            if (previous === print) continue;
            if (isGroup(print)) summary.groups++;
            else if (previous === undefined) summary.added++;
            else summary.updated++;
        }
        for (const [uuid, print] of before) {
            if (after.has(uuid)) continue;
            if (isGroup(print)) summary.groups++;
            else summary.removed++;
        }
        return summary;
    }

    // 'rekeyed' is the case where the file is intact but our key no longer
    // opens it, which on a synced vault means the master password was changed
    // on another device. Only a kdbx4 file can say so: its header SHA-256 is
    // verified before the header HMAC, so a FileCorrupt names a damaged file
    // and an InvalidKey names an untouched file we cannot open. The
    // distinction matters because the answer to a failed merge is "ask what
    // to do" and the answer to a re-key must never be "overwrite it"
    private static async mergeExternalChanges(
        kdbxDb: kdbxweb.Kdbx,
        data: Uint8Array | undefined,
        unseen: Map<string, number | undefined>
    ): Promise<MergeOutcome> {
        if (!data) return 'failed';

        let remoteDb: kdbxweb.Kdbx;
        try {
            const bytes = data.slice().buffer;
            this.assertKdfOpenable(bytes);
            remoteDb = await kdbxweb.Kdbx.load(bytes, kdbxDb.credentials);
        } catch (err) {
            if (err instanceof kdbxweb.KdbxError && err.code === kdbxweb.Consts.ErrorCodes.InvalidKey
                && this.invalidKeyProvesRekey(data)) {
                return 'rekeyed';
            }
            console.error('Failed to merge external changes:', err);
            return 'failed';
        }
        if (!this.mergeLoaded(kdbxDb, remoteDb, unseen)) return 'failed';

        (window as any).showToast?.({
            message: 'The database changed on disk; external changes were merged',
            type: 'info'
        });
        return 'merged';
    }

    // Part of recovering from a re-key: the user supplied the credentials the
    // file now wants, so adopt them and take the file's contents in. The live
    // kdbx keeps its identity, so nothing above has to swap objects; it simply
    // holds the new key from here on and the unsaved edits merge in as usual
    static async recoverFromRekey(
        kdbxDb: kdbxweb.Kdbx,
        data: Uint8Array,
        credentials: kdbxweb.Credentials
    ): Promise<'recovered' | 'wrong-credentials' | 'different-vault' | 'failed'> {
        let remoteDb: kdbxweb.Kdbx;
        try {
            const bytes = data.slice().buffer;
            this.assertKdfOpenable(bytes);
            remoteDb = await kdbxweb.Kdbx.load(bytes, credentials);
        } catch (err) {
            // Same reading as in mergeExternalChanges: on kdbx3 an InvalidKey
            // can equally be a damaged file, and blaming what was typed would
            // send the user round the dialog again for nothing
            if (err instanceof kdbxweb.KdbxError && err.code === kdbxweb.Consts.ErrorCodes.InvalidKey
                && this.invalidKeyProvesRekey(data)) {
                return 'wrong-credentials';
            }
            console.error('Failed to reopen the re-keyed database:', err);
            return 'failed';
        }
        // Identity before anything is adopted or merged, the same check the
        // conflict-copy path makes. A password change never touches group
        // UUIDs, so a real re-key always matches here; a mismatch means the
        // path now holds a different vault, and merging it in would fold a
        // stranger's entries into this one and take on its key
        if (remoteDb.getDefaultGroup().uuid.id !== kdbxDb.getDefaultGroup().uuid.id) {
            return 'different-vault';
        }
        kdbxDb.credentials = credentials;
        if (!this.mergeLoaded(kdbxDb, remoteDb, this.unseenUuids)) return 'failed';
        // The live vault now holds this version, so the next save has nothing
        // left to merge and writes under the key it just adopted
        this.lastKnownHash = await this.hashBytes(data);
        this.externalVersionMerged = true;
        return 'recovered';
    }

    // Merges an already opened copy of this database into the live one. Shared
    // by the on-disk merge above (same file, changed) and the conflict-copy
    // path (a sibling file a sync client made), which differ only in where the
    // bytes came from and what the user is told afterwards.
    //
    // Returns what the merge changed, or null when it threw. The merge decides
    // per object by modification time, so an incoming file older than the
    // vault in every respect (a stale copy under a conflict name) changes
    // nothing, and the caller can say so instead of claiming a merge happened
    private static mergeLoaded(
        kdbxDb: kdbxweb.Kdbx,
        remoteDb: kdbxweb.Kdbx,
        unseen: Map<string, number | undefined>
    ): MergeSummary | null {
        let before: Set<string> | undefined;
        const fingerprintBefore = this.fingerprint(kdbxDb);
        try {
            // Before the merge, not after: these notes are what it reads to
            // decide whether a revision missing from the incoming file was
            // deleted there or simply never seen. The incoming file's own
            // notes count too, and are only reachable here, because the merge
            // that would copy them across has not run yet
            HistoryNotesService.apply(
                kdbxDb,
                HistoryNotesService.read(kdbxDb),
                HistoryNotesService.read(remoteDb)
            );

            before = this.collectUuids(kdbxDb.getDefaultGroup());
            // Over both files' tombstones and both trees, ahead of the merge
            // that would apply them
            this.reconcileTombstones(kdbxDb, remoteDb);
            kdbxDb.merge(remoteDb);
            this.applyTombstones(kdbxDb);
            return this.summarizeMerge(fingerprintBefore, this.fingerprint(kdbxDb));
        } catch (err) {
            console.error('Failed to merge external changes:', err);
            return null;
        } finally {
            // In the finally, not the success path: a merge that throws
            // part-way has still grafted objects into the live kdbx, and
            // leaving them unregistered would let the next save tombstone
            // them, deleting them on the machine that made them
            if (before) {
                for (const uuid of this.collectUuids(kdbxDb.getDefaultGroup())) {
                    if (!before.has(uuid) && !unseen.has(uuid)) {
                        unseen.set(uuid, undefined);
                    }
                }
            }
        }
    }

    // The file changed on disk while the vault is open (main-process watcher,
    // electron/src/vault-watcher.ts). Merges the new version in now, the same
    // way a save would, so the user sees another machine's edit as it lands
    // instead of at the next save.
    //
    // 'unchanged': the bytes are the ones already known (Vigil's own save, a
    // sync client touching the file); nothing to do. 'merged': the kdbx holds
    // the merged state and the caller rebuilds the model from it. 'failed':
    // the file could not be merged (it no longer opens under these
    // credentials, or is not a kdbx); the baseline is left alone so the next
    // save runs into the same difference and asks through the conflict
    // resolver, as it does today
    static async reloadExternalChanges(
        kdbxDb: kdbxweb.Kdbx,
        hint: { hash: string; mtimeMs: number }
    ): Promise<'unchanged' | 'merged' | 'failed' | 'rekeyed'> {
        const generation = this.pathGeneration;
        const live = () => this.pathGeneration === generation;
        // A save's own write raises the event too, possibly before the save
        // has moved the baseline to what it wrote; let it finish first
        while (this.saveInFlight) {
            await this.currentSave;
        }
        const path = this.currentPath;
        if (!live() || !path || !window.electron) return 'unchanged';

        if (this.lastKnownHash !== undefined && hint.hash === this.lastKnownHash) {
            this.lastKnownMtimeMs = hint.mtimeMs;
            return 'unchanged';
        }

        const external = await this.readIfChanged(path, this.lastKnownHash);
        if (!live()) return 'unchanged';
        if (!external.changed) {
            this.lastKnownMtimeMs = hint.mtimeMs;
            return 'unchanged';
        }
        if (!external.data) return 'failed';

        const merged = await this.mergeExternalChanges(kdbxDb, external.data, this.unseenUuids);
        // Locked meanwhile: the merge landed in a kdbx nobody shows any more,
        // and the baseline belongs to whatever is open now
        if (!live()) return 'unchanged';
        if (merged === 'rekeyed') return 'rekeyed';
        if (merged === 'failed') return 'failed';

        this.lastKnownHash = await this.hashBytes(external.data);
        this.lastKnownMtimeMs = hint.mtimeMs;
        this.externalVersionMerged = true;
        return 'merged';
    }

    // A sync client left a copy of the vault beside it under a conflict name
    // (electron/src/conflict-copies.ts). The name nominated it; this decides.
    // The copy must open under the vault's own credentials and carry the same
    // root group UUID, the identity a kdbx keeps through every copy and edit.
    // Only then is it merged, in memory, the way a changed file is; the
    // caller asks the user before anything is saved or trashed.
    //
    // 'seen': this content was already examined this session. 'locked': the
    // copy does not open with these credentials (a different vault, or the
    // password was changed on the copy). 'foreign': opens but is another
    // database. 'failed': opened and matched but the merge threw. 'merged':
    // the kdbx now holds the union, and `changes` says what that added,
    // updated or removed; all zero for a copy the vault had already outgrown
    static async absorbConflictCopy(
        kdbxDb: kdbxweb.Kdbx,
        copyPath: string,
        hash: string
    ): Promise<ConflictCopyOutcome> {
        const generation = this.pathGeneration;
        const live = () => this.pathGeneration === generation;
        if (this.examinedConflictCopies.has(hash)) return { outcome: 'seen' };
        this.examinedConflictCopies.add(hash);
        // A save serializes the kdbx; merging into it meanwhile would race
        while (this.saveInFlight) {
            await this.currentSave;
        }
        if (!live() || !window.electron) return { outcome: 'seen' };

        const result = await window.electron.readFile(copyPath);
        if (!live()) return { outcome: 'seen' };
        if (!result.success || !result.data) return { outcome: 'failed' };

        let remoteDb: kdbxweb.Kdbx;
        try {
            const bytes = new Uint8Array(result.data).slice().buffer;
            this.assertKdfOpenable(bytes);
            remoteDb = await kdbxweb.Kdbx.load(bytes, kdbxDb.credentials);
        } catch (err) {
            const wrongKey = err instanceof kdbxweb.KdbxError && err.code === kdbxweb.Consts.ErrorCodes.InvalidKey;
            if (!wrongKey) console.error('Conflict copy could not be opened:', err);
            return { outcome: wrongKey ? 'locked' : 'failed' };
        }
        if (!live()) return { outcome: 'seen' };
        if (remoteDb.getDefaultGroup().uuid.id !== kdbxDb.getDefaultGroup().uuid.id) return { outcome: 'foreign' };

        const changes = this.mergeLoaded(kdbxDb, remoteDb, this.unseenUuids);
        return changes ? { outcome: 'merged', changes } : { outcome: 'failed' };
    }

    // A vault just opened carries the notes every replica that touched it
    // recorded; hand them to kdbxweb so its merge can read them. Without this
    // the notes would only ever cover the current session, which is the window
    // in which they are least needed
    static restoreHistoryNotes(kdbxDb: kdbxweb.Kdbx): void {
        HistoryNotesService.apply(kdbxDb, HistoryNotesService.read(kdbxDb));
    }

    // The merge settles entry history from notes saying which revisions a
    // replica recorded: pushHistory writes one, and the merge reads them to
    // tell "somebody added this" apart from "the other side deleted it".
    // kdbxweb keeps a deleted list too, and drops the lot once the state has
    // been written. This does neither, for reasons that are all the same
    // reason: a kdbx file in a synced folder has no central upstream, so a
    // replica writing over the top has not necessarily read what it replaces.
    //
    // The added notes are kept and written into the file (HistoryNotesService),
    // less the ones that can no longer say anything. The merge only ever asks
    // about revisions an entry still holds, so a note for a revision retention
    // has since dropped is dead weight. That bounds the list by the retention
    // limit instead of letting it grow once per save for the life of the
    // session, which matters both for what goes in the file and because the
    // merge scans the list linearly for every revision it looks at.
    //
    // The deleted notes go entirely. Their only job is to stop a revision this
    // replica trimmed coming back from someone who still has it, and the
    // retention pass runs on every save, so anything a merge re-adds is
    // trimmed again before the file is written. Keeping them would buy nothing
    // and cost the one thing they can do wrong: refuse a revision back
    // permanently, on a timestamp match, whoever offers it
    private static pruneLocalEditState(kdbxDb: kdbxweb.Kdbx): void {
        for (const entry of kdbxDb.getDefaultGroup().allEntries()) {
            const editState = entry._editState;
            if (!editState) continue;

            const live = new Set<number>();
            for (const revision of entry.history) {
                const time = revision.times.lastModTime?.getTime();
                if (time !== undefined) live.add(time);
            }

            const added = editState.added.filter(time => live.has(time));
            entry._editState = added.length > 0 ? { added, deleted: [] } : undefined;
        }
    }

    // Saves run one at a time. A save is a long sequence of awaits that mutates
    // kdbxDb throughout (updateGroup replaces whole entry and group lists,
    // cleanup prunes the binary pool) and moves the conflict-detection
    // baseline, so a second one starting in the middle of the first would be
    // reading half-applied state. They overlap easily: the UI saves on every
    // edit, and browser integration calls this from an IPC handler whenever
    // the extension writes a login or registers a passkey.
    //
    // Requests arriving while one is in flight collapse into a single
    // follow-up rather than queueing one write each: a save serializes the
    // whole in-memory state, so the newest request's state covers every
    // request before it. Dragging five entries costs two full
    // serialize-encrypt-write cycles, not five
    private static saveInFlight = false;
    private static queuedSave: {
        database: Database;
        kdbxDb: kdbxweb.Kdbx;
        context: SaveContext;
        result: Promise<void>;
        resolve: () => void;
        reject: (err: unknown) => void;
    } | null = null;

    // What a save was asked to write, and for which vault session, taken
    // when it is requested rather than read back when it runs. A save
    // outlives its session easily: an auto-lock, a suspend or the browser
    // extension's lock-database can close the vault while the KDF and the
    // write are still running, and the next vault can be open before they
    // finish. Reading the path back at that point used to send a locked
    // vault's bytes to the save dialog, or over the file of whichever vault
    // was opened next. The ledgers ride along for the same reason: closing
    // the vault replaces them, and this save still has to honour the ones
    // its model was built against
    private static saveContext(rekeyTo?: PendingCredentialChange): SaveContext {
        return {
            path: this.currentPath,
            generation: this.pathGeneration,
            unseen: this.unseenUuids,
            unmodeledEdits: this.unmodeledEditUuids,
            stagedIcons: this.stagedCustomIcons,
            rekeyTo
        };
    }

    static saveDatabase(database: Database, kdbxDb: kdbxweb.Kdbx, rekeyTo?: PendingCredentialChange): Promise<void> {
        const context = this.saveContext(rekeyTo);
        if (!this.saveInFlight) {
            return this.runSave(database, kdbxDb, context);
        }
        if (this.queuedSave) {
            // The waiting save has not started, so pointing it at the newer
            // state serves its earlier callers too
            this.queuedSave.database = database;
            this.queuedSave.kdbxDb = kdbxDb;
            // A newer save replaces the waiting one, but a password change it
            // was carrying is not the newer caller's to discard: dropping it
            // would report the change as saved while leaving the file on the
            // old password
            this.queuedSave.context = { ...context, rekeyTo: context.rekeyTo ?? this.queuedSave.context.rekeyTo };
            return this.queuedSave.result;
        }
        let resolve!: () => void;
        let reject!: (err: unknown) => void;
        const result = new Promise<void>((res, rej) => { resolve = res; reject = rej; });
        this.queuedSave = { database, kdbxDb, context, result, resolve, reject };
        return result;
    }

    // The promise of whatever currently holds the save lock, kept so an
    // export can wait its turn; failures are the lock holder's to report
    private static currentSave: Promise<void> | null = null;

    private static runSave(database: Database, kdbxDb: kdbxweb.Kdbx, context: SaveContext): Promise<void> {
        this.saveInFlight = true;
        const run = (async () => {
            try {
                return await this.performSave(database, kdbxDb, context);
            } finally {
                this.releaseSaveLock();
            }
        })();
        this.currentSave = run.catch(() => {});
        return run;
    }

    // Once nothing holds the save lock, including a save queued behind the
    // running one, which takes the lock before the running one settles
    static async savesSettled(): Promise<void> {
        while (this.saveInFlight) {
            await this.currentSave;
        }
    }

    private static releaseSaveLock(): void {
        this.saveInFlight = false;
        const queued = this.queuedSave;
        if (queued) {
            this.queuedSave = null;
            this.runSave(queued.database, queued.kdbxDb, queued.context).then(queued.resolve, queued.reject);
        }
    }

    // A point-in-time encrypted copy of the vault, serialized with its current
    // credentials. kdbx.save() regenerates the header salts as it runs, so two
    // serializations of the same Kdbx must never overlap: the copy takes the
    // same lock the saves use, and a save requested meanwhile queues behind it
    static async exportDatabaseCopy(kdbxDb: kdbxweb.Kdbx): Promise<ArrayBuffer> {
        while (this.saveInFlight) {
            await this.currentSave;
        }
        this.saveInFlight = true;
        const run = (async () => {
            try {
                return await kdbxDb.save();
            } finally {
                this.releaseSaveLock();
            }
        })();
        this.currentSave = run.then(() => undefined, () => undefined);
        return run;
    }

    private static async performSave(database: Database, kdbxDb: kdbxweb.Kdbx, ctx: SaveContext): Promise<void> {
        // Whether the vault this save belongs to is still the open one. Read
        // wherever the answer matters, since it can change at any await
        const live = () => this.pathGeneration === ctx.generation;
        // The conflict baseline as of now, for a save that outlives its
        // session: setPath resets the live one, and the next vault's must not
        // be read in its place. Meaningless if the session is already gone
        const baseline = live()
            ? { mtimeMs: this.lastKnownMtimeMs, hash: this.lastKnownHash }
            : { mtimeMs: undefined, hash: undefined };
        // Set once a pending password change has been applied to the live
        // credentials, so a failure after that point can put the old key back
        let rekeyApplied = false;
        // Set the moment the write lands. Past that point the file is under
        // the new key, so putting the old one back would leave the vault
        // unable to open what it just wrote
        let writeLanded = false;
        let previousPasswordHash: kdbxweb.ProtectedValue | undefined;
        let previousKeyFileHash: kdbxweb.ProtectedValue | undefined;
        let previousChallengeResponse: kdbxweb.KdbxChallengeResponseFn | undefined;
        try {
            if (!kdbxDb) {
                throw new Error('Database not loaded');
            }

            kdbxDb.meta.name = database.name;

            const root = kdbxDb.getDefaultGroup();
            if (root) {
                const collectUuids = (group: kdbxweb.KdbxGroup, into: Set<string>) => {
                    into.add(group.uuid.toString());
                    group.entries.forEach(e => into.add(e.uuid.toString()));
                    group.groups.forEach(g => collectUuids(g, into));
                };

                const uuidsBefore = new Set<string>();
                collectUuids(root, uuidsBefore);

                // Protect objects this model is not entitled to delete: ones
                // no model has been built from yet, and ones first carried by
                // a model newer than the one being applied
                const modelGeneration = database.generation ?? 0;
                const unseen = new Set<string>();
                for (const [uuid, seenAt] of ctx.unseen) {
                    if (seenAt === undefined || modelGeneration < seenAt) unseen.add(uuid);
                }
                // Entries whose values this model is too old to overwrite
                const frozen = new Set<string>();
                for (const [uuid, seenAt] of ctx.unmodeledEdits) {
                    if (seenAt === undefined || modelGeneration < seenAt) frozen.add(uuid);
                    // An up-to-date model is authoritative again; the entry
                    // closes out of the ledger
                    else ctx.unmodeledEdits.delete(uuid);
                }
                const index = this.indexDatabase(root);
                this.applyStagedCustomIcons(database, kdbxDb, ctx.stagedIcons);
                await this.updateGroup(database.root, root, kdbxDb, index, true, frozen);
                this.keepUnseenMerged(root, index, unseen);

                // Record permanently deleted objects so a later merge (another
                // machine editing the same file) deletes them instead of
                // resurrecting them
                const uuidsAfter = new Set<string>();
                collectUuids(root, uuidsAfter);
                for (const uuid of uuidsBefore) {
                    if (!uuidsAfter.has(uuid)) {
                        const deleted = new kdbxweb.KdbxDeletedObject();
                        deleted.uuid = new kdbxweb.KdbxUuid(uuid);
                        deleted.deletionTime = new Date();
                        kdbxDb.deletedObjects.push(deleted);
                        // A deletion the user chose closes the ledger entry
                        ctx.unseen.delete(uuid);
                    }
                }
                // An entry the model re-created under its old uuid (saveEntry
                // resurrecting an edit whose entry a merge deleted) would be
                // deleted again by the next merge on the tombstone still on
                // file; its newer modification time retires the tombstone
                this.reconcileTombstones(kdbxDb);
            }

            // The file changed on disk since we read or wrote it (another
            // machine, a sync client): merge instead of clobbering
            // Whether this save is about to replace a version of the file
            // Vigil did not write, which decides whether the backup below can
            // be skipped for being too recent. Already true when the watcher
            // merged such a version in earlier (reloadExternalChanges): the
            // baseline then matches the file, so the check below cannot tell
            let replacingExternalChanges = live() && this.externalVersionMerged;
            // The live baseline while the session lasts, since setPath's
            // late stat and read can fill it in under a running save; the
            // snapshot once it is gone
            const knownMtimeMs = live() ? this.lastKnownMtimeMs : baseline.mtimeMs;
            const knownHash = live() ? this.lastKnownHash : baseline.hash;
            // Either half of the baseline is enough to check with; requiring
            // the mtime alone meant a single failed stat at open silently
            // disabled conflict detection for every save until the first one
            // landed and refreshed it
            if (ctx.path && window.electron &&
                (knownMtimeMs !== undefined || knownHash !== undefined)) {
                const stat = await window.electron.statFile(ctx.path);
                // mtime is the cheap filter; the bytes are what decide. With
                // no mtime baseline the filter cannot clear anything, so any
                // stat result sends the save on to the byte comparison
                const touched = stat.success && stat.mtimeMs !== undefined &&
                    (knownMtimeMs === undefined || stat.mtimeMs !== knownMtimeMs);
                const external = touched ? await this.readIfChanged(ctx.path, knownHash) : { changed: false };
                if (touched && !external.changed && live()) {
                    // Same bytes under a new timestamp: nothing to merge, just
                    // stop re-reading the file on every save from here on
                    this.lastKnownMtimeMs = stat.mtimeMs;
                }
                if (external.changed) {
                    // True whether the merge succeeds or the user overwrites:
                    // either way the version on disk is about to be gone
                    replacingExternalChanges = true;
                    const merged = await this.mergeExternalChanges(kdbxDb, external.data, ctx.unseen);
                    if (merged === 'rekeyed') {
                        // Writing here would re-encrypt the vault under the old
                        // password, undoing a change someone made deliberately
                        // on another device and discarding whatever they saved
                        // with it. There is no version of that worth offering,
                        // so this save stops and the recovery is elsewhere
                        throw new Error('SAVE_BLOCKED_REKEYED');
                    }
                    if (merged === 'failed') {
                        // Asked through the resolver App registers, never
                        // window.confirm: a synchronous prompt blocked the
                        // renderer with the save queue behind it, was
                        // invisible to headless callers (browser IPC,
                        // import), and Chromium answers it false during
                        // unload, silently discarding the edit. With nobody
                        // to ask, the safe answer is no; a vault already
                        // locked has nobody to ask either
                        const overwrite = this.conflictResolver && live()
                            ? await this.conflictResolver(
                                'The database file was modified outside Vigil and the changes could not be merged. Overwrite them with your version?'
                            )
                            : false;
                        if (!overwrite) {
                            throw new Error('SAVE_CANCELLED_CONFLICT');
                        }
                    }
                }
            }

            // The password change lands here and nowhere earlier. Everything
            // above reads the file on disk, which is still under the old key;
            // everything below writes, and must use the new one. Applying it
            // in the caller instead meant the merge above tried to open the
            // old file with the new key, failed every time, and offered to
            // overwrite the very changes it was supposed to fold in
            if (ctx.rekeyTo) {
                previousPasswordHash = kdbxDb.credentials.passwordHash;
                previousKeyFileHash = kdbxDb.credentials.keyFileHash;
                previousChallengeResponse = this.challengeResponseOf(kdbxDb.credentials);
                rekeyApplied = true;
                if (ctx.rekeyTo.password) {
                    await kdbxDb.credentials.setPassword(ctx.rekeyTo.password);
                }
                // Presence, not truthiness: null is the request to remove it
                if ('keyFile' in ctx.rekeyTo) {
                    await kdbxDb.credentials.setKeyFile(ctx.rekeyTo.keyFile);
                }
                if ('challengeResponse' in ctx.rekeyTo) {
                    this.setChallengeResponse(kdbxDb.credentials, ctx.rekeyTo.challengeResponse ?? undefined);
                }
            }

            // Enforce the file's history retention rules and drop binaries no
            // longer referenced by any entry or history revision
            kdbxDb.cleanup({ historyRules: true, binaries: true });

            // After the retention trim, so notes for revisions it just dropped
            // are not carried, and before the save, because these go into the
            // bytes it produces
            this.pruneLocalEditState(kdbxDb);
            HistoryNotesService.purgeEmpty(kdbxDb);
            HistoryNotesService.write(kdbxDb, userSettingsService.getReplicaId());

            // Save the updated database
            const arrayBuffer = await kdbxDb.save();

            let result: SaveResult | undefined;
            // Copies kept before the file is overwritten; see electron/src/backups.ts
            const backup = { ...userSettingsService.getBackupOptions(), replacingExternalChanges };
            if (ctx.path) {
                result = await window.electron?.saveToFile(ctx.path, new Uint8Array(arrayBuffer), backup);
                if (!result?.success) {
                    // One retry after a beat: sync clients and virus scanners
                    // hold the file briefly and let go. This used to fall
                    // back to a save dialog, which repointed the session's
                    // vault at whatever path was picked under pressure and
                    // left the original file behind, silently forked
                    await new Promise(resolve => setTimeout(resolve, 300));
                    result = await window.electron?.saveToFile(ctx.path, new Uint8Array(arrayBuffer), backup);
                }
            } else if (!live()) {
                // A database that never had a path, closed before its first
                // save could ask for one: there is no vault left to name
                throw new Error('The vault was closed before it was saved anywhere');
            } else {
                // No path yet (a newly created database): the dialog is the
                // only way to get one
                result = await window.electron?.saveFile(new Uint8Array(arrayBuffer), backup);
                if (result?.success && result.filePath) {
                    this.setPath(result.filePath, new Uint8Array(arrayBuffer));
                    // The session this save belongs to continues under the
                    // path it just chose
                    ctx.path = result.filePath;
                    ctx.generation = this.pathGeneration;
                }
            }

            if (!result?.success) {
                throw new Error(result?.error || 'Failed to save database');
            }
            writeLanded = true;

            // Bookkeeping, all of it about the file that is already on disk.
            // Guarded because a throw here would report a save that landed as
            // one that failed: the worst of it is a stale baseline, which
            // costs the next save a re-read of the file it already matches
            try {
                // The format gives no change date of its own to history retention,
                // colour or the key change interval, so a merge settles those from
                // an in-memory note alone: whoever holds one keeps their value.
                // Unlike the entry notes there is no history riding on this, so
                // holding it past the write only pins the field to this session
                // and makes a change from another machine unreachable. Cleared
                // here rather than before the save because a save that failed
                // published nothing, and the local value still has to win
                kdbxDb.meta.editState = undefined;

                // Refresh the conflict-detection baseline to the file we just
                // wrote. The hash comes from the bytes rather than from re-reading
                // the file, so it is exactly what landed. Only while the session
                // lasts: past a lock the baseline belongs to whatever vault is
                // open now, if any
                const hash = await this.hashBytes(new Uint8Array(arrayBuffer));
                if (live()) {
                    this.lastKnownHash = hash;
                    // The external version the watcher merged is now backed up
                    // and overwritten; a save that failed before this point
                    // leaves the flag for the next attempt
                    this.externalVersionMerged = false;
                }
                if (ctx.path && window.electron) {
                    const stat = await window.electron.statFile(ctx.path);
                    if (stat.success && live()) {
                        this.lastKnownMtimeMs = stat.mtimeMs;
                    }
                }
            } catch (err) {
                console.error('Failed to refresh the save baseline:', err);
            }

            // Show success toast
            (window as any).showToast?.({
                message: 'Database saved',
                type: 'success'
            });
        } catch (err) {
            // Nothing reached the file, so the vault keeps the password it had.
            // Left applied, the new key would quietly re-encrypt the file on
            // the next save of anything, after the user was told the change
            // did not take. Only up to the write: once the file is under the
            // new key, reverting is what would break it
            if (rekeyApplied && !writeLanded) {
                kdbxDb.credentials.passwordHash = previousPasswordHash;
                kdbxDb.credentials.keyFileHash = previousKeyFileHash;
                this.setChallengeResponse(kdbxDb.credentials, previousChallengeResponse);
            }
            if (err instanceof Error && err.message === 'SAVE_CANCELLED_CONFLICT') {
                (window as any).showToast?.({
                    message: 'Save cancelled',
                    type: 'info'
                });
                throw err;
            }
            if (err instanceof Error && err.message === 'SAVE_BLOCKED_REKEYED') {
                // App raises the recovery dialog off this; a toast here as
                // well would say the same thing twice
                throw err;
            }
            console.error('Failed to save database:', err);
            // The toast names the underlying error: a save that failed twice
            // is worth more than a generic apology, and there is no log to
            // find it in later
            const detail = err instanceof Error && err.message && err.message !== 'Failed to save database'
                ? `: ${err.message}` : '';
            (window as any).showToast?.({
                message: `Failed to save database${detail}`,
                type: 'error'
            });
            throw err;
        }
    }

    // ---- Database settings ----

    // kdbxweb keeps the challenge-response callback in a private field with
    // no public setter, and moving an open vault onto a different hardware
    // key (or off one) means replacing it. Read and written through these two
    // so the cast lives in one place
    private static challengeResponseOf(credentials: kdbxweb.Credentials): kdbxweb.KdbxChallengeResponseFn | undefined {
        return (credentials as unknown as { _challengeResponse?: kdbxweb.KdbxChallengeResponseFn })._challengeResponse;
    }

    private static setChallengeResponse(
        credentials: kdbxweb.Credentials,
        fn: kdbxweb.KdbxChallengeResponseFn | undefined
    ): void {
        (credentials as unknown as { _challengeResponse?: kdbxweb.KdbxChallengeResponseFn })._challengeResponse = fn;
    }

    // Whether the open vault's key includes a hardware key. The credentials
    // hold a callback rather than a hash, so this is the only way to tell
    static usesHardwareKey(kdbxDb: kdbxweb.Kdbx): boolean {
        return !!this.challengeResponseOf(kdbxDb.credentials);
    }

    static async verifyMasterPassword(kdbxDb: kdbxweb.Kdbx, password: string): Promise<boolean> {
        return this.verifyMasterPasswordBytes(kdbxDb, kdbxweb.ByteUtils.stringToBytes(password));
    }

    static async verifyMasterPasswordBytes(kdbxDb: kdbxweb.Kdbx, bytes: Uint8Array): Promise<boolean> {
        const expected = kdbxDb.credentials.passwordHash?.getBinary();
        if (!expected) return bytes.length === 0;

        const hashBuf = await kdbxweb.CryptoEngine.sha256(kdbxweb.ByteUtils.arrayToBuffer(bytes));
        const actual = new Uint8Array(hashBuf);
        if (actual.length !== expected.length) return false;

        let diff = 0;
        for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ expected[i];
        return diff === 0;
    }

    static async changeMasterPassword(kdbxDb: kdbxweb.Kdbx, newPassword: string): Promise<void> {
        await kdbxDb.credentials.setPassword(kdbxweb.ProtectedValue.fromString(newPassword));
    }

    static getKdfInfo(kdbxDb: kdbxweb.Kdbx): KdfInfo {
        return this.kdfInfoFromHeader(kdbxDb.header);
    }

    static kdfInfoFromHeader(header: kdbxweb.KdbxHeader): KdfInfo {
        if (header.versionMajor < 4) {
            return { type: 'aes-kdbx3', iterations: Number(header.keyEncryptionRounds ?? 0) };
        }

        const params = header.kdfParameters!;
        const uuid = kdbxweb.ByteUtils.bytesToBase64(new Uint8Array(params.get('$UUID') as ArrayBuffer));
        if (uuid === kdbxweb.Consts.KdfId.Aes) {
            return { type: 'aes', iterations: Number((params.get('R') as kdbxweb.Int64).value) };
        }

        return {
            type: uuid === kdbxweb.Consts.KdfId.Argon2id ? 'argon2id' : 'argon2d',
            iterations: Number((params.get('I') as kdbxweb.Int64).value),
            memoryMiB: Math.round(Number((params.get('M') as kdbxweb.Int64).value) / (1024 * 1024)),
            parallelism: Number(params.get('P')),
        };
    }

    // The KDF parameters of a file, read from its header alone: no key
    // derivation, no decryption, and no credentials. What assertKdfOpenable
    // below looks at before a load is allowed to start the KDF
    static peekKdfInfo(data: ArrayBuffer): KdfInfo {
        return this.kdfInfoFromHeader(this.peekHeader(data));
    }

    static peekHeader(data: ArrayBuffer): kdbxweb.KdbxHeader {
        const stream = new kdbxweb.BinaryStream(data);
        // The outer header touches nothing on the context; binaries, which
        // do, live in the inner header a load reads after decrypting
        const ctx = new kdbxweb.KdbxContext({ kdbx: {} as kdbxweb.Kdbx });
        return kdbxweb.KdbxHeader.read(stream, ctx);
    }

    // Whether an InvalidKey from this file proves the key is wrong rather than
    // the file damaged. Only kdbx4 does: its header SHA-256 and HMAC are
    // verified before any payload is touched, so a damaged file raises
    // FileCorrupt there. kdbx3 has no such check and reports a truncated or
    // half-written file as InvalidKey too, which is the ordinary state of a
    // vault a sync client has not finished putting down
    private static invalidKeyProvesRekey(data: Uint8Array): boolean {
        try {
            return this.peekHeader(data.slice().buffer).versionMajor >= 4;
        } catch {
            return false;
        }
    }

    // The most key derivation work an unlock will do, as memory in MiB times
    // iterations: the main process refuses a header past this (MAX_WORK_KIB_PASSES
    // in electron/src/crypto.ts, same value in KiB) so a hostile file cannot
    // hang the app, and the settings UI refuses to write one past it so a
    // vault Vigil made always opens in Vigil. Keep the two in step
    static readonly ARGON2_MAX_WORK_MIB_PASSES = 64 * 1024;

    // The same idea for AES-KDF, which has no main-process gate: kdbxweb runs
    // it in the renderer through WebCrypto, where nothing can stop it once
    // started, so the header is checked before the load. A hundred million
    // rounds is a few minutes on ordinary hardware and well past what any
    // client writes for a one-second unlock; KeePassXC has no ceiling
    static readonly MAX_AES_KDF_ROUNDS = 100_000_000;

    static argon2WorkExceeded(info: KdfInfo): boolean {
        if (info.type !== 'argon2d' && info.type !== 'argon2id') return false;
        return (info.memoryMiB ?? 64) * info.iterations > this.ARGON2_MAX_WORK_MIB_PASSES;
    }

    static aesRoundsExceeded(info: KdfInfo): boolean {
        if (info.type !== 'aes' && info.type !== 'aes-kdbx3') return false;
        return !(info.iterations <= this.MAX_AES_KDF_ROUNDS);
    }

    static kdfWorkExceeded(info: KdfInfo): boolean {
        return this.argon2WorkExceeded(info) || this.aesRoundsExceeded(info);
    }

    // Before every Kdbx.load of bytes that came from outside: the unlock
    // screen's file, a merge of the file on disk, a conflict copy. Argon2
    // headers are refused again by the main process when the KDF is asked
    // for; this is the only gate the AES ones have. A header the parser
    // rejects is left for the load to report in its own words
    static assertKdfOpenable(data: ArrayBuffer): void {
        let info: KdfInfo;
        try {
            info = this.peekKdfInfo(data);
        } catch {
            return;
        }
        if (this.kdfWorkExceeded(info)) throw new Error('KDF_WORK_EXCEEDED');
    }

    static setKdf(kdbxDb: kdbxweb.Kdbx, info: KdfInfo): void {
        if (this.kdfWorkExceeded(info)) {
            throw new Error('KDF_WORK_EXCEEDED');
        }
        if (kdbxDb.header.versionMajor < 4) {
            kdbxDb.header.keyEncryptionRounds = info.iterations;
            return;
        }

        const current = this.getKdfInfo(kdbxDb);
        if (info.type !== current.type && (info.type === 'argon2d' || info.type === 'argon2id')) {
            // Resets parameters and generates a fresh salt
            kdbxDb.header.setKdf(info.type === 'argon2id' ? kdbxweb.Consts.KdfId.Argon2id : kdbxweb.Consts.KdfId.Argon2);
        }

        const params = kdbxDb.header.kdfParameters!;
        const VT = kdbxweb.VarDictionary.ValueType;
        if (info.type === 'aes') {
            params.set('R', VT.UInt64, kdbxweb.Int64.from(info.iterations));
            return;
        }
        params.set('I', VT.UInt64, kdbxweb.Int64.from(info.iterations));
        params.set('M', VT.UInt64, kdbxweb.Int64.from((info.memoryMiB ?? 64) * 1024 * 1024));
        params.set('P', VT.UInt32, info.parallelism ?? 1);
    }

    // What a vault Vigil creates is encrypted with, and what a weak one is
    // offered. RFC 9106's second recommendation, and what KeePassXC's
    // one-second benchmark lands near on current hardware
    static readonly RECOMMENDED_KDF: KdfInfo = { type: 'argon2id', iterations: 3, memoryMiB: 64, parallelism: 4 };

    // Below this an Argon2 vault is no harder to attack on a GPU than a
    // plain hash: memory is what makes the work unparallelisable
    static readonly MIN_ARGON2_MEMORY_MIB = 32;

    // Memory times iterations, the other half of the cost. 64 puts a vault at
    // 64 MiB for one pass, a quarter of the recommended work
    static readonly MIN_ARGON2_WORK_MIB_PASSES = 64;

    // What is wrong with this vault's key derivation, or null when it is
    // sound. Read at unlock and offered as a re-encryption; the dialog does
    // the wording, see applyRecommendedKdf
    static kdfWeakness(info: KdfInfo): KdfWeakness | null {
        if (info.type === 'aes-kdbx3') return { code: 'old-format' };
        if (info.type === 'aes') return { code: 'aes-kdf' };
        const memoryMiB = info.memoryMiB ?? 64;
        if (memoryMiB < this.MIN_ARGON2_MEMORY_MIB) return { code: 'low-memory', memoryMiB };
        if (memoryMiB * info.iterations < this.MIN_ARGON2_WORK_MIB_PASSES) {
            return { code: 'low-work', memoryMiB, iterations: info.iterations };
        }
        return null;
    }

    static vaultWeakness(kdbxDb: kdbxweb.Kdbx): KdfWeakness | null {
        return this.kdfWeakness(this.getKdfInfo(kdbxDb));
    }

    // Moves the vault onto RECOMMENDED_KDF, upgrading the file format first
    // when it is old enough to have nowhere to put Argon2. The re-encryption
    // itself is the save that follows: it writes the whole file under a fresh
    // master seed, whatever changed here
    static applyRecommendedKdf(kdbxDb: kdbxweb.Kdbx): void {
        if (kdbxDb.header.versionMajor < 4) {
            kdbxDb.setVersion(4);
            // setVersion writes 4.0; 4.1 is what Vigil creates and what
            // carries tags and previousParentGroup
            kdbxDb.header.versionMinor = 1;
        }
        this.setKdf(kdbxDb, this.RECOMMENDED_KDF);
    }

    static getHistoryMaxItems(kdbxDb: kdbxweb.Kdbx): number {
        return kdbxDb.meta.historyMaxItems ?? 10;
    }

    static setHistoryMaxItems(kdbxDb: kdbxweb.Kdbx, maxItems: number): void {
        kdbxDb.meta.historyMaxItems = maxItems;
    }
}
