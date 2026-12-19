export type Theme = 'dark' | 'light' | 'system';

export interface HardwareKeyPreference {
    serial: number | null;
    slot: 1 | 2;
}

interface UserSettings {
    theme: Theme;
    // Legacy location of the HIBP API key. New installs never write it; an
    // existing value is migrated into the OS keychain (main process) and
    // removed on startup. See migrateHibpApiKey
    hibpApiKey?: string;
    // The unlock-time HIBP password sweep (k-anonymity range queries). On by
    // default; the off switch exists because even prefix queries tell HIBP
    // an IP runs a password manager and roughly how many secrets it holds
    checkPasswordBreaches?: boolean;
    // Optional because what is in storage is whatever some version of Vigil
    // wrote, not necessarily this shape; the getters supply the default
    autoLockEnabled?: boolean;
    autoLockDuration?: number;
    lockOnMinimize?: boolean;
    // Remembered key file path per database path. Only paths are stored,
    // never key material
    keyFilePaths?: Record<string, string>;
    // Remembered hardware key (YubiKey challenge-response) per database path
    hardwareKeys?: Record<string, HardwareKeyPreference>;
    // Vaults whose weak key derivation the user chose to live with, so the
    // warning at unlock stops asking. Keyed by database path
    weakKdfAccepted?: Record<string, boolean>;
    // WebAuthn treats localhost as a secure context, but serving passkeys to
    // arbitrary local processes is opt-in (matches KeePassXC's setting)
    allowPasskeysLocalhost?: boolean;
    // Skips the per-entry access confirmation on get-logins (matches
    // KeePassXC's "always allow access to entries"). Off by default: with it
    // on, an association key alone reads credentials. Entries with a
    // remembered refusal stay withheld either way
    alwaysAllowBrowserAccess?: boolean;
    // Push private keys stored on entries into the running ssh-agent when a
    // vault opens (see SshAgentService). Off by default, as in KeePassXC:
    // it hands secrets to another process
    sshAgentEnabled?: boolean;
    // Copies of the vault kept before it is overwritten. On by default: the
    // save path merges external changes, and a merge that resolves badly
    // would otherwise take the only copy with it
    backupsEnabled?: boolean;
    backupKeep?: number;
    // How long a copied secret stays in the clipboard before it is wiped
    clipboardClearSeconds?: number;
    // Name shown on share files this installation makes, so it is typed once
    // rather than per share. Nothing is derived from it
    shareSenderName?: string;
    // Names this installation in the history notes written into a vault; see
    // HistoryNotesService. Random and opaque on purpose: it is written into a
    // file that gets synced and shared, so it must say nothing about the
    // machine or the person using it
    replicaId?: string;
    quickUnlockNoticeDismissed?: boolean;
    // The temporary inbox notice (mail.tm reads the mail, the mailbox may not
    // last) is shown before the first inbox only
    tempInboxNoticeAccepted?: boolean;
}

export const MIN_BACKUP_KEEP = 1;
export const MAX_BACKUP_KEEP = 20;

// A vault that never locks is the wrong default for a password manager, so
// these stand in both for a fresh install and for a stored value that is
// missing the field
export const DEFAULT_AUTO_LOCK_ENABLED = true;
export const DEFAULT_AUTO_LOCK_MINUTES = 20;

export const DEFAULT_CLIPBOARD_CLEAR_SECONDS = 20;
export const MIN_CLIPBOARD_CLEAR_SECONDS = 5;
export const MAX_CLIPBOARD_CLEAR_SECONDS = 600;

const SETTINGS_KEY = 'vigil_user_settings';

class UserSettingsService {
    // Loaded on first access so importing this module never touches
    // localStorage (it is absent in the test environment)
    private settings: UserSettings | null = null;
    private version = 0;
    private listeners = new Set<() => void>();

    private get current(): UserSettings {
        if (!this.settings) this.settings = this.loadSettings();
        return this.settings;
    }

    subscribe = (listener: () => void): (() => void) => {
        this.listeners.add(listener);
        return () => this.listeners.delete(listener);
    };

    getVersion = (): number => {
        return this.version;
    };

    private loadSettings(): UserSettings {
        try {
            const savedSettings = localStorage.getItem(SETTINGS_KEY);
            if (savedSettings) {
                return JSON.parse(savedSettings);
            }
        } catch { /* storage unavailable; use defaults */ }

        // Defaults for a fresh install only: anything already in storage is
        // returned above untouched, so this never overrides an existing choice
        return {
            theme: 'dark',
            hibpApiKey: undefined,
            autoLockEnabled: DEFAULT_AUTO_LOCK_ENABLED,
            autoLockDuration: DEFAULT_AUTO_LOCK_MINUTES
        };
    }

    private saveSettings(): void {
        try {
            localStorage.setItem(SETTINGS_KEY, JSON.stringify(this.current));
        } catch { /* storage unavailable */ }
        this.version++;
        this.listeners.forEach(listener => listener());
    }

    getSshAgentEnabled(): boolean {
        return this.current.sshAgentEnabled ?? false;
    }

    setSshAgentEnabled(enabled: boolean): void {
        this.current.sshAgentEnabled = enabled;
        this.saveSettings();
    }

    getBackupOptions(): { enabled: boolean; keep: number } {
        return {
            enabled: this.current.backupsEnabled ?? true,
            keep: this.current.backupKeep ?? 5,
        };
    }

    setBackupsEnabled(enabled: boolean): void {
        this.current.backupsEnabled = enabled;
        this.saveSettings();
    }

    setBackupKeep(keep: number): void {
        this.current.backupKeep = Math.min(MAX_BACKUP_KEEP, Math.max(MIN_BACKUP_KEEP, Math.round(keep)));
        this.saveSettings();
    }

    getClipboardClearSeconds(): number {
        return this.current.clipboardClearSeconds ?? DEFAULT_CLIPBOARD_CLEAR_SECONDS;
    }

    setClipboardClearSeconds(seconds: number): void {
        this.current.clipboardClearSeconds = Math.min(MAX_CLIPBOARD_CLEAR_SECONDS,
            Math.max(MIN_CLIPBOARD_CLEAR_SECONDS, Math.round(seconds)));
        this.saveSettings();
    }

    getShareSenderName(): string {
        return this.current.shareSenderName ?? '';
    }

    setShareSenderName(name: string): void {
        this.current.shareSenderName = name.slice(0, 64);
        this.saveSettings();
    }

    getTempInboxNoticeAccepted(): boolean {
        return this.current.tempInboxNoticeAccepted ?? false;
    }

    setTempInboxNoticeAccepted(): void {
        this.current.tempInboxNoticeAccepted = true;
        this.saveSettings();
    }

    getAllowPasskeysLocalhost(): boolean {
        return this.current.allowPasskeysLocalhost ?? false;
    }

    setAllowPasskeysLocalhost(enabled: boolean): void {
        this.current.allowPasskeysLocalhost = enabled;
        this.saveSettings();
    }

    getAlwaysAllowBrowserAccess(): boolean {
        return this.current.alwaysAllowBrowserAccess ?? false;
    }

    setAlwaysAllowBrowserAccess(enabled: boolean): void {
        this.current.alwaysAllowBrowserAccess = enabled;
        this.saveSettings();
    }

    getTheme(): Theme {
        return this.current.theme;
    }

    setTheme(theme: Theme): void {
        this.current.theme = theme;
        this.saveSettings();
    }

    // One-way: hands a key stored by an older version to the main process
    // (OS keychain) and strips it from localStorage. Removal only happens
    // once the keychain write is confirmed, so a failure leaves the key
    // working from its old location and the migration retries next start
    async migrateHibpApiKey(): Promise<void> {
        const legacy = this.current.hibpApiKey;
        if (!legacy || !window.electron?.setHibpApiKey) return;
        try {
            const result = await window.electron.setHibpApiKey(legacy);
            if (result?.success) {
                delete this.current.hibpApiKey;
                this.saveSettings();
            }
        } catch { /* keychain unavailable; retry next start */ }
    }

    getCheckPasswordBreaches(): boolean {
        return this.current.checkPasswordBreaches ?? true;
    }

    setCheckPasswordBreaches(enabled: boolean): void {
        this.current.checkPasswordBreaches = enabled;
        this.saveSettings();
    }

    // Defaulted like every other getter here. These two used to read the
    // stored value bare, so a settings blob written without them (an older
    // version, a partial write) turned auto-lock off and left it off, which
    // is the one setting whose absence must not be read as "no"
    getAutoLockEnabled(): boolean {
        return this.current.autoLockEnabled ?? DEFAULT_AUTO_LOCK_ENABLED;
    }

    setAutoLockEnabled(enabled: boolean): void {
        this.current.autoLockEnabled = enabled;
        this.saveSettings();
    }

    getQuickUnlockNoticeDismissed(): boolean {
        return this.current.quickUnlockNoticeDismissed ?? false;
    }

    setQuickUnlockNoticeDismissed(dismissed: boolean): void {
        this.current.quickUnlockNoticeDismissed = dismissed;
        this.saveSettings();
    }

    getAutoLockDuration(): number {
        return this.current.autoLockDuration ?? DEFAULT_AUTO_LOCK_MINUTES;
    }

    setAutoLockDuration(duration: number): void {
        this.current.autoLockDuration = duration;
        this.saveSettings();
    }

    getLockOnMinimize(): boolean {
        return this.current.lockOnMinimize ?? false;
    }

    setLockOnMinimize(enabled: boolean): void {
        this.current.lockOnMinimize = enabled;
        this.saveSettings();
    }

    getKeyFilePath(databasePath: string): string | undefined {
        return this.current.keyFilePaths?.[databasePath];
    }

    setKeyFilePath(databasePath: string, keyFilePath: string | undefined): void {
        const paths = { ...(this.current.keyFilePaths ?? {}) };
        if (keyFilePath) {
            paths[databasePath] = keyFilePath;
        } else {
            delete paths[databasePath];
        }
        this.current.keyFilePaths = paths;
        this.saveSettings();
    }

    getHardwareKey(databasePath: string): HardwareKeyPreference | undefined {
        return this.current.hardwareKeys?.[databasePath];
    }

    setHardwareKey(databasePath: string, key: HardwareKeyPreference | undefined): void {
        const keys = { ...(this.current.hardwareKeys ?? {}) };
        if (key) {
            keys[databasePath] = key;
        } else {
            delete keys[databasePath];
        }
        this.current.hardwareKeys = keys;
        this.saveSettings();
    }

    isWeakKdfAccepted(databasePath: string): boolean {
        return !!this.current.weakKdfAccepted?.[databasePath];
    }

    acceptWeakKdf(databasePath: string): void {
        this.current.weakKdfAccepted = { ...(this.current.weakKdfAccepted ?? {}), [databasePath]: true };
        this.saveSettings();
    }

    // Identifies this installation to the history notes a vault carries. Held
    // in a field of its own as well as in storage, so a run with no storage at
    // all (the test environment, a profile that cannot write) still gets one
    // identity for its whole session instead of a new one per call
    getReplicaId(): string {
        if (!this.replicaId) {
            this.replicaId = this.current.replicaId ?? this.newReplicaId();
        }
        if (this.current.replicaId !== this.replicaId) {
            this.current.replicaId = this.replicaId;
            this.saveSettings();
        }
        return this.replicaId;
    }

    private replicaId: string | undefined;

    private newReplicaId(): string {
        const bytes = new Uint8Array(8);
        crypto.getRandomValues(bytes);
        return [...bytes].map(b => b.toString(16).padStart(2, '0')).join('');
    }

    // Method to get all settings (useful for debugging or backup)
    getAllSettings(): UserSettings {
        return { ...this.current };
    }
}

// Export a singleton instance
export const userSettingsService = new UserSettingsService();