export type UpdateStatus =
	| { state: 'disabled' }
	| { state: 'idle' }
	| { state: 'checking' }
	| { state: 'up-to-date' }
	| { state: 'available'; version: string }
	| { state: 'downloading'; version: string }
	| { state: 'downloaded'; version: string }
	| { state: 'error'; message: string };

export interface TempInboxCredentials {
	address: string;
	password: string;
}

export interface TempInboxMessageSummary {
	id: string;
	from: string;
	subject: string;
	intro: string;
	seen: boolean;
	createdAt: string;
}

export interface TempInboxMessage {
	id: string;
	from: string;
	subject: string;
	createdAt: string;
	// Plain text only: HTML bodies are reduced to text in the main process
	text: string;
}

type TempInboxFailure = { success: false; error: string };

export interface SshAgentIdentity {
	type: string;
	fingerprint: string;
	comment: string;
}

export interface SshAgentStatus {
	running: boolean;
	socketPath: string | null;
	identities: SshAgentIdentity[];
	// Fingerprints Vigil itself put in the agent, across all open vaults
	addedByVigil: string[];
	error?: string;
}

export interface SshKeyFailure {
	success: false;
	error: string;
	// format: not a key file; passphrase: the entry password does not open
	// it; unsupported: a key type or cipher this build cannot handle; agent:
	// the agent refused or is not there
	code: 'format' | 'passphrase' | 'unsupported' | 'agent';
}

export type SshKeyInspection = {
	success: true;
	type: string;
	fingerprint: string;
	comment: string;
	encrypted: boolean;
	// Set when the key is protected and the passphrase given does not open
	// it; type and fingerprint may still be known from the file's clear part
	passphraseError?: string;
} | SshKeyFailure;

export interface SshAgentAddOptions {
	comment: string;
	confirm: boolean;
	lifetimeSeconds?: number;
	removeAtClose: boolean;
}

export interface HardwareKeyInfo {
	path: string;
	product: string;
	serial: number | null;
	slot1Configured: boolean;
	slot2Configured: boolean;
}

export interface BackupOptions {
	enabled: boolean;
	keep: number;
	/** Set when this save replaces a version of the file Vigil did not write,
	 *  so the copy is taken regardless of how recent the last one is. */
	replacingExternalChanges?: boolean;
}

export interface BackupInfo {
	directory: string;
	count: number;
	/** ISO timestamp of the newest backup, null when there are none */
	newest: string | null;
	totalBytes: number;
}

export interface OathAccount {
	id: string;
	issuer: string | null;
	name: string;
	type: 'TOTP' | 'HOTP';
	period: number;
	code: string | null;
	requiresTouch: boolean;
}

export type OathFailure =
	| 'unavailable'
	| 'no-pcscd'
	| 'no-key'
	| 'locked'
	| 'wrong-password'
	| 'timeout'
	| 'in-use'
	| 'no-space'
	| 'not-found'
	| 'failed';

export interface OathPushRequest {
	issuer: string | null;
	name: string;
	type: 'TOTP' | 'HOTP';
	digits: number;
	algorithm: string;
	period: number;
	counter: number;
	requireTouch: boolean;
}

export interface OathResult<T> {
	ok: boolean;
	value?: T;
	error?: OathFailure;
	detail?: string;
}

export type QuickUnlockMethod = 'touch-id' | 'windows-hello' | 'pin';

export type TpmSetupStep = 'access' | 'lockout' | 'foreign-lockout' | 'too-few-tries' | 'unreachable';

export interface TpmLimitChange {
	maxTries?: { from: number; to: number };
	recoveryInterval?: { from: number; to: number };
}

export interface IElectronAPI {
	focusWindow: () => Promise<void>;
	minimizeWindow: () => Promise<void>;
	maximizeWindow: () => Promise<void>;
	closeWindow: () => Promise<void>;
	// Tells the main process whether an entry edit form holds unsaved changes,
	// so closing the window can ask before discarding them
	setUnsavedChanges: (dirty: boolean) => Promise<void>;
	onMaximizeChange: (callback: (maximized: boolean) => void) => () => void;
	saveFile: (data: Uint8Array, backup?: BackupOptions) => Promise<{ success: boolean; filePath?: string; error?: string }>;
	saveToFile: (filePath: string, data: Uint8Array, backup?: BackupOptions) => Promise<{ success: boolean; error?: string }>;
	getBackupInfo: (filePath: string) => Promise<BackupInfo>;
	revealBackups: (filePath: string) => Promise<{ success: boolean; error?: string }>;
	purgeBackups: (filePath: string) => Promise<{ success: boolean; removed: number; error?: string }>;
	// Files beside the vault that a sync client named as copies of it; each
	// comes read-granted so the renderer can open and compare it
	listConflictCopies: (vaultPath: string) => Promise<Array<{ copyPath: string; hash: string }>>;
	// Whether the folder around the vault can be listed. On macOS 'permission'
	// means it needs the Files and Folders grant the vault itself already has
	vaultFolderAccess: (vaultPath: string) => Promise<{ listable: true } | { listable: false; reason: 'permission' | 'other'; code: string }>;
	// Asks for that grant the way macOS gives it, an open dialog on the
	// folder; the directory watch is armed again when it lands
	requestVaultFolderAccess: (vaultPath: string) => Promise<{ granted: true } | { granted: false; reason: 'cancelled' | 'other-folder' | 'still-denied' }>;
	// Moves a listed or watcher-reported conflict copy to the trash; refused
	// for any other path
	trashConflictCopy: (copyPath: string) => Promise<{ success: boolean; error?: string }>;
	saveAttachment: (name: string, data: Uint8Array) => Promise<{ success: boolean; filePath?: string; error?: string }>;
	saveKeyFile: (name: string, data: Uint8Array) => Promise<{ success: boolean; filePath?: string; error?: string }>;
	// Resolves a dropped/picked File to its real path and grants it in the
	// main process (vault files only); null when the File has no disk path
	registerDroppedFile: (file: File) => Promise<string | null>;
	openFile: () => Promise<{ filePath: string; canceled: boolean }>;
	readFile: (filePath: string) => Promise<{ success: boolean; data?: Uint8Array; error?: string }>;
	selectKeyFile: () => Promise<{ canceled: boolean; filePath?: string }>;
	statFile: (filePath: string) => Promise<{ success: boolean; mtimeMs?: number; size?: number; error?: string }>;
	getLastDatabasePath: () => Promise<string | null>;
	saveLastDatabasePath: (path: string) => Promise<boolean>;
	isBiometricsAvailable: () => Promise<boolean>;
	getBiometricsInfo: () => Promise<{
		available: boolean;
		/** 'hardware': the OS releases the key only after a biometric check it
		 *  enforces itself. The only backend a password is ever stored under. */
		backend: 'hardware' | 'none';
		biometryType: string;
		methods: QuickUnlockMethod[];
		pinMinLength?: number;
		pinGuessesPerYear?: number;
		/** Set when the sensor works but this build cannot use it (macOS,
		 *  unsigned build), so the unlock screen can say why the option is absent */
		unavailableReason?: string;
	}>;
	enableBiometrics: (dbPath: string, password: string, options?: { method?: QuickUnlockMethod; pin?: string }) => Promise<{ success: boolean; error?: string }>;
	getBiometricPassword: (dbPath: string, pin?: string) => Promise<{
		success: boolean;
		/** UTF-8 bytes; the caller wipes them once used. */
		password?: Uint8Array;
		error?: string;
		/** The stored credential is still usable; only this attempt failed. */
		retry?: boolean;
	}>;
	// armed says an unlock attempt could release a password right now: false
	// for a session-scoped vault after a restart, until a password unlock
	// re-arms it
	hasBiometricsEnabled: (dbPath: string) => Promise<{ success: boolean; enabled: boolean; armed?: boolean; method?: QuickUnlockMethod; error?: string }>;
	disableBiometrics: (dbPath: string) => Promise<{ success: boolean; error?: string }>;
	// Windows only: whether Hello unlock survives a restart (persistent blob)
	// or the sealed password lives only in Vigil's memory for the session
	getBiometricsConfig: () => Promise<{ requirePasswordAfterRestart: boolean }>;
	setBiometricsConfig: (config: { requirePasswordAfterRestart: boolean }) => Promise<{ success: boolean; error?: string }>;
	// Linux only: applies is false elsewhere. protected says the TPM limits
	// wrong PINs (lockout password set, tight lockout settings)
	getPinLockoutPolicy: () => Promise<{ applies: boolean; protected: boolean; allowUnprotected: boolean }>;
	setPinAllowUnprotected: (allow: boolean) => Promise<{ success: boolean; error?: string }>;
	getTpmSetupStep: () => Promise<TpmSetupStep | null>;
	grantTpmAccess: () => Promise<{ success: boolean; cancelled?: boolean; error?: string; commands?: string[] }>;
	getTpmAccessGranted: () => Promise<boolean>;
	revokeTpmAccess: () => Promise<{ success: boolean; cancelled?: boolean; error?: string; commands?: string[] }>;
	getTpmLockoutPlan: () => Promise<{ success: true; change: TpmLimitChange | null } | { success: false; error: string }>;
	beginTpmLockout: (acceptLimits: boolean) => Promise<{ success: true; password: string } | { success: false; error: string }>;
	cancelTpmLockout: () => Promise<void>;
	applyTpmLockout: (typed: string) => Promise<{ success: boolean; mismatch?: boolean; error?: string }>;
	// Copying runs in the main process so it can carry the macOS pasteboard
	// markers and so a quit mid-countdown can still take the secret back
	copySecret: (text: string, clearSeconds?: number) => Promise<{ success: boolean; error?: string }>;
	clearClipboard: () => Promise<{ success: boolean; error?: string }>;
	getContentProtection: () => Promise<{ supported: boolean; enabled: boolean }>;
	setContentProtection: (enabled: boolean) => Promise<{ success: boolean; enabled: boolean; error?: string }>;
	getDesktopIntegration: () => Promise<{ tray: boolean; openAtLogin: boolean | null }>;
	setTrayEnabled: (enabled: boolean) => Promise<{ success: boolean; enabled: boolean; error?: string }>;
	setOpenAtLogin: (enabled: boolean) => Promise<{ success: boolean; enabled: boolean; error?: string }>;
	argon2: (password: ArrayBuffer, salt: ArrayBuffer, memory: number, iterations: number, length: number, parallelism: number, type: number, version: number) => Promise<ArrayBuffer>;
	openExternal: (url: string) => Promise<{ success: boolean; error?: string }>;
	// Returns the zoom level now in effect
	zoom: (direction: 'in' | 'out' | 'reset') => Promise<number>;
	getPlatform: () => Promise<string>;
	// Main-to-renderer events. Among them 'vault-file-changed', sent by the
	// vault watcher (electron/src/vault-watcher.ts) with
	// { path, hash, mtimeMs } once the open vault's file has changed on disk,
	// and 'vault-conflict-copy' with { path, copyPath, hash } when a sync
	// client's conflict copy of the vault appears beside it
	on: (channel: string, callback: (...args: any[]) => void) => () => void;
	checkEmailBreaches: (email: string) => Promise<any[]>;
	setHibpApiKey: (key: string | null) => Promise<{ success: boolean; error?: string }>;
	hasHibpApiKey: () => Promise<boolean>;
	// Favicon bytes for icon promotion; fails rather than returning placeholders
	fetchFavicon: (host: string) => Promise<{ success: boolean; data?: Uint8Array; error?: string }>;
	getFaviconFetching: () => Promise<boolean>;
	tempInboxCreate: () => Promise<{ success: true; address: string; password: string; id: string } | TempInboxFailure>;
	tempInboxList: (creds: TempInboxCredentials) => Promise<{ success: true; messages: TempInboxMessageSummary[] } | TempInboxFailure>;
	tempInboxRead: (creds: TempInboxCredentials, id: string) => Promise<{ success: true; message: TempInboxMessage } | TempInboxFailure>;
	tempInboxDelete: (creds: TempInboxCredentials) => Promise<{ success: true } | TempInboxFailure>;
	// New mail is announced on the 'temp-inbox-changed' channel. One watch per window
	tempInboxWatch: (creds: TempInboxCredentials) => Promise<boolean>;
	tempInboxUnwatch: () => Promise<void>;
	setFaviconFetching: (enabled: boolean) => Promise<{ success: boolean; enabled: boolean; error?: string }>;
	isHardwareKeyPresent: () => Promise<boolean>;
	listHardwareKeys: () => Promise<{ keys: HardwareKeyInfo[]; blocked: boolean }>;
	hardwareKeyChallenge: (serial: number | null, slot: 1 | 2, challenge: ArrayBuffer) => Promise<{ success: boolean; response?: Uint8Array; error?: string }>;
	// Read-only view of the OATH application on a connected YubiKey. These
	// secrets never leave the key, so Vigil shows the codes and nothing else
	// Whether to surface OATH actions: a Yubico device is on the HID bus, or a
	// YubiKey reader is on PC/SC (which sees a CCID-only key no HID scan can)
	yubikeyOathOffer: () => Promise<boolean>;
	yubikeyOathKeys: () => Promise<OathResult<string[]>>;
	yubikeyOathAccounts: (serial: number | null, password: string | null) => Promise<OathResult<OathAccount[]>>;
	// Has side effects on the key: burns an HOTP counter, prompts for touch
	yubikeyOathCode: (serial: number | null, id: string, password: string | null) => Promise<OathResult<string>>;
	// Writes a copy of a vault secret to the key; the vault keeps the original
	yubikeyOathPush: (serial: number | null, request: OathPushRequest, secret: string, password: string | null) => Promise<OathResult<true>>;
	showNotification: (options: { title: string, body: string }) => Promise<void>;
	reportVaultOpened: (filePath: string) => Promise<{ duplicate: boolean }>;
	reportVaultClosed: () => Promise<void>;
	// After a lock: replace this window's renderer process. Refused while the
	// main process has a vault registered to the window
	recycleRenderer: () => Promise<boolean>;
	sshAgentStatus: () => Promise<SshAgentStatus>;
	sshAgentInspectKey: (data: Uint8Array, passphrase?: string) => Promise<SshKeyInspection>;
	sshAgentAddKey: (data: Uint8Array, passphrase: string, options: SshAgentAddOptions) => Promise<{ success: true; fingerprint: string } | SshKeyFailure>;
	sshAgentRemoveKey: (data: Uint8Array, passphrase?: string) => Promise<{ success: true } | SshKeyFailure>;
	// Decoded in the main process: the renderer gets the QR text, never the
	// screenshot
	qrCaptureScreens: () => Promise<{ success: boolean; text?: string; error?: string }>;
	browserIntegrationRespond: (id: number, result: unknown) => void;
	getBrowserIntegrationStatus: () => Promise<{ supported: boolean; enabled: boolean; running: boolean; socketPath: string }>;
	setBrowserIntegrationEnabled: (enabled: boolean) => Promise<{ success: boolean; running: boolean; written?: string[]; error?: string }>;
	installBrowserManifests: () => Promise<{ success: boolean; written: string[]; error?: string }>;
	getCredentialProviderStatus: () => Promise<{ supported: boolean; installed: boolean; enabled: boolean; running: boolean }>;
	setCredentialProviderEnabled: (enabled: boolean) => Promise<{ success: boolean; running: boolean; error?: string }>;
	// Fire and forget into the main process log file; see errorReporting.ts
	logError: (message: string) => void;
	revealLogs: () => Promise<{ success: boolean; error?: string }>;
	getUpdateStatus: () => Promise<UpdateStatus>;
	checkForUpdates: () => Promise<UpdateStatus>;
	downloadUpdate: () => Promise<UpdateStatus>;
	installUpdate: () => Promise<void>;
}

declare global {
	interface Window {
		electron?: IElectronAPI;
	}
	var startupFilePath: string | undefined;
}

export {};