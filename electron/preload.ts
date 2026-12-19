import { contextBridge, ipcRenderer, webUtils } from 'electron'
import { IElectronAPI } from '../src/types/electron'

const utf8OrNone = (text: string | undefined) => typeof text === 'string' ? new TextEncoder().encode(text) : undefined

const api: IElectronAPI = {
	focusWindow: () => ipcRenderer.invoke('focus-window'),
	minimizeWindow: () => ipcRenderer.invoke('minimize-window'),
	maximizeWindow: () => ipcRenderer.invoke('maximize-window'),
	closeWindow: () => ipcRenderer.invoke('close-window'),
	setUnsavedChanges: (dirty: boolean) => ipcRenderer.invoke('set-unsaved-changes', dirty),
	onMaximizeChange: (callback) => {
		const wrapper = (_: unknown, maximized: boolean) => callback(maximized)
		ipcRenderer.on('maximize-change', wrapper)
		return () => { ipcRenderer.off('maximize-change', wrapper) }
	},
	saveFile: (data, backup) => ipcRenderer.invoke('save-file', data, backup),
	saveToFile: (filePath, data, backup) => ipcRenderer.invoke('save-to-file', filePath, data, backup),
	getBackupInfo: (filePath) => ipcRenderer.invoke('get-backup-info', filePath),
	revealBackups: (filePath) => ipcRenderer.invoke('reveal-backups', filePath),
	purgeBackups: (filePath) => ipcRenderer.invoke('purge-backups', filePath),
	listConflictCopies: (vaultPath) => ipcRenderer.invoke('list-conflict-copies', vaultPath),
	vaultFolderAccess: (vaultPath) => ipcRenderer.invoke('vault-folder-access', vaultPath),
	requestVaultFolderAccess: (vaultPath) => ipcRenderer.invoke('request-vault-folder-access', vaultPath),
	trashConflictCopy: (copyPath) => ipcRenderer.invoke('trash-conflict-copy', copyPath),
	saveAttachment: (name, data) => ipcRenderer.invoke('save-attachment', name, data),
	saveKeyFile: (name, data) => ipcRenderer.invoke('save-key-file', name, data),
	// webUtils only yields a path for a File backed by a real disk file, so
	// the grant behind this is mintable solely from files the user actually
	// dropped or picked
	registerDroppedFile: (file) => {
		const filePath = webUtils.getPathForFile(file)
		return filePath ? ipcRenderer.invoke('register-dropped-file', filePath) : Promise.resolve(null)
	},
	openFile: () => ipcRenderer.invoke('open-file'),
	readFile: (filePath) => ipcRenderer.invoke('read-file', filePath),
	selectKeyFile: () => ipcRenderer.invoke('select-key-file'),
	statFile: (filePath) => ipcRenderer.invoke('stat-file', filePath),
	getLastDatabasePath: () => ipcRenderer.invoke('get-last-database-path'),
	saveLastDatabasePath: (path) => ipcRenderer.invoke('save-last-database-path', path),
	isBiometricsAvailable: () => ipcRenderer.invoke('is-biometrics-available'),
	getBiometricsInfo: () => ipcRenderer.invoke('get-biometrics-info'),
	getBiometricsConfig: () => ipcRenderer.invoke('get-biometrics-config'),
	setBiometricsConfig: (config: { requirePasswordAfterRestart: boolean }) => ipcRenderer.invoke('set-biometrics-config', config),
	getPinLockoutPolicy: () => ipcRenderer.invoke('get-pin-lockout-policy'),
	setPinAllowUnprotected: (allow: boolean) => ipcRenderer.invoke('set-pin-allow-unprotected', allow),
	getTpmSetupStep: () => ipcRenderer.invoke('get-tpm-setup-step'),
	grantTpmAccess: () => ipcRenderer.invoke('tpm-grant-access'),
	getTpmAccessGranted: () => ipcRenderer.invoke('get-tpm-access-granted'),
	revokeTpmAccess: () => ipcRenderer.invoke('tpm-revoke-access'),
	getTpmLockoutPlan: () => ipcRenderer.invoke('tpm-lockout-plan'),
	// The TPM recovery password crosses as bytes, which main wipes; it is
	// decoded here only because the dialog has to show it
	beginTpmLockout: (acceptLimits: boolean) => ipcRenderer.invoke('tpm-begin-lockout', acceptLimits)
		.then(result => result.success ? { ...result, password: new TextDecoder().decode(result.password) } : result),
	cancelTpmLockout: () => ipcRenderer.invoke('tpm-cancel-lockout'),
	applyTpmLockout: (typed: string) => ipcRenderer.invoke('tpm-apply-lockout', new TextEncoder().encode(typed)),
	// The master password and the PIN cross as bytes, which main wipes once used
	enableBiometrics: (dbPath, password, options) => ipcRenderer.invoke('enable-biometrics', dbPath, new TextEncoder().encode(password),
		options?.pin === undefined ? options : { ...options, pin: new TextEncoder().encode(options.pin) }),
	getBiometricPassword: (dbPath, pin) => ipcRenderer.invoke('get-biometric-password', dbPath, pin === undefined ? undefined : new TextEncoder().encode(pin)),
	hasBiometricsEnabled: (dbPath) => ipcRenderer.invoke('has-biometrics-enabled', dbPath),
	disableBiometrics: (dbPath) => ipcRenderer.invoke('disable-biometrics', dbPath),
	copySecret: (text: string, clearSeconds?: number) => ipcRenderer.invoke('copy-secret', text, clearSeconds),
	clearClipboard: () => ipcRenderer.invoke('clear-clipboard'),
	getContentProtection: () => ipcRenderer.invoke('get-content-protection'),
	setContentProtection: (enabled: boolean) => ipcRenderer.invoke('set-content-protection', enabled),
	getDesktopIntegration: () => ipcRenderer.invoke('get-desktop-integration'),
	setTrayEnabled: (enabled: boolean) => ipcRenderer.invoke('set-tray-enabled', enabled),
	setOpenAtLogin: (enabled: boolean) => ipcRenderer.invoke('set-open-at-login', enabled),
	argon2: (password: ArrayBuffer, salt: ArrayBuffer, memory: number, iterations: number, length: number, parallelism: number, type: number, version: number) => ipcRenderer.invoke('argon2', password, salt, memory, iterations, length, parallelism, type, version),
	openExternal: (url: string) => ipcRenderer.invoke('open-external', url),
	zoom: (direction: 'in' | 'out' | 'reset') => ipcRenderer.invoke('zoom', direction),
	getPlatform: () => ipcRenderer.invoke('get-platform'),
	// Function identity does not survive the context bridge, so removal by
	// callback is impossible: `on` returns the unsubscribe function instead
	on: (channel: string, callback: (...args: any[]) => void) => {
		const wrapper = (_: unknown, ...args: unknown[]) => callback(...args)
		ipcRenderer.on(channel, wrapper)
		return () => { ipcRenderer.off(channel, wrapper) }
	},
	checkEmailBreaches: (email: string) => ipcRenderer.invoke('check-email-breaches', email),
	setHibpApiKey: (key: string | null) => ipcRenderer.invoke('set-hibp-api-key', key),
	hasHibpApiKey: () => ipcRenderer.invoke('has-hibp-api-key'),
	fetchFavicon: (host: string) => ipcRenderer.invoke('fetch-favicon', host),
	getFaviconFetching: () => ipcRenderer.invoke('get-favicon-fetching'),
	tempInboxCreate: () => ipcRenderer.invoke('temp-inbox-create'),
	tempInboxList: (creds) => ipcRenderer.invoke('temp-inbox-list', creds),
	tempInboxRead: (creds, id) => ipcRenderer.invoke('temp-inbox-read', creds, id),
	tempInboxDelete: (creds) => ipcRenderer.invoke('temp-inbox-delete', creds),
	tempInboxWatch: (creds) => ipcRenderer.invoke('temp-inbox-watch', creds),
	tempInboxUnwatch: () => ipcRenderer.invoke('temp-inbox-unwatch'),
	setFaviconFetching: (enabled: boolean) => ipcRenderer.invoke('set-favicon-fetching', enabled),
	isHardwareKeyPresent: () => ipcRenderer.invoke('hardware-key-present'),
	listHardwareKeys: () => ipcRenderer.invoke('hardware-key-list'),
	hardwareKeyChallenge: (serial, slot, challenge) => ipcRenderer.invoke('hardware-key-challenge', serial, slot, challenge),
	yubikeyOathOffer: () => ipcRenderer.invoke('yubikey-oath-offer'),
	yubikeyOathKeys: () => ipcRenderer.invoke('yubikey-oath-keys'),
	yubikeyOathAccounts: (serial, password) => ipcRenderer.invoke('yubikey-oath-accounts', serial, password),
	yubikeyOathCode: (serial, id, password) => ipcRenderer.invoke('yubikey-oath-code', serial, id, password),
	yubikeyOathPush: (serial, request, secret, password) => ipcRenderer.invoke('yubikey-oath-push', serial, request, secret, password),
	showNotification: (options) => ipcRenderer.invoke('show-notification', options),
	reportVaultOpened: (filePath: string) => ipcRenderer.invoke('vault-opened', filePath),
	reportVaultClosed: () => ipcRenderer.invoke('vault-closed'),
	recycleRenderer: () => ipcRenderer.invoke('recycle-renderer'),
	sshAgentStatus: () => ipcRenderer.invoke('ssh-agent-status'),
	// Key passphrases cross as bytes, which main wipes along with the key file
	sshAgentInspectKey: (data, passphrase) => ipcRenderer.invoke('ssh-agent-inspect-key', data, utf8OrNone(passphrase)),
	sshAgentAddKey: (data, passphrase, options) => ipcRenderer.invoke('ssh-agent-add-key', data, utf8OrNone(passphrase), options),
	sshAgentRemoveKey: (data, passphrase) => ipcRenderer.invoke('ssh-agent-remove-key', data, utf8OrNone(passphrase)),
	qrCaptureScreens: () => ipcRenderer.invoke('qr-capture-screens'),
	browserIntegrationRespond: (id: number, result: unknown) => ipcRenderer.send('browser-integration-response', { id, result }),
	getBrowserIntegrationStatus: () => ipcRenderer.invoke('browser-integration-status'),
	setBrowserIntegrationEnabled: (enabled: boolean) => ipcRenderer.invoke('browser-integration-set-enabled', enabled),
	installBrowserManifests: () => ipcRenderer.invoke('browser-integration-install-manifests'),
	getCredentialProviderStatus: () => ipcRenderer.invoke('credential-provider-status'),
	setCredentialProviderEnabled: (enabled: boolean) => ipcRenderer.invoke('credential-provider-set-enabled', enabled),
	logError: (message: string) => ipcRenderer.send('renderer-log-error', String(message)),
	revealLogs: () => ipcRenderer.invoke('reveal-logs'),
	getUpdateStatus: () => ipcRenderer.invoke('get-update-status'),
	checkForUpdates: () => ipcRenderer.invoke('check-for-updates'),
	downloadUpdate: () => ipcRenderer.invoke('download-update'),
	installUpdate: () => ipcRenderer.invoke('install-update')
}

contextBridge.exposeInMainWorld('electron', api)