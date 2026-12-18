import { app } from 'electron';
import fs from 'fs';
import os from 'os';
import path from 'path';
import * as bus from '../native/dbus';
import type { BusCall, BusEvent, ReplyField } from '../native/dbus';
import { handleProviderRequest, ProviderReply, ProviderRequest } from './credential-provider';
import { desktopExec } from './login-item';
import { shellQuote } from './browser-integration';
import { handle } from './ipc-guard';
import { runningAppImage } from './utils';

const CREDENTIALSD_SERVICE = 'xyz.iinuwa.credentialsd.Credentials.service';
export const PROVIDER_BUS_NAME = 'earu.vigil.app.CredentialProvider';
export const PROVIDER_INTERFACE = 'xyz.iinuwa.credentialsd.CredentialManager1';
export const PROVIDER_OBJECT_PATH = '/xyz/iinuwa/credentialsd';
export const TRUSTED_CALLERS = ['/usr/bin/credentialsd', '/usr/local/bin/credentialsd', '/usr/libexec/credentialsd'];

const ERROR_PREFIX = 'xyz.iinuwa.credentialsd.CredentialManager';
export const ERRORS = {
    excluded: `${ERROR_PREFIX}.CredentialExcluded`,
    noCredentials: `${ERROR_PREFIX}.NoCredentials`,
    failed: `${ERROR_PREFIX}.Failed`,
};
const MAX_CREDENTIALS = 64;
export const DEFAULT_DEADLINE_MS = 120000;
export const MAX_DEADLINE_MS = 600000;
export const UI_CLOSED_WATCH = {
    sender: 'xyz.iinuwa.credentialsd.UiControl',
    interface: 'org.freedesktop.impl.portal.Session',
    member: 'Closed',
    pathPrefix: '/org/freedesktop/portal/desktop/session/CREDENTIALSD_',
};

type Json = Record<string, unknown>;
const isObject = (value: unknown): value is Json =>
    typeof value === 'object' && value !== null && !Array.isArray(value);

const BASE64URL = /^[A-Za-z0-9_-]*={0,2}$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

export function base64UrlToBase64(value: unknown): string | null {
    if (typeof value !== 'string' || value.length === 0 || !BASE64URL.test(value)) return null;
    return Buffer.from(value, 'base64url').toString('base64');
}

function decodeBase64(value: unknown): Buffer | null {
    if (typeof value !== 'string' || !BASE64.test(value)) return null;
    return Buffer.from(value, 'base64');
}

function credentialIds(value: unknown): string[] | null {
    if (value === undefined) return [];
    if (!Array.isArray(value) || value.length > MAX_CREDENTIALS) return null;
    const ids: string[] = [];
    for (const item of value) {
        if (!isObject(item)) return null;
        if (item.type !== 'public-key') continue;
        const id = base64UrlToBase64(item.id);
        if (!id) return null;
        ids.push(id);
    }
    return ids;
}

export function originHost(origin: string): string | null {
    let url: URL;
    try {
        url = new URL(origin);
    } catch {
        return null;
    }
    if (url.origin !== origin) return null;
    const local = url.hostname === 'localhost' || url.hostname.endsWith('.localhost');
    if (url.protocol === 'https:' || (url.protocol === 'http:' && local)) return url.hostname;
    return null;
}

function relyingParty(value: unknown, host: string): string | null {
    const rpId = value === undefined ? host : value;
    if (typeof rpId !== 'string') return null;
    const lower = rpId.toLowerCase();
    return host === lower || host.endsWith(`.${lower}`) ? lower : null;
}

export function toProviderRequest(call: Pick<BusCall, 'method' | 'requestJson' | 'clientDataHash' | 'origin'>): ProviderRequest | null {
    let options: unknown;
    try {
        options = JSON.parse(call.requestJson);
    } catch {
        return null;
    }
    const host = originHost(call.origin);
    if (!isObject(options) || !host || call.clientDataHash.length !== 32) return null;
    const clientDataHash = call.clientDataHash.toString('base64');

    if (call.method === 'get') {
        const rpId = relyingParty(options.rpId, host);
        const allowCredentials = credentialIds(options.allowCredentials);
        if (!rpId || !allowCredentials) return null;
        const verifyUser = options.userVerification !== 'discouraged';
        return { action: 'passkey-get', rpId, clientDataHash, userVerified: false, verifyUser, allowCredentials };
    }

    const { rp, user, pubKeyCredParams, authenticatorSelection } = options;
    const verifyUser = !isObject(authenticatorSelection) || authenticatorSelection.userVerification !== 'discouraged';
    if (!isObject(rp) || !isObject(user)) return null;
    const rpId = relyingParty(rp.id, host);
    const userHandle = base64UrlToBase64(user.id);
    const excludeCredentials = credentialIds(options.excludeCredentials);
    if (!rpId || !userHandle || !excludeCredentials) return null;
    if (pubKeyCredParams !== undefined && !Array.isArray(pubKeyCredParams)) return null;
    const algorithms = (pubKeyCredParams ?? [])
        .filter((param): param is Json => isObject(param) && param.type === 'public-key' && Number.isSafeInteger(param.alg))
        .map(param => param.alg as number);
    return {
        action: 'passkey-register', rpId, clientDataHash, userVerified: false, verifyUser,
        userName: typeof user.name === 'string' ? user.name : '',
        userHandle, algorithms, excludeCredentials,
    };
}

export function requestDeadline(requestJson: string): number {
    let timeout: unknown;
    try {
        timeout = (JSON.parse(requestJson) as Json)?.timeout;
    } catch {
        return DEFAULT_DEADLINE_MS;
    }
    if (typeof timeout !== 'number' || !Number.isFinite(timeout) || timeout <= 0) return DEFAULT_DEADLINE_MS;
    return Math.min(timeout, MAX_DEADLINE_MS);
}

export function toBusReply(method: BusCall['method'], reply: ProviderReply): { fields: ReplyField[] } | { error: string } {
    if (typeof reply.error === 'string') {
        if (reply.error === 'excluded') return { error: ERRORS.excluded };
        if (reply.error === 'no-match') return { error: ERRORS.noCredentials };
        return { error: ERRORS.failed };
    }
    if (method === 'create') {
        const attestationObject = decodeBase64(reply.attestationObject);
        return attestationObject?.length ? { fields: [['attestation_object', attestationObject]] } : { error: ERRORS.failed };
    }
    const credentialId = decodeBase64(reply.credentialId);
    const authenticatorData = decodeBase64(reply.authenticatorData);
    const signature = decodeBase64(reply.signature);
    const userHandle = decodeBase64(reply.userHandle ?? '');
    if (!credentialId?.length || !authenticatorData?.length || !signature?.length || !userHandle) return { error: ERRORS.failed };
    return {
        fields: [
            ['credential_id', credentialId],
            ['authenticator_data', authenticatorData],
            ['signature', signature],
            ['user_handle', userHandle],
        ],
    };
}

export function describeCaller(exe: string): string {
    return exe ? JSON.stringify(exe) : 'an unidentified process';
}

export function trustedCaller(call: Pick<BusCall, 'uid' | 'exe'>, uid = process.getuid?.()): boolean {
    return uid !== undefined && call.uid === uid && TRUSTED_CALLERS.includes(call.exe);
}

function dataHome(): string {
    const configured = process.env.XDG_DATA_HOME;
    return configured && path.isAbsolute(configured) ? configured : path.join(os.homedir(), '.local', 'share');
}

export function providerFiles(base = dataHome()) {
    return {
        desktop: path.join(base, 'applications', `${PROVIDER_BUS_NAME}.desktop`),
        service: path.join(base, 'dbus-1', 'services', `${PROVIDER_BUS_NAME}.service`),
    };
}

export function desktopContents(args: string[], icon?: string): string {
    return [
        '[Desktop Entry]',
        'Type=Application',
        'Name=Vigil',
        ...(icon ? [`Icon=${icon}`] : []),
        'NoDisplay=true',
        'DBusActivatable=true',
        `Implements=${PROVIDER_INTERFACE};`,
        `Exec=${desktopExec(args)}`,
        '',
    ].join('\n');
}

export function serviceContents(args: string[]): string {
    if (args.some(arg => /[\x00-\x1f\x7f]/.test(arg))) throw new Error('Launch path contains control characters');
    return [
        '[D-BUS Service]',
        `Name=${PROVIDER_BUS_NAME}`,
        `Exec=${args.map(shellQuote).join(' ')}`,
        '',
    ].join('\n');
}

function devEntry(): string {
    const appPath = app.getAppPath();
    return fs.existsSync(path.join(appPath, 'package.json')) ? appPath : path.join(__dirname, 'main.js');
}

function launchArgs(): string[] {
    const executable = runningAppImage() ?? process.execPath;
    const entry = app.isPackaged ? [] : [devEntry()];
    return [executable, ...entry, '--ozone-platform-hint=auto'];
}

export function credentialsdInstalled(dataDirs = process.env.XDG_DATA_DIRS): boolean {
    const dirs = (dataDirs || '/usr/local/share:/usr/share').split(':').filter(dir => path.isAbsolute(dir));
    return dirs.some(dir => fs.existsSync(path.join(dir, 'dbus-1', 'services', CREDENTIALSD_SERVICE)));
}

const configFile = () => path.join(app.getPath('userData'), 'credential-provider.json');
const iconFile = () => path.join(app.getPath('userData'), 'credential-provider.png');

export function isProviderEnabled(): boolean {
    try {
        return JSON.parse(fs.readFileSync(configFile(), 'utf8')).enabled === true;
    } catch {
        return false;
    }
}

function persistEnabled(enabled: boolean): void {
    writeAtomically(configFile(), JSON.stringify({ enabled }));
}

function writeAtomically(file: string, contents: string | Buffer): void {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, contents, { mode: 0o644 });
    fs.renameSync(tmp, file);
}

function installIcon(): string | undefined {
    const source = app.isPackaged
        ? path.join(process.resourcesPath, 'icons', 'icon_256x256.png')
        : path.join(__dirname, '..', 'build', 'icons', 'icon_256x256.png');
    const target = iconFile();
    try {
        writeAtomically(target, fs.readFileSync(source));
        return target;
    } catch {
        return undefined;
    }
}

function installProviderFiles(): void {
    const args = launchArgs();
    const files = providerFiles();
    writeAtomically(files.service, serviceContents(args));
    writeAtomically(files.desktop, desktopContents(args, installIcon()));
}

function removeProviderFiles(): void {
    const files = providerFiles();
    for (const file of [files.desktop, files.service, iconFile()]) fs.rmSync(file, { force: true });
}

const inflight = new Set<AbortController>();
let started = false;

function abortInflight(): void {
    for (const controller of inflight) controller.abort();
}

function onBusEvent(event: BusEvent): void {
    if (event.method === 'signal') abortInflight();
    else if (event.method === 'refused') console.warn(`Credential provider refused a call from ${describeCaller(event.exe)}`);
    else void serve(event);
}

async function serve(call: BusCall): Promise<void> {
    if (!trustedCaller(call)) {
        console.warn(`Credential provider refused a call from ${describeCaller(call.exe)}`);
        bus.replyError(call.id, ERRORS.failed, 'Caller not trusted');
        return;
    }
    const request = toProviderRequest(call);
    if (!request) {
        bus.replyError(call.id, ERRORS.failed, 'Malformed request');
        return;
    }
    const controller = new AbortController();
    const deadline = setTimeout(() => controller.abort(), requestDeadline(call.requestJson));
    inflight.add(controller);
    try {
        const result = toBusReply(call.method, await handleProviderRequest(request, controller.signal));
        if ('fields' in result) bus.reply(call.id, result.fields);
        else bus.replyError(call.id, result.error, '');
    } catch (error) {
        console.error('Credential provider request failed:', error);
        bus.replyError(call.id, ERRORS.failed, '');
    } finally {
        clearTimeout(deadline);
        inflight.delete(controller);
    }
}

function stopProvider(): void {
    abortInflight();
    inflight.clear();
    if (started) bus.stop();
    started = false;
}

function startProvider(): { success: boolean; error?: string } {
    if (started) return { success: true };
    if (process.platform !== 'linux' || !bus.isLoaded()) return { success: false, error: 'unavailable' };
    try {
        installProviderFiles();
    } catch (error) {
        removeProviderFiles();
        return { success: false, error: `files: ${error instanceof Error ? error.message : String(error)}` };
    }
    const result = bus.start(PROVIDER_BUS_NAME, PROVIDER_OBJECT_PATH, PROVIDER_INTERFACE, TRUSTED_CALLERS, onBusEvent, UI_CLOSED_WATCH);
    if ('error' in result) {
        if (!result.nameTaken) removeProviderFiles();
        return { success: false, error: `bus: ${result.error}` };
    }
    if (!result.watching) console.warn('Credential provider cannot see credentialsd closing its dialog');
    started = true;
    return { success: true };
}

export function setupCredentialsdProvider(): void {
    handle('credential-provider-status', () => ({
        supported: process.platform === 'linux' && bus.isLoaded(),
        installed: process.platform === 'linux' && credentialsdInstalled(),
        enabled: isProviderEnabled(),
        running: started,
    }));

    handle('credential-provider-set-enabled', (_event, enabled: unknown) => {
        if (typeof enabled !== 'boolean') throw new Error('enabled must be a boolean');
        if (!enabled) {
            persistEnabled(false);
            stopProvider();
            removeProviderFiles();
            return { success: true, running: false };
        }
        const result = startProvider();
        if (result.success) persistEnabled(true);
        else console.error('Credential provider could not start:', result.error);
        return { ...result, running: started };
    });

    if (process.platform !== 'linux') return;
    app.once('will-quit', stopProvider);
    if (!isProviderEnabled()) return;
    const result = startProvider();
    if (!result.success) console.error('Credential provider could not start:', result.error);
}
