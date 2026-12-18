import * as kdbxweb from 'kdbxweb';
import type { UserVerificationMethod } from './BrowserIntegrationService';
import { KeepassDatabaseService } from './KeepassDatabaseService';
import { QUICK_UNLOCK_NAMES } from './QuickUnlockMethods';

export interface UserVerificationResult {
    ok: boolean;
    error?: string;
    switchTo?: UserVerificationMethod;
}

export async function userVerificationMethod(): Promise<UserVerificationMethod> {
    const path = KeepassDatabaseService.getPath();
    if (path && window.electron) {
        const quick = await window.electron.hasBiometricsEnabled(path).catch(() => null);
        if (quick?.success && quick.enabled && quick.armed !== false && quick.method) return quick.method;
    }
    return 'password';
}

export async function verifyUser(
    kdbxDb: kdbxweb.Kdbx,
    method: UserVerificationMethod,
    input: string,
): Promise<UserVerificationResult> {
    if (method === 'password') {
        return await KeepassDatabaseService.verifyMasterPassword(kdbxDb, input)
            ? { ok: true }
            : { ok: false, error: 'Wrong master password' };
    }

    const unavailable: UserVerificationResult = {
        ok: false, error: `${QUICK_UNLOCK_NAMES[method]} is unavailable`, switchTo: 'password',
    };
    const path = KeepassDatabaseService.getPath();
    if (!path || !window.electron) return unavailable;

    const result = await window.electron.getBiometricPassword(path, method === 'pin' ? input : undefined);
    const released = result.password;
    if (!result.success || !released) {
        return result.retry ? { ok: false, error: result.error } : unavailable;
    }
    try {
        return await KeepassDatabaseService.verifyMasterPasswordBytes(kdbxDb, released) ? { ok: true } : unavailable;
    } finally {
        released.fill(0);
    }
}
