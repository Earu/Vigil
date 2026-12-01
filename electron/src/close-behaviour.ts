let keepInTray = false;
let quitting = false;

export function setKeepInTray(enabled: boolean): void {
    keepInTray = enabled;
}

export function markQuitting(): void {
    quitting = true;
}

export function cancelQuit(): void {
    quitting = false;
}

export function isQuitting(): boolean {
    return quitting;
}

export function keepsRunningWithoutWindows(): boolean {
    return keepInTray && !quitting;
}
