import { app, Menu, nativeImage, NativeImage, Tray } from 'electron';
import fs from 'fs';
import path from 'path';
import { setKeepInTray } from './close-behaviour';
import { revealWindows, showHiddenWindows } from './window';
import { iconPath } from './utils';

const configFile = () => path.join(app.getPath('userData'), 'tray.json');

let tray: Tray | null = null;

export function isTrayEnabled(): boolean {
    try {
        return JSON.parse(fs.readFileSync(configFile(), 'utf8')).enabled === true;
    } catch {
        return false;
    }
}

function trayIcon(): string | NativeImage {
    if (process.platform === 'win32') return iconPath('icon.ico');
    if (process.platform === 'darwin') {
        const image = nativeImage.createFromPath(iconPath('icon_16x16.png'));
        image.addRepresentation({ scaleFactor: 2, buffer: fs.readFileSync(iconPath('icon_32x32.png')) });
        return image;
    }
    return iconPath('icon_64x64.png');
}

function createTray(): boolean {
    try {
        tray = new Tray(trayIcon());
    } catch (error) {
        console.error('Failed to create the tray icon:', error);
        tray = null;
        return false;
    }
    tray.setToolTip('Vigil');
    tray.setContextMenu(Menu.buildFromTemplate([
        { label: 'Show Vigil', click: () => revealWindows() },
        { type: 'separator' },
        { label: 'Quit Vigil', click: () => app.quit() },
    ]));
    if (process.platform !== 'darwin') tray.on('click', () => revealWindows());
    setKeepInTray(true);
    return true;
}

function destroyTray(): void {
    setKeepInTray(false);
    tray?.destroy();
    tray = null;
    showHiddenWindows();
}

export function setupTray(): void {
    if (isTrayEnabled()) createTray();
}

export function setTrayEnabled(enabled: boolean): { success: boolean; enabled: boolean; error?: string } {
    const created = enabled && !tray;
    if (created && !createTray()) {
        return { success: false, enabled: false, error: 'The tray icon could not be created' };
    }
    try {
        fs.mkdirSync(path.dirname(configFile()), { recursive: true });
        fs.writeFileSync(configFile(), JSON.stringify({ enabled }));
    } catch (error) {
        console.error('Failed to save the tray setting:', error);
        if (created) destroyTray();
        return { success: false, enabled: tray !== null, error: 'Failed to save the setting' };
    }
    if (!enabled && tray) destroyTray();
    return { success: true, enabled };
}
