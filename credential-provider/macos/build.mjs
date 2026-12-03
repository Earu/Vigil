import { execFileSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const here = path.dirname(fileURLToPath(import.meta.url));

export const APPEX_NAME = 'VigilCredentialProvider.appex';
const EXECUTABLE = 'VigilCredentialProvider';
const ARCHES = ['arm64', 'x86_64'];
const DEPLOYMENT_TARGET = '14.0';
const PROFILE = path.join(here, '..', '..', 'build', 'vigil-credential-provider.provisionprofile');

const run = (command, args) => execFileSync(command, args, { stdio: ['ignore', 'inherit', 'inherit'] });

// Always universal: electron-builder's universal target merges two packed
// apps and needs files that are not Mach-O slices of each other to match
export function buildAppex(version) {
    const out = path.join(here, 'build');
    const appex = path.join(out, APPEX_NAME);
    fs.rmSync(out, { recursive: true, force: true });
    fs.mkdirSync(path.join(appex, 'Contents', 'MacOS'), { recursive: true });

    const sdk = execFileSync('xcrun', ['--show-sdk-path', '--sdk', 'macosx'], { encoding: 'utf8' }).trim();
    const sources = fs.readdirSync(path.join(here, 'src'))
        .filter(name => name.endsWith('.swift'))
        .map(name => path.join(here, 'src', name));
    const slices = ARCHES.map(arch => {
        const slice = path.join(out, `${EXECUTABLE}-${arch}`);
        run('xcrun', [
            'swiftc',
            '-target', `${arch}-apple-macos${DEPLOYMENT_TARGET}`,
            '-sdk', sdk,
            '-O',
            '-swift-version', '6',
            '-parse-as-library',
            '-application-extension',
            '-module-name', EXECUTABLE,
            '-Xlinker', '-e', '-Xlinker', '_NSExtensionMain',
            '-Xlinker', '-application_extension',
            ...sources,
            '-o', slice,
        ]);
        return slice;
    });
    run('xcrun', ['lipo', '-create', ...slices, '-output', path.join(appex, 'Contents', 'MacOS', EXECUTABLE)]);
    for (const slice of slices) fs.rmSync(slice);

    const plist = fs.readFileSync(path.join(here, 'Info.plist'), 'utf8').replaceAll('$(VERSION)', version);
    fs.writeFileSync(path.join(appex, 'Contents', 'Info.plist'), plist);
    return appex;
}

// afterPack: build and place the extension. electron-builder signs nothing
// under Contents/PlugIns (MacTargetHelper.buildSignOptions), so signing it is
// left to signAppex
export function embedAppex(appPath, version) {
    const plugins = path.join(appPath, 'Contents', 'PlugIns');
    fs.mkdirSync(plugins, { recursive: true });
    const target = path.join(plugins, APPEX_NAME);
    fs.rmSync(target, { recursive: true, force: true });
    fs.cpSync(buildAppex(version), target, { recursive: true });
}

// Runs from mac.sign, ahead of the default signer, with the identity and
// keychain electron-builder resolved. The extension has its own bundle id,
// so it needs its own profile: signed with no profile, or with the app's, the
// system refuses to load it
export function signAppex({ app, identity, keychain }) {
    const appex = path.join(app, 'Contents', 'PlugIns', APPEX_NAME);
    if (!fs.existsSync(appex)) return;
    if (!fs.existsSync(PROFILE)) {
        throw new Error(`Missing ${path.relative(process.cwd(), PROFILE)}; the credential provider extension cannot be signed without it`);
    }
    fs.copyFileSync(PROFILE, path.join(appex, 'Contents', 'embedded.provisionprofile'));
    run('codesign', [
        '--force',
        '--sign', identity,
        ...(keychain ? ['--keychain', keychain] : []),
        '--options', 'runtime',
        '--timestamp',
        '--entitlements', path.join(here, 'CredentialProvider.entitlements'),
        appex,
    ]);
}
