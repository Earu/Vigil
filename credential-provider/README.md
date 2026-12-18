# System passkey providers

Native components that make Vigil a passkey provider for the operating
system, so it appears in the system passkey prompt in any browser or app,
with no browser extension involved. One folder per platform.

Each component holds no keys and never sees the vault. It forwards each
request to the running Vigil (starting it if needed) and returns what Vigil
answers. Vigil asks for consent on every request.

## Protocol

Served by `electron/src/credential-provider.ts`. One newline-delimited JSON
request per connection, after the browser proxy's HMAC handshake under its
own labels and token:

| Action | Fields (binary values base64) | Reply |
| --- | --- | --- |
| `passkey-get` | `rpId`, `clientDataHash`, `userVerified`, `allowCredentials` | `credentialId`, `userHandle`, `authenticatorData`, `signature` |
| `passkey-register` | `rpId`, `clientDataHash`, `userVerified`, `userName`, `userHandle`, `algorithms`, `excludeCredentials` | `credentialId`, `attestationObject` |

or `{ "error": "cancelled" | "no-match" | "excluded" | "locked" | "malformed" | "unsupported" | "failed" }`.

The browser has already checked the rpId against the page's origin and
hashed the client data, so Vigil signs over the hash it is given. Fields are
still parsed as hostile (`parseProviderRequest` in `src/services/PasskeyService.ts`).

`userVerified` is true only when the component verified the user itself
(Touch ID or the device password on macOS), and Vigil sets the UV flag from
it. Approving Vigil's consent dialog does not count as verification.

## macOS (`macos/`)

An AuthenticationServices credential provider extension ("More from Vigil…"
in the system sheet). macOS 14 or later.

- `src/CredentialProviderViewController.swift`: the sheet's UI, the sign-in
  (`prepareCredentialList(for:requestParameters:)`) and registration
  (`prepareInterface(forPasskeyRegistration:)`) entry points, and user
  verification, skipped only when the site asks for none.
- `src/VigilConnection.swift`: the socket client and handshake.
- `Info.plist`, `CredentialProvider.entitlements`: bundle metadata and the
  sandbox, AutoFill and app group entitlements.
- `build.mjs`: compiles a universal `.appex` with `swiftc` (no Xcode project),
  embeds it in `Contents/PlugIns` from electron-builder's `afterPack`, and
  signs it from `mac.sign` before the default signer seals the app.

### Transport

A Unix socket at `~/Library/Group Containers/group.earu.vigil.app/provider.sock`.
Since macOS 15 other apps cannot open the group container without the user's
consent. Vigil accepts a connection only from a process that satisfies
`EXTENSION_REQUIREMENT` (this team's signature on
`earu.vigil.app.credential-provider`), checked on the socket's audit token
(`electron/native/provider`). The extension checks the peer's signing
identifier and application-identifier entitlement (`hostApplicationIdentifier`)
on the same token before it sends anything, then runs the handshake, since on
macOS 14 any process of this user can read the token. It asks the kernel
rather than calling `SecCodeCheckValidity`, which reads the app from disk and
is refused by the sandbox outside `/Applications`.

### Signing

The extension has its own App ID (`earu.vigil.app.credential-provider`) and
needs its own Developer ID profile with AutoFill Credential Provider and the
`group.earu.vigil.app` app group, at
`build/vigil-credential-provider.provisionprofile` (not committed; CI restores
it from `MAC_CREDENTIAL_PROVIDER_PROFILE`, base64). The main app needs the
same two capabilities: without AutoFill on the app, the system sheet does not
list the extension. A signed build without the extension's
profile fails. Unsigned builds embed the extension unsigned, and macOS will
not load it.

### Testing a local build

```
npm run electron:build -- --mac --dir -c.mac.notarize=false
pluginkit -a dist/mac-arm64/Vigil.app/Contents/PlugIns/VigilCredentialProvider.appex
```

Then enable Vigil under System Settings › General › AutoFill & Passwords.
macOS's reason for refusing a credential shows in
`/usr/bin/log show --predicate 'eventMessage CONTAINS "failed validation"'`,
and the extension's own failures in
`/usr/bin/log show --predicate 'subsystem == "earu.vigil.app.credential-provider"'`.

## Linux (credentialsd)

A provider for [credentialsd](https://github.com/linux-credentials/credentialsd),
the proposed Linux credential portal. Experimental: its provider interface
exists only on the unreleased `3p-credman-2` branch and may change. Turned on
in Settings › Passkeys and stored in `credential-provider.json` in the config
folder; turning it off removes the discovery files.

- `electron/native/dbus/`: libdbus addon that owns
  `earu.vigil.app.CredentialProvider` on the session bus and serves
  `xyz.iinuwa.credentialsd.CredentialManager1` at `/xyz/iinuwa/credentialsd`.
- `electron/src/credentialsd-provider.ts`: maps credentialsd's WebAuthn JSON
  onto the protocol above and writes the discovery files.

### Discovery and activation

Vigil writes `$XDG_DATA_HOME/applications/earu.vigil.app.CredentialProvider.desktop`
(hidden, `DBusActivatable=true`, `Implements=` the interface) and the matching
file in `$XDG_DATA_HOME/dbus-1/services/`. credentialsd lists Vigil from the
first, and the bus starts Vigil from the second when it is not running.

### Caller check

Vigil answers only `/usr/bin/credentialsd` (or `/usr/local/bin`, `/usr/libexec`)
running as the same user, identified through the bus's pidfd. Any process of
that user can still impersonate it, for example with `LD_PRELOAD` on the
service, so the consent dialog is the real gate. credentialsd checks the
origin against the rpId and Vigil checks it again.

### User verification

credentialsd passes no verification result, so the consent dialog asks for
the vault's quick unlock when it is set up, otherwise its master password,
and only then sets the UV flag. A site that sets `userVerification` to
`discouraged` gets the plain dialog and no UV flag.

### Abandoned requests

credentialsd never tells a provider that a request ended. Vigil drops its
dialog at the site's `timeout` (2 minutes when unset, 10 at most), and when
`xyz.iinuwa.credentialsd.UiControl` broadcasts
`org.freedesktop.impl.portal.Session.Closed`, which it does when the user
closes its window. credentialsd runs one request at a time, so that signal
cancels whatever is in flight. The timeout starts when Vigil gets the call,
after the user picked it, so it runs a little past the site's own.

### Testing

Needs credentialsd from `3p-credman-2`, its patched xdg-desktop-portal and its
Firefox helper. On KDE the helper registers with an app ID the portal refuses
unless `~/.local/share/applications/org.mozilla.firefox.desktop` exists.
