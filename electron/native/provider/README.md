# Passkey provider addon (macOS)

Two calls the passkey provider listener (`electron/src/credential-provider.ts`)
cannot make from Node:

- `groupContainerPath(group)`: the app group container's path, from
  `NSFileManager`. The system creates the folder on this call; since macOS 15
  an app cannot `mkdir` it.
- `peerMatches(fd, requirement)`: whether the process on the other end of a
  connected Unix socket satisfies a code requirement. Reads the audit token
  with `getsockopt(LOCAL_PEERTOKEN)`, so a recycled pid cannot stand in for
  the original caller, and checks it with `SecCodeCheckValidity`.

Both report nothing usable (`null`, `false`) when the binary is missing.
Needs the `group.earu.vigil.app` app group entitlement for the first call,
so it only works in a signed build.

Built by `electron/copy-native-modules.mjs` on darwin. By hand:
`npx node-gyp rebuild` from this directory.

No fuzz target: neither call parses anything. The audit token has a fixed
size checked against what the kernel returns, and the requirement string is
a constant.
