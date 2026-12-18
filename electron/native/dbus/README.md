# D-Bus addon (Linux)

Session bus endpoint for the credentialsd passkey provider
(`credential-provider/README.md`). Owns one bus name, answers the two
`CredentialManager1` methods and introspection, and hands each call to JS with
the caller's uid and executable.

libdbus rather than an npm D-Bus library: Electron already links
`libdbus-1.so.3`, so the addon adds no runtime dependency and no third-party
code.

- A private connection, so Chromium's own bus connection is untouched.
- One thread polls the bus and a wake pipe; every libdbus call on the
  connection happens there. Replies built on the JS thread are queued for it.
- The caller is identified with `GetConnectionCredentials`, preferring
  `ProcessFD` over `ProcessID` so a recycled pid cannot be mistaken for it.
  On a bus without `ProcessFD` (dbus-daemon 1.14, for one), the addon opens its
  own pidfd and repeats the query before trusting the executable.
- A caller that is not the user's own uid running one of the trusted
  executables passed to `start` gets `AccessDenied` before it takes a request
  slot. JS only hears of it as a `refused` event, at most four queued at once.
- Optionally watches one signal. It is passed on only when its sender owns
  the watched bus name at that moment, since a directed signal skips match rules.

## Build

Built by `electron/copy-native-modules.mjs` on Linux. Needs the libdbus
headers (`libdbus-1-dev` on Debian and Ubuntu). By hand: `npx node-gyp rebuild`
from this directory.

## Fuzz

The parsing lives in `src/dbus_parse.h` so `fuzz/dbus_fuzz.cc` can link it
without N-API: call messages of every shape and size limit, byte mutations of
a marshalled call, `GetConnectionCredentials` replies against a reference
model, and the fdinfo `Pid:` line against a separate parser.
`node scripts/fuzz-native.mjs --target dbus` (Linux only).
