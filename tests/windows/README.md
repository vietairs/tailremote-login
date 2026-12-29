# Windows HTTP/1.1 contract baseline

This suite drives the real `tv::serve(test=true)` host and production routes through
Python's TCP sockets. Neither the Python suite nor the C++ launcher imports an HTTP
library. Each test owns a fresh process, OS-assigned loopback port, web fixtures,
transfer directory, in-memory Direct settings, and auth-rate-limit state. Direct fixture listeners
are also bound to loopback. Occupied-port reservations use Windows
`SO_EXCLUSIVEADDRUSE` to forbid wildcard/specific-address sharing. The
launcher stops cooperatively over stdin. Only its own process may be killed on a
shutdown timeout. The installed TailRemote service is never controlled.

From the repository root, in PowerShell (the first line builds the Mbed TLS library that the host links):

```powershell
.\tailrtc\scripts\build_mbedtls_min.ps1 -Architecture x64
cmake -S windows -B "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" -A x64 -DTAILREMOTE_HTTP_TESTS=ON
cmake --build "$env:LOCALAPPDATA\TailRemoteBuild-tailrtc\build-x64" --config Release --target TailRemote tailremote-http-test -j 4
python tests/windows/test_http_contract.py
```

An alternate launcher is supported with `--host C:\absolute\path\tailremote-http-test.exe`.
Use this when you built with `windows\build.ps1 -HttpTests`, which writes to
`%LOCALAPPDATA%\TailRemoteBuild\build-x64\Release` by default.
The tests require Python 3 and the existing Windows build dependencies; no pip
packages, browser, clipboard changes, capture sessions, or production port are used.

## Coverage

The unittest cases cover fragmented and lowercase headers; sequential Keep-Alive
including HEAD stream alignment; Expect/Continue; small, empty, large fixed-length
and chunked uploads with exact byte verification; invalid chunks; FIN, RST, and
chunked premature EOF cleanup after observing real partial writes; large UTF-8
filename downloads; missing tokens; stalled downloads, independent connection
progress and file release; static MIME types, HEAD lengths and traversal; Host,
Origin, forwarding and Funnel checks; Direct bootstrap, auth cookies, rotation,
file auth, rate limiting, configuration hot swap, rollback and disable; API size
boundaries and malformed JSON/framing; coalesced requests; and 20 concurrent mixed
requests. Upload collision and filename sanitization behavior is also checked.

The tests named `test_login_*` start the launcher with a temporary folder for the login
files. They cover the password login on Direct Network: who may change it, sign-ins,
one-time codes, the pages and links before a sign-in, a request that is still open when its
sign-in ends, the update that Direct Network cannot start, and the new access code after
login goes on or off.
Passkeys need the Tailscale listener, so `windows/tests/test_login_passkey.cpp` tests them.

The suite requires immediate final responses for rejected Expect requests and
connection closure after ambiguous framing or rejection with an unread body.
Unpadded fixed-length and chunked pipelines verify that prefetched bytes survive
request boundaries. The fixture uses a loopback Direct listener. It cannot exercise
the production SYSTEM tailscaled peer check.

## Fixture hooks

`HostTestOptions` is ignored outside test mode. It overrides the local port and
web directory, reports the bound ephemeral port, isolates Transfer, and permits
in-memory `/api/direct` changes (normal test mode still forbids them). Transfer's
optional fixture directory bypasses Known Folders and stale production clipboard
file cleanup, and seeds the `known` token for a file named `文件 café.png` within
that directory. Normal construction preserves the existing behavior.
`test_login_host` also replaces the saving of Direct Network and the firewall step,
and reaches the state of the running host through `ready`.
