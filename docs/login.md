# Login with a password, a one-time code or a passkey

This copy adds a login that upstream TailRemote does not have. It works on the Mac, Windows and Linux hosts, with the same web page and the same commands.

Login is **off** until you set a password on the computer itself. While it is off, a host gives access as in version 2.5.0.

**Tested on real devices, with a Mac host:** signing in with the password from Safari over Tailscale, and saving a passkey on an iPhone at the computer's `ts.net` address.

**Not tested yet:** signing in with a saved passkey on a real device, an Android device, Windows Hello, security keys, and password managers such as Google Password Manager. Passkey sign-in was tested with a software key and with the virtual passkey device in Chrome. Try your own devices before you rely on passkeys. The password and the one-time code do not depend on them.

**Windows and Linux were tried on test computers only:** Windows 11 with the service for Remote Unlock, and virtual machines with Ubuntu 24.04 (GNOME) and Arch (Sway). Signing in with the password and with a passkey worked there, also after an update. Tailscale and the phone were stand-ins: a script with its own passkey sent the requests of the page. Nobody has yet used the login there with a real Tailscale network or a real phone. Unlocking Windows from another device was not tried in these trials. Keep another way to reach the computer until you have tried it.

## Turn it on

Do this on the computer that you want to control:

```sh
tailremote login set-password   # at least 15 characters; also turns login on
tailremote login code           # a code for one sign-in, valid for 10 minutes
```

On a Mac, the command is inside the app: write `/Applications/TailRemote.app/Contents/MacOS/TailRemote` for `tailremote`.

`login code` needs a running host. It also prints links that contain the code.

| Command | What it does |
| --- | --- |
| `tailremote login status` | Shows if login is on, and how many devices and passkeys there are |
| `tailremote login set-password` | Sets a new password and signs out every device. Passkeys stay. |
| `tailremote login reset` | Sets a new password and removes every device and passkey |
| `tailremote login code` | Makes a one-time sign-in code |
| `tailremote login devices` | Lists signed-in devices and passkeys |
| `tailremote login remove <id>` | Signs out one device or removes one passkey |
| `tailremote login sign-out-all` | Signs out every device |
| `tailremote login on`, `off` | Turns login on or off. The password is kept. |

`set-password` and `reset` ask for the password, or read it from standard input with `--stdin`. They refuse a password on the command line, because other accounts can see it there.

**If you forget the password,** run `tailremote login reset` on that computer.

On Linux, run the commands as the account that runs the host, **without `sudo`**. They fail if the host that answers on the port uses other files. If that host is on another port than 7442, add `--port`. Afterwards, check that a page asks for a sign-in.

On Windows, use the installed `tailremote` command in a terminal. With Remote Unlock on, only the account that turned login on, or an administrator, can use these commands.

## Sign in

| | Tailscale (HTTPS) | Local network, also called Direct Network (HTTP) |
| --- | --- | --- |
| Passkey | Yes, after you save one | No. Browsers allow passkeys only on secure pages. |
| One-time code | Yes | Yes, offered first |
| Password | Yes | Yes, with a warning that the connection is not encrypted |

- After the first sign-in over Tailscale, the page offers to save a passkey. The device or its password manager decides where it is kept, for example in iCloud Keychain or Google Password Manager.
- A host accepts the two usual kinds of passkey: ES256, which it asks for first, and RS256, because Windows Hello on some PCs can make only that kind. An RS256 key must have 2048 bits and the exponent 65537. Other kinds are refused.
- A passkey belongs to the computer's Tailscale name. If you rename the computer, sign in with the password and save a new passkey.
- A sign-in ends after 30 days without use, or after 90 days in any case.
- Turning Direct Network off ends all sign-ins made over the local network.
- **Devices and passkeys** in the toolbar lists signed-in devices and passkeys. Removing one works only over Tailscale, with a sign-in from the last 5 minutes. The commands above work at any time.
- Ending a sign-in also closes the remote desktops that it opened.

### If Safari says "This Connection Is Not Private"

Read the text below that title. If it names **iCloud Private Relay**, the page is still HTTPS with a valid certificate. Safari only says that Private Relay cannot hide your address from a computer on your own Tailscale network. Tap **Show IP Address** to continue. If the text is about a certificate, stop and check the address.

Open the full link, with `https://` at the start and `:7443` at the end. `tailremote url` prints it.

### Full screen on iPhone and iPad

Tap the full-screen button in the toolbar. It explains how to add TailRemote to the Home Screen, which removes the Safari bars. Where Safari can show a page in full screen, it also offers that. The Home Screen version keeps its own sign-in, so sign in once more there. The button is hidden in that version.

## What changes while login is on

- The old six-character access code opens nothing. Turning login on or off also replaces it.
- **The Mac app window still shows the old code and its QR code.** They do not work while login is on. Use `tailremote login code`. The Linux window shows only the address then. On Linux, `tailremote direct` and `tailremote status` also show the addresses without the code, and `tailremote direct token` and `tailremote direct rotate-token` refuse.
- The separate TailRemote apps for iPad, Android and other devices cannot sign in. Use a browser.
- [Updates](#updates) work, and login stays on. Not everybody may start one.
- Do not install the original TailRemote over this version. It has no such login.
- Other TailRemote computers on your tailnet can still find this one, read its name and session state, end a session from their own address and ask it to send a wake-up packet, without signing in.
- On Linux with GNOME, a viewer can unlock the desktop with the password of the computer account. The viewer must sign in here first. The two passwords are separate. On the local network the account password is not encrypted on its way, so unlock over Tailscale.
- When the host quits, it takes its Tailscale address down.
- If the login file is missing or damaged, remote access is refused until you run `tailremote login reset`.

### Updates

Updates come only from the releases of this version, never from the original project. While login is on, an update can be started:

- on the computer itself, also when the login file is damaged;
- from another device over Tailscale, if you signed in there within the last 5 minutes. After an older sign-in, the page asks you to sign in again;
- not over the local network.

A request from another device must also say, in its `Origin` header, that it comes from the page of this host. Otherwise the host refuses it.

An update from another device needs nobody at the computer on a Mac, if the account that runs TailRemote may change the app. If it may not, the host refuses the update and nothing changes. On Windows, this is so when Remote Unlock is installed, and for the portable copy. Without Remote Unlock, Windows asks for administrator rights on the computer itself. Somebody must answer there within 2 minutes. If nobody does, nothing changes and you can try again.

On Linux, the update opens a terminal window on the computer. Somebody must type the password for `sudo` there, and on Arch also confirm the installation. The other device can only start it.

While the new version starts, the computer cannot be reached for some seconds, and a running remote session ends.

If the new version does not run, Mac and Windows put the old one back by themselves. This takes up to 3 minutes. Linux does not do this. Before you update a computer that is far away, have a second way into it, for example SSH.

On a Windows computer with Remote Unlock that several people share, only the account that turned login on, or an administrator, can start the update while login is on.

### Going back to an older version

This is about older versions of this copy that already have the login. Versions up to 2.5.0-login.2 know only ES256 passkeys.

- With only ES256 passkeys, nothing changes. `login.dat` has the same content as before.
- With an RS256 passkey, `login.dat` has a newer form that an older version takes for a damaged file. It refuses all remote access and leaves the file as it is. It does not open the computer, and login cannot be turned off there. Install the newer version again to get everything back, or run `tailremote login reset`, which removes every device and passkey.
- To avoid this, remove every RS256 passkey before you go back. The file then has the old form again. The list does not show the kind of a passkey, so if you are not sure, remove those that you saved with Windows Hello.

## Limits and protection

- 5 tries a minute for each address, counted separately on Tailscale and on the local network. 50 wrong tries end a waiting one-time code.
- The password is stored as a PBKDF2-HMAC-SHA256 hash with 600,000 rounds and a random salt.
- Up to 32 sign-ins and 16 passkeys. A new sign-in above the limit ends the one unused for longest.
- Cookies hold a random value, not the password or the code.
- On the local network, someone who can watch the traffic can still capture a password, code or cookie. Use Tailscale where you can.

## How it is built

| Part | Files |
| --- | --- |
| Rules, limits, passkey checks and file formats, in C for all hosts | [`shared/login_core.h`](../shared/login_core.h), [`shared/login_core.c`](../shared/login_core.c) |
| Hashing and signatures (Mbed TLS or OpenSSL; for RS256 the system's own library on macOS and Windows) | [`shared/login_crypto.c`](../shared/login_crypto.c) |
| Mac: files, gate, passkey routes and commands | [`LoginStore.swift`](../macos/Sources/TailRemote/LoginStore.swift), [`LoginRoutes.swift`](../macos/Sources/TailRemote/LoginRoutes.swift), [`LoginPasskeyRoutes.swift`](../macos/Sources/TailRemote/LoginPasskeyRoutes.swift), [`LoginCommand.swift`](../macos/Sources/TailRemote/LoginCommand.swift) |
| Windows: the same parts, and the account check for local requests | [`LoginStore.cpp`](../windows/host/LoginStore.cpp), [`LoginRoutes.cpp`](../windows/host/LoginRoutes.cpp), [`LoginPasskeyRoutes.cpp`](../windows/host/LoginPasskeyRoutes.cpp), [`CliLogin.cpp`](../windows/host/cli/CliLogin.cpp), [`ProcessOwner.cpp`](../windows/host/ProcessOwner.cpp) |
| Linux: the same parts | [`tr_login_store.c`](../linux/src/host/tr_login_store.c), [`tr_host_login.c`](../linux/src/host/tr_host_login.c), [`tr_host_passkey.c`](../linux/src/host/tr_host_passkey.c), [`tr_login_cli.c`](../linux/src/tr_login_cli.c) |
| Sign-in card, passkeys and device list | [`login.js`](../web/login.js), [`login-passkey.js`](../web/login-passkey.js), [`devices-panel.js`](../web/devices-panel.js) |
| Texts in the other eight languages | [`login-strings.js`](../web/login-strings.js) |
| Test data that every host must agree with | [`tests/vectors/`](../tests/vectors) |

Each host keeps these files next to its settings:

| File | Holds |
| --- | --- |
| `login.dat` | Password hash and passkeys |
| `login.required` | An empty marker that login must be on, so a lost `login.dat` does not open the computer |
| `sign-ins.dat` | Signed-in devices |
| `login.owner` | Windows only: the account that turned login on |

On the Mac and Linux only the owner can read them. On Windows with Remote Unlock, they are in `%ProgramData%\TailRemoteLogin`, which only SYSTEM and administrators can open. See [windows/README.md](../windows/README.md#login).

### Routes

A host without this login has only `POST /api/auth`, for the access code.

| Route | Purpose |
| --- | --- |
| `GET /api/auth/state` | Whether login is on, and the ways to sign in |
| `POST /api/auth` | Sign in with a password or code |
| `POST /api/auth/passkey/options`, `POST /api/auth/passkey` | Sign in with a passkey |
| `POST /api/auth/passkeys/options`, `POST /api/auth/passkeys` | Save a passkey |
| `DELETE /api/auth/passkeys/{id}`, `DELETE /api/auth/devices/{id}` | Remove a passkey or a sign-in |
| `GET /api/auth/devices`, `POST /api/auth/logout` | List devices, sign out |
| `POST /api/login` | The commands above. Only from the computer itself. |

On Linux, `GET /api/auth/state` can also answer `sameFiles`, only to a request from the computer itself. The commands use it to check that a host started with `up --direct` reads the same login files.

`GET /api/status` has `"login": true` while login is on. The field is absent while it is off.

## Try passkeys on a real device

[`tests/manual/login_probe.py`](../tests/manual/login_probe.py) is a small test page that shows if a device can save and use a passkey for a given address. Run it with `--help` first.

Check at least this before you rely on passkeys: an iPhone or iPad saves a passkey at `https://<computer>.<tailnet>.ts.net:7443`, and signs in with it.
