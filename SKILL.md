---
name: tailremote-login
description: Install, set up, check and repair the unofficial TailRemote build with a login, on macOS, Windows and Linux.
---

Unofficial build of TailRemote with a login. Not made, checked or supported by Lewis Orton. Original project: <https://github.com/LewisOrton/tailremote>.

# Guide for AI agents

This build has version numbers such as `2.5.1-login.1`. `tailremote status` shows the number. The original TailRemote has numbers without `-login.`, and this guide is not for it.

## Rules that always hold

1. **Install only from `https://github.com/vietairs/tailremote-login/releases`,** and compare the SHA-256 of each file with `SHA256SUMS.txt` of the same release first. If it does not match, stop and tell the user.
2. **Never install the original TailRemote over this build.** The original has no such login, so the computer would lose its protection. This also holds for the installers and guides on `tailremote.com`.
3. **Never ask for the password, a one-time code or a passkey.** The user types them, on the computer itself or on the sign-in page. Never put a password on a command line.
4. **Never turn login off to repair something,** and never run `tailremote login off` or `tailremote login reset` yourself. If the user has forgotten the password, tell them to run `tailremote login reset` on that computer.
5. **Ask before you change** a firewall, a router, a VPN or Tailscale rules. Write down the old value, and put it back if the change does not help. Do not change the network of a company.
6. **Report faults to us, not to the original project** (see the end).

Answer in the language of the user.

## Install

1. Find out the system and the processor. This build runs on Macs with Apple silicon (macOS 13 or later), on Windows 10 and 11 (x64), and on Linux with Wayland. It does not run in an X11 session.
2. Ask the user how they want to reach the computer: over Tailscale (encrypted, also from far away), or only in a local network that they trust (Direct Network, HTTP without encryption). For Tailscale, install Tailscale **before** TailRemote. Otherwise Direct Network opens by itself.
3. Read `https://api.github.com/repos/vietairs/tailremote-login/releases/latest` and take the file for the system:

   | System | File | Install |
   | --- | --- | --- |
   | macOS 14 or later | `TailRemote-<version>-arm64.dmg` | Copy `TailRemote.app` to `/Applications` |
   | macOS 13 | `TailRemote-<version>-arm64.zip` | The same |
   | Windows | `TailRemote-<version>-windows-x64-selfsigned-setup.exe` | Run it. Windows asks for administrator rights |
   | Ubuntu 24.04 or later, Debian 13 or later | `tailremote_<version>_amd64.deb` | `sudo apt install ./<file>` |
   | Arch, Omarchy | `tailremote-<version>-1-x86_64.pkg.tar.zst`, with `_` for the `-` in the version, for example `tailremote-2.5.1_login.1-1-x86_64.pkg.tar.zst` | `sudo pacman -U ./<file>` |

   The Windows files without `-selfsigned` in the name have the same program without a signature.
4. Compare the SHA-256. On a Mac also run `codesign --verify --deep --strict TailRemote.app`. The other files have no signature that the system knows, so the SHA-256 is the only check there.
5. On Linux, run `systemctl --user enable --now tailremote-host.service`, without `sudo`.
6. Open TailRemote, so that the user can answer the questions of the system, for example for screen recording on a Mac.
7. Ask the user to run `tailremote login set-password` in a terminal on that computer. It asks for a password of at least 15 characters and turns login on. On a Mac, the command is `/Applications/TailRemote.app/Contents/MacOS/TailRemote`.
8. Run `tailremote status` and give the user the address of the page. The other device needs only a browser.

## Commands

| Command | What it does |
| --- | --- |
| `tailremote status` | Shows version, address, screens, problems and hints. **Start here when something does not work.** |
| `tailremote start`, `stop` | Starts or stops the host |
| `tailremote direct on`, `off` | Turns Direct Network on or off |
| `tailremote update` | Looks for a new version of this build and installs it |
| `tailremote login status` | Shows if login is on |
| `tailremote login code` | Makes a code for one sign-in. The user runs it, because the code opens the computer |
| `tailremote wake <computer>` | Wakes another computer in the network |
| `tailremote --help` | Shows all commands of this system |

Do not change `settings.json` or the login files by hand.

## Update

`tailremote update` and the button **Update** work while login is on, and login stays on. From another device the user must be connected over Tailscale and have signed in within the last 5 minutes.

- Windows without Remote Unlock asks for administrator rights on the computer itself. Somebody must answer there within 2 minutes.
- Linux asks for the `sudo` password in a terminal window on the computer.
- If the new version does not run, Mac and Windows go back to the old one within 3 minutes. Linux does not. Before you update a computer that is far away, make sure that there is a second way into it, for example SSH.

## When something does not work

- **The page does not open.** Check on the computer that `tailremote status` shows an address. Over Tailscale, both devices must be connected, and the access rules must allow TCP 7443.
- **The page opens, but the picture does not come.** Video uses UDP. The Tailscale rules or a firewall must also allow UDP from the device to the computer.
- **Slow, or the page says that the connection is relayed.** Run `tailscale status` and `tailscale netcheck`. Look for a proxy or another VPN on the computer first, then for IPv6, and only then at the router. **Data Saver** on the page needs less bandwidth.
- **Keys do not reach the computer.** Try a private window of the browser. An extension can catch keys.
- **Safari says that the connection is not private.** Read the text below the title first. [docs/login.md](docs/login.md) explains the message about iCloud Private Relay.
- **The sign-in is refused.** After 5 wrong tries, wait one minute. A sign-in ends after 30 days without use.
- **No picture on a Mac.** Check the permission for screen recording in the system settings.
- **Linux with GNOME or KDE.** The desktop asks once for permission on the computer itself.

## Report a fault

1. Look for the same fault in `https://github.com/vietairs/tailremote-login/issues`.
2. Show the user the text of the report before you send it. Take out passwords, codes, network addresses, the names of computers and people, and everything after `?token=` or `#code=` in an address. Attach no memory dumps.
3. A security problem does not belong in a public issue. See [SECURITY.md](SECURITY.md).

Do not report faults of this build to the original project.
