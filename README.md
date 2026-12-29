Unofficial build of TailRemote with a login. Not made, checked or supported by Lewis Orton. Original project: <https://github.com/LewisOrton/tailremote>.

# TailRemote with a login

TailRemote is a small remote desktop host for macOS, Windows and Linux (Wayland). A browser on another device shows and controls the computer, over Tailscale or a local network. Lewis Orton wrote it and licenses it under [AGPL-3.0](LICENSE).

This is a changed version. The app is still called "TailRemote", and its version numbers end in `-login.` and a number, for example `2.5.1-login.1`.

## What is changed

The changes began on 2026-12-24. The main ones:

- **A login.** The computer can ask for a password, a one-time code or a passkey before anybody sees or controls it. It is **off** until you set a password on the computer itself. See [Login](docs/login.md).
- **Our own updates.** This version installs updates only from the releases of this repository, and login stays on.
- **Fixes for phones and tablets,** for example when you come back from another app.

[CHANGELOG.md](CHANGELOG.md) lists the changes of each version. Entries with `-login.` in the number are ours. The others come from the original project.

## Install

1. Open the [releases](https://github.com/vietairs/tailremote-login/releases) and download the file for your computer, and `SHA256SUMS.txt` from the same release.

   | System | File |
   | --- | --- |
   | Mac with Apple silicon, macOS 14 or later | `TailRemote-<version>-arm64.dmg` |
   | Mac with Apple silicon, macOS 13 | `TailRemote-<version>-arm64.zip` |
   | Windows 10 or 11, 64-bit Intel or AMD | See [Windows files](#windows-files) |
   | Ubuntu 24.04 or later, Debian 13 or later | `tailremote_<version>_amd64.deb`, or `_arm64.deb` when the release has one |
   | Arch Linux, Omarchy | `tailremote-<version>-1-x86_64.pkg.tar.zst` (with `_` for the `-` in the version, for example `tailremote-2.5.1_login.1-1-x86_64.pkg.tar.zst`) |

2. [Compare the SHA-256](#compare-the-sha-256). Do not install a file that does not match.
3. Install it:
   - **Mac:** open the file and put `TailRemote.app` into the folder Applications.
   - **Windows:** run the installer. Or extract the `.zip` into a folder of your own and run `TailRemote.exe`.
   - **Ubuntu, Debian:** `sudo apt install ./tailremote_<version>_amd64.deb`, then `systemctl --user enable --now tailremote-host.service`
   - **Arch:** `sudo pacman -U ./tailremote-<version>-1-x86_64.pkg.tar.zst`, also with `_` for the `-` in the version, then the same `systemctl` command
4. Turn the login on. Run this on the computer that you want to control:

   ```sh
   tailremote login set-password
   ```

   On a Mac, the command is inside the app: `/Applications/TailRemote.app/Contents/MacOS/TailRemote login set-password`.

This version takes the place of the original TailRemote on the same computer. Do not install the original over it: the original has no such login.

Install Tailscale first if you want to use it. If Tailscale is missing and no setting is saved, TailRemote opens Direct Network by itself. Direct Network uses HTTP without encryption. Use it only in a network that you trust.

### Windows files

| | Installer | Portable copy |
| --- | --- | --- |
| Signed with our own certificate | `TailRemote-<version>-windows-x64-selfsigned-setup.exe` | `TailRemote-<version>-windows-x64-selfsigned.zip` |
| No signature | `TailRemote-<version>-windows-x64-setup.exe` | `TailRemote-<version>-windows-x64.zip` |

Each release has two Windows sets with the same program. The files with `-selfsigned` in the name are signed with our own certificate. Take them if you trust that certificate on your computer. The files without it have no signature. Take them if you do not want files from a certificate that Windows does not know. Updates always bring the signed files, also to a copy that was installed without a signature.

The [Windows guide](windows/README.md) says more about the certificate and about use without administrator rights.

### Compare the SHA-256

The SHA-256 is a fingerprint of a file. It shows that your download is the same file as the one in the release. Run the command in the folder with the download and `SHA256SUMS.txt`:

| System | Command | Good result |
| --- | --- | --- |
| Mac | `shasum -a 256 --ignore-missing -c SHA256SUMS.txt` | The name of the file and `OK` |
| Linux | `sha256sum --ignore-missing -c SHA256SUMS.txt` | The name of the file and `OK` |
| Windows, in PowerShell | `Get-FileHash .\<file>` | The same letters and digits as in `SHA256SUMS.txt`. Upper and lower case do not matter |

## Updates

TailRemote asks GitHub if there is a new version. **So GitHub sees the network address of your computer.** Nothing is installed until somebody presses **Update** or runs `tailremote update`.

The list of new versions is signed. TailRemote installs a file only if the signature is right and the SHA-256 of the file is the one in the list.

**Who can update while login is on:** a person at the computer, and a person on another device over Tailscale who signed in within the last 5 minutes. A device on the local network cannot.

**From another device:**

- **Mac:** the update needs nobody at the computer, if the account that runs TailRemote may change the app. If it may not, TailRemote refuses the update and nothing changes.
- **Windows:** the update needs nobody at the computer when Remote Unlock is installed, and for the portable copy. Without Remote Unlock, Windows asks for administrator rights on the computer itself. Somebody must answer there within 2 minutes. If nobody does, nothing changes and you can try again.
- **Linux:** the update opens a terminal window on the computer. Somebody must type the password for `sudo` there, and on Arch also confirm the installation. The other device can only start it.

On a Windows computer with Remote Unlock that several people share, only the account that turned login on, or an administrator, can start the update while login is on.

**If the new version does not run,** Mac and Windows put the old one back by themselves. This takes up to 3 minutes. **Linux does not do this.** Before you update a computer that is far away, have a second way into it, for example SSH.

## Other connections

If you use the page in another language than English, your browser gets most translations from the server of the original project, `dl.tailremote.com`. That server can see the address of your page. Over Tailscale, this address contains the name of your computer.

The virtual display on Windows is optional. If you ask for it, TailRemote downloads its driver from GitHub (`VirtualDrivers/Virtual-Display-Driver`), or from `dl.tailremote.com` if GitHub does not work.

## Source code

The licence gives you the right to the source of each version. The source of version `<version>` is in this repository under the tag `v<version>`, for example `v2.5.1-login.1`. The page of each release links to it, and so does the page of TailRemote itself. [SOURCE.txt](SOURCE.txt) says which version you are looking at and on which version of the original project it is based.

The files in `contract/` are test files. [contract/LICENSE](contract/LICENSE) says that you may also use them under AGPL-3.0. Licences of other parts are in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

## Build it yourself

[docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) has the commands for all three systems and for the tests. There is more in the guides for [Windows](windows/README.md) and [Linux](linux/README.md).

## Help and faults

- Something does not work: open an [issue here](https://github.com/vietairs/tailremote-login/issues), not in the original project. The page can copy a report for an AI agent. The agent finds its instructions in [SKILL.md](SKILL.md).
- You found a security problem: see [SECURITY.md](SECURITY.md). Do not write it into a public issue.
