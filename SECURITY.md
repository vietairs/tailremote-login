Unofficial build of TailRemote with a login. Not made, checked or supported by Lewis Orton. Original project: <https://github.com/LewisOrton/tailremote>.

# Security

## Report a problem

**Please report it privately, and to this repository:** [report a vulnerability](https://github.com/vietairs/tailremote-login/security/advisories/new). Do not write it into a public issue. Do not send it to the original project, because this version is changed.

Write which version and system you use, what happens, and how to repeat it. Take out passwords, one-time codes, network addresses and the names of your computers.

This is a small project without a company behind it. There is no reward, and we cannot promise a time for the answer.

## Which versions get repairs

Only the newest [release](https://github.com/vietairs/tailremote-login/releases). A repair is a new version with a higher number.

## How access works

| Way in | Protection |
| --- | --- |
| Tailscale | HTTPS. The access rules of your Tailscale network decide which devices reach the computer. |
| Direct Network (local network or VPN) | A six-character code. **HTTP without encryption.** Somebody who can watch the network can read the code. Use it only in a network that you trust, and never open its port to the internet. |
| Either one with login on | A password, a one-time code or a passkey as well. The six-character code then opens nothing. Passkeys work only over Tailscale. |

A device that is let in can do everything that a person at the computer can do.

Things to know before you use it:

- **Login is off until you set a password.** Until then, each device that your Tailscale rules let through can control the computer without a question. See [Login](docs/login.md).
- **Direct Network can open by itself.** This happens when Tailscale is not installed and no setting is saved. Check it in the app.
- **Remote Unlock** gives control of the lock screen, and on Windows also of the questions for administrator rights. The Windows installer ticks it for you. Untick it if you do not need it.
- TailRemote is made for a computer that one person uses.
- Requests from the public internet through Tailscale Funnel are refused.

## Updates

- The list of new versions is signed. The two public keys are part of the program. A list without a right signature is refused, and then nothing is downloaded.
- A file is installed only if its SHA-256 is the one in the signed list, and only from the releases of this repository.
- Only a newer version is accepted.
- The Mac app is signed with an Apple Developer ID and checked by Apple. One Windows set is signed with our own certificate, which Windows does not know. The other Windows set and the Linux packages have no signature, so compare their SHA-256. The [README](README.md#compare-the-sha-256) says how.
- TailRemote asks GitHub for the list. GitHub sees the network address of your computer.
