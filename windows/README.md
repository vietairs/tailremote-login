# Windows host

Each [release](https://github.com/vietairs/tailremote-login/releases) has four Windows files:

| | Installer | Portable copy |
| --- | --- | --- |
| Signed with our own certificate | `TailRemote-<version>-windows-x64-selfsigned-setup.exe` | `TailRemote-<version>-windows-x64-selfsigned.zip` |
| No signature | `TailRemote-<version>-windows-x64-setup.exe` | `TailRemote-<version>-windows-x64.zip` |

The two sets have the same program. The files with `-selfsigned` in the name are signed with our own certificate. Take them if you trust that certificate on your computer. The files without it have no signature. Take them if you do not want files from a certificate that Windows does not know. Updates always bring the signed files, also to a copy that was installed without a signature.

Run the installer, or extract the portable `.zip` and run `TailRemote.exe` in the signed-in desktop session. Install Tailscale, connect it to the tailnet and enable HTTPS (or switch to LAN / VPN mode). The native Win32 panel uses the Windows system libraries. The tray menu opens the panel or quits the host. Use the HTTPS address shown in the panel on another tailnet device.

The installer window ticks **Remote Unlock** by default. Untick it unless you need it. If Tailscale is not installed and no setting is saved, the host turns on LAN / VPN mode (Direct Network, plain HTTP on TCP `7444` by default) by itself and saves that choice. See [SECURITY.md](../SECURITY.md).

An uninstall keeps the settings, the password, the passkeys and the signed-in devices in `%ProgramData%\TailRemote`. A later installation uses them again, and login is then still on. To remove them too, delete that folder as administrator after the uninstall.

## Run without administrator rights

The installer works for the whole computer and always asks for administrator rights. The `.zip` needs no installation. For the signed copy, write `-selfsigned.zip` in place of `.zip`:

1. Compare the file with `SHA256SUMS.txt` from the same release: `Get-FileHash .\TailRemote-<version>-windows-x64.zip`
2. Only if it matches, clear the download mark: `Unblock-File .\TailRemote-<version>-windows-x64.zip`
3. Extract the zip to a folder of your own and run `TailRemote.exe`.

TailRemote may ask for administrator rights to add a firewall rule. You can decline, but direct connections may then fail or be slower. Remote Unlock always needs administrator rights, and without it you cannot control windows that run as administrator. A computer managed by an organization can still block the program.

## Trust the self-signed files

The files with `-selfsigned` in the name are signed with our own certificate. No Windows computer trusts it until you add it, and a signature from it proves only that the file came from the holder of that key. You do not need to add it: compare the SHA-256 instead.

To add it, take the certificate from the signed program. Get the thumbprint from a source other than the download page if you can, and compare it before you run `certutil`:

```powershell
$certificate = (Get-AuthenticodeSignature .\TailRemote.exe).SignerCertificate
$certificate.Thumbprint
Export-Certificate -Cert $certificate -FilePath .\tailremote-signing.cer
certutil -user -addstore Root .\tailremote-signing.cer
Get-AuthenticodeSignature .\TailRemote.exe | Format-List Status, SignerCertificate
```

`certutil -user` changes only your own account and needs no administrator rights. Windows shows a warning and you choose **Yes**. SmartScreen and administrator prompts can still warn. To remove the trust, run `certutil -user -delstore Root <thumbprint>`.

Add the certificate only on your own computers: your account then trusts every program signed with that key. A copy that runs with a trusted signature accepts only updates that are signed with a trusted certificate of the same name.

## Command-line build

Use PowerShell, CMake 3.24+, Visual Studio 2022 C++ Build Tools with the target architecture and a recent Windows 10/11 SDK. The IDE is optional. The build script downloads the Mbed TLS source, checks its SHA-256 hash and builds it under `tailrtc/.deps`. Other intermediate files go under `%LOCALAPPDATA%\TailRemoteBuild` (change this with `-Cache`).

```powershell
.\windows\build.ps1 -Architecture x64
```

No MSYS2, MinGW, or FFmpeg toolchain is required - hardware encoding uses native Windows Media Foundation directly with zero third-party DLLs, and media transport uses the in-tree C TailRTC core.

The host advertises hardware H.265 (HEVC Main Level 5.2) alongside H.264 when a low-latency hardware HEVC encoder is verified at startup, and selects the requested or preferred codec at session startup. It samples encoders available on the capture adapter, tests other adapters when the local choices miss the frame deadline, and falls back to H.264 (with software Media Foundation as last resort) when hardware HEVC is unavailable. The browser can receive WASAPI loopback audio via TailOpus (in-tree RFC 6716 CELT encoder). Encoder availability depends on the GPU driver and installed media components. Windows N editions require the appropriate media components. Desktop Duplication provides the main capture path. The optional monitor/window capture fallback uses Windows Graphics Capture interop available from Windows 10 version 1903. In Display, choose a supported physical resolution or match the viewer's pixel dimensions. Windows keeps the current DPI scaling. Restore returns to the original mode, and closing the last viewer restores temporary changes after a three-second grace period. Virtual displays are supported via 1-click guided installation of the open-source Windows Virtual Display Driver (with Cloudflare R2 mirror and SHA-256 verification).

## Login

The login works as on the Mac (see [docs/login.md](../docs/login.md)) and is off until you run `tailremote login set-password`. Its files are in the folder of `settings.json`.

With Remote Unlock the host runs as SYSTEM, so the login files are in `%ProgramData%\TailRemoteLogin` instead, which only SYSTEM and administrators may open. Turning Remote Unlock on or off moves them, and login stays on. When it goes off, the settings and the login files go to the person who is signed in at the computer. If nobody is, they go to the person who had them when Remote Unlock went on. If they cannot be moved, Remote Unlock does not change, TailRemote says so and runs again as before. If the folder is missing or another account could change it, the host refuses remote access until you run `tailremote login reset` as administrator. Only the account that turned login on, or an administrator, may change the login on this computer.

## Tests

Pass `-UnitTests` (or `-Tests`) when building to compile the Windows CTest unit test suite, then run `ctest` from the build directory:

```powershell
.\windows\build.ps1 -Architecture x64 -UnitTests
python -m pip install -r windows/requirements-release.txt
ctest --test-dir "$env:LOCALAPPDATA\TailRemoteBuild\build-x64" -C Release --output-on-failure
```

The tests `test_login_store`, `test_login_gate`, `test_login_host`, `test_login_passkey` and `test_login_service` run the login with temporary folders. They never read or change the login or the settings of the computer. `test_login_service` tests Remote Unlock without a service. It needs administrator rights. Without them CTest reports it as skipped, or as failed on GitHub.

`test_setup_folder` starts the real setup program with a small payload that only looks at its folder and ends, so it installs nothing.

`test_package_payload` needs the Python package from `windows/requirements-release.txt`. `test_wheel` moves the real mouse wheel, so it passes only in a session with a desktop and fails over SSH.

Pass `-HttpTests` to build `tailremote-http-test.exe` for the raw TCP HTTP contract suite in `tests/windows/test_http_contract.py`. Pass the built file to the suite with `--host`, because its default path is a different build directory (see [tests/windows/README.md](../tests/windows/README.md)).

To run the native Win32 panel UI smoke test in an interactive Windows session, run `tests/gui/windows_ui_smoke.ps1`.
