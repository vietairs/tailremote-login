# Development

How to build TailRemote from source and test it.

## Build from source

The build commands below write to `linux/build` and similar folders. Git does not ignore `linux/build`, `build-linux` or `build-tailrtc`, so do not stage them.

### macOS

Requires Apple silicon, macOS 13.0 or later, the Xcode Command Line Tools (Swift 5.10 or later) and CMake.

```sh
./tailrtc/scripts/build_mbedtls_min.sh   # first build only: downloads and builds Mbed TLS
./macos/install.sh
open ~/Applications/TailRemote.app
```

The Mbed TLS step is needed on a fresh clone because [`macos/build.sh`](../macos/build.sh) does not run it. [`macos/Package.swift`](../macos/Package.swift) looks for the library in `tailrtc/.deps/mbedtls-min` first, then for a Homebrew copy of Mbed TLS 3.

[`macos/install.sh`](../macos/install.sh) copies the app to `~/Applications` and links the `tailremote` command. The link goes in `/opt/homebrew/bin` when that folder is writable, otherwise in `~/.local/bin`.

Settings are stored in `~/Library/Application Support/TailRemote/settings.json`.

### Windows

Requires CMake 3.24 or later and the Visual Studio 2022 C++ Build Tools.

```powershell
.\windows\build.ps1 -Architecture x64
```

See [windows/README.md](../windows/README.md) for the full setup and the test switches.

### Linux

```sh
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build linux/build
ctest --test-dir linux/build --output-on-failure
```

Linux uses the system OpenSSL 3, so it does not need the Mbed TLS step. See [linux/README.md](../linux/README.md) for the required packages. The exact package lists for Arch and Ubuntu are in [`release.yml`](../.github/workflows/release.yml).

### Version number of a local build

The checked-in default version is `2.0.0` on all three systems, not the current release number. A release sets the real version. A local build therefore reports `2.0.0` unless you change it:

- **macOS:** `CFBundleShortVersionString` in [`macos/Packaging/Info.plist`](../macos/Packaging/Info.plist)
- **Windows:** the `-Version` option of `build.ps1`
- **Linux:** `-DTAILREMOTE_VERSION=<version>` when running CMake

This matters for updates: a build that reports `2.0.0` offers every newer release, also one that is older than your source.

## Tests

Run the commands for each area that you changed, from the top folder of the source. The Linux commands are above, and the Windows commands are in [windows/README.md](../windows/README.md#tests).

**Web page** (`web/`). The last command needs Chrome or Chromium:

```sh
python3 scripts/minify-web.py --check
node --test tests/*.test.mjs
python3 tests/web_smoke.py
```

**Media engine** (`tailrtc/`). Add `-DTAILRTC_CRYPTO_BACKEND=openssl` for the build with OpenSSL:

```sh
./tailrtc/scripts/build_mbedtls_min.sh
cmake -S tailrtc -B build-tailrtc -DTAILRTC_BUILD_TESTS=ON -DTAILRTC_ENABLE_SANITIZERS=ON
cmake --build build-tailrtc --parallel
ctest --test-dir build-tailrtc --output-on-failure
```

**macOS host**:

```sh
./tailrtc/scripts/build_mbedtls_min.sh
swift test --package-path macos --filter HostHTTPServerTests
python3 -S -m unittest -v tests/macos/test_release_contract.py
```

**Linux packages**, on any system:

```sh
python3 tests/linux/test_deb_packaging_contract.py
```

The checks below need more tools or a running host.

### Extra tools for packaging

The web minifier needs terser 5.44.1, and uses esbuild when it is installed. [`windows/release.ps1`](../windows/release.ps1) installs the Python package `zopfli` from [`windows/requirements-release.txt`](../windows/requirements-release.txt). [`macos/release.sh`](../macos/release.sh) uses `zopfli` when it is there, and makes a larger `.zip` without it.

### Test against a running host

[`tests/e2e/release_smoke.py`](../tests/e2e/release_smoke.py) opens a running host in headless Chrome and checks page loading, video, sound, input and the command line. It needs Python 3 and Chrome, and no extra Python packages.

```sh
python3 tests/e2e/release_smoke.py --url https://<host>.ts.net:7443 --skip-audio-tone
```

Run it with `--help` for the other options. `--clipboard` changes the clipboard on the host.

### Passkeys on real devices

[`tests/manual/login_probe.py`](../tests/manual/login_probe.py) serves a small page that saves and uses a passkey. It shows whether a phone, tablet or security key works with a given address. See [login.md](login.md#try-passkeys-on-a-real-device).

`release_smoke.py` has no way to sign in, so turn login off on the host before you run it.

### Interface smoke tests

| System | Script | Needs |
| --- | --- | --- |
| macOS | [`tests/macos/ui_smoke_fuzz.py`](../tests/macos/ui_smoke_fuzz.py) | An app built with `TAILREMOTE_UI_TEST=1 ./macos/build.sh --release` |
| Windows | [`tests/gui/windows_ui_smoke.ps1`](../tests/gui/windows_ui_smoke.ps1) | A signed-in desktop session |
| Linux | [`tests/linux/test_linux_panel_smoke_fuzz.py`](../tests/linux/test_linux_panel_smoke_fuzz.py) | A built `tailremote` program, passed with `--bin` |

The release workflow runs the macOS script and [`windows_panel_render.ps1`](../tests/gui/windows_panel_render.ps1), which runs the Windows script and also saves pictures of the window. No workflow runs the Linux one.
