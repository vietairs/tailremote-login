# Linux host

Native C11 Wayland host with PipeWire audio, Wayland/portal capture and input, hardware HEVC/H.264 encoding (NVENC, VA-API), a software fallback for H.264 with x264 or OpenH264 (see [Software encoder](#software-encoder)), native Wayland Hub UI, clipboard sync (`wl-clipboard`), sleep inhibit, Wake-on-LAN, and in-app updates.

## Install

- **Arch Linux / Omarchy (x86_64):**
  ```sh
  sudo pacman -U tailremote-*.pkg.tar.zst
  systemctl --user enable --now tailremote-host.service
  ```
- **Ubuntu 24.04+ / Debian 13+ (amd64 / arm64):**
  ```sh
  sudo apt install ./tailremote*amd64.deb   # or tailremote*arm64.deb
  systemctl --user enable --now tailremote-host.service
  ```

Linux packages carry no signature. Before you install one, compare its SHA-256 checksum with `SHA256SUMS.txt` from the same [release](https://github.com/vietairs/tailremote-login/releases).

Enable HTTPS Certificates in your [Tailscale Admin Console](https://login.tailscale.com/admin/dns) (or switch TailRemote to **LAN / VPN** mode), then run `tailremote status` or open the Hub UI (`tailremote`) to connect.

If Tailscale is not installed and no setting is saved, the host turns on LAN / VPN mode (Direct Network, plain HTTP on TCP `7444` by default) by itself. Install Tailscale first if you want Tailscale mode only. TailRemote is made for a computer that one person uses. See [SECURITY.md](../SECURITY.md).

### Software encoder

Without a usable hardware encoder, for example in a virtual machine, the host needs the library x264 or OpenH264. Without one of them there is no picture, and `tailremote status` shows `encoder=none`.

- **Arch Linux / Omarchy:** the package does not install it. It only names `x264` as an optional dependency. Install it, then restart the host:
  ```sh
  sudo pacman -S x264
  systemctl --user restart tailremote-host.service
  ```
- **Ubuntu / Debian:** the package recommends x264 or OpenH264, and `apt` installs recommended packages by default. If you turned that off, install the x264 library of your system (`libx264-164` on Ubuntu 24.04), then restart the host with the same `systemctl` command.

## Remove

Stop the host first, as the account that runs it and without `sudo`. Then remove the package:

```sh
systemctl --user disable --now tailremote-host.service
sudo apt remove tailremote        # Arch: sudo pacman -R tailremote
```

The order matters. If you only remove the package, the host keeps running and other devices can still reach it. If that has happened, restart the computer.

The settings, the password, the passkeys and the signed-in devices stay in `~/.config/tailremote` (or in `$XDG_CONFIG_HOME/tailremote`, if you set that variable). A later installation uses them again, and login is then still on. To remove them too, delete that folder after you remove the package: `rm -r ~/.config/tailremote`. Login is then off after a new installation, until you set a password again. Copies of transferred files can also stay in `~/.cache/tailremote`. You can delete that folder too.

## Login

The login works as on the Mac (see [docs/login.md](../docs/login.md)) and is off until you run `tailremote login set-password`. Its files are in `~/.config/tailremote`. If you start the host without `HOME`, it uses the home folder of your account. Without any home folder it does not start. Run `tailremote login` as the account that runs the host, without `sudo`. If the host on the port uses other files, the command fails and says so.

## Support Matrix

### Tested by the original project

The [original project](https://github.com/LewisOrton/tailremote) says that it actively tests these environments on real x86_64 and ARM64 (`.deb`) computers. The table comes from there.

We tried this build only in x86_64 virtual machines: Ubuntu 24.04 with GNOME, and Arch Linux with Sway. There we tried the installation, the login and the update, with stand-ins for Tailscale and the phone. We have not tried Hyprland, KDE Plasma, Debian or ARM64. We cannot promise to repair every fault.

| Environment | Packaging | Capture & Input | Audio | Virtual Display | Hardware Video |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **Hyprland** (Omarchy / Arch) | `.pkg.tar.zst` | Native Wayland / wlroots | **Yes** | **Yes** | NVENC / VA-API / SW |
| **Sway** (Arch / Ubuntu / Debian) | `.pkg.tar.zst` / `.deb` | Native Wayland / wlroots | **Yes** | **Yes** | NVENC / VA-API / SW |
| **GNOME Wayland** (Ubuntu 24.04+ / Arch) | `.deb` / `.pkg.tar.zst` | `xdg-desktop-portal` + PipeWire | **Yes** | **Yes**¹ | NVENC / VA-API / SW |
| **KDE Plasma 6 Wayland** (Arch / Ubuntu / Debian) | `.pkg.tar.zst` / `.deb` | `xdg-desktop-portal` + PipeWire | **Yes** | **Yes**² | NVENC / VA-API / SW |

<sub>¹ GNOME virtual displays use `xdg-desktop-portal` with live Match Screen resize; requires a one-time local approval (remembered automatically) and an active unlocked session.</sub><br />
<sub>² KDE virtual displays require Plasma 6.5+ (live Match Screen resize requires Plasma 6.8+) and a one-time local approval (remembered automatically).</sub><br />
<sub>System audio uses PipeWire across all supported sessions. Display wake (DPMS) works on Hyprland and Sway; sleep inhibit works everywhere.</sub>

### Best-Effort

May work via standard Wayland protocols, without per-compositor guarantees:

- Other Wayland compositors implementing `xdg-desktop-portal` (`ScreenCast` + `RemoteDesktop`) + PipeWire, or standard `wlroots` screencopy / virtual-pointer / virtual-keyboard protocols (e.g. Niri, River, COSMIC).
- Other Linux distributions (e.g. Fedora, NixOS, openSUSE) built from source with CMake + Ninja.

### Not Supported

- **X11 sessions** (Wayland only; if you need X11, there is an unofficial community fork at [iamcheyan/tailremotex11](https://github.com/iamcheyan/tailremotex11), which is third-party and not maintained or endorsed by TailRemote).
- Legacy distributions without PipeWire and `xdg-desktop-portal`.

## Requesting New Distros or Compositors

Something does not work, or you have a question about another distribution, package format, Wayland compositor or processor: open an [issue here](https://github.com/vietairs/tailremote-login/issues), not in the original project.

## Build from source

Requires CMake 3.20+, Ninja, pkg-config, a C11 compiler, Wayland development headers (`wayland-protocols`), DRM headers (`libdrm-dev` / `libdrm`), OpenSSL (`libssl-dev` / `openssl`), and PAM headers (`libpam0g-dev` / `pam`). Install PipeWire (`libpipewire-0.3-dev`) for audio/portal capture and `libsystemd` (`libsystemd-dev`) for `xdg-desktop-portal` support, plus `libei` (`libei-dev`) for virtual display input (`libxkbcommon`, `libcurl`, Cairo, Pango and `wl-clipboard` are runtime dependencies):

```sh
cmake -S linux -B linux/build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build linux/build
```

Run the C contract test suite with:

```sh
ctest --test-dir linux/build --output-on-failure
```
