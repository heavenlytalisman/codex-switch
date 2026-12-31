<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/header-light.png">
    <img src="assets/readme/header-dark.png" width="100%" alt="Codex Switch">
  </picture>
</h1>

<p align="center">
  Compare Codex limits and reset times, then switch accounts on Windows and Linux.
</p>

<p align="center">
  <a href="https://github.com/heavenlytalisman/codex-switch/releases/latest"><strong>Download</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#install-on-linux">Linux</a> ·
  <a href="#usage-and-alerts">Usage</a> ·
  <a href="#settings">Settings</a> ·
  <a href="#build-from-source">Build from source</a>
</p>

<p align="center">
  <img src="assets/readme/accounts-light.png" width="47%" alt="Light theme showing Studio, Personal and Research with their remaining five-hour and weekly limits">
  &nbsp;
  <img src="assets/readme/accounts.png" width="47%" alt="Dark theme showing the same accounts, with Studio active and 14% left in its five-hour window">
  <br>
  <sub>Sample accounts in light and dark mode</sub>
</p>

## Quick start

### Install on Windows

Install Codex for Windows first. Then choose how to run Codex Switch.

- **Installer** — Run `codex-switch-setup-*.exe` from the [latest release](https://github.com/heavenlytalisman/codex-switch/releases/latest) to install for your Windows account and add a Start menu shortcut.
- **Standalone** — Download [`codex-switch.exe`](https://github.com/heavenlytalisman/codex-switch/releases/latest/download/codex-switch.exe) and run it directly.

<details>
<summary>Install with PowerShell</summary>

The [install script](install.ps1) downloads the latest executable to `%LOCALAPPDATA%\Programs\codex-switch` and adds a Start menu shortcut.

```powershell
irm https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.ps1 | iex
```

</details>

### Install on Linux

Install the Codex CLI first (`codex` on `PATH` or via `CODEX_CLI_PATH`). Then install the prebuilt x86_64 binary to `~/.local/bin/codex-switch` with a desktop launcher:

```bash
curl -fsSL https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.sh | bash
```

Or download [`codex-switch-linux-x86_64`](https://github.com/heavenlytalisman/codex-switch/releases/latest/download/codex-switch-linux-x86_64) directly and run `chmod +x codex-switch-linux-x86_64 && ./codex-switch-linux-x86_64`.

<details>
<summary>Optional runtime packages by distribution (encrypted keyring &amp; desktop notifications)</summary>

Codex Switch uses `libsecret` (`secret-tool`) for encrypted keyring storage when available (falling back to `0600` files in `~/.local/share/codex-switch/vault`), `notify-send` for low-quota alerts, `curl` for subscription dates, and `xdg-open` for browser sign-in.

- **Debian / Ubuntu / Linux Mint / Pop!_OS / Kali**
  ```bash
  sudo apt update && sudo apt install -y curl libsecret-tools libnotify-bin xdg-utils
  ```
- **Fedora / RHEL / Rocky / AlmaLinux**
  ```bash
  sudo dnf install -y curl libsecret libnotify xdg-utils
  ```
- **Arch / Manjaro / EndeavourOS / CachyOS**
  ```bash
  sudo pacman -S --needed curl libsecret libnotify xdg-utils
  ```
- **openSUSE (Tumbleweed / Leap)**
  ```bash
  sudo zypper install -y curl libsecret-tools libnotify-tools xdg-utils
  ```
- **Alpine** *(build from source for musl)*
  ```bash
  sudo apk add curl libsecret libnotify xdg-utils
  ```
- **Void Linux**
  ```bash
  sudo xbps-install -Sy curl libsecret libnotify xdg-utils
  ```
- **Gentoo**
  ```bash
  sudo emerge --ask net-misc/curl app-crypt/libsecret x11-libs/libnotify x11-misc/xdg-utils
  ```
- **NixOS**
  ```bash
  nix-shell -p curl libsecret libnotify xdg-utils
  ```

</details>

### Switch accounts

1. **Save your first login.** If Codex is signed in, choose **Save current account**. Otherwise, choose **Add account** → **Sign in with browser**.
2. **Add another account.** Choose **Add** → **Sign in with browser**. Codex stays open while you sign in. Leave **Profile ID** blank to keep [workspaces that share an email](#add-and-manage-profiles) separate.
3. **Check the limits.** Compare the remaining five-hour and weekly allowances and their reset times on **Accounts**.
4. **Save your work, then choose Switch.** If Codex is open, Codex Switch restarts it with the selected login. The **Active** checkmark moves when the switch succeeds.

Local chats stay on this PC. [Saved logins](#how-it-works) live in Windows Credential Manager.

<details>
<summary>Browser sign-in or usage checks can't find Codex</summary>

Both features need `codex.exe`. Codex Switch looks for it in the Codex installation and on `PATH`. To use another copy, set `CODEX_CLI_PATH` to its full path.

</details>

## Usage and alerts

Each bar shows the **remaining** allowance. In the screenshot, Studio has 14% left in its **5h** window, which resets in 36 minutes. Personal has 86% left. The **7d** bar tracks the weekly allowance separately.

**Refresh** checks all saved accounts. Automatic checks run every five minutes by default. While new readings load, you’ll see the previous values or gray placeholders for a first reading. **0% left** means the allowance is exhausted. Missing limits are labeled separately.

- **Low-quota alert** applies to the active account. Windows notifies you when either allowance reaches the threshold or falls below it. Choose **10%**, **20%** (default), **30%** or **Off** in [Settings](#settings).
- **Use expiring reset credits** is off by default. If enabled, a refresh can spend reset credits expiring within ten minutes on **any saved account**. Profiles show subscription dates, past-due status, reset credits and credit balances when available.

### System tray

**Closing the window keeps Codex Switch running by default.** Click the tray icon to reopen it, hover to see the active account’s limits or right-click for **Refresh usage** and **Quit**.

<p align="center">
  <img src="assets/readme/tray.png" width="450" alt="Tray defaults with the icon and close to tray on, start minimized off and low-quota alerts at 20%">
</p>

Turn on **Start minimized to tray** to launch without opening the window. Turning off **Show system tray icon** disables both window options and alerts while preserving your choices.

## Add and manage profiles

Use **Add → Save current login** to save the login Codex is already using. A failed save keeps your entries. Use **Manage** to reorder profiles, rename them, add notes or remove a saved login from this PC.

<p align="center">
  <img src="assets/readme/add.png" width="365" alt="Add account with optional profile ID, display name and note, plus browser and current login options">
  &nbsp;
  <img src="assets/readme/manage.png" width="365" alt="Manage profiles with reorder arrows, Rename, Note and Delete controls">
</p>

**Shared email addresses.** Leave **Profile ID** blank for automatic naming. When two profiles share a name and email, the account list and delete confirmation show the saved ID. If you enter an existing ID, the form identifies the login you’re about to replace.

**Keyboard controls.** Focus a shortened name or email with <kbd>Tab</kbd> or hover over it to see the full value. In **Rename** and **Note**, <kbd>Enter</kbd> saves and <kbd>Esc</kbd> cancels. Focus returns to the button you used. After deletion, focus moves to a nearby profile or **Add** if the list is empty.

## Settings

Select the gear on **Accounts** to change [usage alerts](#usage-and-alerts), [tray behavior](#system-tray), theme or interface scale. Changes save automatically. [View all default settings](assets/readme/settings.png).

### Light and dark themes

In **Settings → Theme**, choose **Light** or **Dark** to keep a fixed appearance, or **System** to follow Windows. Codex Switch starts in **Dark** by default.

### Appearance and shortcuts

For smaller screens, reduce **Interface scale** from 100% to 90%, 85% or 80%. You can also resize the window from 450 × 560 down to 380 × 360. In **Add account**, both actions stay visible while you scroll the fields.

<p align="center">
  <img src="assets/readme/appearance.png" width="450" alt="Theme and interface scale controls with Dark and 100% selected. Smaller sizes are 80%, 85% and 90%.">
</p>

| Shortcut | Action |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>-</kbd> | Reduce the interface by one step |
| <kbd>Ctrl</kbd> + <kbd>+</kbd> or <kbd>Ctrl</kbd> + <kbd>=</kbd> | Enlarge the interface by one step |
| <kbd>Ctrl</kbd> + <kbd>0</kbd> | Restore 100% |

Turn off animation effects in Windows to keep refresh and switch indicators still.

## How it works

- **Saved logins.** On Windows, each saved `auth.json` snapshot lives in Windows Credential Manager under `codex-switch:<profile>` (chunked for large snapshots). On Linux, snapshots are stored in your Secret Service keyring via `secret-tool` (GNOME Keyring / KWallet) or fall back to `0600` files under `$XDG_DATA_HOME/codex-switch/vault`. Credential buffers are zeroed in memory when dropped.
- **Local preferences.** Display names, notes, profile order, the active profile ID and settings live in text files under `%LOCALAPPDATA%\codex-switch` (Windows) or `$XDG_DATA_HOME/codex-switch` / `~/.local/share/codex-switch` (Linux). Keep secrets out of profile notes.
- **Switching.** The app snapshots the current login, asks Codex to close and can force-close remaining processes after one second. It replaces `auth.json` in `CODEX_HOME` (default `~/.codex`) and preserves the `sessions` folder. On Windows it restores the Codex window and rolls back to the previous login on launch failure when available.
- **Account data.** Browser sign-in and usage checks run through `codex app-server` with an isolated temporary `CODEX_HOME`. Subscription dates use WinHTTP on Windows and `curl -K -` (token passed via stdin, never in process arguments) on Linux.

<details>
<summary>Codex and OS integration details</summary>

| Action | Windows | Linux |
| --- | --- | --- |
| Sign in through a browser | `account/login/start` + `ShellExecuteW` | `account/login/start` + `xdg-open` |
| Read usage and reset times | `account/rateLimits/read` | `account/rateLimits/read` |
| Spend an expiring reset credit | `account/rateLimitResetCredit/consume` | `account/rateLimitResetCredit/consume` |
| Read subscription details | WinHTTP (`chatgpt.com/backend-api/subscriptions`) | `curl -K -` (`chatgpt.com/backend-api/subscriptions`) |
| Close Codex before switching | `WM_CLOSE`, then `TerminateProcess` | `SIGTERM`, then `SIGKILL` |
| Alerts &amp; tray | `Shell_NotifyIconW` (tray + balloons) | `notify-send` (desktop notifications) |

</details>

## Build from source

Codex Switch uses Rust and [eframe](https://crates.io/crates/eframe).

### Windows

Install Rust with the `stable-x86_64-pc-windows-msvc` toolchain, the MSVC C++ build tools and the Windows SDK (`rc.exe` embeds the app icon).

```powershell
git clone https://github.com/heavenlytalisman/codex-switch.git
cd codex-switch
cargo build --release --locked
.\target\release\codex-switch.exe
```

### Linux (any distribution or ARM64 / musl)

Install Rust (`rustup`) and the X11/Wayland development libraries for your distribution:

- **Debian / Ubuntu / Linux Mint / Pop!_OS / Kali**
  ```bash
  sudo apt update && sudo apt install -y build-essential pkg-config libxkbcommon-dev libwayland-dev libgtk-3-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev
  ```
- **Fedora / RHEL / Rocky / AlmaLinux**
  ```bash
  sudo dnf install -y gcc pkg-config libxkbcommon-devel wayland-devel gtk3-devel libxcb-devel
  ```
- **Arch / Manjaro / EndeavourOS / CachyOS**
  ```bash
  sudo pacman -S --needed base-devel pkgconf libxkbcommon wayland gtk3 libxcb
  ```
- **openSUSE (Tumbleweed / Leap)**
  ```bash
  sudo zypper install -y gcc pkg-config libxkbcommon-devel wayland-devel gtk3-devel libxcb-devel
  ```
- **Alpine**
  ```bash
  sudo apk add build-base pkgconf libxkbcommon-dev wayland-dev gtk+3.0-dev libxcb-dev
  ```
- **Void Linux**
  ```bash
  sudo xbps-install -Sy base-devel pkg-config libxkbcommon-devel wayland-devel gtk+3-devel libxcb-devel
  ```
- **Gentoo**
  ```bash
  sudo emerge --ask virtual/pkgconfig x11-libs/libxkbcommon dev-libs/wayland x11-libs/gtk+:3 x11-libs/libxcb
  ```
- **NixOS**
  ```bash
  nix-shell -p rustc cargo pkg-config libxkbcommon wayland gtk3 xorg.libxcb
  ```

Then build and install locally:

```bash
git clone https://github.com/heavenlytalisman/codex-switch.git
cd codex-switch
cargo build --release --locked
install -Dm755 target/release/codex-switch ~/.local/bin/codex-switch
```

### Tests

```bash
cargo test --locked
```

<details>
<summary>Optional Windows Credential Manager test</summary>

This integration test writes and deletes a test entry in Windows Credential Manager.

```powershell
cargo test --locked live_windows_credential_manager_roundtrip -- --ignored --nocapture
```

</details>

## License

[MIT](LICENSE)
