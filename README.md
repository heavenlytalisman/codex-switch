<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/header-light.png">
    <img src="assets/readme/header-dark.png" width="100%" alt="Codex Switch">
  </picture>
</h1>

<p align="center">
  Switch Codex and Antigravity profiles on Windows and Linux. Compare Codex limits and reset times.
</p>

<p align="center">
  <a href="https://github.com/heavenlytalisman/codex-switch/releases/latest"><strong>Download</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#antigravity">Antigravity</a> ·
  <a href="#usage-and-alerts">Usage</a> ·
  <a href="#settings">Settings</a> ·
  <a href="#command-line">CLI</a> ·
  <a href="#build-from-source">Build</a>
</p>

<p align="center">
  <img src="assets/readme/codex-tab.png" width="47%" alt="Codex in dark mode with five-hour and weekly limits for Studio, Personal and Research">
  &nbsp;
  <img src="assets/readme/antigravity-tab.png" width="47%" alt="Antigravity in light mode with Personal active and last-used times for Studio and Research">
  <br>
  <sub>Sample profiles in dark and light mode. Each app keeps its own active account.</sub>
</p>

## Quick start

Choose [Windows](#install-on-windows) or [Linux](#install-on-linux), then set up [Codex](#switch-accounts) or [Antigravity](#antigravity).

### Install on Windows

Install Codex for Windows if you plan to switch Codex accounts. Choose either download below.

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

For Codex, install the Codex CLI first. Put `codex` on your `PATH` or set `CODEX_CLI_PATH` to the executable. The installer adds the x86_64 binary to `~/.local/bin` and creates a desktop launcher.

```bash
curl -fsSL https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.sh | bash
```

Or download [`codex-switch-linux-x86_64`](https://github.com/heavenlytalisman/codex-switch/releases/latest/download/codex-switch-linux-x86_64) directly and run `chmod +x codex-switch-linux-x86_64 && ./codex-switch-linux-x86_64`.

<details>
<summary>Runtime packages by distribution</summary>

Install `secret-tool` for keyring storage, `notify-send` for desktop alerts, `curl` for subscription dates and `xdg-open` for browser sign-in. See [how logins are stored](#how-it-works) if the keyring is unavailable.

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

1. **Save your Codex login.** Choose **Save current account** if you’re already signed in. Otherwise, choose **Add account → Sign in with browser**.
2. **Add a second account.** Choose **Add → Sign in with browser**. Leave **Profile ID** blank to keep [workspaces that share an email](#add-and-manage-profiles) separate.
3. **Compare limits** on **Accounts**. Each bar shows how much usage remains and when it resets.
4. **Save your work, then choose Switch.** Codex Switch closes running Codex processes and replaces the active login. Your local sessions stay in place.

On Windows, Codex Switch reopens the desktop app when it can find it. On Linux, start Codex again yourself or set `CODEX_APP_CMD` to the executable you want to launch after switching.

<details>
<summary>Browser sign-in or usage checks can’t find Codex</summary>

Both features use the Codex CLI. If automatic detection fails, set `CODEX_CLI_PATH` to the full path of `codex.exe` on Windows or `codex` on Linux, then reopen Codex Switch.

</details>

## Antigravity

Choose **Settings → Show Antigravity tab** if the tab is missing. Codex Switch can show it automatically when it detects an existing installation or profile data. Selecting a tab changes the list you’re viewing without switching accounts.

**Windows** supports saving and restoring Antigravity logins. Install Antigravity in its default location under `%LOCALAPPDATA%\Programs\Antigravity`.

1. Open the **Antigravity** tab. Choose **Save current account** if a login is detected, or **Launch Antigravity to sign in** if you’re signed out. If you already see a profile list, use **Add → Save current login**.
2. To add another login, save the current one and close Antigravity. Choose **Add → Clear live login & add new** (**Add another…** in a compact window). Confirm **Clear login** to sign out. Your saved profiles stay available.
3. Sign in through Antigravity, then close it with Codex Switch still running to save the login. Choose **Switch** to reopen a saved profile.

**Linux** opens separate Antigravity profile folders using `antigravity` or the executable set in `ANTIGRAVITY_CMD`. Sign in inside each profile. Saving and restoring Antigravity credentials requires Windows.

Codex Switch uses local data for Antigravity. It doesn’t request Antigravity quotas or refresh its tokens.

## Usage and alerts

The **5h** and **7d** bars show the remaining Codex allowances. In the preview above, Studio has 14% left for the next 36 minutes and 62% left for the week. **0% left** means the allowance is exhausted. A missing reading is labeled separately.

**Refresh** checks all saved Codex accounts. Automatic checks run every five minutes by default. The previous readings stay visible during a refresh. A first reading shows gray placeholders.

- **Low-quota alert** applies to the active Codex account. Choose **10%**, **20%** (default), **30%** or **Off**. Windows uses the tray icon. Linux uses `notify-send`.
- **Use expiring reset credits** is off by default. If enabled, a refresh can spend credits expiring within ten minutes on **any saved Codex account**. Subscription dates, past-due status and credit balances appear when available.

### System tray

On Windows, right-click the tray icon to switch profiles directly. A check mark identifies the active profile for each app. When both percentages appear, the five-hour limit comes first and the weekly limit second. The Antigravity section appears when its tab is enabled and profiles exist.

<p align="center">
  <img src="assets/readme/tray-menu.png" width="365" alt="Windows tray menu with Codex and Antigravity profiles, Refresh Codex usage, Open Codex Switch and Quit">
  &nbsp;
  <img src="assets/readme/metadata.png" width="365" alt="Windows settings showing the optional global shortcut, Antigravity controls and confirmation that six metadata entries were imported">
  <br>
  <sub>Windows tray menu and profile settings</sub>
</p>

Closing the window keeps Codex Switch running in the tray by default. Click the icon to reopen it or choose **Quit** to exit. In [tray settings](assets/readme/tray.png), you can start minimized or change what the close button does. Turning off **Show system tray icon** pauses the global shortcut, tray alerts and both window options while preserving your choices.

## Add and manage profiles

Use **Manage** to reorder profiles, rename them, add notes or delete a profile. Session counts on active cards reflect each app’s local history across accounts.

- **Codex workspaces.** If two profiles share a name and email, their saved IDs distinguish them. Entering an existing ID shows which login you’re about to replace.
- **Antigravity folders.** Use `Antigravity` or a numbered ID such as `Antigravity2`. Set a display name like *Work* to distinguish profiles. Close Antigravity before deleting a profile. **Delete removes its local profile folder and saved login.**

<details>
<summary>Codex Add and Manage previews and keyboard controls</summary>

<p align="center">
  <img src="assets/readme/add.png" width="365" alt="Add account with optional profile ID, display name and note, plus browser and current login options">
  &nbsp;
  <img src="assets/readme/manage.png" width="365" alt="Manage profiles with reorder arrows, Rename, Note and Delete controls">
</p>

Press <kbd>Tab</kbd> to focus a shortened name or email and show its full value. You can also hover over it. In **Rename** and **Note**, <kbd>Enter</kbd> saves and <kbd>Esc</kbd> cancels. Focus returns to the button that opened the editor. After deletion, focus moves to a nearby profile or **Add** if the list is empty.

</details>

## Settings

Open the gear on **Accounts**. Changes save automatically. **Sync Antigravity IDE windows** includes Antigravity IDE 2.6+ when switching profiles. Save work in those windows before switching.

### Back up profile details

Under **Profile metadata**, choose **Export…** or **Import…** to transfer display names, notes and profile order for both apps. The plain-text file uses profile IDs to match entries. **Login snapshots and tokens stay on the device.** Keep secrets out of notes.

- **Windows** opens a file picker.
- **Linux** reads and writes `~/codex-switch-metadata.txt`. Move an older export first if you want to keep it.

The Settings footer confirms the filename or number of imported entries. If you see **No valid metadata entries found in file**, select a Codex Switch metadata export. Importing metadata won’t sign you in.

### Light and dark themes

Choose [Dark](assets/readme/accounts.png) (default), [Light](assets/readme/accounts-light.png) or **System** to follow your desktop. [View usage and appearance settings](assets/readme/settings.png).

### Appearance and shortcuts

Reduce **Interface scale** from 100% to 90%, 85% or 80% for smaller screens. The default window is 450 × 560 and the minimum is 380 × 360.

<p align="center">
  <img src="assets/readme/appearance.png" width="450" alt="Theme and interface scale controls with Dark and 100% selected. Smaller sizes are 80%, 85% and 90%.">
</p>

| Shortcut | Action |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>S</kbd> | Open Codex Switch from any window on Windows. Enable **Global shortcut** and keep the tray icon on. |
| <kbd>Ctrl</kbd> + <kbd>-</kbd> | Reduce the interface by one step |
| <kbd>Ctrl</kbd> + <kbd>+</kbd> or <kbd>Ctrl</kbd> + <kbd>=</kbd> | Enlarge the interface by one step |
| <kbd>Ctrl</kbd> + <kbd>0</kbd> | Restore 100% |

Turn off animation effects in Windows to keep refresh and switch indicators still.

## Command line

Use `codex-switch` on your `PATH` or call it by path. In PowerShell, use `.\codex-switch.exe` from the directory containing the executable.

| Command | Action |
| --- | --- |
| `codex-switch list` | List saved Codex profile IDs and names. |
| `codex-switch agy list` | List Antigravity profile IDs, names and emails. |
| `codex-switch status` | Show the recorded active profile for each app. |
| `codex-switch switch <id>` | Replace the active Codex `auth.json` with the saved login. |
| `codex-switch agy switch <id>` | Restore a saved Antigravity login on Windows. Antigravity must be closed. |

Use the ID from the list, such as `studio` or `Antigravity2`. **Save the current login before switching from the CLI.** Neither switch command restarts the app. Use the desktop interface for automatic closing and reopening.

## How it works

- **Codex.** The desktop switcher checks the current login before updating a saved profile. It replaces `auth.json` in `CODEX_HOME` (default `~/.codex`) and preserves the `sessions` folder. Sign-in and usage checks each run through `codex app-server` with an isolated temporary `CODEX_HOME`.
- **Antigravity.** Each profile has its own user data directory under `%APPDATA%` on Windows or `$XDG_CONFIG_HOME` (default `~/.config`) on Linux. Windows stores login snapshots in Credential Manager under `antigravity-launcher:<profile>`.
- **Running apps.** The desktop switcher requests a normal exit first. It can force-close remaining Codex processes after three seconds or Antigravity processes after four. Save work before switching.

<details>
<summary>Local storage and OS integration</summary>

On Windows, Codex logins live in Credential Manager under `codex-switch:<profile>`. On Linux, Codex Switch uses the Secret Service keyring through `secret-tool` when available. The fallback stores login files with `0600` permissions in the `vault` subdirectory of the Codex Switch data folder.

| Local data | Windows | Linux |
| --- | --- | --- |
| Codex profiles and settings | `%LOCALAPPDATA%\codex-switch` | `$XDG_DATA_HOME/codex-switch` or `~/.local/share/codex-switch` |
| Antigravity names, notes and order | `%LOCALAPPDATA%\AntigravityLauncher` | `~/.local/share/AntigravityLauncher` |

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

Install Rust (`rustup`) and the X11/Wayland development libraries for your distribution.

<details>
<summary>Build dependencies by distribution</summary>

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

</details>

Build and install locally.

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
