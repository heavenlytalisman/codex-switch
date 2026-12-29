<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/header-light.png">
    <img src="assets/readme/header-dark.png" width="100%" alt="Codex Switch">
  </picture>
</h1>

<p align="center">
  Compare Codex limits and reset times, then switch accounts on Windows.
</p>

<p align="center">
  <a href="https://github.com/heavenlytalisman/codex-switch/releases/latest"><strong>Download for Windows</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#usage-and-alerts">Usage</a> ·
  <a href="#settings">Settings</a> ·
  <a href="#light-and-dark-themes">Themes</a> ·
  <a href="#build-for-windows">Build from source</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/accounts-light.png">
    <img src="assets/readme/accounts.png" width="405" alt="Studio is active with 14% left in its five-hour window. Personal has 86% left and Research has 64%.">
  </picture>
  <br>
  <sub>Sample accounts with five-hour and weekly limits</sub>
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

<p align="center">
  <img src="assets/readme/accounts-light.png" width="365" alt="Light theme with dark text and green usage bars on a white Accounts panel">
  &nbsp;
  <img src="assets/readme/accounts.png" width="365" alt="Dark theme with light text and mint usage bars on a charcoal Accounts panel">
</p>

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

- **Saved logins.** Each saved `auth.json` snapshot lives in Windows Credential Manager under `codex-switch:<profile>`. The app splits large snapshots into chunks and zeroes the credential buffer when it drops.
- **Local preferences.** Display names, notes, profile order, the active profile ID and settings live in text files under `%LOCALAPPDATA%\codex-switch`. Keep secrets out of profile notes.
- **Switching.** The app snapshots the current login, asks Codex to close and can force-close remaining processes after one second. It replaces `auth.json` in `CODEX_HOME` (default `%USERPROFILE%\.codex`) and preserves the `sessions` folder. It tries to restore the Codex window and rolls back to the previous login on launch failure when available.
- **Account data.** Browser sign-in and usage checks run through `codex.exe app-server` with an isolated temporary `CODEX_HOME`. The app queries subscription dates through WinHTTP.

<details>
<summary>Codex and Windows integration details</summary>

| Action | Interface |
| --- | --- |
| Sign in through a browser | `account/login/start` |
| Read usage and reset times | `account/rateLimits/read` |
| Spend an expiring reset credit | `account/rateLimitResetCredit/consume` |
| Read subscription details | `chatgpt.com/backend-api/subscriptions` |
| Close Codex before switching | `WM_CLOSE`, then `TerminateProcess` if needed |
| Show the tray icon and alerts | `Shell_NotifyIconW` |

</details>

## Build for Windows

Codex Switch uses Rust and [eframe](https://crates.io/crates/eframe). Install Rust with the `stable-x86_64-pc-windows-msvc` toolchain, the MSVC C++ build tools and the Windows SDK. The build uses `rc.exe` to embed the app icon.

```powershell
git clone https://github.com/heavenlytalisman/codex-switch.git
cd codex-switch
cargo build --release --locked
.\target\release\codex-switch.exe
```

### Tests

```powershell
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
