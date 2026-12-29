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
  <a href="#switch-accounts">Quick start</a> ·
  <a href="#settings">Settings</a> ·
  <a href="#light-and-dark-themes">Themes</a> ·
  <a href="#build-for-windows">Build from source</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/accounts-light.png">
    <img src="assets/readme/accounts.png" width="405" alt="Studio is active with 14% left in its five-hour window. Personal has 86% left and Research has 64%.">
  </picture>
</p>

## Install on Windows

Install Codex for Windows first. Then choose a file from the [latest release](https://github.com/heavenlytalisman/codex-switch/releases/latest).

- **Installer** — Run `codex-switch-setup-*.exe` to install Codex Switch for your Windows account and add a Start menu shortcut.
- **Standalone** — Download [`codex-switch.exe`](https://github.com/heavenlytalisman/codex-switch/releases/latest/download/codex-switch.exe) and run it directly.

<details>
<summary>Install with PowerShell</summary>

The [install script](install.ps1) downloads the latest executable to `%LOCALAPPDATA%\Programs\codex-switch` and adds a Start menu shortcut.

```powershell
irm https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.ps1 | iex
```

</details>

## Switch accounts

1. **Save your first login.** If Codex is signed in, choose **Save current account**. Otherwise, choose **Add account** → **Sign in with browser**.
2. **Add a second account.** Choose **Add** → **Sign in with browser** to keep Codex open while you sign in. **Save current login** saves the login Codex is already using.
3. **Compare what’s left.** The **5h** and **7d** bars show the remaining allowance and reset time for each window.
4. **Save your work, then choose Switch.** If Codex is open, Codex Switch restarts it with the selected login. Local chats stay available. The **Active** checkmark moves when the switch succeeds.

### Add and manage profiles

Leave **Profile ID** blank to distinguish workspaces automatically. When two profiles share a name and email, their saved IDs appear in the account list and delete confirmation. If you enter an existing ID, the form warns you which login you’ll replace. A failed save keeps your entries.

Use **Manage** to reorder profiles, rename them, add notes or remove a saved login from this PC.

<p align="center">
  <img src="assets/readme/add.png" width="365" alt="Add account with optional profile ID, display name and note, plus browser and current login options">
  &nbsp;
  <img src="assets/readme/manage.png" width="365" alt="Manage profiles with reorder arrows, Rename, Note and Delete controls">
</p>

Hover over a shortened name or email, or focus it with <kbd>Tab</kbd>, to see the full value. In **Rename** and **Note**, <kbd>Enter</kbd> saves and <kbd>Esc</kbd> cancels. Focus returns to the button you used. After deletion, focus moves to a nearby profile or **Add** if the list is empty.

## Settings

Select the gear on **Accounts** to open Settings. Changes save automatically. [View all default settings](assets/readme/settings.png).

### Usage and alerts

- **Refresh** checks every saved account. Automatic checks run every five minutes by default. During a refresh, profiles keep their previous readings. Gray placeholders mean the first reading is still loading. **0% left** means you’ve used the allowance. Missing limits are labeled separately.
- **Low-quota alert** notifies you when either limit on the active account reaches the selected threshold or falls below it. Choose **10%**, **20%** (default), **30%** or **Off**.
- **Use expiring reset credits** is off by default. If enabled, a refresh can spend reset credits expiring within ten minutes on **any saved account**. Profiles show subscription dates, past-due status, reset credits and credit balances when available.

### System tray

**Closing the window keeps Codex Switch running by default.** Click the tray icon to reopen it, hover to see the active account’s limits or right-click for **Refresh usage** and **Quit**.

<p align="center">
  <img src="assets/readme/tray.png" width="450" alt="Tray defaults with the icon and close to tray on, start minimized off and low-quota alerts at 20%">
</p>

Turn on **Start minimized to tray** to launch without opening the window. Turning off **Show system tray icon** disables both window options and alerts while preserving your choices.

### Light and dark themes

In **Settings → Theme**, choose **Light** or **Dark** to keep a fixed appearance, or **System** to follow Windows. Codex Switch starts in **Dark** by default.

<p align="center">
  <img src="assets/readme/accounts-light.png" width="365" alt="Light theme with dark text and green usage bars on a white Accounts panel">
  &nbsp;
  <img src="assets/readme/accounts.png" width="365" alt="Dark theme with light text and mint usage bars on a charcoal Accounts panel">
</p>

### Appearance and shortcuts

For smaller screens, set **Interface scale** to 80%, 85% or 90% instead of 100%. You can also resize the window from 450 × 560 down to 380 × 360. In **Add account**, both actions stay visible while you scroll the fields.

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

The app is written in Rust with [eframe](https://crates.io/crates/eframe). Screenshots use fictional accounts.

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

Install Rust with the `stable-x86_64-pc-windows-msvc` toolchain, the MSVC C++ build tools and the Windows SDK. The build uses `rc.exe` to embed the app icon.

```powershell
git clone https://github.com/heavenlytalisman/codex-switch.git
cd codex-switch
cargo build --release --locked
.\target\release\codex-switch.exe
```

Browser sign-in and usage checks need `codex.exe`. Codex Switch looks for it in the Codex installation and on `PATH`. To use another copy, set `CODEX_CLI_PATH` to its full path.

## Tests

```powershell
cargo test --locked
```

The optional integration test writes and deletes a test entry in Windows Credential Manager.

```powershell
cargo test --locked live_windows_credential_manager_roundtrip -- --ignored --nocapture
```

## License

[MIT](LICENSE)
