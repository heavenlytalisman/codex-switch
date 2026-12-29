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
  <a href="#build-for-windows"><strong>Build for Windows</strong></a> ·
  <a href="#switch-accounts">Accounts</a> ·
  <a href="#usage-and-alerts">Usage and alerts</a> ·
  <a href="#system-tray">System tray</a> ·
  <a href="#appearance-and-shortcuts">Appearance and shortcuts</a>
</p>

<p align="center">
  <img src="assets/readme/accounts.png" width="450" alt="Accounts showing three profiles, their remaining five-hour and weekly limits, and reset times">
</p>

## Build for Windows

Install Codex for Windows. To build Codex Switch, install Rust with the `stable-x86_64-pc-windows-msvc` toolchain, the MSVC C++ build tools and the Windows SDK. The build uses `rc.exe` to embed the app icon.

```powershell
git clone https://github.com/heavenlytalisman/codex-switch.git
cd codex-switch
cargo build --release --locked
.\target\release\codex-switch.exe
```

Browser sign-in and usage checks need `codex.exe`. Codex Switch looks for the CLI in the Codex installation and on `PATH`. If you keep it elsewhere, set `CODEX_CLI_PATH` to the full path of the executable.

<details>
<summary>Install from a published release</summary>

The installer requires a published [GitHub release](https://github.com/heavenlytalisman/codex-switch/releases). If the list is empty, use the build steps above.

Choose the per-user installer (`codex-switch-setup-*.exe`) or the standalone `codex-switch.exe`. The [PowerShell installer](install.ps1) downloads the latest executable and adds a **Codex Switch** shortcut to the Start menu.

```powershell
irm https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.ps1 | iex
```

</details>

## Switch accounts

1. **Save your first login.** If Codex is already signed in, choose **Save current account**. Otherwise, choose **Add account** and sign in through your browser.
2. **Add another account.** Choose **Add** → **Sign in with browser** to sign in while Codex stays open. Choose **Save current login** to save the login already in use. If saving fails, the form keeps your entries.
3. **Compare the limits.** Each bar shows the percentage **remaining** in the five-hour or seven-day window. Check when each limit resets.
4. **Save your work, then select Switch.** If Codex is running, Codex Switch closes and relaunches it with the selected login. Local chats stay available. The active checkmark moves when the switch succeeds.

### Workspaces that share an email

Leave **Profile ID** blank to let Codex Switch distinguish workspaces automatically. When two profiles share a name and email, the account row and delete confirmation include the saved ID, such as `mira-team`. If you enter an existing ID, the form identifies the login you’re about to replace. Use a different ID to keep both.

### Manage saved profiles

Use **Manage** to reorder profiles, rename them, edit notes or remove a saved login from this PC. In **Rename** and **Note**, press **Enter** to save or **Esc** to cancel. Focus returns to the button you used. After deletion, focus moves to a nearby profile or **Add** if the list is empty.

Hover over a shortened name or email, or focus it with **Tab**, to read the full value.

<p align="center">
  <img src="assets/readme/add.png" width="365" alt="Add account form with optional profile ID, display name, and note">
  &nbsp;
  <img src="assets/readme/manage.png" width="365" alt="Manage view with reorder arrows, Rename, Note, and Delete controls">
</p>

## Usage and alerts

**Refresh** checks all saved accounts. Automatic checks run every five minutes by default. While **Refreshing…** is visible, accounts keep their last readings. Moving gray bars mean the first reading is still loading. **0% left** means the allowance is exhausted. If Codex doesn't report a limit, the app says so.

When available, each profile shows its renewal or end date, past-due status, reset credits and credit balance. **Use expiring reset credits** is off by default. Turning it on allows a refresh to spend reset credits expiring within ten minutes on **any saved account**.

**Low-quota alert** applies to the active account. Windows notifies you when either limit reaches the threshold or falls below it. Choose **Off**, **10%**, **20%** (default) or **30%** in Settings.

## System tray

**Closing the window keeps Codex Switch running by default.** Click its tray icon to reopen it. Hover to check the active account’s limits, or right-click for **Open Codex Switch**, **Refresh usage** and **Quit**.

| Setting | Default | What it does |
| --- | --- | --- |
| Show system tray icon | On | Makes the tray menu and low-quota alerts available. |
| Close button minimizes to tray | On | Hides the window when you click **×**. Turn it off to quit on close. |
| Start minimized to tray | Off | Opens Codex Switch in the tray when you launch it. |

Turning off the tray icon disables both window options and low-quota alerts. Your choices are saved for when you turn it back on.

## Appearance and shortcuts

Open **Settings** and scroll below the tray controls. Choose **System** to follow Windows, **Dark** (default) or **Light**. Settings save automatically.

**Interface scale** supports 80%, 85%, 90% and 100% (default). The window starts at 450 × 560 and can shrink to 380 × 360. In **Add account**, both sign-in actions stay visible while you scroll the fields.

| Shortcut | Action |
| --- | --- |
| <kbd>Ctrl</kbd> + <kbd>-</kbd> | Reduce the interface by one step |
| <kbd>Ctrl</kbd> + <kbd>+</kbd> or <kbd>Ctrl</kbd> + <kbd>=</kbd> | Enlarge the interface by one step |
| <kbd>Ctrl</kbd> + <kbd>0</kbd> | Restore 100% |

The refresh and switch icons rotate while work is in progress. Turn off animation effects in Windows to keep the indicators still.

<details>
<summary>See the default settings</summary>

<p align="center">
  <img src="assets/readme/settings.png" width="450" alt="Default settings with five-minute refresh, close to tray, 20% alerts, Dark theme and 100% scale">
</p>

</details>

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
