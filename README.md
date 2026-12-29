<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/header-light.png">
    <img src="assets/readme/header-dark.png" width="100%" alt="codex-switch">
  </picture>
</h1>

<p align="center">
  Check your remaining Codex limits and switch accounts on Windows.
</p>

<p align="center">
  <a href="#build-for-windows"><strong>Build for Windows</strong></a> ·
  <a href="#switch-accounts">Accounts</a> ·
  <a href="#usage-and-alerts">Alerts</a>
</p>

<p align="center">
  <img src="assets/readme/accounts.png" width="450" alt="Accounts showing three profiles, their remaining five-hour and weekly limits, and reset times">
</p>

## Build for Windows

Install Rust with the `stable-x86_64-pc-windows-msvc` toolchain and the Windows SDK. The build uses `rc.exe` to embed the app icon.

```powershell
git clone https://github.com/heavenlytalisman/codex-switch.git
cd codex-switch
cargo build --release --locked
.\target\release\codex-switch.exe
```

<details>
<summary>Install from a published release</summary>

The installer requires a published [GitHub release](https://github.com/heavenlytalisman/codex-switch/releases). If the list is empty, use the build steps above.

Choose the per-user installer (`codex-switch-setup-*.exe`) or the standalone `codex-switch.exe`. The [PowerShell installer](install.ps1) downloads the latest executable and adds a Start menu shortcut.

```powershell
irm https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.ps1 | iex
```

</details>

## Switch accounts

1. **Save your first login.** If Codex is already signed in, choose **Save current account**. Otherwise, choose **Add account** and sign in through your browser.
2. **Add another account.** Choose **Add** → **Sign in with browser**. Codex stays open. Leave the profile ID blank to let the app distinguish workspaces that share an email. Reusing an explicit ID replaces its saved login.
3. **Compare the limits.** The bars show the percentage **remaining** in each five-hour and seven-day window. Check the reset times before choosing an account.
4. **Save your work, then select Switch.** The app closes and relaunches Codex with the selected login. Local chats stay available across switches.

Use **Manage** to rename profiles, add notes, change their order, or delete a saved login from this PC.

<p align="center">
  <img src="assets/readme/add.png" width="365" alt="Add account form with optional profile ID, display name, and note">
  &nbsp;
  <img src="assets/readme/manage.png" width="365" alt="Manage view with reorder arrows, Rename, Note, and Delete controls">
</p>

## Usage and alerts

- **Refresh** checks all saved accounts. Automatic checks run every five minutes by default.
- **Subscription details** show renewal or end dates, past-due status, available reset credits, and credit balances when reported.
- **System tray** shows the active account’s remaining limits on hover. Right-click to open the app, refresh usage, or quit.
- **Low-quota alerts** notify you when either limit on the active account reaches the selected threshold. The default is 20%. You can choose 10%, 20%, 30%, or Off.
- **Use expiring reset credits** is off by default. When enabled, a refresh can spend reset credits that expire within ten minutes on **any saved account**.

<details>
<summary>See the default settings</summary>

<p align="center">
  <img src="assets/readme/settings.png" width="450" alt="Settings with automatic refresh and tray enabled, reset credit use off, and alerts set to 20%">
</p>

</details>

## How it works

The app is written in Rust with [eframe](https://crates.io/crates/eframe). Screenshots use fictional accounts.

- **Storage.** Each saved `auth.json` snapshot lives in Windows Credential Manager under `codex-switch:<profile>`. The app splits large snapshots into chunks and zeroes the credential buffer when it drops. Notes and profile order are stored separately in `notes.txt` and `order.txt`.
- **Switching.** The app snapshots the current login, asks Codex to close, and can force-close remaining processes after one second. It swaps `auth.json` while preserving `.codex\sessions`, attempts to restore window bounds, and rolls back to the previous login on launch failure when available.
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
