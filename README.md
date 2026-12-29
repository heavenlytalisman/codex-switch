# codex-switch

Lightweight, zero-bloat Windows desktop profile switcher for OpenAI / ChatGPT Codex accounts, written in single-file Rust + `eframe` (no extra crate dependencies).

## Features

- **1-click account switching**: snapshots the active account, closes running Codex windows (`WM_CLOSE` with 1s `TerminateProcess` fallback), swaps `auth.json` while keeping local `.codex\sessions` resumable, and relaunches Codex with restored window bounds (plus rollback on launch failure).
- **Real 5h & 7d usage + reset times**: spawns the bundled `codex.exe app-server` in an isolated temporary `CODEX_HOME` over stdio JSON-RPC (`account/rateLimits/read`) to display exact 5-hour and 7-day remaining percentages, reset countdowns, banked reset credits, and credit balances, with manual refresh and optional 5-minute background polling.
- **Isolated browser sign-in**: add new Codex accounts directly in your browser (`account/login/start`) without logging out or closing your running Codex Desktop window.
- **Live subscription dates**: queries `chatgpt.com/backend-api/subscriptions` via native Win32 `WinHTTP` to show renewal, end, and past-due dates per account.
- **Opt-in auto-consume reset credits**: automatically consumes expiring banked `codexRateLimits` reset credits within 10 minutes of expiry (`account/rateLimitResetCredit/consume`).
- **System tray & low-quota alerts**: native Win32 `Shell_NotifyIconW` tray icon with live active quota tooltip, quick Refresh/Open/Quit menu, and configurable low-usage balloon notifications.
- **DPAPI-encrypted credential storage**: stores every saved `auth.json` snapshot inside **Windows Credential Manager** under `codex-switch:<profile>` (automatically chunked for JWT blobs over 2,560 bytes), with `write_volatile` memory zeroization on `Drop`.
- **Manage mode**: inline rename, custom notes (`notes.txt`), manual `↑`/`↓` reordering (`order.txt`), and delete with confirmation.

## Install (Windows)

One-line PowerShell install (from latest GitHub Release):

```powershell
irm https://raw.githubusercontent.com/heavenlytalisman/codex-switch/main/install.ps1 | iex
```

Or download `codex-switch-setup-*.exe` (per-user Inno Setup installer) or standalone `codex-switch.exe` from Releases.

## Build & Test

Requires Rust (`stable-x86_64-pc-windows-msvc`) and Windows SDK (`rc.exe` for embedding `assets/icon.ico`).

```powershell
cargo test
cargo build --release
```

Run the opt-in live Windows Credential Manager roundtrip test:

```powershell
cargo test live_windows_credential_manager_roundtrip -- --ignored --nocapture
```

## License

MIT — see [LICENSE](LICENSE).
