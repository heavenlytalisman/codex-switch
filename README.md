# codex-switch

Lightweight, 100% offline Windows desktop profile switcher for OpenAI / ChatGPT Codex accounts, written in single-file Rust + `eframe`.

## Features

- **1-click account switching**: snapshots the active account, gracefully closes running Codex windows (`WM_CLOSE`), swaps live `auth.json` + isolated sessions, and relaunches Codex with restored window bounds (plus Cancel and rollback on launch failure).
- **Zero-network & DPAPI-encrypted**: never makes network calls or stores plaintext token backups on disk. All saved snapshots live in **Windows Credential Manager** under `codex-switch:<profile>` (automatically chunked to handle JWT blobs over the 2,560-byte Win32 limit) with `write_volatile` memory zeroization on `Drop`.
- **Isolated per-profile sessions**: swaps `sessions/`, `archived_sessions/`, and `session_index.jsonl` per profile under `%LOCALAPPDATA%\codex-switch\profiles\<profile>\` while keeping shared `config.toml`, skills, and plugins intact.
- **Account metadata**: flat zero-crate parser extracts email and ChatGPT plan badge (`Pro`, `Plus`, `Team`, `Free`, `API Key`) from the saved snapshot, plus custom labels (`labels.txt`) and relative last-used timestamps.
- **Single-instance & crash resilient**: Win32 mutex (`Local\codex-switch-single-instance`) focuses the existing window on relaunch; `active.txt` ensures live logins are re-snapshotted on restart.
- **Manage mode**: inline rename (`Enter` to save, `Esc` to cancel) and delete with confirmation.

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
