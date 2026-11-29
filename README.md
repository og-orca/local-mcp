# local-mcp

Ultra-lightweight headless **MCP (Model Context Protocol)** server in **Rust** paired with OpenAI's official `tunnel-client` — connect your local project files and terminal directly to ChatGPT (`chatgpt.com`) with **no Electron app and no browser extension**.

- **~6.5 MB RAM** (`local-mcp` Rust binary, ~640 KB stripped release build)
- **~42 MB total RAM, 0.0% idle CPU** including `tunnel-client`
- **One-line install** (auto-downloads checksum-verified OpenAI `tunnel-client` + `local-mcp`)
- **Zero telemetry**, loopback-only HTTP server on `127.0.0.1` with a per-launch random secret URL path
- **Strict root confinement** using `fs::canonicalize` to prevent `..` and symlink escapes outside approved folders

## One-line Install (macOS & Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/og-orca/local-mcp/main/install.sh | sh
```

The installer automatically:
1. Downloads and SHA-256 verifies OpenAI's official `tunnel-client` (`v0.0.21`) to `~/.local/bin/tunnel-client`
2. Installs `local-mcp` to `~/.local/bin/local-mcp` (downloads prebuilt release binary, or builds from source via `cargo`)
3. Ensures `~/.local/bin` is on your `PATH`

## Quick Start

1. Create a tunnel and a **Restricted** API key (`Tunnels: Read` + `Tunnels: Use`):
   - Tunnels: https://platform.openai.com/settings/organization/tunnels
   - API keys: https://platform.openai.com/settings/organization/api-keys
2. Run interactive setup and start the server:
   ```sh
   local-mcp setup
   local-mcp start
   ```
3. Add the plugin in ChatGPT:
   - Open https://chatgpt.com/plugins → **Add → Add custom MCP server**
   - **Connection:** Tunnel → select your tunnel
   - **Authentication:** No authentication → **Create as a plugin**

### Background auto-start on macOS (LaunchAgent)

```sh
local-mcp install-service
```

Remove the background service anytime:

```sh
local-mcp uninstall-service
```

## Tools exposed to ChatGPT

| Tool | Description | Read-only mode |
| :--- | :--- | :---: |
| `list_roots` | List approved local project folders | Yes |
| `list_dir` | List files and folders in an approved directory | Yes |
| `read_file` | Read UTF-8 text files (supports `start_line` / `end_line`) | Yes |
| `search_files` | Regex/text search via `rg` (ripgrep) inside approved folders | Yes |
| `write_file` | Create or overwrite files inside approved folders | Disabled |
| `edit_file` | Exact search-and-replace edits inside approved folders | Disabled |
| `run_command` | Run shell commands (`/bin/zsh -lc`) in an approved folder, wait for them (timeout up to 120 s) | Disabled |
| `exec_command` | Start a long command in the background; returns after `yield_ms` (250 to 30000) or when it ends | Disabled |
| `read_output` | Read output a background session has not returned yet (waits up to `wait_ms` for new output) | Disabled |
| `kill_session` | Stop a background session's whole process group (SIGTERM, then SIGKILL after 2 s) | Disabled |
| `list_sessions` | List background sessions with status, folder and the start of the command | Disabled |

Limits: at most 16 background sessions run at once, and each keeps the last 256 KiB of unread output. Finished sessions are forgotten after 10 minutes. `read_file` refuses files over 8 MiB; use `search_files` for those. `write_file` and `edit_file` write through a temp file and rename it, so a crash never leaves a half-written file.

Commands and search queries never see your API keys: variables with `API_KEY`, `SECRET`, `TOKEN` or `PASSWORD` in their name are removed from the command's environment. Tool output is scanned for common key shapes (OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, Google, JWTs, private keys) and each one is replaced with `[<kind> hidden by local-mcp]`. Files on disk are not changed.

## CLI Commands

- `local-mcp setup` — interactive setup (Tunnel ID, Restricted API key, project folder)
- `local-mcp set-key [KEY]` — save or update your OpenAI Restricted API key in the macOS Keychain
- `local-mcp start [--read-only] [--local-only]` — run the MCP server + `tunnel-client`. If `tunnel-client` exits or stops answering its health checks, it is restarted with backoff (2 s, 4 s, ... up to 60 s). The MCP URL does not change.
- `local-mcp doctor` — check config, API key source, tunnel binary, roots, `rg`, `gh`, the LaunchAgent and tunnel id clashes. Prints `OK`, `WARN` or `FAIL` per check and exits 1 on any `FAIL`.
- `local-mcp roots` — list approved project folders
- `local-mcp add-root <path> [name]` / `local-mcp remove-root <name>` — manage approved folders
- `local-mcp install-service` / `local-mcp uninstall-service` — install and load, or unload and remove, the macOS LaunchAgent

## Configuration

`~/.config/local-mcp-bridge/config.json` keys (camelCase):

- `tunnelId`, `roots`, `tunnelBinary`, `readOnly` as before.
- `keepAwake` (default `true`): on macOS, while a command runs, `caffeinate -i` keeps the Mac from idle-sleeping. It stops when the last command ends.

## Security Model

- Config is stored in `~/.config/local-mcp-bridge/config.json` (`0600`).
- Your OpenAI Restricted API key is stored in the macOS login Keychain (service `local-mcp`, account `openai-api-key`). `set-key` and `setup` write it through `security -i` on stdin, so the key never appears on a command line. Lookup order: `CONTROL_PLANE_API_KEY` env var, then Keychain, then the old file. An old `~/.config/local-mcp-bridge/api-key` is moved into the Keychain automatically on the next run and deleted. On Linux the key stays in that file (`0600`).
- The key reaches `tunnel-client` only through the `CONTROL_PLANE_API_KEY` environment variable, never through CLI arguments or logs.
- The HTTP server accepts bodies up to 4 MiB; larger bodies get `413`. It handles up to 16 requests at once; more get `503 busy`.
- File tools validate canonical paths against approved roots.
- `run_command` and `exec_command` run with your normal OS user privileges (use `--read-only` to disable writes and shell execution).

## License

MIT
