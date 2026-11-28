# local-mcp

Ultra-lightweight headless **MCP (Model Context Protocol)** server in **Rust** paired with OpenAI's official `tunnel-client` — connect your local project files and terminal directly to ChatGPT (`chatgpt.com`) with **no Electron app and no browser extension**.

- **~6.5 MB RAM** (`local-mcp` Rust binary, ~640 KB stripped release build)
- **~42 MB total RAM, 0.0% idle CPU** including `tunnel-client`
- **One-line install** (auto-downloads checksum-verified OpenAI `tunnel-client` + `local-mcp`)
- **Zero telemetry**, loopback-only HTTP server on `127.0.0.1` with a per-launch random secret URL path
- **Strict root confinement** using `fs::canonicalize` to prevent `..` and symlink escapes outside approved folders

## One-line Install (macOS & Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/kaventro/local-mcp/main/install.sh | sh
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
| `run_command` | Run shell commands (`/bin/zsh -lc`) in an approved folder with timeout | Disabled |

## CLI Commands

- `local-mcp setup` — interactive setup (Tunnel ID, Restricted API key, project folder)
- `local-mcp set-key [KEY]` — save or update your OpenAI Restricted API key (`chmod 600`)
- `local-mcp start [--read-only] [--local-only]` — run the MCP server + `tunnel-client`
- `local-mcp roots` — list approved project folders
- `local-mcp add-root <path> [name]` / `local-mcp remove-root <name>` — manage approved folders
- `local-mcp install-service` / `local-mcp uninstall-service` — manage macOS LaunchAgent

## Security Model

- Config is stored in `~/.config/local-mcp-bridge/config.json` (`0600`).
- Your OpenAI Restricted API key is stored in `~/.config/local-mcp-bridge/api-key` (`0600`) and passed to `tunnel-client` only via environment variable (`CONTROL_PLANE_API_KEY`), never via CLI arguments.
- File tools validate canonical paths against approved roots.
- `run_command` executes with your normal OS user privileges (use `--read-only` to disable writes and shell execution).

## License

MIT
