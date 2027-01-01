# Custroll

Custroll is an open-source, self-hosted AI bridge that lets AI agents observe and control your **Android 11+ phone** and **Windows 10/11 PC** safely through a private, per-device 8-character pairing code.

It combines an accessibility-first automation engine, real-time **Two-Factor Authentication (2FA)**, **incoming agent voice calls with scheduling**, a **two-way auto-deleting file relay**, live notification and toast reading, and three agent interfaces: a **Streamable HTTP MCP server**, a full **REST API**, and an **interactive Web Control Panel**.

---

## How Custroll Works

Custroll runs in three parts:

1. **Self-Hosted Bridge Server (Rust / axum / tokio)** — Runs on your own Linux VPS or local machine as a single compiled native binary (`custroll-server`). It accepts persistent WebSocket connections (`/ws/device`) from your Android and Windows devices, enforces per-code isolation and 2FA approval, relays files and scheduled calls, and exposes REST, MCP, and browser control endpoints to your AI agents.
2. **Android Client** — Connects over WebSocket using Android's Accessibility Service (plus optional Notification Listener) to read merged multi-window UI trees, perform semantic clicks, typing, and complex touch gestures, answer incoming agent calls, and approve 2FA login prompts.
3. **Windows Client** — Connects over WebSocket using a native NVDA-inspired hybrid UI Automation v3 (UIA3) and MSAA (`IAccessible`) engine, runs quietly in the system tray, receives incoming agent calls, and approves 2FA login prompts.

No private third-party server is hardcoded anywhere in Custroll. You host your own server, enter its URL in the app, and your server relays all two-way connections.

> **Upgrading from v3.x?** See [MIGRATION.md](MIGRATION.md) for the quick 3-step guide (set `CUSTROLL_PAIRING_SECRET`, enter it in Settings, done). Legacy 8-character codes continue working for REST during the transition.

---

## Complete Feature Reference

### 1. Per-Device Pairing Codes and Isolation
- **Automatic 8-character codes**: Each Android or Windows device automatically generates its own private 8-character alphanumeric pairing code and a ready-to-copy **Agent Prompt** containing your browser control link, REST endpoints, and MCP configuration.
- **One-click code rotation**: Rotate your pairing code anytime from the app. Rotating immediately revokes the old code, updates the agent prompt, preserves your 2FA preference, and clears old trusted IPs.
- **Multi-device targeting**: Connect multiple devices under a code if needed and target a specific device with `device_id`.
- **Reverse-proxy rate limiting**: Protects pairing endpoints against brute-force attempts per client IP (`X-Forwarded-For` and `X-Real-IP` headers are trusted only from loopback proxies).

### 2. Two-Factor Authentication (2FA)
- **Enabled by default for security**: New installs on both Android and Windows start with 2FA enabled so no agent can access your device without your explicit approval. You can toggle it off optionally in Settings.
- **Immediate device-specific notifications**: Whenever an agent or browser tries to use your code, the server pushes a real-time login alert over WebSocket directly to the target device (Android high-priority notification + approval screen; Windows system tray alert + in-app banner + approval window).
- **Full login context**: Every prompt shows the caller's IP address, resolved GeoIP location, client User-Agent, requested endpoint, and remaining approval countdown.
- **Four approval choices**:
  - **Allow Once** — Approves that single request only.
  - **Allow Always** — Permanently trusts that client IP for the current code.
  - **Allow for a Certain Time** — Opens a duration picker where you enter a number and select **Minutes**, **Hours**, **Days**, or **Weeks** (up to 365 days). While active, Custroll also informs the agent how much time remains before access expires (attached to REST responses, `/agent-guide`, `GET /api/2fa/status`, and MCP tool outputs).
  - **Deny** — Rejects the request immediately (`HTTP 403`).
- **Clear Saved Approvals**: Available in Settings whenever saved approvals exist, with confirmation and completion dialogs.

### 3. Accessibility-First Observation and Staleness Guard
- **Android multi-window Accessibility Tree**: Merges all interactive windows — foreground app, system permission dialogs, package installer, on-screen keyboard (IME), and notification shade — into a clean, token-efficient text or JSON tree (`GET /api/screen`, `GET /api/tree`, `GET /api/find`), with bidirectional text stripping, stable element `key`s, scroll extent indicators (`more_below` / `more_above`), and focus/keyguard/IME state.
- **Windows hybrid UIA3 + MSAA engine**: Zero-dependency native COM UI Automation v3 (`CUIAutomation8`) combined with selective MSAA (`oleacc.dll` `IAccessible`) fallback. Automatically wakes lazy accessibility providers in Chromium, Electron, Firefox, WebView2, Qt, wxWidgets, and Java apps via `WM_GETOBJECT`, uses single-IPC bulk `CacheRequest` snapshots with leaf-role skipping, and enforces per-window time budgets for fast ~20–180 ms reads.
- **Strict `tree_generation` staleness enforcement**: Every screen observation returns an incrementing `tree_generation` counter. Write endpoints (`click`, `tap`, `type`, `paste`, `key`, `swipe`, `hold_and_drag`, `gesture`, `action`, `open_url`, `batch`) verify `tree_generation` before executing and return `HTTP 409 stale_node` if the UI changed underneath the agent, preventing misclicks.

### 4. Screenshot Fallback and Raw-Pixel Coordinate Grid
- **Visual fallback for custom or sparse UIs**: When an app exposes few or no accessibility nodes (games, canvas apps, custom toolbars), `GET /api/screenshot` captures the screen as WebP, JPEG, or PNG with optional scaling (`scale`) and cropping (`region=x,y,w,h`).
- **Labeled coordinate grid by default**: Passing `grid=true` (default) overlays a labeled raw-pixel coordinate grid directly onto the image so vision models can read exact `(x, y)` coordinates without scaling math or guessing.
- **Flexible coordinate spaces on tap**: `POST /api/tap` accepts `raw` device pixels (matching the grid labels), `image` coordinates (automatically scaled and region-offset from the last screenshot), or `normalized` coordinates (`0..1000` or `0..1`).
- **Inline verification thumbnails**: Any write action can pass `"thumbnail": true` to receive a lightweight post-action thumbnail (including a red crosshair marker on `/api/tap`).

### 5. Input, Gestures, Clipboard, Navigation, Waits, and Batching
- **Semantic clicking**: `POST /api/click` targets elements by stable `key`, `text` (with optional `index`, `exact`, `filter`, and `package` scoping), or `node_id` + `window_id`, supporting both click and long-click with automatic semantic-to-coordinate fallback.
- **Verified text entry**: `POST /api/type` runs a verified fallback chain — native `ACTION_SET_TEXT` / UIA `ValuePattern` with read-back (and length-only verification for password fields), falling back to Clipboard + Paste and IME key-node clicking, or returning an explicit `HTTP 422 input_rejected` error.
- **Clipboard management**: Read (`GET /api/clipboard`), write (`POST /api/clipboard`), paste (`POST /api/paste`), and clear (`DELETE /api/clipboard`) clipboard contents so secrets never linger.
- **Advanced touch and pointer gestures**:
  - `POST /api/swipe` — Straight swipes with configurable duration.
  - `POST /api/hold_and_drag` — Press down, hold, and drag smoothly without lifting (ideal for drag-and-drop or voice-note lock gestures).
  - `POST /api/gesture` — Multi-point continuous finger paths or simultaneous multi-finger strokes (such as pinch-to-zoom).
  - `POST /api/scroll_until` — Automatically scrolls up or down until a matching element appears or the end of the list is reached.
- **Keyboard, apps, files, and deep links**:
  - `POST /api/key` — Single keys (`ENTER`, `BACK`, `HOME`, `RECENTS`, `ESC`, `TAB`) and modifier combos (`["CTRL", "C"]`).
  - `POST /api/action` — System actions (`home`, `back`, `recents`, `notifications`, `quick_settings`, `scroll_down`, `scroll_up`).
  - `POST /api/launch` — Launch apps by package name or display label.
  - `POST /api/open` and `POST /api/open_url` — Open downloaded files or URLs/deep links (`https://`, `tel:`, `mailto:`, app schemes) using the OS handler.
  - `POST /api/force-stop` and `POST /api/reset` — Stop stuck apps or dismiss transient shades and return Home.
- **Deterministic waits (`GET /api/wait`)**: Replace fixed sleeps with event-driven waits for `idle`, `text`, `text_gone`, `screen_change`, `package`, `notification`, or `toast`.
- **Single-round-trip batching (`POST /api/batch`)**: Execute an ordered sequence of operations (`launch`, `wait`, `click`, `tap`, `type`, `clipboard`, `paste`, `key`, `swipe`, `action`) atomically on-device with optional `stop_on_failure`.

### 6. Incoming Agent Voice Calls and Call Scheduling
- **Real incoming-call experience**: AI agents can ring your Android phone or Windows PC like a real phone call (`POST /api/call`, `POST /api/call/audio`, or MCP `call_user`) when a long task finishes, an alert fires, or a reminder is due.
- **Audio playback and Text-to-Speech**: When you answer, Custroll plays an agent-provided audio file (multipart upload, base64, or URL) or speaks the agent's text message aloud using native TTS with configurable language, speech rate, **Replay**, and optional auto-hang-up.
- **Platform-native call UI**:
  - **Android**: Full-screen `IncomingCallActivity` with lock-screen wake, ringtone, vibration, and Answer / Decline / Replay / Hang Up controls.
  - **Windows**: Topmost `IncomingCallForm` + system tray alert with accessible keyboard shortcuts (`Enter` to Answer, `Esc` to Decline or Hang Up, `R` to Replay).
- **Scheduled calls (up to 7 days ahead)**: Schedule calls via `delay_seconds` or an ISO-8601 / Unix epoch `at` timestamp, list scheduled and recent calls (`GET /api/calls`), and cancel scheduled calls or hang up active calls (`DELETE /api/calls/{call_id}`). Staged audio files are automatically deleted from the server after delivery or cancellation.

### 7. Two-Way Auto-Deleting File Relay
- **Send files to your device**: Upload via multipart (`POST /api/files/upload`), base64 (`POST /api/files/upload_base64`), or MCP `send_file_to_phone`. Files are saved into `Downloads/Custroll/` on Android or Windows.
- **Browse and pull files from your device**: List files in Downloads (`GET /api/files/list`) and pull files back to the agent (`POST /api/files/pull` or MCP `pull_file_from_phone`).
- **Zero persistent file storage on server**: Relayed files live briefly in an owner-isolated temporary cache, are deleted immediately upon delivery, and auto-expire after 5 minutes if never fetched.

### 8. Notifications, Toasts, and Device Telemetry
- **Read notifications without pulling the shade**: `GET /api/notifications` returns recent and active notifications (useful for download completions, alerts, or incoming messages; OTP/verification codes and authenticator notifications are automatically redacted as `[OTP_REDACTED]` for security), filterable by `package`, keyword `q`, `since_ms`, and `limit`.
- **Capture transient toasts**: `GET /api/toasts` reads recent toast messages that would otherwise disappear in seconds.
- **Live device telemetry**: `GET /api/device_info`, `GET /api/about`, `GET /api/state`, and `GET /api/packages` report battery percentage, charging status, network type, audio volumes, ringer mode, screen-on/keyguard state, screen dimensions, DPI, rotation, installed apps, and supported capabilities.

### 9. Three Ways for AI Agents to Connect
- **Streamable HTTP MCP Server (`/mcp/`)**: Exposes 36 MCP tools covering screen observation, finding, clicking, tapping, typing, clipboard, gestures, waits, batching, app launching, notifications/toasts, two-way file relay, and incoming voice calls (compatible with Claude, Cursor, Hermes, OpenClaw, and any Streamable HTTP MCP client).
- **Full REST API (`/api/*`) + Self-Documenting Guide (`/agent-guide`)**: Every capability is accessible over standard HTTP/JSON with `Authorization: Bearer <CODE>` (never in URL query strings), consistent HTTP error codes (`409` stale/ambiguous/busy, `422` rejected/invalid, `403` denied/blocked, `429` rate-limited/locked, `503`/`504` unavailable/timeout), and a plain-text `/agent-guide` endpoint agents can read directly.
- **Interactive Web Control Panel (`/control`)**: A dark, responsive browser UI listing clickable accessibility elements side-by-side with live screenshots so browser agents or humans can inspect and control a device without curl or MCP.

### 10. Android and Windows App Experience
- **Android (`custroll.apk`, Android 11+ / API 30+)**:
  - Material Design 3 with Material You dynamic color theming by default.
  - `SettingsActivity` for Server URL, 2FA toggle, Clear Saved Approvals, Check for Updates, and conditional OEM background settings.
  - Smart First-Use onboarding that checks each required permission and OEM setting before asking.
  - Dedicated **Xiaomi / Redmi / POCO (MIUI / HyperOS)** keep-alive helper that checks Autostart, Battery Saver, and Background Pop-up availability/status, paired with a foreground service, partial wake lock, and AlarmManager watchdog to prevent the OS from killing the bridge.
- **Windows (`Custroll.exe`, Windows 10/11)**:
  - Lightweight `.NET 10` single-file desktop executable with screen-reader-friendly accessible controls and clean labels.
  - Smart First-Use window (checks Windows notification state and server URL before prompting) and standalone Settings window.
  - **Run in Background** system tray mode with tray context menu (`Open Window`, `Settings`, `Disconnect`, `Exit`) and balloon notifications for 2FA alerts, incoming calls, and app updates.
  - Built-in safe self-replacing updater that verifies the Windows PE (`MZ`) header, closes cleanly, swaps the executable, and relaunches automatically.
- **Direct GitHub Releases Auto-Updater (Apps)**: Both Android and Windows check for and download updates directly from GitHub Releases (both silently in the background and manually via **Check for Updates** inside Settings).
- **Automatic Server Self-Updates from Unsigned `origin/main` (On by Default)**:
  - Automatic server self-updates are **enabled by default (`AUTO_UPDATE_ENABLED=1`)** and fast-forward directly from **unsigned `origin/main`**.
  - **Security implication:** Because updates track unsigned `origin/main` automatically, **anyone with commit/push access to the configured `origin/main` repository can execute code on your Custroll server**. If you do not want unattended pulls from `origin/main`, turn it off with one line in `server/.env`:
    ```env
    AUTO_UPDATE_ENABLED=0
    ```
  - When enabled, the updater refuses to run on a dirty tracked working tree (reporting which files are modified), compiles the updated Rust binary via `cargo build --release` (backing up the prior binary to `custroll-server.prev` and rolling back immediately on build failure), waits for in-flight commands to drain (retrying on the next cycle if drain times out), restarts reliably both under `systemd` and standalone via a native detached restarter, verifies `/health` on the server's actual bound port after restart (automatically rolling back to the previous commit and binary if `/health` fails or if a new commit crashes before startup), logs commit hash, subject, and changed files (also written and flushed to the audit log), and notifies Android and Windows devices once the restart is verified.
  - **Updater state files & recovery**:
    - `server/pending_restart.json` — tracks an update that has been pulled and is awaiting command drain or post-restart `/health` verification (cleared automatically once healthy or after a successful rollback).
    - `server/boot_sentinel.json` — written before app startup and cleared on the first healthy `/health` response so a commit that crashes before reaching `lifespan` rolls back automatically on the next boot.
    - `server/bad_commits.json` — lists commits that were rolled back after failing boot or sustained `/health` checks so the updater does not loop on the same broken commit. If a transient failure blacklisted a good commit, clear it from localhost with `curl -X DELETE -H "X-Custroll-Pairing-Secret: $CUSTROLL_PAIRING_SECRET" http://127.0.0.1:8765/api/server/update/bad-commits` (optionally `?commit=<sha_prefix>`) or delete `server/bad_commits.json`.
  - Live auto-update status (including `pending_restart`, `bad_commits`, `bound_port`, and `health_check_url`) is exposed in `GET /health` and localhost-only `GET /api/server/update/status`, and local administrators can trigger an immediate check via `curl -X POST -H "X-Custroll-Pairing-Secret: $CUSTROLL_PAIRING_SECRET" http://127.0.0.1:8765/api/server/update/check` (browser origins, reverse-proxied requests, and non-loopback `Host` headers are rejected).

---

## Download Pre-Built Apps

Download the latest installers from [GitHub Releases](https://github.com/sheko404/custroll/releases/latest):

- **Android 11+ (`.apk`)**: [Download custroll.apk](https://github.com/sheko404/custroll/releases/latest/download/custroll.apk)
- **Windows 10/11 (`.exe`, requires [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0))**: [Download Custroll.exe](https://github.com/sheko404/custroll/releases/latest/download/Custroll.exe)

> **Android signing note:** Current releases are signed with an Android debug certificate (`CN=Android Debug`, SHA-256 `A1:3F:B8:07:52:04:C1:FE:19:C7:F7:51:BF:EB:29:A7:3E:AA:5C:D2:89:2C:CA:47:D0:71:73:7D:E9:8A:0A:8C`) stored in GitHub Actions release secrets and verified by `apksigner` on every release build. This is fine for sideloading and preserves seamless in-place updates over existing v4.0.0 installs, but Google Play would reject a debug certificate, and replacing it with a non-debug certificate later will require every existing Android user to uninstall and reinstall once.

---

## Self-Host the Custroll Server

Deploy the bridge server on any Ubuntu or Debian Linux server using the included numbered setup script:

```bash
git clone https://github.com/sheko404/custroll.git
cd custroll
chmod +x setup.sh
bash setup.sh
```

`setup.sh` opens a plain-text, numbered interactive menu:

1. **Full Guided Server Setup (Recommended)** — Runs dependencies, server `.env` + Rust release build (`cargo build --release`) + `systemd` service, Nginx WebSocket reverse proxy + Let's Encrypt HTTPS, and health/test verification end to end.
2. **Install System Dependencies** — Installs C build tools, Rust (`rustup`), `git`, `curl`, `nginx`, and `certbot`, and optionally opens ports 80/443 in UFW.
3. **Configure Domain, Nginx & HTTPS (SSL)** — Creates a WebSocket-ready Nginx reverse proxy (`Upgrade`/`Connection` headers, 100 MB upload limit, 1-hour WebSocket timeouts) and obtains a free Let's Encrypt certificate.
4. **Configure Server (`.env`, Rust build, `systemd`)** — Generates `server/.env`, builds `server/target/release/custroll-server`, and enables/starts `custroll.service`.
5. **Pairing Code Management** — Create, list, or revoke 8-character pairing codes directly via `custroll-server codes`.
6. **Install Optional Build Toolchains** — Installs OpenJDK 17 + Android SDK 34 + Gradle 8.7 and/or the .NET 10 SDK if you want to compile apps on the server.
7. **Build Android APK / Windows EXE** — Runs the source build scripts interactively.
8. **Check Status, Health, Logs & Run Tests** — Inspects `systemd` status, checks `/health`, runs `cargo test`, and optionally views recent logs.
9. **Update Server from GitHub & Restart** — Pulls latest commits, rebuilds `cargo build --release`, and restarts `custroll.service`.
0. **Exit**

### Stopping the Server (`systemd`)

When Custroll is running as a `systemd` service (`custroll.service`), always stop it with `systemctl`, **not** `kill`:

```bash
sudo systemctl stop custroll
```

`custroll.service` is configured with `Restart=always`, so sending `kill` / `SIGTERM` directly to the `custroll-server` process will cause `systemd` to immediately restart it on any exit. Use `sudo systemctl stop custroll` to stop it cleanly (and `sudo systemctl disable custroll` if you also do not want it to start on reboot).

---

## Connect Your Devices

1. Install **Custroll** on your Android phone (`custroll.apk`) or launch `Custroll.exe` on Windows.
2. On the First-Use screen (or inside **Settings**), enter your self-hosted server URL (for example, `https://bridge.yourdomain.com`).
3. Complete any recommended permissions shown during First-Use onboarding.
4. Tap **Connect**, then tap **Copy Prompt** and paste it into your AI agent.

### Connecting AI Agents

- **MCP Clients (Claude, Cursor, Hermes, OpenClaw, etc.)**:
  - Streamable HTTP URL: `https://your-server/mcp/`
  - Header: `Authorization: Bearer YOUR_8_CHAR_CODE`
- **REST / HTTP Agents**:
  - Read `GET https://your-server/agent-guide` with `Authorization: Bearer YOUR_8_CHAR_CODE` for the live coordinate rules and full endpoint guide.
  - Authenticate every REST request with `Authorization: Bearer YOUR_8_CHAR_CODE` (never put the code in URL query strings).
- **Browser Control UI**:
  - Open `https://your-server/control` and enter your 8-character code on the page.

---

## Building From Source

You can build and test every component of Custroll locally from this repository.

### 1. Bridge Server (Rust / axum / tokio)

**Prerequisites:** Rust stable toolchain (`rustc` + `cargo` via [rustup.rs](https://rustup.rs)) and a C linker (`build-essential` on Linux, MSVC Build Tools on Windows).

1. Build the optimized release binary:
   ```bash
   cd server
   cargo build --release
   ```
2. Copy the sample environment file and set your public server URL:
   ```bash
   cp .env.example .env
   ```
   Edit `server/.env` and set `PUBLIC_BASE_URL` (for example `https://bridge.yourdomain.com`), `HOST` (`127.0.0.1`), `PORT` (`8765`), and optionally `GITHUB_REPO` (`sheko404/custroll`) or `TWO_FACTOR_GEOIP_ENABLED` (`1` or `0`).
3. Run the server locally:
   ```bash
   ./target/release/custroll-server --host 127.0.0.1 --port 8765
   ```
4. Verify the server unit and integration tests (including standalone self-restart without a supervisor):
   ```bash
   cargo test -- --test-threads=1
   ```

### 2. Android App (Kotlin / Gradle)

**Prerequisites:**
- OpenJDK 17 (`JAVA_HOME` pointing to JDK 17)
- Android SDK with `platform-tools`, `platforms;android-34`, and `build-tools;34.0.0` (`ANDROID_HOME` set, e.g. `/opt/android-sdk`)
- Gradle 8.7

**Option A — Using the build script (Linux/macOS):**
```bash
bash build_android.sh
```
This runs the unit tests (`testDebugUnitTest`), compiles the R8-minified and resource-shrunk release APK (`assembleRelease`), and copies the output to `dist/custroll.apk`.

**Option B — Invoking Gradle directly:**
```bash
cd android-app
gradle testDebugUnitTest assembleRelease
```
The compiled release APK is written to `android-app/app/build/outputs/apk/release/app-release.apk`.

**Optional build-time configuration:**
- To pre-populate a default server URL in your custom build (empty by default so users enter their server in the app):
  ```bash
  CUSTROLL_SERVER_URL=wss://bridge.yourdomain.com bash build_android.sh
  ```
  Or directly with Gradle: `-PcustrollServerUrl=wss://bridge.yourdomain.com`.
- To point the in-app GitHub updater at your own fork:
  ```bash
  CUSTROLL_GITHUB_REPO=youruser/custroll bash build_android.sh
  ```
  Or directly with Gradle: `-PcustrollGithubRepo=youruser/custroll`.

### 3. Windows App (C# / .NET 10)

**Prerequisites:**
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (for building and testing)
- [.NET 10 Desktop Runtime (x64)](https://dotnet.microsoft.com/download/dotnet/10.0) on any Windows 10/11 machine where you run the compiled `Custroll.exe`

**Publish the single-file executable:**

On Windows (PowerShell):
```powershell
dotnet publish windows-app/Custroll.Windows.csproj -c Release -r win-x64 --no-self-contained -o windows-app/publish
```
Or on Linux/WSL/Git Bash:
```bash
bash build_windows.sh
```
The compiled single-file executable is written to `windows-app/publish/Custroll.exe` (and copied to `dist/Custroll.exe` when using `build_windows.sh`).

> If you prefer a completely self-contained executable that bundles the .NET runtime (larger file size, no separate runtime install required), replace `--no-self-contained` with `--self-contained true`.

**Run the automated Windows test suite:**
```powershell
dotnet run --project windows-app-tests/Custroll.Windows.Tests.csproj
```
This tests the staleness guard, notification store, call state machine, hybrid UIA3 + MSAA accessibility engine, 2FA forms and validation, coordinate mapping and screenshot grid, Windows controller actions, and GitHub updater/self-replace script.

To also execute the live WebSocket, REST, file-relay, and 2FA end-to-end tests against your own running Custroll server:
```powershell
$env:CUSTROLL_TEST_SERVER_URL = "https://bridge.yourdomain.com"
dotnet run --project windows-app-tests/Custroll.Windows.Tests.csproj
```

---

## License

Custroll is free software released under the **GNU General Public License v3.0 (GPL-3.0)**. See the [LICENSE](LICENSE) file for the full license text.
