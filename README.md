# Custroll

Custroll is a self-hosted AI bridge that lets AI agents control your **Android 11+ phone** and **Windows 10/11 PC** through a private 8-character pairing code, with built-in **Two-Factor Authentication (2FA)**, **REST API**, **Streamable HTTP MCP**, and an interactive Web Control UI.

---

## Features

- **Per-Device Isolated 8-Character Codes**: Each device generates its own private pairing code and ready-to-copy agent prompt, with one-click rotation.
- **Two-Factor Authentication Enabled by Default**: Every login attempt using your pairing code sends an immediate notification to the target device (Android or Windows) showing IP address, geolocation, client, and endpoint, with four choices:
  - **Allow Once**
  - **Allow Always**
  - **Allow for a Certain Time** (Minutes, Hours, Days, or Weeks — also informs the agent of remaining time before disconnect)
  - **Deny**
- **Accessibility-First Automation**:
  - **Android**: Native Accessibility Service with Material Design 3 + Material You UI, Xiaomi/HyperOS keep-alive protection, R8-minified ~1.6 MB APK, and screenshot coordinate-grid fallback.
  - **Windows**: Hybrid UIA3 + MSAA/IAccessible tree engine, system tray background mode, and screenshot coordinate-grid fallback.
- **REST API + MCP Server**: Works with any HTTP/curl agent (`/api/*`, `/agent-guide`) as well as MCP clients (`/mcp/`).
- **Agent Voice Calls & File Relay**: Ring the device like an incoming call to speak TTS or play audio, and transfer files via an auto-deleting server relay.
- **GitHub Releases Auto-Updater**: Both the Android and Windows apps check for and download updates directly from GitHub Releases.

---

## Download Pre-Built Apps

Download the latest installers directly from [GitHub Releases](https://github.com/sheko404/custroll/releases/latest):

- **Android (11+)**: [custroll.apk](https://github.com/sheko404/custroll/releases/latest/download/custroll.apk)
- **Windows (10/11, .NET 10 Desktop Runtime)**: [Custroll.exe](https://github.com/sheko404/custroll/releases/latest/download/Custroll.exe)

---

## Self-Host the Custroll Server (Quick Start)

Custroll does not hardcode any private server. Deploy your own server in minutes on any Linux VPS (Ubuntu/Debian) using the interactive numbered setup script:

```bash
git clone https://github.com/sheko404/custroll.git
cd custroll
chmod +x setup.sh
bash setup.sh
```

Select **`1. Full Guided Server Setup`** from the numbered menu. The script walks you through:

1. Installing system dependencies (`python3`, `venv`, `nginx`, `certbot`)
2. Creating `server/.env`, installing Python packages, and enabling the `custroll` systemd service
3. Setting up your domain with an Nginx WebSocket reverse proxy and a free Let's Encrypt HTTPS certificate
4. Verifying `/health` and running the server unit tests

You can re-run `bash setup.sh` anytime to manage pairing codes, inspect status/logs, run tests, build apps from source, or update your server from GitHub.

---

## Connect Your Devices

1. Install **Custroll** on Android (`custroll.apk`) or Windows (`Custroll.exe`).
2. On the First-Use screen (or inside **Settings**), enter your self-hosted server URL (for example, `https://bridge.yourdomain.com`).
3. Complete any recommended device permissions shown on first use (already-enabled settings are skipped automatically).
4. Tap **Connect**, copy your **Agent Prompt**, and share it with your AI agent.

---

## Project Structure

- `server/` — FastAPI + WebSocket bridge server, 2FA engine, MCP server (`/mcp/`), REST API (`/api/*`), and static web UI
- `android-app/` — Kotlin Android 11+ Accessibility client (Material Design 3 / Material You)
- `windows-app/` — C# .NET 10 Windows client (UIA3 + MSAA, WinForms + WPF)
- `windows-app-tests/` — C# automated test suite for the Windows client
- `setup.sh` — Interactive numbered Linux server setup & management script
- `build_android.sh` / `build_windows.sh` — Source build scripts

---

## Building From Source

### Server Tests

```bash
cd server
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
./venv/bin/python -m unittest test_unit.py -v
```

### Android APK

Requires OpenJDK 17, Android SDK 34, and Gradle 8.7:

```bash
bash build_android.sh
```

Optional: pre-fill your own default server URL at build time:

```bash
CUSTROLL_SERVER_URL=wss://bridge.yourdomain.com bash build_android.sh
```

### Windows EXE

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0):

```powershell
dotnet publish windows-app/Custroll.Windows.csproj -c Release -r win-x64 --no-self-contained -o windows-app/publish
```

Run the Windows test suite:

```powershell
dotnet run --project windows-app-tests/Custroll.Windows.Tests.csproj
```

To also run the live end-to-end tests against your own server, set `CUSTROLL_TEST_SERVER_URL`:

```powershell
$env:CUSTROLL_TEST_SERVER_URL = "https://bridge.yourdomain.com"
dotnet run --project windows-app-tests/Custroll.Windows.Tests.csproj
```
