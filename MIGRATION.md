# Migrating to Custroll v4.0+ (Split Device Credentials)

Custroll v4.0 separates **device credentials** (`cdev_...`) from **8-character agent codes** so an AI agent holding your 8-character code can never attach as a device, change 2FA settings, answer its own 2FA prompt, or rotate codes.

## What Still Works During the Transition

- Your existing **legacy 8-character codes** in `server/codes.json` remain valid for REST and MCP requests so existing scripts do not break silently.
- However, Android and Windows devices can no longer attach to `/ws/device` with only an 8-character code. Each device must be paired **once** using your server's **Pairing Secret**.

If your server boots from an **existing** `server/codes.json` that contains legacy codes and zero paired devices, it prints a clear upgrade banner to stdout with the exact path to `codes.json`. (Brand-new installs do not show this banner.)

---

## Quick 3-Step Migration

1. **Get or set your Server Pairing Secret**:
   - **Recommended — set it explicitly in `server/.env`**:
     ```env
     CUSTROLL_PAIRING_SECRET=cpair_choose_a_long_random_secret_here
     ```
     Then restart Custroll (`sudo systemctl restart custroll`).
   - **Upgraded install that already has `_pairing_secret` in `codes.json`**:
     An upgraded install that already ran v4.0+ once already has `_pairing_secret` saved inside `server/codes.json` (mode `0600`) and **will not print a new secret on subsequent boots**. Read it directly on the server with:
     ```bash
     python3 -c 'import json; print(json.load(open("server/codes.json"))["_pairing_secret"])'
     ```
     *(Or `jq -r ._pairing_secret server/codes.json`.)*
   - **First boot without `CUSTROLL_PAIRING_SECRET`**: the server auto-generates a pairing secret, prints it once to stdout with the `codes.json` path, and saves it as `_pairing_secret` in `server/codes.json`.

2. **Open the Custroll app** on Android or Windows and go to **Settings**.

3. **Enter your Server URL and Server Pairing Secret**, then tap **Save** (or **Save & Pair Device**).
   - Done! The app pairs via `POST /api/devices/pair`, stores its private `device_secret` locally, and generates your ready-to-copy Agent Prompt with the 8-character agent code.

---

## Managing Paired Devices & Rotating Secrets

- **Forget / Revoke a Device**:
  - In either app, open **Settings → Forget This Device** and confirm.
  - Or call `DELETE /api/devices/{device_id}` authenticated with **that device's own** credential (`Authorization: Bearer <device_secret>`). A device credential can only revoke itself (attempting to revoke another device returns `HTTP 403`). Revoking deletes the device record, unbinds and revokes its agent code, kills its pending WebSocket tickets, and disconnects its socket.
- **Rotate the Server Pairing Secret**:
  - Call `POST /api/pairing/rotate` with **both** a valid device credential (`Authorization: Bearer <device_secret>`) **and** the current pairing secret (`X-Custroll-Pairing-Secret: <current_secret>` or JSON body `{"current_pairing_secret": "..."}`).
  - This immediately invalidates the old pairing secret. If `server/.env` contains `CUSTROLL_PAIRING_SECRET=...`, the server updates it in place (`0600`); if `CUSTROLL_PAIRING_SECRET` was provided externally (for example via a `systemd` unit or container env), the response includes `"env_updated": false` and a `"warning"` reminding you that your external environment still holds the old secret.
- **Auth Header Required**:
  - Agent requests must pass `Authorization: Bearer <8_CHAR_CODE>` (or `X-API-Key`). Query-string `?code=` / `?token=` credentials are no longer accepted.
