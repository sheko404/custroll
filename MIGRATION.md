# Migrating to Custroll v4.0+ (Split Device Credentials)

Custroll v4.0 separates **device credentials** (`cdev_...`) from **8-character agent codes** so an AI agent holding your 8-character code can never attach as a device, change 2FA settings, answer its own 2FA prompt, or rotate codes.

## What Still Works During the Transition

- Your existing **legacy 8-character codes** in `server/codes.json` remain valid for REST and MCP requests so existing scripts do not break silently.
- However, Android and Windows devices can no longer attach to `/ws/device` with only an 8-character code. Each device must be paired **once** using your server's **Pairing Secret**.

If your server boots with legacy codes and zero paired devices, it prints a clear upgrade banner to stdout with the exact path to `codes.json`.

---

## Quick 3-Step Migration

1. **Set `CUSTROLL_PAIRING_SECRET` on your server** (or copy the auto-generated secret):
   - Add a strong secret to `server/.env`:
     ```env
     CUSTROLL_PAIRING_SECRET=cpair_choose_a_long_random_secret_here
     ```
     Then restart Custroll (`sudo systemctl restart custroll`).
   - *Alternatively*, if you did not set `CUSTROLL_PAIRING_SECRET`, the server auto-generates one on first boot, prints it once to stdout, and saves it as `_pairing_secret` inside `server/codes.json` (mode `0600`).

2. **Open the Custroll app** on Android or Windows and go to **Settings**.

3. **Enter your Server URL and Server Pairing Secret**, then tap **Save** (or **Save & Pair Device**).
   - Done! The app pairs via `POST /api/devices/pair`, stores its private `device_secret` locally, and generates your ready-to-copy Agent Prompt with the 8-character agent code.

---

## Managing Paired Devices & Rotating Secrets

- **Forget / Revoke a Device**:
  - In either app, open **Settings → Forget This Device** and confirm.
  - Or call `DELETE /api/devices/{device_id}` authenticated with a device credential (`Authorization: Bearer <device_secret>`). This deletes the device record, unbinds and revokes its agent code, kills any pending WebSocket tickets, and disconnects its socket.
- **Rotate the Server Pairing Secret**:
  - Call `POST /api/pairing/rotate` with a device credential to generate a new pairing secret and immediately invalidate the previous one.
- **Auth Header Required**:
  - Agent requests must pass `Authorization: Bearer <8_CHAR_CODE>` (or `X-API-Key`). Query-string `?code=` / `?token=` credentials are no longer accepted.
