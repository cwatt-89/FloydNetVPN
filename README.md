# FloydNet VPN

A VPN for reaching FloydNet from anywhere, with apps for Mac and Windows.

- Built on WireGuard.
- Sign-in uses your FloydNet account plus a code from FloydPass or any authenticator app.
- Split tunnel: only FloydNet traffic goes through the VPN.

## Install

Download the file for your computer from [Releases](../../releases/latest).

- **Mac:** open `FloydNetVPN.dmg` and drag the app to Applications.
  - The app isn't signed, so on first launch go to System Settings → Privacy & Security → **Open Anyway**.
  - Installing the helper asks for your Mac password once.
- **Windows:** run `FloydNetVPN-x64.exe` (on ARM PCs, `FloydNetVPN-arm64.exe`).
  - SmartScreen will warn; choose **More info → Run anyway**.
  - **Install helper** asks for admin approval once.
  - Uninstall it from Settings → Apps.

Then sign in. The first sign-in sets up the device automatically.

## Adding a user

1. Give them VPN access in AD.
2. Before their first sign-in, allow them to set up an authenticator: `sudo fnvpn-admin allow-enroll <user>` (valid for 24 hours).
3. They install the app and sign in.

## Building

| Command | Builds |
|---|---|
| `macos/scripts/make_dmg.sh` | `dist/FloydNetVPN.dmg` |
| `windows/scripts/publish.sh` | `dist/FloydNetVPN-x64.exe`, `dist/FloydNetVPN-arm64.exe` |
| `python3 -m unittest discover -s server/tests` | Runs the server tests |

`server/deploy.sh` installs or updates the server. Note that it signs everyone out.

## Server admin

Run these on the server with `sudo fnvpn-admin <command>`:

| Command | Does |
|---|---|
| `list` | Lists devices |
| `sessions` | Shows who is signed in |
| `allow-enroll USER` | Lets a user set up an authenticator |
| `reset-mfa USER` | Clears a user's authenticator |
| `revoke DEVICE` | Removes a device |
| `client-config` | Prints the server details that are built into the apps (`clients/server.json`) |

Logs: `journalctl -u fnvpn-auth`
