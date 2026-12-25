# EntroTunnel desktop app (Tauri)

Clash-Verge-style GUI over the shared `entrotunnel-client` engine. It is a
separate Cargo workspace (see `src-tauri/Cargo.toml`'s empty `[workspace]`),
path-depending on the engine crates.

## Develop

This app uses **Yarn** (classic).

```bash
yarn install

# Icons are required by the bundler — generate them once from any square PNG:
yarn tauri icon path/to/logo.png     # writes src-tauri/icons/*

yarn tauri dev
```

## Privileges: the TUN service

Global proxy, VPN and "Join VPN LAN" need a virtual network adapter, which only
root / Administrator can create. On **macOS and Windows** those sessions run in a
small background service (`../service`, crate `entrotunnel-service`); the app
itself always runs as the normal user.

| Action | Asks for administrator approval |
|---|---|
| Turn the background service on (first TUN connect, or the switch on Dashboard / Settings) | once |
| Turn it off (same switch; also disconnects a session that uses it) | once |
| Open the app, connect, disconnect, reboot | no |
| Update the app | only if the service protocol changed; otherwise optional |

- The app's own executable doubles as the service. Enabling TUN mode copies it to
  an admin-only location and registers it to start at boot:
  - macOS: `/Library/PrivilegedHelperTools/entrotunnel-service`, launchd job
    `app.entrotunnel.service`, log `/var/log/app.entrotunnel.service.log`
  - Windows: `C:\Program Files\EntroTunnel Service\`, service `EntroTunnelService`
- Only the user who enabled it can use it. Any program running as that user can,
  as with other VPN clients built this way.
- The tunnel belongs to the app: if the app quits or crashes, the service ends the
  session and restores routes and DNS.
- **Turn TUN mode off before deleting the app** on macOS, or when using the
  Windows `.msi`. The Windows `-setup.exe` uninstaller does it for you (upgrades keep the service).

On **Linux** the app still relaunches itself elevated (`pkexec`) for TUN modes.

## Apps outside the tunnel

Rules → **Apps outside the tunnel** lists programs that connect directly in Global
proxy mode (macOS / Windows). The service still receives all traffic, asks the OS
which program owns each new connection, and relays the listed programs' traffic
over the physical network itself (`core/client-core/src/split.rs`, `procs.rs`).

- Changes apply on the next connection.
- The VPN's own subnet and queries to the tunnel's DNS servers stay in the tunnel
  (the OS resolver makes most lookups, on behalf of every program).
- So does anything that cannot be attributed: ping, fragmented packets, sockets
  closed before the lookup.
- macOS: helpers inside an app's bundle, or acting on its behalf, count as the app;
  command-line tools count as the terminal they run in. Windows: child processes
  count if they live in the same folder as the app or below it.
- macOS: while splitting is on, programs that bind to the physical network interface
  by themselves also connect directly. Otherwise they have no connection at all while
  the tunnel is up. iPhone apps on a Mac cannot be chosen: they run from a random path.
- If the physical network turns out not to be usable directly, splitting is switched
  off with a warning in Logs and every program uses the tunnel.

In development, enabling TUN mode installs the current debug build as the service;
after changing service or engine code, use Settings → TUN Mode to turn it off and
on again.

## Structure

- `src/` — React + TS frontend (`App.tsx` holds the layout + pages, `api.ts`
  wraps the Tauri commands). Pages: **Home** (pick profile/server + mode, connect,
  latency), **Profiles** (server-only editor, import/export), **Settings** (mode
  parameters + split-tunnel routes), **Logs**.
- `src-tauri/src/main.rs` — command layer: `list_profiles`, `upsert_profile`,
  `remove_profile`, `import_profile`, `export_profile`, `get_state`,
  `set_settings`, `set_active_profile`, `connect_profile`, `disconnect`,
  `status`, `ping_server`, `gen_psk`, `service_status`, `service_install`,
  `service_uninstall`. Sessions are `entrotunnel_client::EngineHandle`s, run in-process or by the service.
- A **profile** is server config only (`name`, `servers`, `selected_server`); the
  mode and its parameters live in device-local **settings**. They are composed
  into the engine config at connect time.
- Persistence (app config dir): `profiles.json` (the profiles) and
  `settings.json` (mode + TUN/HTTP/routes + active profile).
