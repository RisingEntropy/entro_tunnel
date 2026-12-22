# EntroTunnel — Android

The Android client. Tunnelling is done by the same Rust code as on the desktop
(`core/core` + `core/client-core`); a JNI crate (`rust/`) adds what Android needs
around it, and a Kotlin/Compose app provides the UI and the system VPN.

> **It has never run on a phone or an emulator.** The engine is well tested on a
> Mac, the app compiles and passes lint, and the code has been reviewed several
> times, but everything that needs Android itself is unproven. See
> [Status](#status) before relying on it.

## Features

- Transports `tcp` (Noise), `ws` (WSS) and `quic`; proxy chains (QUIC as first hop only)
- Modes: global proxy, VPN (virtual LAN), and a local HTTP proxy, the latter with or without joining the LAN
- Reconnects by itself: lost or half-open connections, Wi-Fi/cellular switches, sleep
- No leaks while reconnecting: the VPN stays up and holds traffic back, even if the server refuses the connection
- IPv6: tunnelled if the server has it, otherwise blocked (can be turned off)
- Split tunnelling by domain/address/range, and per app
- Full profile editor, import of `entro://` links (pasted or opened) and TOML, sharing, latency test
- Always-on VPN, status with traffic and peers, logs

## Architecture

```
┌──────────────── Kotlin ────────────────┐
│ ui/        Home · Profiles · Settings · Logs
│ core/Store         profiles + settings (private storage, no backup)
│ vpn/EntroVpnService  foreground service: VPN interface, network changes
│ core/Native        JNI bridge, JSON in and out
└──────────────────┬─────────────────────┘
┌──────────────────▼──── rust/src ───────┐
│ lib.rs      JNI entry points, numbered sessions
│ session.rs  connect, bridge, watch over the link, reconnect
│ dial.rs     one connection: single server or chain
│ http.rs     local HTTP proxy that survives reconnects
│ netplan.rs  addresses, routes, DNS and IPv6 policy for VpnService.Builder
│ tun.rs      the VPN fd, ICMP helpers      clock.rs  time that counts sleep
└──────────────────┬─────────────────────┘
        core/client-core, core/core (shared)
```

Connecting takes two steps, because the VPN interface needs the address the server
assigns: `nativeConnect` returns a plan, the service builds the interface from it
and hands the fd over with `nativeSetTun`. If the plan changes later (`plan_rev`),
the service rebuilds the interface.

Details worth knowing:

- **The app excludes itself from its VPN**, so its connection to the server cannot loop.
- **Split-tunnel "direct" rules are routed by complement** (`excludeRoute` needs
  Android 13). The VPN's DNS servers always stay inside, and so does the virtual
  subnet unless a rule names a part of it.
- **The IPv6 block works by configuring nothing for IPv6**: Android then blocks that
  family. Adding any IPv6 address, route or DNS server would undo it.
- **Pings do not prove that packets arrive.** The server can lose the route to a client
  while still answering its pings (older servers do, see Known limits), so the engine also pings the
  gateway *through* the tunnel.

## Build

Needs Android Studio (its bundled JDK is enough), SDK platform 36.1, an NDK (the
version in `app/build.gradle.kts`), and Rust with the Android targets:

```
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
```

Open `mobile/android/` in Android Studio, or:

```
cd mobile/android
export JAVA_HOME="/path/to/Android Studio.app/Contents/jbr/Contents/Home"
./gradlew assembleDebug        # → app/build/outputs/apk/debug/app-debug.apk
```

Gradle runs `build-rust.sh`, which compiles the Rust core for each ABI
(arm64-v8a, armeabi-v7a, x86_64). Android 7.0 (API 24) or newer.

## Tests

No device needed:

```
(cd rust && cargo test)        # engine, against a stand-in server with real sockets
./gradlew testDebugUnitTest    # Kotlin logic, and the real Rust core through JNI
```

With `ET_TEST_TOML=/path/to/client.toml` set, both also test against a real server
(for Rust, add `-- --ignored real_server`). Use a peer nobody else is using: two
devices with the same token take the virtual address from each other. Keep that file
out of the repository.

## Status

**Verified** on macOS, running the actual engine code:

- All three transports, and a two-hop chain (tcp → ws, both hops on the same host),
  against a real server: packets (a DNS query through the tunnel), the HTTP proxy's
  public address, reconnecting after a simulated network switch
- Against a stand-in server: reconnecting after drops, half-open links, refusals,
  no network, a new address and a lost server-side route; one-way, idle and slow
  traffic not mistaken for a dead link; HTTP connections cleaned up and isolated from
  each other; IPv6 refused locally; prompt stop
- Route, DNS and IPv6 planning, as computed (not as applied by Android)
- The JNI bridge, by loading the library into a JVM
- The APK builds for all ABIs, is signed with the debug key and 16 KB aligned; lint reports no errors

One Kotlin test against the real server timed out twice on its first connection and
passed in all other runs. The cause was not found.

**Not verified**, because it needs a device:

- Everything `EntroVpnService` does: consent, the VPN interface and its routes, the
  IPv6 block, per-app rules, notifications, start/stop/always-on/restart
- Real Wi-Fi/cellular switches and sleep, battery use, speed
- The user interface: it compiles, nobody has looked at it
- The Rust library on an Android CPU
- IPv6 through the tunnel, and servers reached over IPv6: the test server has no IPv6

Suggested first checks on a phone: connect in global mode and look at an IP/DNS/IPv6
leak test; toggle Wi-Fi while loading a page; leave it locked for an hour; set up
always-on with "Block connections without VPN" and reboot; try each per-app mode.

## Known limits

- **Servers up to and including 1.3.6** have two bugs that affect this app; both are
  fixed in the current `server/` source and need a redeployed server:
  - Uploads through the HTTP proxy or a chain can be corrupted when the destination is
    slower than the phone.
  - An old session that times out removes the route of a newer one with the same
    address. The app detects this and reconnects, after about 9 seconds without data.
- A proxy chain cannot be combined with joining the VPN LAN: Android allows one VPN
  interface. In VPN mode only the chain's first server is used.
- An app that stops reading from the HTTP proxy loses its connection once 4 MB are
  waiting, because the protocol has no flow control per stream.
- If the server refuses a *re*connect, global mode keeps blocking traffic until it accepts
  again or the user disconnects. This is deliberate. A refused first connection just ends
  with an error and blocks nothing.
- The desktop's "system proxy" mode does not exist here. There is no quick-settings
  tile, the launcher icon is a placeholder, and there is no release signing.
