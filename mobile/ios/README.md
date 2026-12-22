# EntroTunnel — iOS

A native iPhone/iPad client: SwiftUI app, `NEPacketTunnelProvider` extension, and
the shared Rust core (`core/core`, `core/client-core`) behind a small C ABI.
iOS 17 or later, English and Simplified Chinese.

> **The tunnel itself has never run on a real device.** Everything the simulator
> and local tests can cover has been tested; see [Status](#status) for the exact
> line between the two.

## Run it

You need Xcode 16 or later (built with 26.5) and [Rust](https://rustup.rs) with
the iOS targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

**Simulator** (UI, import, latency and connection tests; iOS has no packet
tunnels there): open `EntroTunnel.xcodeproj`, choose an iPhone simulator, Run.
Only Apple silicon Macs are supported. Xcode builds the Rust core by itself.

**Device** (the real VPN):

1. A **paid** Apple Developer Program membership is required. Free personal teams
   cannot sign the Network Extension entitlement.
2. `cp Config/Local.xcconfig.example Config/Local.xcconfig` and enter your Team ID
   and a bundle ID prefix of your own. The file is git-ignored; keep it that way.
3. Open the project, select your iPhone, Run. With automatic signing Xcode
   registers both bundle IDs, the app group and the Network Extension capability.
4. In the app: import an `entro://` link or add a server, tap Connect, and allow
   the VPN configuration.

Use a token of its own for every device. The server keeps one session per token,
so two devices sharing one keep disconnecting each other.

## What it does

| | |
|---|---|
| Transports | TCP + Noise, WebSocket (WSS), QUIC |
| Modes | Global proxy, VPN (virtual LAN), global + "also join VPN LAN" |
| Proxy chain | one per profile; QUIC only as the first hop. VPN mode uses the first hop only |
| Rules | blacklist/whitelist; domain, IP or CIDR; direct or through the tunnel |
| Profiles | several, each with several servers; full editor; `entro://` and TOML import/export |
| Reconnect | unlimited, with backoff; at once when the network changes or the device wakes |
| Status | state, virtual IPs, traffic graph, VPN peers, latency, logs |

Differences from the desktop client, and why:

- **No HTTP-proxy or system-proxy mode.** iOS suspends apps in the background, so
  a local proxy would stop as soon as you switch to the app that needs it.
  Keeping it alive takes the same VPN extension that global mode uses, without
  covering apps that ignore proxies.
- **"Also join VPN LAN" is ignored with a chain.** It needs a second virtual
  interface; iOS offers one per VPN.
- **Rules cannot name a network interface**; such rules are skipped with a warning
  in the log. Domains are resolved when connecting; the app shows the ones that
  have no address yet, and the core keeps retrying those.
- **"Only listed" rules can leak on IPv6-only (NAT64) mobile networks.** There, an
  app may reach a listed IPv4 address through its IPv6 translation, outside the
  tunnel. The default, sending everything through the tunnel, is not affected.

## How it works

```
App/            SwiftUI, edits the configuration ──┐
                                                   │ app group: state.json, logs
Shared/         models, storage, C ABI wrapper     │ Keychain:  tokens, PSKs
                                                   │
PacketTunnel/   NEPacketTunnelProvider ────────────┘
                   │ packets, network settings, path changes
rust/           C ABI (include/entrotunnel.h) → core/client-core → core/core
```

- **Connecting has two phases**, because the server assigns the address:
  `et_tunnel_connect` does the handshake and returns addresses, routes and DNS;
  the extension applies them; `et_tunnel_start` lets packets flow.
- **IPv6.** If the server has no IPv6, global mode still captures the device's
  IPv6 and rejects it at once, so nothing bypasses the tunnel and apps fall back
  to IPv4 without delay. "IPv6 kill switch" in Settings turns this off.
- **Dead connections.** Pings detect a dead link. Because a server can lose the
  route to a client while still answering pings, unanswered traffic also triggers
  an ICMP echo to the server's virtual gateway.
- **Secrets** are only in the Keychain (this device only, readable after the first
  unlock); `state.json` and the logs contain none.
- **Connect on demand.** iOS restarts a failed tunnel at once, so starts not made in
  the app fail only after 45 s. That spares battery and server when, say, the
  token was revoked.
- **Memory.** iOS ends a tunnel extension at about 50 MB. All queues are bounded
  and the runtime uses two small worker threads.

The Xcode project uses synchronized folders: new files in `App/`, `Shared/`,
`PacketTunnel/` and `Tests/` are picked up without editing the project.

## Tests

Rust core against an in-process mock server (runs on the Mac):

```sh
cd rust && cargo test && cargo clippy --all-targets
```

Swift, in the simulator. Without the mock server the six tests that make real
connections are skipped:

```sh
(cd rust && cargo build --example mock_server)
rust/target/debug/examples/mock_server 18443 18444 18445 > /tmp/mock.txt &
TEST_RUNNER_ET_MOCK_PROFILE="$(head -1 /tmp/mock.txt)" xcodebuild test \
  -project EntroTunnel.xcodeproj -scheme EntroTunnel \
  -destination 'platform=iOS Simulator,name=iPhone 17'
```

The mock also prints an `entro://` link, for trying the app by hand:
`xcrun simctl openurl booted "$(tail -1 /tmp/mock.txt)"`.

## Status

Last checked on 2026-12-22 with Xcode 26.5 and Rust 1.90.

### Verified

- **Builds:** Debug for the simulator, also from a clean copy, and Release for
  devices, unsigned.
- **Rust core:** 87 tests against a mock server on the Mac. They cover all three
  transports, chains and their failures, IPv6, reconnecting after drops and path
  changes, dead-link detection, rejected tokens, bounded queues and load.
- **Swift with the real core:** 57 tests in the simulator, including packets over
  every transport and through a chain. They cover storage, Keychain, import and
  export, and the conversion to `NEPacketTunnelNetworkSettings`.
- **By hand in the simulator** (iPhone 17): import by link, editing servers,
  profiles and chains, latency and connection tests, logs, export page.
- **Real server:** the Rust core, run on the Mac, completes the full handshake over
  TCP, WSS and QUIC and is assigned an address. No packets were sent.

### Not verified

These need a device and a paid developer account:

- Anything that runs inside the extension on iOS: starting it, the VPN permission
  prompt, real app traffic, DNS, and that no IPv6 leaks.
- "Reconnect now", connect on demand and its 45 s delay, and errors shown after a
  disconnect. The connected and reconnecting screens were only seen with fake data.
- Real switches between Wi-Fi and mobile data, sleep and wake, a start before the
  first unlock, battery use, and staying under the 50 MB memory limit.
- IPv6-only (NAT64) mobile networks. Moving between two Wi-Fi networks that give
  the same address and gateway is noticed only once the old connection goes dead.
- Signing and distribution.

Not tried either: the file picker, the paste button, reordering by drag, share
sheets, and the app on an iPad.
