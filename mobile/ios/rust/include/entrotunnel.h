// C ABI of the EntroTunnel iOS core (mobile/ios/rust).
//
// Conventions
//  * All strings are NUL-terminated UTF-8. Input pointers are borrowed for the
//    duration of the call only.
//  * Every returned `char *` is owned by the caller: release with et_string_free.
//  * Functions returning JSON always return a JSON object. On failure it is
//    {"error": "<message>"}; `error` is absent on success.
//  * No entry point unwinds into the caller; internal panics become errors.
//  * Profile / settings JSON are the serde forms of `Profile` and
//    `ConnectionSettings` in core/client-core/src/config.rs. Unknown keys are
//    ignored.
#ifndef ENTROTUNNEL_H
#define ENTROTUNNEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void et_string_free(char *s);

// ---- logging ---------------------------------------------------------------

// Append core logs to `path`, one line per event. When the file passes
// `max_bytes` it is renamed to `<path>.1` (replacing the previous one) and a new
// file is started. First call wins; later calls are no-ops. Never logs tokens/PSKs.
void et_log_init(const char *path, uint64_t max_bytes);

// Write one line from the host app/extension into the same log.
// level: 0 error, 1 warn, 2 info, 3 debug.
void et_log(int32_t level, const char *message);

// ---- profile helpers (pure, no network) ------------------------------------

// entro:// link -> Profile JSON.
char *et_profile_from_link(const char *link);
// Profile JSON -> {"link": "entro://..."}.
char *et_profile_to_link(const char *profile_json);
// TOML (bundle or client.toml) -> {"profiles": [Profile...]}.
char *et_profiles_from_toml(const char *toml);
// {"profiles": [...]} -> {"toml": "..."}.
char *et_profiles_to_toml(const char *profiles_json);
// -> {"psk": "<base64 32 bytes>"}.
char *et_generate_psk(void);
// True when `psk` is base64 of exactly 32 bytes.
bool et_validate_psk(const char *psk);

// ---- diagnostics (blocking; call off the main thread) ----------------------

// ServerEntry JSON -> {"ms": 123}. No Hello is sent, so it cannot disturb a
// live session that uses the same token.
char *et_ping(const char *server_json, uint32_t timeout_ms);

// Full handshake along the selected server or chain, then close. Checks the
// permission for global mode but never joins the peer LAN. -> {"ms", "assigned_ip", "assigned_ip6" (or null), "hops"}.
// NOTE: registers a session for the token; do not call while the same token has
// a live tunnel, here or on another device.
char *et_probe(const char *profile_json, const char *settings_json, uint32_t timeout_ms);

// ---- packet tunnel (used by the extension) ---------------------------------

typedef struct EtTunnel EtTunnel;

// Downlink IP packets. The arrays and buffers are valid only during the call.
// `families[i]` is AF_INET or AF_INET6. Called from a core thread; never
// concurrently with itself.
typedef void (*EtPacketsFn)(void *ctx, const uint8_t *const *packets, const size_t *lengths,
                            const int32_t *families, size_t count);

// State changes, as JSON:
//   {"type":"state","state":"connected"}         after a reconnect only; the first
//        connection is reported by et_tunnel_connect returning
//   {"type":"state","state":"reconnecting","reason":"..."}
//   {"type":"config","config":{NetworkConfig}}   the server handed out different
//        network parameters on a reconnect; re-apply them to the OS
//   {"type":"fatal","error":"..."}               the core gave up (credentials
//        rejected); the host must tear the VPN down
// Called from a core thread; never concurrently with itself.
typedef void (*EtEventFn)(void *ctx, const char *event_json);

// Returns NULL and sets *error_out (caller frees) if the input is invalid.
// `ctx` must stay valid until et_tunnel_free returns.
EtTunnel *et_tunnel_new(const char *profile_json, const char *settings_json, void *ctx,
                        EtPacketsFn on_packets, EtEventFn on_event, char **error_out);

// Blocking. Resolves rules, connects and handshakes. Returns NetworkConfig:
//   { "mode": "global_proxy"|"vpn",
//     "remote_address": "203.0.113.1",            first hop, resolved
//     "ipv4": {"address","prefix_len","netmask"},
//     "ipv6": {"address","prefix_len"} | null,     null: leave native v6 alone
//     "ipv6_blocked": bool,      v6 is captured only to be rejected (no leak)
//     "mtu": 1380,
//     "dns": ["8.8.8.8", ...],   empty: do not touch system DNS
//     "included4": [{"address","prefix_len","netmask"}...],
//     "excluded4": [...],
//     "included6": [{"address","prefix_len"}...],
//     "excluded6": [...] }
// "Capture everything" is spelled 0.0.0.0/0 and ::/0.
// The core stays idle (keeping the link alive) until et_tunnel_start.
char *et_tunnel_connect(EtTunnel *t, uint32_t timeout_ms);

// Begin delivering packets/events, once the OS accepted the network settings.
void et_tunnel_start(EtTunnel *t);

// Queue one uplink IP packet (copied). Never blocks. False if it was dropped.
bool et_tunnel_send(EtTunnel *t, const uint8_t *packet, size_t length);

// Tell the core about the physical path. `satisfied`: some network is usable.
// `changed`: it is a different network than before (Wi-Fi <-> cellular), so the
// current connection is stale and must be re-dialed at once.
void et_tunnel_path_update(EtTunnel *t, bool satisfied, bool changed);

// The device woke up: verify the link now instead of at the next keepalive.
void et_tunnel_wake(EtTunnel *t);

// -> {"state":"idle"|"connecting"|"connected"|"reconnecting"|"stopped",
//     "assigned_ip","assigned_ip6","up_bytes","down_bytes","reconnects",
//     "connected_secs","peers":[{"ip","name","ip6"}],"last_error",
//     "unresolved_rules":["example.com"]}   domains looked up in vain so far;
//        their rules have no effect yet, the core keeps trying
// Absent values are null. Byte counts survive reconnects.
char *et_tunnel_status(const EtTunnel *t);

// Cancel everything, including a blocking et_tunnel_connect on another thread.
// Returns quickly; idempotent. No new callback starts after it returns, except
// one already in progress.
void et_tunnel_stop(EtTunnel *t);

// Stops if needed, waits for in-flight callbacks, frees. No other call on `t`
// may be running or follow. Must not be called from a callback.
void et_tunnel_free(EtTunnel *t);

#ifdef __cplusplus
}
#endif
#endif
