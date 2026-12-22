package com.entrotunnel.android.core

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** Shared JSON config. Field names must match the Rust serde names exactly. */
val ETJson = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
}

@Serializable
data class ServerEntry(
    val name: String,
    val host: String = "",
    val port: Int = 8443,
    val transport: String = "tcp", // tcp | ws | quic
    val token: String = "",
    @SerialName("noise_psk") val noisePsk: String = "",
    @SerialName("tls_skip_verify") val tlsSkipVerify: Boolean = false,
    @SerialName("server_name") val serverName: String? = null,
)

/** TLS without checking who is at the other end. (TCP uses the PSK instead.) */
val ServerEntry.unverified: Boolean get() = tlsSkipVerify && transport != "tcp"

/** A profile is *server config only* — how to connect is a device-local choice. */
@Serializable
data class Profile(
    val name: String,
    @SerialName("selected_server") val selectedServer: String? = null,
    val servers: List<ServerEntry> = emptyList(),
) {
    val activeServer: ServerEntry?
        get() = servers.firstOrNull { it.name == selectedServer } ?: servers.firstOrNull()
}

@Serializable
data class RouteRule(
    val target: String,
    val via: String, // tunnel | direct
)

/** Device-local connection settings (Rust: `ConnectionSettings`). */
@Serializable
data class ConnectionSettings(
    val mode: String = MODE_GLOBAL,
    @SerialName("requested_ip") val requestedIp: String? = null,
    @SerialName("client_name") val clientName: String? = null,
    @SerialName("http_listen") val httpListen: String = "127.0.0.1:7890",
    @SerialName("join_vpn") val joinVpn: Boolean = false,
    val routes: List<RouteRule> = emptyList(),
    @SerialName("split_mode") val splitMode: String = SPLIT_BLACKLIST,
    val chain: List<String> = emptyList(),
    @SerialName("ipv6_killswitch") val ipv6Killswitch: Boolean = true,
) {
    /** Whether a session with these settings puts up a system VPN. */
    val needsVpn: Boolean get() = mode != MODE_HTTP || joinVpn
}

const val MODE_GLOBAL = "global_proxy"
const val MODE_VPN = "vpn"
const val MODE_HTTP = "http_proxy"
const val SPLIT_BLACKLIST = "blacklist"
const val SPLIT_WHITELIST = "whitelist"

/** Which apps use the VPN. */
@Serializable
enum class AppMode { ALL, ONLY, EXCEPT }

@Serializable
data class AppFilter(val mode: AppMode = AppMode.ALL, val packages: Set<String> = emptySet())

@Serializable
data class Cidr(val ip: String, val prefix: Int)

/** What to configure on `VpnService.Builder` (Rust: `NetPlan`). */
@Serializable
data class NetPlan(
    @SerialName("plan_rev") val planRev: Long,
    @SerialName("needs_tun") val needsTun: Boolean,
    val mtu: Int,
    val addresses: List<Cidr>,
    val routes: List<Cidr>,
    val dns: List<String>,
    val ipv6: String, // tunnel | block | allow
)

@Serializable
data class Peer(val ip: String, val name: String = "", val ip6: String? = null)

@Serializable
enum class Phase {
    @SerialName("connecting") CONNECTING,
    @SerialName("connected") CONNECTED,
    @SerialName("reconnecting") RECONNECTING,
    @SerialName("waiting_network") WAITING_NETWORK,
    @SerialName("stopped") STOPPED,
}

@Serializable
data class Status(
    val phase: Phase = Phase.STOPPED,
    val mode: String? = null,
    @SerialName("assigned_ip") val assignedIp: String? = null,
    @SerialName("assigned_ip6") val assignedIp6: String? = null,
    val peers: List<Peer> = emptyList(),
    val error: String? = null,
    val warnings: List<String> = emptyList(),
    @SerialName("connected_secs") val connectedSecs: Long? = null,
    val reconnects: Int = 0,
    @SerialName("up_bytes") val upBytes: Long = 0,
    @SerialName("down_bytes") val downBytes: Long = 0,
    @SerialName("plan_rev") val planRev: Long = 0,
) {
    val active: Boolean get() = phase != Phase.STOPPED
}

@Serializable
data class LogChunk(val next: Long, val lines: List<String>)
