package com.entrotunnel.android.core

/** Input checks for the forms. Each returns an error message, or null if fine. */
object Validate {
    private val IPV4 = Regex("""(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}""")
    private val HOST = Regex("""[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?""")
    private val PSK = Regex("""[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=""") // exactly 32 bytes

    /** ASCII digits only: Kotlin would also accept other scripts' and a sign, Rust doesn't. */
    private fun number(s: String) = if (s.isNotEmpty() && s.all { it in '0'..'9' }) s.toIntOrNull() else null

    fun isIpv4(s: String) = IPV4.matches(s) && s.split('.').all { it.toInt() <= 255 }

    /** Rough shape only; the engine's parser has the last word. */
    private fun isIpv6(s: String) = s.count { it == ':' } >= 2 && s.all { it in "0123456789abcdefABCDEF:." }

    fun name(s: String, others: List<String>) = when {
        s.isBlank() -> "Required"
        s in others -> "Already used"
        else -> null
    }

    fun host(s: String) = when {
        s.isBlank() -> "Required"
        isIpv6(s) -> null
        // All-numeric names are mistyped addresses.
        s.all { it in '0'..'9' || it == '.' } -> if (isIpv4(s)) null else "Not a valid address"
        !HOST.matches(s) -> "Enter a host name or address only (no scheme or port)"
        else -> null
    }

    /** The optional TLS name (the host is used if there is none). */
    fun tlsName(s: ServerEntry): String? =
        if (s.transport == "tcp" || s.serverName.isNullOrBlank()) null else host(s.serverName)

    fun port(s: String) = if (number(s) in 1..65535) null else "1–65535"

    fun token(s: String) = if (s.isBlank()) "Required" else null

    /** The engine needs 32 bytes of standard, padded base64 for every transport. */
    fun psk(s: String) = when {
        s.isBlank() -> "Required"
        !PSK.matches(s) -> "Must be the server's 44-character base64 key"
        else -> null
    }

    fun optionalIpv4(s: String) = if (s.isBlank() || isIpv4(s)) null else "Not an IPv4 address"

    /** `ip:port`, as the local proxy's listen address. */
    fun listen(s: String): String? {
        val ip = s.substringBeforeLast(':', "")
        // Apps cannot listen on ports below 1024.
        val ok = isIpv4(ip) && number(s.substringAfterLast(':')) in 1024..65535
        return if (ok) null else "Use address:port with a port from 1024, e.g. 127.0.0.1:7890"
    }

    /** A split-tunnel target: domain, address, or CIDR. */
    fun target(s: String): String? {
        val (ip, prefix) = s.split('/', limit = 2).let { it[0] to it.getOrNull(1) }
        if (prefix == null) return host(s)
        val max = if (isIpv4(ip)) 32 else if (isIpv6(ip)) 128 else return "Not a valid address range"
        return if (number(prefix) in 0..max) null else "Prefix must be 0–$max"
    }
}
