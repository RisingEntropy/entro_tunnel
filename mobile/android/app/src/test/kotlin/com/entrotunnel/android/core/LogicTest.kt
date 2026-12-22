package com.entrotunnel.android.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class LogicTest {
    @Test fun validation() {
        listOf("1.2.3.4", "vpn.example.com", "localhost", "::1", "2001:db8::1", "a_b.example").forEach { assertNull(it, Validate.host(it)) }
        listOf("", "https://x", "x:443", "1.2.3", "1.2.3.400", "010.1.1.1", "1.1.1.1٥", "a b", "-x", "x/").forEach { assertNotNull(it, Validate.host(it)) }
        listOf("10.0.0.0/8", "0.0.0.0/0", "fd00::/8", "example.com", "1.1.1.1").forEach { assertNull(it, Validate.target(it)) }
        listOf("10.0.0.0/33", "example.com/8", "/8", "1.1.1.1/", "").forEach { assertNotNull(it, Validate.target(it)) }
        assertNull(Validate.listen("0.0.0.0:7890"))
        listOf("7890", ":7890", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:80", "127.0.0.1:+7890", "127.0.0.1:٧٨٩٠", "x:1").forEach { assertNotNull(it, Validate.listen(it)) }
        assertNull(Validate.psk("A".repeat(43) + "="))
        listOf("", "abc", "A".repeat(44), "A".repeat(42) + "B=").forEach { assertNotNull(it, Validate.psk(it)) }
        assertNotNull(Validate.port("65536")); assertNotNull(Validate.port("0")); assertNull(Validate.port("443"))
    }

    @Test fun tlsNames() {
        fun of(transport: String, host: String, sni: String?) = Validate.tlsName(ServerEntry("s", host, 1, transport, serverName = sni))
        assertNull(of("tcp", "::1", "https://x"))
        assertNull(of("ws", "a.example", null)); assertNull(of("ws", "::1", "a.example")); assertNull(of("quic", "::1", null))
        assertNull(of("ws", "::1", null)); assertNotNull(of("quic", "a.example", "a.example:443"))
    }

    @Test fun chainsFollowTheirProfile() {
        val s = AppState(listOf(Profile("a"), Profile("b")), "a").withChain(listOf("x", "y"))
        assertEquals(listOf("x", "y"), s.session.chain)
        assertEquals(emptyList<String>(), s.copy(activeProfile = "b").chain)
        assertEquals(listOf("z", "y"), s.with(Profile("a2"), "a", mapOf("x" to "z")).chain)
        assertEquals(emptyMap<String, List<String>>(), s.without("a").chains)
        // Joining the LAN and a chain exclude each other.
        val joined = s.copy(settings = s.settings.copy(joinVpn = true))
        assertEquals(false, joined.session.joinVpn)
        assertEquals(true, joined.withChain(emptyList()).session.joinVpn)
    }

    @Test fun importsNeverSwitchProfiles() {
        val s = AppState(listOf(Profile("home"), Profile("work")), "home")
        assertEquals("work", s.without("home").with(Profile("home")).active?.name)
        assertEquals("home", AppState().with(Profile("home")).active?.name)
        assertEquals("home (3)", freeName("home", setOf("home", "home (2)")))
        assertEquals("x", freeName("x", setOf("home")))
    }

    @Test fun importsOnlyReplaceWhatTheUserWasAskedAbout() {
        val two = listOf(Profile("home"), Profile("home"))
        fun names(existing: Set<String>, keep: Boolean) = apart(two, existing, keep).map { it.name }
        assertEquals(listOf("home", "home (2)"), names(setOf("home"), false))
        assertEquals(listOf("home", "home (3)"), names(setOf("home (2)"), false))
        assertEquals(listOf("home (2)", "home (3)"), names(setOf("home"), true))
    }

    @Test fun savingProfiles() {
        fun st(vararg n: String, active: String? = null) = AppState(n.map { Profile(it) }, active)
        fun AppState.names() = profiles.map { it.name }
        assertEquals(listOf("a", "x", "c"), st("a", "b", "c").with(Profile("x"), "b").names())
        assertEquals("x", st("a", "b", active = "b").with(Profile("x"), "b").activeProfile)
        assertEquals("a", st("a", "b", active = "a").with(Profile("x"), "b").activeProfile)
        assertEquals(listOf("a", "b"), st("a").with(Profile("b")).names())
        // Renaming onto another profile replaces it, keeping the edited one's place.
        assertEquals(listOf("c", "b"), st("a", "b", "c").with(Profile("c"), "a").names())
        assertEquals(listOf("a", "c"), st("a", "b", "c").with(Profile("c"), "b").names())
    }
}
