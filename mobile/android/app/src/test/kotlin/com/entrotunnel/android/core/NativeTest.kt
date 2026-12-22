package com.entrotunnel.android.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.URL
import kotlin.concurrent.thread

/** Runs the REAL Rust core (built for this machine) through the JNI bridge. */
class NativeTest {
    private val psk = "A".repeat(43) + "="
    private fun server(port: Int, transport: String = "tcp") =
        ServerEntry("s", "127.0.0.1", port, transport, "token", psk)

    @After fun stop() = Native.stop(Native.newSession())

    private fun connect(p: Profile, s: ConnectionSettings, id: Long = Native.newSession(), patient: Boolean = false) =
        Native.connect(id, p, s, patient)

    /** On failure, the engine's own account of it goes to the test report. */
    @get:Rule val dumpLog = object : TestWatcher() {
        override fun failed(e: Throwable, d: Description) = Native.logs(0).lines.forEach(::println)
    }

    private fun failure(block: () -> Unit): String {
        try { block() } catch (e: EngineException) { return e.message!! }
        fail("expected an EngineException")
        throw AssertionError()
    }

    @Test fun `links round-trip with every field`() {
        val p = Profile("héllo 世界", "b", listOf(
            ServerEntry("a", "h.example", 1, "quic", "t", "p", true, "sni.example"), ServerEntry("b", "::1", 65535, "ws"),
        ))
        assertEquals(listOf(p), Native.import(Native.exportLink(p)))
        assertTrue(failure { Native.import("entro://nonsense") }.contains("invalid"))
    }

    @Test fun `every setting is understood by the engine`() {
        val dead = ServerSocket(0).use { it.localPort }
        val all = ConnectionSettings(
            MODE_GLOBAL, "10.66.0.5", "phone", "127.0.0.1:1", false, listOf(RouteRule("10.0.0.0/8", "direct")),
            SPLIT_WHITELIST, emptyList(), false,
        )
        for (s in listOf(all, ConnectionSettings(), all.copy(mode = MODE_VPN))) {
            val id = Native.newSession()
            val e = failure { connect(Profile("p", null, listOf(server(dead))), s, id) }
            assertFalse(e, e.contains("bad settings") || e.contains("bad profile"))
            // The reason is kept for the UI, and nothing is left running.
            assertEquals(Phase.STOPPED, Native.status(id).phase)
            assertEquals(e, Native.status(id).error)
        }
        assertTrue(failure { connect(Profile("p"), ConnectionSettings()) }.contains("no servers"))
    }

    @Test fun `stop unblocks a connect that hangs, patient or not`() {
        for (patient in listOf(false, true)) ServerSocket(0).use { silent ->
            val started = System.nanoTime()
            val id = Native.newSession()
            thread { Thread.sleep(300); Native.stop(id) }
            assertEquals("cancelled", failure {
                connect(Profile("p", null, listOf(server(silent.localPort))), ConnectionSettings(), id, patient)
            })
            assertTrue(System.nanoTime() - started < 3_000_000_000)
            assertFalse(Native.status(id).active)
            assertNull(Native.status(id).error)
        }
    }

    @Test fun `an old session cannot disturb a newer one`() {
        ServerSocket(0).use { silent ->
            val (old, new) = Native.newSession() to Native.newSession()
            val p = Profile("p", null, listOf(server(silent.localPort)))
            val t = thread { runCatching { connect(p, ConnectionSettings(), new, patient = true) } }
            while (!Native.status(new).active) Thread.sleep(5)
            Native.stop(old)
            assertEquals("cancelled", failure { connect(p, ConnectionSettings(), old) })
            assertTrue(Native.status(new).active)
            assertEquals(Status(), Native.status(old))
            Native.stop(new)
            t.join(3000)
            assertFalse(t.isAlive)
        }
    }

    @Test fun `logs, network reports and bad fds are handled`() {
        val from = Native.logs(0).next
        Native.log("hello from the test")
        val chunk = Native.logs(from)
        assertTrue(chunk.lines.any { it.contains("hello from the test") } && chunk.next > from)
        Native.clearLogs()
        assertTrue(Native.logs(0).lines.none { it.contains("hello from the test") })
        Native.network(0); Native.network(432L shl 32); Native.network(-1)
        assertTrue(failure { Native.setTun(1, -1) }.contains("invalid"))
        failure { Native.plan(1) }
        assertTrue(Native.ping(ServerSocket(0).let { server(it.localPort) }) in 0..1000)
    }

    /** Opt-in: `ET_TEST_TOML=/path/client.toml ./gradlew testDebugUnitTest` */
    @Test fun `real server, HTTP proxy mode`() {
        val path = System.getenv("ET_TEST_TOML")
        assumeTrue(path != null)
        val p = Native.import(java.io.File(path!!).readText()).single()
        for (s in p.servers) {
            val port = ServerSocket(0).use { it.localPort }
            val id = Native.newSession()
            val plan = connect(
                p.copy(selectedServer = s.name), ConnectionSettings(mode = MODE_HTTP, httpListen = "127.0.0.1:$port"), id,
            )
            assertFalse(plan.needsTun)
            val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
            assertEquals(s.host, URL("https://api.ipify.org").openConnection(proxy).getInputStream().reader().readText())
            val st = Native.status(id)
            assertEquals(Phase.CONNECTED, st.phase)
            assertTrue(st.downBytes > 0 && st.assignedIp != null)
            assertNull(st.error)
            Native.stop(id)
        }
    }
}
