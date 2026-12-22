package com.outline.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MobilePowerConfigTest {

    @Test
    fun `empty config returns blank`() {
        val result = MobilePowerConfig.sanitize("")
        assertTrue(result.isBlank())
    }

    @Test
    fun `injects power saving sections when missing`() {
        val toml = """
            [tun]
            path = "vpn"
            mtu = 1500
        """.trimIndent()

        val sanitized = MobilePowerConfig.sanitize(toml)

        assertTrue(sanitized.contains("[outline.load_balancing]"))
        assertTrue(sanitized.contains("warm_standby_tcp = 0"))
        assertTrue(sanitized.contains("warm_standby_udp = 0"))
        assertTrue(sanitized.contains("loss_sample_interval_secs = 0"))
        assertTrue(sanitized.contains("tcp_active_keepalive_secs = 120"))
        assertTrue(sanitized.contains("[h2]"))
        assertTrue(sanitized.contains("keepalive_interval_secs = 60"))
        assertTrue(sanitized.contains("keepalive_timeout_secs = 20"))
        assertTrue(sanitized.contains("[quic]"))
        assertTrue(sanitized.contains("keepalive_secs = 25"))
        // The idle timeout stays on the browser profile, as a browser's Initial carries it.
        assertFalse(sanitized.contains("idle_timeout_secs"))
    }

    @Test
    fun `clamps existing probe and keepalive intervals`() {
        val toml = """
            [[uplink_group]]
            name = "main"
            warm_standby_tcp = 1
            warm_standby_udp = 1

            [outline.load_balancing]
            warm_standby_tcp = 1
            warm_standby_udp = 1
            loss_sample_interval_secs = 10
            tcp_active_keepalive_secs = 30

            [outline.probe]
            interval_secs = 60

            [h2]
            keepalive_interval_secs = 10
            keepalive_timeout_secs = 10

            [quic]
            keepalive_secs = 10
            idle_timeout_secs = 30
        """.trimIndent()

        val sanitized = MobilePowerConfig.sanitize(toml)

        assertTrue(sanitized.contains("warm_standby_tcp = 0"))
        assertTrue(sanitized.contains("warm_standby_udp = 0"))
        assertTrue(sanitized.contains("loss_sample_interval_secs = 0"))
        assertTrue(sanitized.contains("tcp_active_keepalive_secs = 120"))
        assertTrue(sanitized.contains("interval_secs = 300"))
        assertTrue(sanitized.contains("keepalive_interval_secs = 60"))
        assertTrue(sanitized.contains("keepalive_timeout_secs = 20"))
        assertTrue(sanitized.contains("keepalive_secs = 25"))
        // 30s already outlasts the clamped 25s keepalive, so it is kept.
        assertTrue(sanitized.contains("idle_timeout_secs = 30"))
    }

    @Test
    fun `applies mobile load balancing limits inside every uplink group`() {
        val toml = """
            [[uplink_group]]
            name = "main"

            [[uplink_group]]
            name = "backup"
            warm_standby_tcp = 1
            warm_standby_udp = 1
            loss_sample_interval_secs = 5
            tcp_ws_standby_keepalive_secs = 10
            warm_probe_keepalive_secs = 20
            tcp_active_keepalive_secs = 180

            [outline.probe]
            interval_secs = 300
        """.trimIndent()

        val sanitized = MobilePowerConfig.sanitize(toml)
        val groups = sanitized.split("[[uplink_group]]").drop(1).map { group ->
            group.substringBefore("\n[").lineSequence()
                .filter { it.contains('=') }
                .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
        }

        assertEquals(2, groups.size)
        for ((group, activeKeepalive) in groups.zip(listOf("120", "180"))) {
            assertEquals("0", group["loss_sample_interval_secs"])
            assertEquals("0", group["warm_probe_keepalive_secs"])
            assertEquals("0", group["tcp_ws_standby_keepalive_secs"])
            assertEquals("0", group["warm_standby_tcp"])
            assertEquals("0", group["warm_standby_udp"])
            assertEquals(activeKeepalive, group["tcp_active_keepalive_secs"])
        }
        assertFalse(sanitized.contains("[outline.load_balancing]"))
    }

    @Test
    fun `raises the idle timeout only when the keepalive would not fit inside it`() {
        val noIdle = MobilePowerConfig.sanitize(
            """
            [quic]
            keepalive_secs = 40
            """.trimIndent()
        )
        assertTrue(noIdle.contains("keepalive_secs = 40"))
        assertTrue(noIdle.contains("idle_timeout_secs = 80"))

        val shortIdle = MobilePowerConfig.sanitize(
            """
            [quic]
            keepalive_secs = 25
            idle_timeout_secs = 20
            """.trimIndent()
        )
        assertTrue(shortIdle.contains("idle_timeout_secs = 50"))
    }

    @Test
    fun `strips utf8 bom before sanitizing toml`() {
        val sanitized = MobilePowerConfig.sanitize("\uFEFF[quic]\nkeepalive_secs = 10\n")
        assertFalse(sanitized.contains("\uFEFF"))
        assertTrue(sanitized.startsWith("[quic]"))
    }

    @Test
    fun `clamps legacy tun mtu to ServerProfile TUN_MTU`() {
        val toml = """
            [tun]
            path = "vpn"
            mtu = 1500
        """.trimIndent()

        val sanitized = MobilePowerConfig.sanitize(toml)

        assertTrue(sanitized.contains("mtu = 1280"))
        assertFalse(sanitized.contains("mtu = 1500"))
    }
}
