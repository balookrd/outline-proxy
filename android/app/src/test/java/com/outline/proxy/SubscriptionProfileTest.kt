package com.outline.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** A profile whose config comes from a subscription URL instead of local fields. */
class SubscriptionProfileTest {

    @Test
    fun `a blank config url is not a subscription`() {
        assertFalse(ServerProfile().isSubscription)
        assertFalse(ServerProfile(configUrl = "   ").isSubscription)
    }

    @Test
    fun `a config url makes it a subscription`() {
        assertTrue(ServerProfile(configUrl = "https://example/a.toml").isSubscription)
    }

    @Test
    fun `subscription toToml returns the cached config verbatim`() {
        val cached = "[tun]\npath = \"vpn\"\n"
        val profile = ServerProfile(
            configUrl = "https://example/a.toml",
            cachedToml = cached,
        )
        assertEquals(cached, profile.toToml())
    }

    @Test
    fun `subscription cache outranks a raw override and the fields`() {
        // The URL is the single source of truth once set: neither the escape
        // hatch nor the structured fields may leak into the emitted config.
        val cached = "[tun]\npath = \"vpn\"\n"
        val profile = ServerProfile(
            configUrl = "https://example/a.toml",
            cachedToml = cached,
            rawTomlOverride = "[nope]\n",
            vlessLink = "vless://ignored",
        )
        assertEquals(cached, profile.toToml())
    }

    @Test
    fun `a subscription with an empty cache emits nothing to connect with`() {
        val profile = ServerProfile(configUrl = "https://example/a.toml")
        assertEquals("", profile.toToml())
    }

    @Test
    fun `non-subscription profiles are unaffected`() {
        val profile = ServerProfile(transport = "vless", vlessLink = "vless://x")
        assertTrue(profile.toToml().contains("vless://x"))
    }

    @Test
    fun `standard profile gets the battery saving settings from MobilePowerConfig`() {
        val raw = ServerProfile(transport = "vless", vlessLink = "vless://x").toToml()
        assertTrue(!raw.contains("[outline.load_balancing]"))
        val toml = MobilePowerConfig.sanitize(raw)
        assertTrue(toml.contains("loss_sample_interval_secs = 0"))
        assertTrue(toml.contains("warm_standby_tcp = 0"))
        assertTrue(toml.contains("tcp_active_keepalive_secs = 120"))
        assertTrue(toml.contains("keepalive_interval_secs = 60"))
        assertTrue(toml.contains("keepalive_secs = 25"))
    }

    @Test
    fun `owf profile emits transport owf and respects forceTcpOnly`() {
        val link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge"
        val profile = ServerProfile(
            name = "Edge",
            transport = "owf",
            owfLink = link,
        )

        val defaultToml = profile.toToml(forceTcpOnly = false)
        assertTrue(defaultToml.contains("transport = \"owf\""))
        assertTrue(defaultToml.contains("link = \"$link\""))
        assertTrue(defaultToml.contains("enabled = true"))
        assertFalse(defaultToml.contains("enabled = false"))
        assertFalse(defaultToml.contains("alpn=h2"))

        val tcpOnlyToml = profile.toToml(forceTcpOnly = true)
        assertTrue(tcpOnlyToml.contains("transport = \"owf\""))
        assertTrue(tcpOnlyToml.contains("enabled = true"))
        assertTrue(tcpOnlyToml.contains("link = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome&alpn=h2#Edge\""))
    }

    @Test
    fun `owf profile json serialization handles stubbed or real JSONObject`() {
        val link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge"
        val profile = ServerProfile(
            name = "Edge",
            transport = "owf",
            owfLink = link,
        )
        val json = profile.toJson()
        val restored = ServerProfile.fromJson(json)
        // On JVM unit tests org.json is a stubbed android.jar (isReturnDefaultValues=true),
        // where optString returns null/empty; verify fromJson does not crash and matches when real.
        val stubbed = json.optString("owfLink", "").isNullOrEmpty()
        if (!stubbed) {
            assertEquals("owf", restored.transport)
            assertEquals(link, restored.owfLink)
        }
    }

    // JSON round-trip is not unit-testable here: org.json is a stubbed android.jar
    // class under `isReturnDefaultValues`, so put/opt are no-ops on the JVM. The
    // new fields' serialization is verified on-device instead.

    @Test
    fun `subscription toToml strips legacy type=ws fallbacks and respects server updateIntervalHours`() {
        val wsToml = """
            [tun]
            path = "vpn"

            [[outline.uplinks]]
            name = "cloud1"
            link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync"

              [[outline.uplinks.fallbacks]]
              link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=ws&security=tls#ws"
        """.trimIndent()
        val nowMs = 1_800_000_000_000L
        val wsSub = ServerProfile(
            name = "sub",
            configUrl = "https://example.com/sub.toml",
            cachedToml = wsToml,
            updatedAt = nowMs,
        )
        assertFalse(wsSub.toToml().contains("type=ws"))
        assertTrue(SubscriptionRefresh.isExpired(wsSub, nowMs = nowMs))

        val freshToml = "[tun]\npath = \"vpn\"\n[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n"
        val oneHourFresh = ServerProfile(
            name = "1h",
            configUrl = "https://example.com/sub.toml",
            cachedToml = freshToml,
            updatedAt = nowMs - 1_800_000L,
            updateIntervalHours = 1,
        )
        assertFalse(SubscriptionRefresh.isExpired(oneHourFresh, nowMs = nowMs))

        val oneHourExpired = oneHourFresh.copy(updatedAt = nowMs - 3_700_000L)
        assertTrue(SubscriptionRefresh.isExpired(oneHourExpired, nowMs = nowMs))

        val dayFresh = oneHourFresh.copy(
            updatedAt = nowMs - 14L * 3_600_000L,
            updateIntervalHours = 24,
        )
        assertFalse(SubscriptionRefresh.isExpired(dayFresh, nowMs = nowMs))
    }
}
