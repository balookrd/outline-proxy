package com.outline.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/** The guard that keeps an error page from overwriting a working cached config. */
class ConfigValidationTest {

    @Test
    fun `a real client config is accepted`() {
        val toml = """
            [tun]
            path = "vpn"
            mtu = 1500

            [[outline.uplinks]]
            name = "cloud1"
            link = "vless://uuid@host:443?type=xhttp"
        """.trimIndent()
        assertTrue(ConfigValidation.looksLikeConfig(toml))
    }

    @Test
    fun `an uplinks-only fragment is accepted`() {
        assertTrue(ConfigValidation.looksLikeConfig("[[outline.uplinks]]\nname = \"x\"\n"))
    }

    @Test
    fun `an html error page is rejected`() {
        val html = "<!DOCTYPE html><html><body>404 Not Found</body></html>"
        assertFalse(ConfigValidation.looksLikeConfig(html))
    }

    @Test
    fun `blank content is rejected`() {
        assertFalse(ConfigValidation.looksLikeConfig(""))
        assertFalse(ConfigValidation.looksLikeConfig("   \n  \t "))
    }

    @Test
    fun `unrelated text is rejected`() {
        assertFalse(ConfigValidation.looksLikeConfig("hello world, this is not a config"))
    }

    @Test
    fun `a bare padding section is not enough`() {
        // Only the sections that actually define a tunnel count; a stray table
        // must not pass a truncated or wrong response.
        assertFalse(ConfigValidation.looksLikeConfig("[padding]\nenabled = false\n"))
    }

    @Test
    fun `normalizeSubscriptionBody preserves existing TOML configs including owf`() {
        val toml = """
            [tun]
            path = "vpn"
            mtu = 1500

            [[outline.uplinks]]
            name = "edge"
            transport = "owf"
            link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge"
        """.trimIndent()
        assertEquals(toml, ConfigValidation.normalizeSubscriptionBody(toml))
    }

    @Test
    fun `normalizeSubscriptionBody converts plain-text txt subscription with mixed links`() {
        val txt = """
            # Subscription generated for user
            owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge
            vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?type=xhttp#Edge
            ss://YWVzLTI1Ni1nY206cHc@edge.example.com:443?type=xhttp#Backup
        """.trimIndent()

        val toml = ConfigValidation.normalizeSubscriptionBody(txt)
        assertNotNull(toml)
        toml!!
        assertTrue(toml.contains("[tun]\npath = \"vpn\"\nmtu = 1280"))
        assertTrue(toml.contains("[tun.tcp]"))
        assertTrue(toml.contains("[[uplink_group]]"))
        assertTrue(toml.contains("[[outline.uplinks]]"))
        assertTrue(toml.contains("transport = \"owf\""))
        assertTrue(toml.contains("transport = \"vless\""))
        assertTrue(toml.contains("transport = \"ss\""))
        // Duplicate #Edge remark must get unique uplink names
        assertTrue(toml.contains("name = \"Edge\""))
        assertTrue(toml.contains("name = \"Edge-2\""))
        assertTrue(toml.contains("name = \"Backup\""))
        assertFalse(toml.contains("ssconf://"))
    }

    @Test
    fun `normalizeSubscriptionBody converts base64-encoded txt subscription`() {
        val rawLinks = listOf(
            "# comment",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync#Edge1",
            "vless://11111111-1111-1111-1111-111111111111@edge2.example.com:443?type=xhttp#Edge2",
        ).joinToString("\n")
        val encoded = Base64.getEncoder().encodeToString(rawLinks.toByteArray(Charsets.UTF_8))

        val toml = ConfigValidation.normalizeSubscriptionBody(encoded)
        assertNotNull(toml)
        toml!!
        assertTrue(toml.contains("[tun]\npath = \"vpn\"\nmtu = 1280"))
        assertTrue(toml.contains("transport = \"owf\""))
        assertTrue(toml.contains("transport = \"vless\""))
        assertTrue(toml.contains("name = \"Edge1\""))
        assertTrue(toml.contains("name = \"Edge2\""))
    }

    @Test
    fun `normalizeSubscriptionBody rejects HTML and garbage`() {
        assertNull(ConfigValidation.normalizeSubscriptionBody(""))
        assertNull(ConfigValidation.normalizeSubscriptionBody("   \n\t "))
        assertNull(ConfigValidation.normalizeSubscriptionBody("<!DOCTYPE html><html><body>404</body></html>"))
        assertNull(ConfigValidation.normalizeSubscriptionBody("hello world, this is not a config"))
        assertNull(ConfigValidation.normalizeSubscriptionBody("ssconf://edge.example.com/__KEYS_PREFIX__/alice.json"))
    }

    @Test
    fun `normalizeSubscriptionBody rejects legacy SS and VLESS links`() {
        val invalidLinks = listOf(
            "ss://YWVzLTI1Ni1nY206cHc@edge.example.com:443?type=ws",
            "ss://YWVzLTI1Ni1nY206cHc@edge.example.com:443",
            "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?type=ws",
            "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443",
        )

        for (link in invalidLinks) {
            assertNull(link, ConfigValidation.normalizeSubscriptionBody(link))
        }

        assertNull(
            "legacy ssconf line must invalidate the complete subscription",
            ConfigValidation.normalizeSubscriptionBody(
                "ssconf://edge.example.com/legacy\n" +
                    "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync",
            ),
        )
    }

    @Test
    fun `manual SS and VLESS profiles require type xhttp`() {
        assertTrue(
            ServerProfile.isValidXhttpShareLink(
                "vless://uuid@edge.example.com:443?type=xhttp",
                "vless",
            ),
        )
        assertTrue(
            ServerProfile.isValidXhttpShareLink(
                "ss://YWVz@edge.example.com:443?type=xhttp",
                "ss",
            ),
        )
        val invalidLinks = listOf(
            "vless://uuid@edge.example.com:443?type=ws",
            "vless://uuid@edge.example.com:443",
            "ss://YWVz@edge.example.com:443?type=ws",
            "ss://YWVz@edge.example.com:443",
        )
        for (link in invalidLinks) {
            val transport = if (link.startsWith("vless://")) "vless" else "ss"
            assertFalse(link, ServerProfile.isValidXhttpShareLink(link, transport))
        }
    }

    @Test
    fun `isValidOwfShareLink enforces cookie, dot-segments, path, sni, host, and canonical secret`() {
        val valid = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?path=%2Fapi%2Fv1%2Fsync&sni=EDGE.EXAMPLE.COM&host=edge.example.com:443&cookie=session_id"
        assertTrue(ServerProfile.isValidOwfShareLink(valid))

        val invalid = listOf(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB@edge.example.com:443/api/v1/sync",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?cookie=auth_attempts",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?cookie=bad;name",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?cookie=",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/..",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/.",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/%2e%2e/sync",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/?path=/",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/a?path=/b",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/sync?sni=other.example.com",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/sync?host=other.example.com:8443",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/sync?host=edge.example.com:8443",
        )
        for (bad in invalid) {
            assertFalse("must reject invalid owf:// link: $bad", ServerProfile.isValidOwfShareLink(bad))
        }
    }

    @Test
    fun `looksLikeConfig and normalizeSubscriptionBody reject HTML mentioning sections and strip BOM`() {
        val htmlWithSection = "<!DOCTYPE html><html><body>Docs about [tun] and [[outline.uplinks]]</body></html>"
        assertFalse(ConfigValidation.looksLikeConfig(htmlWithSection))
        assertNull(ConfigValidation.normalizeSubscriptionBody(htmlWithSection))

        val bomToml = "\uFEFF[tun]\npath = \"vpn\"\n"
        val normalized = ConfigValidation.normalizeSubscriptionBody(bomToml)
        assertNotNull(normalized)
        assertFalse(normalized!!.contains('\uFEFF'))
    }

    @Test
    fun `normalizeSubscriptionBody strips removed type=ws fallbacks`() {
        val toml = """
            [tun]
            path = "vpn"

            [[outline.uplinks]]
            name = "cloud1"
            link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/api/v1/sync?sni=cloud1.example.com&fp=chrome#cloud1"

              [[outline.uplinks.fallbacks]]
              link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=xhttp&mode=stream-one&security=tls#xhttp1"

              [[outline.uplinks.fallbacks]]
              link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=ws&security=tls#ws-vless"

              [[outline.uplinks.fallbacks]]
              link = "ss://YWVzLTI1Ni1nY206cGFzcw@cloud1.example.com:443?type=ws&security=tls#ws-ss"

            [[outline.uplinks]]
            name = "cloud2"
            link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud2.example.com:443/api/v1/sync?sni=cloud2.example.com&fp=chrome#cloud2"
        """.trimIndent()

        val normalized = ConfigValidation.normalizeSubscriptionBody(toml)
        assertNotNull(normalized)
        assertFalse("type=ws fallbacks must be stripped", normalized!!.contains("type=ws"))
        assertTrue(normalized.contains("type=xhttp"))
        assertTrue(normalized.contains("name = \"cloud2\""))
    }

    @Test
    fun `parseUpdateIntervalHours validates positive integer headers`() {
        assertEquals(12, ConfigValidation.parseUpdateIntervalHours("12"))
        assertEquals(6, ConfigValidation.parseUpdateIntervalHours(" 6 "))
        assertNull(ConfigValidation.parseUpdateIntervalHours("0"))
        assertNull(ConfigValidation.parseUpdateIntervalHours("-2"))
        assertNull(ConfigValidation.parseUpdateIntervalHours("abc"))
        assertNull(ConfigValidation.parseUpdateIntervalHours(null))
    }
}
