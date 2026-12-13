package com.outline.proxy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceIdStoreTest {
    @Test
    fun deriveFromHostIdMatchesCrossPlatformSha256Vector() {
        // Cross-platform vector:
        // SHA-256("outline-owf-device-id-v1:test-host-id")[0..8]
        val derived = DeviceIdStore.deriveFromHostId("test-host-id")
        assertEquals(16, derived.length)
        assertTrue(derived.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(derived, DeviceIdStore.deriveFromHostId("test-host-id"))
        assertNotEquals(derived, DeviceIdStore.deriveFromHostId("other-host-id"))
        // Fixed vector verified across Android / macOS / Windows:
        assertEquals("06b0ba6d5b6227ac", derived)
    }

    @Test
    fun injectIntoTomlPrependsBeforeFirstSectionForAllBranches() {
        val id = "0123456789abcdef"

        // 1. Generated / subscription TOML starting with a section
        val sub = "[socks5]\nlisten = \"127.0.0.1:1080\"\n\n[[outline.uplinks]]\nname = \"a\"\n"
        val injected = DeviceIdStore.injectIntoToml(sub, id)
        assertTrue(injected.startsWith("device_id = \"$id\"\n[socks5]"))

        // 2. Does not duplicate when already present (top-level or under [outline])
        val withTop = "device_id = \"fedcba9876543210\"\n$sub"
        assertEquals(withTop, DeviceIdStore.injectIntoToml(withTop, id))

        val withOutline = "[outline]\ndevice_id = \"fedcba9876543210\"\n"
        assertEquals(withOutline, DeviceIdStore.injectIntoToml(withOutline, id))

        // 3. Comment mentioning device_id does not suppress injection
        val withComment = "# device_id = \"0000000000000000\"\n[tun]\npath = \"vpn\"\n"
        val injectedComment = DeviceIdStore.injectIntoToml(withComment, id)
        assertTrue(injectedComment.startsWith("device_id = \"$id\"\n# device_id"))
        assertFalse(DeviceIdStore.injectIntoToml("", id).contains("device_id"))
    }

    @Test
    fun injectIntoTomlStripsUtf8BomAndRecognizesQuotedKeys() {
        val id = "0123456789abcdef"

        val withBom = "\uFEFF[socks5]\nlisten = \"127.0.0.1:1080\"\n"
        val injected = DeviceIdStore.injectIntoToml(withBom, id)
        assertFalse(injected.contains('\uFEFF'))
        assertTrue(injected.startsWith("device_id = \"$id\"\n[socks5]"))

        val doubleQuoted = "\"device_id\" = \"fedcba9876543210\"\n[socks5]\n"
        assertEquals(doubleQuoted, DeviceIdStore.injectIntoToml(doubleQuoted, id))

        val singleQuoted = "'device_id' = 'fedcba9876543210'\n[socks5]\n"
        assertEquals(singleQuoted, DeviceIdStore.injectIntoToml(singleQuoted, id))
    }
}
