package com.outline.proxy

import android.annotation.SuppressLint
import android.content.Context
import android.provider.Settings
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Deterministic, non-portable OWF `device_id` derivation and TOML injection.
 *
 * Uses `SHA-256("outline-owf-device-id-v1:" || raw_host_id)[0..8]` rendered as
 * 16 lowercase hex characters, avoiding `security-crypto` / Keystore issues and
 * keeping PII out of the wire protocol and server metrics.
 */
object DeviceIdStore {
    private const val DOMAIN_PREFIX = "outline-owf-device-id-v1:"
    private const val DEFECTIVE_EMULATOR_ANDROID_ID = "9774d56d682e549c"
    private const val PREFS_NAME = "outline_device_id"
    private const val PREF_FALLBACK_ID = "fallback_device_id"

    private val hexRegex = Regex("^[0-9a-f]{16}$")

    @SuppressLint("HardwareIds")
    fun getOrCreate(context: Context): String {
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrNull()?.trim()

        if (!androidId.isNullOrEmpty() && !androidId.equals(DEFECTIVE_EMULATOR_ANDROID_ID, ignoreCase = true)) {
            return deriveFromHostId(androidId)
        }

        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString(PREF_FALLBACK_ID, null)?.trim()?.lowercase()
        if (existing != null && hexRegex.matches(existing)) {
            return existing
        }

        val bytes = ByteArray(8)
        SecureRandom().nextBytes(bytes)
        val generated = toHexLower(bytes)
        prefs.edit().putString(PREF_FALLBACK_ID, generated).apply()
        return generated
    }

    internal fun deriveFromHostId(rawHostId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest((DOMAIN_PREFIX + rawHostId).toByteArray(Charsets.UTF_8))
        return toHexLower(digest.copyOfRange(0, 8))
    }

    /**
     * Prepends `device_id = "<16hex>"` at the very top of [toml] (before the first
     * `[section]`) unless a `device_id = ...` assignment is already present.
     */
    fun injectIntoToml(toml: String, deviceId: String): String {
        val clean = toml.removePrefix("\uFEFF")
        if (clean.isBlank()) return clean
        val normalized = deviceId.trim().lowercase()
        if (!hexRegex.matches(normalized)) return clean
        if (containsDeviceIdAssignment(clean)) return clean
        return "device_id = \"$normalized\"\n$clean"
    }

    private fun containsDeviceIdAssignment(toml: String): Boolean {
        for (line in toml.lineSequence()) {
            val trimmed = line.trimStart()
            if (trimmed.startsWith("#")) continue
            for (key in listOf("device_id", "\"device_id\"", "'device_id'")) {
                if (trimmed.startsWith(key)) {
                    val rest = trimmed.removePrefix(key).trimStart()
                    if (rest.startsWith("=")) {
                        return true
                    }
                }
            }
        }
        return false
    }

    private fun toHexLower(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        val hexDigits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xff
            chars[i * 2] = hexDigits[v ushr 4]
            chars[i * 2 + 1] = hexDigits[v and 0x0f]
        }
        return String(chars)
    }
}
