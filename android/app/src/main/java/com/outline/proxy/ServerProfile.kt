package com.outline.proxy

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * A saved server profile. Structured fields are rendered into an outline-client
 * TOML config by [toToml]. Three transports are supported:
 *
 *  - `owf`  : OWF (`owf://<secret>@host:port/path?...#name`) share link.
 *  - `vless`: paste a standard `vless://UUID@host:port?...#name` share link;
 *    outline-client expands it at load time.
 *  - `ss`   : Shadowsocks-over-WS/XHTTP — carrier URL + mode + cipher + password.
 *
 * `rawTomlOverride`, when non-blank, is used verbatim instead of the generated
 * TOML — an escape hatch for configs the structured form can't yet express
 * (fallbacks, groups, combined paths, multiple uplinks).
 *
 * `configUrl`, when non-blank, makes this a *subscription*: the whole config is
 * fetched from that HTTPS URL and kept in [cachedToml], refreshed in the
 * background. The URL is then the single source of truth — [toToml] returns the
 * cache and ignores the override and the structured fields.
 */
data class ServerProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val transport: String = "vless", // "owf" | "vless" | "ss"
    // OWF
    val owfLink: String = "",
    // VLESS
    val vlessLink: String = "",
    // SS
    val ssLink: String = "",
    // Common
    val paddingEnabled: Boolean = false,
    val tcpOnly: Boolean = false,
    val rawTomlOverride: String = "",
    // Subscription
    val configUrl: String = "",
    val cachedToml: String = "",
    val updatedAt: Long = 0L,
) {
    /** This profile's config is fetched from [configUrl] rather than built locally. */
    val isSubscription: Boolean get() = configUrl.isNotBlank()

    fun toToml(forceTcpOnly: Boolean = false): String {
        val effectiveTcpOnly = forceTcpOnly || tcpOnly
        // A subscription's config is whatever was last fetched — nothing else may
        // leak into it, so this wins over both the override and the fields.
        if (isSubscription) {
            return if (effectiveTcpOnly) TcpOnlyConfig.apply(cachedToml) else cachedToml
        }
        if (rawTomlOverride.isNotBlank()) {
            return if (effectiveTcpOnly) TcpOnlyConfig.apply(rawTomlOverride) else rawTomlOverride
        }

        val sb = StringBuilder()
        // Native TUN: the fd comes from VpnService, not this path, but the loader
        // needs a non-empty [tun].path to activate TUN. sniffing=true is required
        // for the TLS/QUIC SNI cases (e.g. YouTube on TV).
        sb.append("[tun]\n")
        sb.append("path = \"vpn\"\n")
        sb.append("mtu = ").append(TUN_MTU).append("\n\n")
        sb.append("[tun.tcp]\n")
        sb.append("sniffing = true\n\n")

        // The mobile power profile is not written here: MobilePowerConfig applies it
        // to every profile before the core starts.

        sb.append("[[outline.uplinks]]\n")
        sb.append("name = \"").append(escapeTomlString(name.ifBlank { "primary" })).append("\"\n")
        sb.append("transport = \"").append(escapeTomlString(transport)).append("\"\n")
        val effectiveVlessLink = if (effectiveTcpOnly) TcpOnlyConfig.enforceLink(vlessLink) else vlessLink
        val effectiveSsLink = if (effectiveTcpOnly) TcpOnlyConfig.enforceLink(ssLink) else ssLink
        val effectiveOwfLink = if (effectiveTcpOnly) TcpOnlyConfig.enforceLink(owfLink) else owfLink
        when (transport) {
            "owf" -> {
                sb.append("link = \"").append(escapeTomlString(effectiveOwfLink)).append("\"\n")
            }
            "vless" -> {
                sb.append("link = \"").append(escapeTomlString(effectiveVlessLink)).append("\"\n")
            }
            "ss" -> {
                // ss:// share link carries carrier + cipher + password.
                sb.append("link = \"").append(escapeTomlString(effectiveSsLink)).append("\"\n")
            }
        }
        val effectivePadding = if (transport == "owf") true else paddingEnabled
        sb.append("\n[padding]\n")
        sb.append("enabled = ").append(effectivePadding).append("\n")
        return sb.toString()
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("transport", transport)
        put("owfLink", owfLink)
        put("vlessLink", vlessLink)
        put("ssLink", ssLink)
        put("paddingEnabled", paddingEnabled)
        put("tcpOnly", tcpOnly)
        put("rawTomlOverride", rawTomlOverride)
        put("configUrl", configUrl)
        put("cachedToml", cachedToml)
        put("updatedAt", updatedAt)
    }

    companion object {
        /** Single source of the tunnel MTU: the `[tun] mtu` emitted into the config
         *  MUST match `VpnService.Builder.setMtu` (OutlineVpnService). */
        const val TUN_MTU = 1500

        private fun JSONObject.optStringOrDefault(key: String, default: String): String =
            optString(key, default) ?: default

        fun fromJson(o: JSONObject): ServerProfile {
            val transport = o.optStringOrDefault("transport", "vless")
            return ServerProfile(
                id = o.optStringOrDefault("id", UUID.randomUUID().toString()),
                name = o.optStringOrDefault("name", ""),
                transport = transport,
                owfLink = o.optStringOrDefault("owfLink", ""),
                vlessLink = o.optStringOrDefault("vlessLink", ""),
                ssLink = o.optStringOrDefault("ssLink", ""),
                paddingEnabled = if (transport == "owf") true else o.optBoolean("paddingEnabled", false),
                tcpOnly = o.optBoolean("tcpOnly", false),
                rawTomlOverride = o.optStringOrDefault("rawTomlOverride", ""),
                configUrl = o.optStringOrDefault("configUrl", ""),
                cachedToml = o.optStringOrDefault("cachedToml", ""),
                updatedAt = o.optLong("updatedAt", 0L),
            )
        }

        fun listToJson(profiles: List<ServerProfile>): String {
            val arr = JSONArray()
            profiles.forEach { arr.put(it.toJson()) }
            return arr.toString()
        }

        fun listFromJson(s: String?): List<ServerProfile> {
            if (s.isNullOrBlank()) return emptyList()
            return runCatching {
                val arr = JSONArray(s)
                (0 until arr.length()).map { fromJson(arr.getJSONObject(it)) }
            }.getOrDefault(emptyList())
        }

        /** Basic structural validation for `owf://` share links on import. */
        fun isValidOwfShareLink(link: String): Boolean {
            val base = link.trim().substringBefore('#')
            val uri = runCatching { java.net.URI(base) }.getOrNull() ?: return false
            if (!uri.scheme.equals("owf", ignoreCase = true)) return false
            val userInfo = uri.rawUserInfo ?: return false
            if (userInfo.isEmpty() || userInfo.contains(':')) return false
            val host = uri.host ?: return false
            if (host.isBlank() || uri.port !in 1..65535) return false
            val query = uri.rawQuery ?: ""
            var hasQueryPath = false
            if (query.isNotEmpty()) {
                for (pair in query.split('&')) {
                    val kv = pair.split('=', limit = 2)
                    val k = kv[0].lowercase()
                    if (k == "pad" || k == "padding") return false
                    if (k == "path" && kv.size == 2 && kv[1].isNotBlank()) {
                        hasQueryPath = true
                    }
                }
            }
            val path = uri.rawPath ?: ""
            return (path.isNotEmpty() && path != "/") || hasQueryPath
        }

        /** The `#remark` label of a share link, percent-decoded and sanitized; null when absent/blank. */
        fun remarkOf(link: String): String? {
            val hash = link.lastIndexOf('#')
            if (hash < 0 || hash == link.length - 1) return null
            val raw = link.substring(hash + 1)
            val decoded = runCatching {
                // A URI fragment's '+' is literal; escape it so URLDecoder's form-decoding
                // doesn't turn it into a space.
                java.net.URLDecoder.decode(raw.replace("+", "%2B"), "UTF-8")
            }.getOrDefault(raw)
            val sanitized = decoded.replace(Regex("[\\r\\n]+"), " ").trim()
            return sanitized.ifBlank { null }
        }

        /**
         * Escape a string value for safe insertion into a TOML basic string literal (in double quotes).
         * Escapes backslashes, double quotes, common escape sequences and control characters.
         */
        fun escapeTomlString(value: String): String {
            val sb = StringBuilder(value.length + 8)
            for (ch in value) {
                when (ch) {
                    '\\' -> sb.append("\\\\")
                    '"' -> sb.append("\\\"")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    else -> {
                        if (ch < ' ' || ch.code == 0x7F) {
                            sb.append(String.format("\\u%04x", ch.code))
                        } else {
                            sb.append(ch)
                        }
                    }
                }
            }
            return sb.toString()
        }

        /** The host of a share link / URL — pure string parse, no android.net.Uri. */
        fun hostOf(link: String): String? {
            var s = link.trim()
            if (s.isEmpty()) return null
            val scheme = s.indexOf("://")
            if (scheme >= 0) s = s.substring(scheme + 3)
            // Strip fragment/query first — they never precede the authority.
            s = s.takeWhile { it != '?' && it != '#' }
            // Drop userinfo (ss:// base64 sits before '@'); take the LAST '@'.
            val at = s.lastIndexOf('@')
            if (at >= 0) s = s.substring(at + 1)
            // Only host[:port][/path] remains — strip the path now, after userinfo is gone,
            // so a '/' inside a standard-base64 userinfo can't truncate the string early.
            s = s.takeWhile { it != '/' }
            // IPv6 literal in brackets.
            if (s.startsWith("[")) {
                val end = s.indexOf(']')
                if (end > 0) return s.substring(1, end)
            }
            // Strip :port.
            val colon = s.indexOf(':')
            if (colon >= 0) s = s.substring(0, colon)
            return s.ifBlank { null }
        }

        /** Name for a server with a blank Name field: the link's remark, else its host. */
        fun deriveName(link: String): String? = remarkOf(link) ?: hostOf(link)
    }
}
