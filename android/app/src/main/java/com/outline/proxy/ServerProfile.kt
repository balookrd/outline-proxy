package com.outline.proxy

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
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
    val updateIntervalHours: Int? = null,
) {
    /** This profile's config is fetched from [configUrl] rather than built locally. */
    val isSubscription: Boolean get() = configUrl.isNotBlank()

    fun toToml(forceTcpOnly: Boolean = false): String {
        val effectiveTcpOnly = forceTcpOnly || tcpOnly
        // A subscription's config is whatever was last fetched — nothing else may
        // leak into it, so this wins over both the override and the fields.
        if (isSubscription) {
            val sanitized = ConfigValidation.stripRemovedWebSocketFallbacks(cachedToml)
            return if (effectiveTcpOnly) TcpOnlyConfig.apply(sanitized) else sanitized
        }
        if (rawTomlOverride.isNotBlank()) {
            val sanitized = ConfigValidation.stripRemovedWebSocketFallbacks(rawTomlOverride)
            return if (effectiveTcpOnly) TcpOnlyConfig.apply(sanitized) else sanitized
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
        if (updateIntervalHours != null) {
            put("updateIntervalHours", updateIntervalHours)
        }
    }

    companion object {
        /** Single source of the tunnel MTU: the `[tun] mtu` emitted into the config
         *  MUST match `VpnService.Builder.setMtu` (OutlineVpnService).
         *  1280 (RFC 8200 IPv6 minimum) keeps inner UDP/QUIC payloads (<= 1252 B)
         *  inside HTTP/3 DATAGRAM frames on cellular and PPPoE paths without
         *  falling back to reliable H3 streams (`too_large`). */
        const val TUN_MTU = 1280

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
                updateIntervalHours = o.optInt("updateIntervalHours", 0).takeIf { it > 0 },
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

        fun isValidXhttpShareLink(link: String, expectedTransport: String): Boolean {
            if (expectedTransport != "vless" && expectedTransport != "ss") return false
            val uri = runCatching { URI(link) }.getOrNull() ?: return false
            if (!uri.scheme.equals(expectedTransport, ignoreCase = true)) return false
            val query = uri.rawQuery ?: return false
            val typeValues = query.split('&').mapNotNull { item ->
                val separator = item.indexOf('=')
                if (separator < 0) return@mapNotNull null
                val key = runCatching { URLDecoder.decode(item.substring(0, separator), "UTF-8") }
                    .getOrNull()
                if (key != "type") return@mapNotNull null
                runCatching { URLDecoder.decode(item.substring(separator + 1), "UTF-8") }
                    .getOrNull()
            }
            return typeValues.size == 1 && typeValues.single().equals("xhttp", ignoreCase = true)
        }

        private fun isValidOwfSecret(secret: String): Boolean {
            if (secret.length != 43) return false
            if (!secret.all { ch ->
                    ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch == '-' || ch == '_'
                }) {
                return false
            }
            return secret[42] in "AEIMQUYcgkosw048"
        }

        private fun isIpLiteral(value: String): Boolean {
            if (value.contains(':')) return true
            val parts = value.split('.')
            return parts.size == 4 && parts.all { p ->
                val n = p.toIntOrNull() ?: return@all false
                n in 0..255
            }
        }

        private fun isValidCookieName(name: String): Boolean {
            if (name.isEmpty()) return false
            val forbidden = "()<>@,;:\\\"/[]?={}"
            return name.all { ch ->
                val code = ch.code
                code in 0x21..0x7e && ch !in forbidden
            }
        }

        private fun isValidRawOwfPath(raw: String): Boolean {
            var i = 0
            while (i < raw.length) {
                val ch = raw[i]
                val code = ch.code
                if (code <= 0x20 || code == 0x7f || ch == '?' || ch == '#') return false
                if (ch == '%') {
                    if (i + 2 >= raw.length) return false
                    val decoded = raw.substring(i + 1, i + 3).toIntOrNull(16) ?: return false
                    if (decoded <= 0x20 || decoded == 0x7f) return false
                    i += 3
                    continue
                }
                i++
            }
            for (seg in raw.split('/')) {
                val decoded = runCatching {
                    java.net.URLDecoder.decode(seg.replace("+", "%2B"), "UTF-8")
                }.getOrNull() ?: return false
                if (decoded == "." || decoded == ".." || '/' in decoded || '\\' in decoded) {
                    return false
                }
            }
            return true
        }

        private fun normalizeBasePath(raw: String): String {
            val trimmed = raw.trimEnd('/')
            return when {
                trimmed.isEmpty() -> ""
                trimmed.startsWith('/') -> trimmed
                else -> "/$trimmed"
            }
        }

        private fun parseHostParam(raw: String): Pair<String, Int?>? {
            if (raw.startsWith("[")) {
                val close = raw.indexOf(']')
                if (close <= 1) return null
                val inner = raw.substring(1, close)
                val rest = raw.substring(close + 1)
                if (rest.isEmpty()) return inner to null
                if (!rest.startsWith(":")) return null
                val port = rest.substring(1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
                return inner to port
            }
            if (raw.count { it == ':' } > 1) return raw to null
            val colon = raw.lastIndexOf(':')
            if (colon > 0 && raw.indexOf(':') == colon) {
                val h = raw.substring(0, colon)
                val port = raw.substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
                return h to port
            }
            return raw to null
        }

        /** Structural validation for `owf://` share links on import, aligned with macOS/Windows. */
        fun isValidOwfShareLink(link: String): Boolean {
            val base = link.trim().substringBefore('#')
            if (base.startsWith("owf://", ignoreCase = true)) {
                val beforeQ = base.substring(6).substringBefore('?')
                val slashIdx = beforeQ.indexOf('/')
                if (slashIdx >= 0 && !isValidRawOwfPath(beforeQ.substring(slashIdx))) {
                    return false
                }
            }
            val uri = runCatching { java.net.URI(base) }.getOrNull() ?: return false
            if (!uri.scheme.equals("owf", ignoreCase = true)) return false
            val userInfo = uri.rawUserInfo ?: return false
            if (!isValidOwfSecret(userInfo)) return false
            val host = uri.host ?: return false
            val port = uri.port
            if (host.isBlank() || port !in 1..65535) return false
            val bareHost = host.trim('[', ']')

            val query = uri.rawQuery ?: ""
            val allowedKeys = setOf("sni", "fp", "alpn", "path", "host", "security", "cookie")
            val seenKeys = mutableSetOf<String>()
            var securityNone = false
            var alpnRaw: String? = null
            var queryPathRaw: String? = null
            if (query.isNotEmpty()) {
                for (pair in query.split('&')) {
                    if (pair.isEmpty()) return false
                    val kv = pair.split('=', limit = 2)
                    val k = runCatching {
                        java.net.URLDecoder.decode(kv[0].replace("+", "%2B"), "UTF-8")
                    }.getOrNull()?.lowercase() ?: return false
                    if (k == "pad" || k == "padding") return false
                    if (k !in allowedKeys || !seenKeys.add(k)) return false
                    val v = if (kv.size == 2) {
                        runCatching {
                            java.net.URLDecoder.decode(kv[1].replace("+", "%2B"), "UTF-8")
                        }.getOrNull() ?: return false
                    } else {
                        ""
                    }
                    when (k) {
                        "sni" -> {
                            if (v.isNotEmpty() && (v.contains('[') || v.contains(']') || isIpLiteral(v) || !v.equals(bareHost, ignoreCase = true))) {
                                return false
                            }
                        }
                        "host" -> {
                            if (v.isNotEmpty()) {
                                val (paramHost, paramPort) = parseHostParam(v) ?: return false
                                if (!paramHost.equals(bareHost, ignoreCase = true) || (paramPort != null && paramPort != port)) {
                                    return false
                                }
                            }
                        }
                        "cookie" -> {
                            if (!isValidCookieName(v) || v == "auth_attempts") return false
                        }
                        "fp" -> {
                            if (v.isNotEmpty()) {
                                val lower = v.lowercase()
                                if (lower != "chrome" && lower != "firefox" && lower != "safari") {
                                    return false
                                }
                            }
                        }
                        "security" -> {
                            val sec = v.lowercase()
                            if (sec.isNotEmpty() && sec != "tls" && sec != "none") return false
                            securityNone = (sec == "none")
                        }
                        "alpn" -> alpnRaw = v.lowercase()
                        "path" -> queryPathRaw = v
                    }
                }
            }
            if (alpnRaw != null) {
                val tokens = alpnRaw.split(',').map { it.trim() }
                if (tokens.isEmpty() || tokens.any { it.isEmpty() }) return false
                for (token in tokens) {
                    if (token == "h3" && securityNone) return false
                    if (token != "h3" && token != "h2" && token != "h1" && token != "http/1.1") {
                        return false
                    }
                }
            }
            val rawUrlPath = uri.rawPath ?: ""
            if (!isValidRawOwfPath(rawUrlPath)) return false
            val fromUrl = normalizeBasePath(rawUrlPath)
            val resolvedPath = if (queryPathRaw != null) {
                if (!isValidRawOwfPath(queryPathRaw)) return false
                val fromQuery = normalizeBasePath(queryPathRaw)
                if (fromUrl.isNotEmpty() && fromQuery != fromUrl) return false
                fromUrl.ifEmpty { fromQuery }
            } else {
                fromUrl
            }
            return resolvedPath.isNotEmpty()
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
