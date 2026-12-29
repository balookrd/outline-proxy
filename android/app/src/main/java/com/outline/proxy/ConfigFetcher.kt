package com.outline.proxy

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/** Whether a fetched body is one of our client configs, not an error page. */
object ConfigValidation {

    /**
     * A response only replaces the cache if it actually looks like an outline-client
     * client config. This is the guard against a URL that answers 200 with an
     * HTML captcha, a redirect stub or a 404 body: overwriting a working cache
     * with that would silently break the tunnel.
     *
     * The markers are the sections that define a tunnel — `[tun]` or an
     * `[[outline.uplinks]]` table. A stray `[padding]` or plain text is not
     * enough.
     */
    private val SECTION_HEADERS = setOf(
        "[tun]",
        "[socks5]",
        "[outline]",
        "[[outline.uplinks]]",
        "[[uplinks]]",
    )

    private fun isHtmlOrXml(trimmed: String): Boolean {
        val lower = trimmed.lowercase(java.util.Locale.ROOT)
        return lower.contains("<!doctype html") || lower.contains("<html") || lower.startsWith("<?xml")
    }

    fun looksLikeConfig(text: String): Boolean {
        val clean = text.removePrefix("\uFEFF").trim()
        if (clean.isEmpty() || isHtmlOrXml(clean)) return false
        return clean.lineSequence().any { it.trim() in SECTION_HEADERS }
    }

    /**
     * Normalize a fetched subscription body into an outline-client TOML config.
     *
     * - Valid TOML (`[tun]` / `[[outline.uplinks]]`) is returned unchanged.
     * - A `.txt` subscription containing `owf://`, `vless://`, or `ss://` share
     *   links (either plain text or Base64-encoded, skipping blank lines and `#`
     *   comments) is converted into a complete client TOML.
     * - HTML error pages and arbitrary non-config bodies return `null`.
     */
    private val REMOVED_WS_QUERY_REGEX = Regex("""[?&]type=ws(?:[&#"'\s]|$)""", RegexOption.IGNORE_CASE)
    private val REMOVED_WS_TRANSPORT_REGEX = Regex("""^\s*transport\s*=\s*["']ws["']""", RegexOption.IGNORE_CASE)

    fun parseUpdateIntervalHours(headerValue: String?): Int? {
        val raw = headerValue?.trim().orEmpty()
        if (raw.isEmpty()) return null
        return raw.toIntOrNull()?.takeIf { it > 0 }
    }

    fun containsRemovedWebSocketFallback(toml: String): Boolean {
        if (REMOVED_WS_QUERY_REGEX.containsMatchIn(toml)) return true
        return toml.lineSequence().any { REMOVED_WS_TRANSPORT_REGEX.containsMatchIn(it) }
    }

    fun stripRemovedWebSocketFallbacks(toml: String): String {
        val lines = toml.lines()
        val output = mutableListOf<String>()
        var currentFallback: MutableList<String>? = null

        fun flushFallback() {
            val block = currentFallback ?: return
            val joined = block.joinToString("\n")
            if (!containsRemovedWebSocketFallback(joined)) {
                output.addAll(block)
            }
            currentFallback = null
        }

        for (line in lines) {
            val trimmed = line.trim()
            val isFallbackHeader = trimmed == "[[outline.uplinks.fallbacks]]" ||
                trimmed.startsWith("[[outline.uplinks.fallbacks]] ") ||
                trimmed.startsWith("[[outline.uplinks.fallbacks]]#")

            if (isFallbackHeader) {
                flushFallback()
                currentFallback = mutableListOf(line)
                continue
            }

            if (currentFallback != null) {
                if (trimmed.startsWith("[")) {
                    flushFallback()
                    output.add(line)
                } else {
                    currentFallback?.add(line)
                }
            } else {
                output.add(line)
            }
        }

        flushFallback()
        return output.joinToString("\n")
    }

    fun normalizeSubscriptionBody(text: String): String? {
        val clean = text.removePrefix("\uFEFF")
        val trimmed = clean.trim()
        if (trimmed.isEmpty() || isHtmlOrXml(trimmed)) return null
        if (looksLikeConfig(clean)) return stripRemovedWebSocketFallbacks(clean)

        val links = extractShareLinks(clean)
            ?: decodeBase64(clean)?.removePrefix("\uFEFF")?.let(::extractShareLinks)
            ?: return null

        return buildTomlFromLinks(links)
    }

    private fun extractShareLinks(text: String): List<Pair<String, String>>? {
        val links = mutableListOf<Pair<String, String>>()
        for (rawLine in text.lines()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val transport = when {
                line.startsWith("owf://", ignoreCase = true) -> {
                    if (!ServerProfile.isValidOwfShareLink(line)) return null
                    "owf"
                }
                line.startsWith("vless://", ignoreCase = true) -> {
                    if (!ServerProfile.isValidXhttpShareLink(line, "vless")) return null
                    "vless"
                }
                line.startsWith("ss://", ignoreCase = true) -> {
                    if (!ServerProfile.isValidXhttpShareLink(line, "ss")) return null
                    "ss"
                }
                else -> return null
            }
            val normalized = transport + line.substring(transport.length)
            links.add(transport to normalized)
        }
        return links.takeIf { it.isNotEmpty() }
    }

    private fun buildTomlFromLinks(links: List<Pair<String, String>>): String {
        val sb = StringBuilder()
        sb.append("[tun]\n")
        sb.append("path = \"vpn\"\n")
        sb.append("mtu = ").append(ServerProfile.TUN_MTU).append("\n\n")
        sb.append("[tun.tcp]\n")
        sb.append("sniffing = true\n\n")
        sb.append("[[uplink_group]]\n")
        sb.append("name = \"default\"\n")
        sb.append("mode = \"active_passive\"\n")
        sb.append("routing_scope = \"global\"\n")
        sb.append("tun_wire_dial = true\n\n")

        val usedNames = HashSet<String>()
        for ((index, entry) in links.withIndex()) {
            val (transport, link) = entry
            val baseName = ServerProfile.deriveName(link)?.takeIf { it.isNotBlank() }
                ?: "uplink-${index + 1}"
            var candidate = baseName
            var suffix = 2
            while (!usedNames.add(candidate)) {
                candidate = "$baseName-$suffix"
                suffix++
            }
            sb.append("[[outline.uplinks]]\n")
            sb.append("name = \"").append(ServerProfile.escapeTomlString(candidate)).append("\"\n")
            sb.append("group = \"default\"\n")
            sb.append("transport = \"").append(transport).append("\"\n")
            sb.append("link = \"").append(ServerProfile.escapeTomlString(link)).append("\"\n\n")
        }
        return sb.toString().trimEnd() + "\n"
    }

    /** Pure-Kotlin RFC 4648 Base64 (standard and URL-safe, padding optional) for minSdk 24+ and JVM tests. */
    private fun decodeBase64(input: String): String? {
        val compact = buildString(input.length) {
            for (ch in input) {
                if (!ch.isWhitespace()) append(ch)
            }
        }
        if (compact.isEmpty() || compact.length % 4 == 1) return null
        val out = ByteArray((compact.length * 3) / 4 + 3)
        var outLen = 0
        var buf = 0
        var bits = 0
        var seenPad = false
        for (ch in compact) {
            if (ch == '=') {
                seenPad = true
                continue
            }
            if (seenPad) return null
            val v = when (ch) {
                in 'A'..'Z' -> ch.code - 'A'.code
                in 'a'..'z' -> ch.code - 'a'.code + 26
                in '0'..'9' -> ch.code - '0'.code + 52
                '+', '-' -> 62
                '/', '_' -> 63
                else -> return null
            }
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out[outLen++] = ((buf shr bits) and 0xFF).toByte()
            }
        }
        return String(out, 0, outLen, Charsets.UTF_8)
    }
}

/** Outcome of a subscription fetch; never throws to the caller. */
sealed interface FetchResult {
    data class Success(val toml: String, val updateIntervalHours: Int? = null) : FetchResult
    data class Failure(val reason: String) : FetchResult
}

/**
 * Downloads a subscription config over HTTPS.
 *
 * The config carries server UUIDs and passwords, so plain HTTP is refused before
 * any connection. The URL's path is itself a secret token, so it is never logged
 * in full — only a masked form.
 */
object ConfigFetcher {

    private const val TAG = "ConfigFetcher"
    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val MAX_BYTES = 200 * 1024

    suspend fun fetch(rawUrl: String): FetchResult = withContext(Dispatchers.IO) {
        val url = rawUrl.trim()
        if (!url.startsWith("https://", ignoreCase = true)) {
            return@withContext FetchResult.Failure("URL must start with https://")
        }

        var connection: HttpURLConnection? = null
        try {
            connection = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                requestMethod = "GET"
                // HttpURLConnection follows http->http and https->https, but not
                // cross-protocol; that is exactly the https-only stance we want.
                instanceFollowRedirects = true
                setRequestProperty("Accept", "text/plain, application/toml, */*")
            }

            val code = connection.responseCode
            if (code != HttpURLConnection.HTTP_OK) {
                Log.w(TAG, "fetch ${mask(url)} -> HTTP $code")
                return@withContext FetchResult.Failure("HTTP $code")
            }

            val body = connection.inputStream.use { input ->
                val buffer = ByteArray(MAX_BYTES + 1)
                var read = 0
                while (read < buffer.size) {
                    val n = input.read(buffer, read, buffer.size - read)
                    if (n < 0) break
                    read += n
                }
                if (read > MAX_BYTES) {
                    return@withContext FetchResult.Failure("config larger than ${MAX_BYTES / 1024} KB")
                }
                String(buffer, 0, read, Charsets.UTF_8)
            }

            val normalized = ConfigValidation.normalizeSubscriptionBody(body)
            if (normalized == null) {
                Log.w(TAG, "fetch ${mask(url)} -> body is not a config")
                return@withContext FetchResult.Failure("response is not a config")
            }

            val updateIntervalHours = ConfigValidation.parseUpdateIntervalHours(
                connection.getHeaderField("profile-update-interval")
            )
            Log.i(TAG, "fetch ${mask(url)} -> ok, ${normalized.length} chars, interval=${updateIntervalHours ?: "default"}h")
            FetchResult.Success(normalized, updateIntervalHours)
        } catch (e: Exception) {
            Log.w(TAG, "fetch ${mask(url)} failed: ${e.javaClass.simpleName}")
            FetchResult.Failure(e.message ?: e.javaClass.simpleName)
        } finally {
            connection?.disconnect()
        }
    }

    /**
     * The path holds a secret token, so logs get host plus the last few
     * characters only — enough to tell two subscriptions apart, not enough to
     * reconstruct the URL.
     */
    private fun mask(url: String): String = runCatching {
        val parsed = URL(url)
        val tail = url.takeLast(6)
        "${parsed.host}/…$tail"
    }.getOrDefault("<url>")
}
