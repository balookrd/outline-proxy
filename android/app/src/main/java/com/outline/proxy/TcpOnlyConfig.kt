package com.outline.proxy

/**
 * Transforms client configuration and share links to run strictly over TCP (h2/h1),
 * eliminating HTTP/3 (QUIC/UDP) carriers.
 *
 * Used when the user enables "TCP only" mode to avoid handshake timeouts and
 * endless fallback loops in networks where UDP/QUIC (port 443 UDP) is blocked or throttled.
 */
object TcpOnlyConfig {

    private val XHTTP_H3_REGEX = Regex("""(?m)^(\s*(?:vless_mode|ss_mode|owf_mode|tcp_mode|udp_mode|transport)\s*=\s*["'])xhttp_h3(["'])""")
    private val WS_H3_REGEX = Regex("""(?m)^(\s*(?:vless_mode|ss_mode|tcp_mode|udp_mode|transport)\s*=\s*["'])ws_h3(["'])""")
    private val LINK_LINE_DOUBLE_REGEX = Regex("""(?m)^(\s*link\s*=\s*")((?:[^"\\]|\\.)*)(")""")
    private val LINK_LINE_SINGLE_REGEX = Regex("""(?m)^(\s*link\s*=\s*')([^']*)(')""")
    private val ALPN_PARAM_REGEX = Regex("""([?&]alpn=)([^&#]*)""", RegexOption.IGNORE_CASE)

    /**
     * Rewrite share-link URL so that any H3 ALPN token is replaced with H2.
     * If the link contains `alpn=h3`, `alpn=h3,h2`, `alpn=h3%2Ch2`, or `alpn=h2,h3`,
     * it is normalized to `alpn=h2`. For `owf://` links without an explicit `alpn=`
     * query parameter, `?alpn=h2` or `&alpn=h2` is inserted before any `#fragment`
     * because `owf://` defaults to the `owf_h3 -> owf_h2 -> owf_h1` ladder.
     */
    fun enforceLink(link: String): String {
        val trimmed = link.trim()
        if (trimmed.isEmpty()) return link
        val hashIdx = trimmed.indexOf('#')
        val base = if (hashIdx >= 0) trimmed.substring(0, hashIdx) else trimmed
        val fragment = if (hashIdx >= 0) trimmed.substring(hashIdx) else ""
        if (!ALPN_PARAM_REGEX.containsMatchIn(base)) {
            if (!trimmed.startsWith("owf://", ignoreCase = true)) {
                return link
            }
            val sep = when {
                !base.contains('?') -> "?"
                base.endsWith("?") || base.endsWith("&") -> ""
                else -> "&"
            }
            return "$base${sep}alpn=h2$fragment"
        }
        val rewrittenBase = ALPN_PARAM_REGEX.replace(base) { mr ->
            val prefix = mr.groupValues[1]
            val raw = mr.groupValues[2]
            val decoded = raw.replace("%2C", ",", ignoreCase = true)
            val tokens = decoded.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            if (tokens.isEmpty()) {
                prefix + "h2"
            } else if (tokens.any { it.equals("h3", ignoreCase = true) }) {
                val filtered = tokens.filterNot { it.equals("h3", ignoreCase = true) }
                prefix + if (filtered.isEmpty()) "h2" else filtered.joinToString(",")
            } else {
                mr.value
            }
        }
        return "$rewrittenBase$fragment"
    }

    /**
     * Rewrite a full client TOML configuration (structured, raw override, or subscription)
     * so that all H3 carrier modes (`xhttp_h3`, `ws_h3`) and H3 ALPN tokens in links
     * are downgraded to their H2 equivalents (`xhttp_h2`, `ws_h2`, `alpn=h2`).
     */
    fun apply(toml: String): String {
        if (toml.isBlank()) return toml

        var result = XHTTP_H3_REGEX.replace(toml, "$1xhttp_h2$2")
        result = WS_H3_REGEX.replace(result, "$1ws_h2$2")

        for (regex in listOf(LINK_LINE_DOUBLE_REGEX, LINK_LINE_SINGLE_REGEX)) {
            result = regex.replace(result) { mr ->
                val prefix = mr.groupValues[1]
                val linkUrl = mr.groupValues[2]
                val suffix = mr.groupValues[3]
                val rewritten = enforceLink(linkUrl)
                "$prefix$rewritten$suffix"
            }
        }

        return injectImplicitOwfModeH2(result)
    }

    /**
     * Structured OWF blocks (`owf_url = ...` without `owf_mode` and without `link`)
     * default to `xhttp_h3` in `outline-client`. Inject `owf_mode = "xhttp_h2"`
     * immediately after `owf_url` in any TOML table that omits `owf_mode`.
     */
    private fun injectImplicitOwfModeH2(toml: String): String {
        val lines = toml.split('\n')
        val out = ArrayList<String>(lines.size + 4)
        var i = 0
        while (i < lines.size) {
            var end = i + 1
            while (end < lines.size && !lines[end].trimStart().startsWith("[")) {
                end++
            }
            var hasOwfUrl = false
            var hasOwfMode = false
            var hasLink = false
            for (k in i until end) {
                val t = lines[k].trimStart()
                if (t.startsWith("#")) continue
                if (lineHasTomlKey(t, "owf_url")) hasOwfUrl = true
                if (lineHasTomlKey(t, "owf_mode")) hasOwfMode = true
                if (lineHasTomlKey(t, "link")) hasLink = true
            }
            var injected = false
            for (k in i until end) {
                val line = lines[k]
                out.add(line)
                if (hasOwfUrl && !hasOwfMode && !hasLink && !injected) {
                    val t = line.trimStart()
                    if (!t.startsWith("#") && lineHasTomlKey(t, "owf_url")) {
                        val indent = line.takeWhile { it == ' ' || it == '\t' }
                        out.add("${indent}owf_mode = \"xhttp_h2\"")
                        injected = true
                    }
                }
            }
            i = end
        }
        return out.joinToString("\n")
    }

    private fun lineHasTomlKey(trimmed: String, key: String): Boolean {
        for (candidate in listOf(key, "\"$key\"", "'$key'")) {
            if (trimmed.startsWith(candidate)) {
                val rest = trimmed.removePrefix(candidate).trimStart { it == ' ' || it == '\t' }
                if (rest.startsWith("=")) return true
            }
        }
        return false
    }
}
