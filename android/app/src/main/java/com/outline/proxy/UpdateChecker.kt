package com.outline.proxy

import android.app.DownloadManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.util.Log
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale

/**
 * Checks GitHub for a newer build of *this* app's channel and hands the APK to
 * the system downloader.
 *
 * The app deliberately does not install anything itself: `REQUEST_INSTALL_PACKAGES`
 * is the permission Play Protect weighs most heavily next to a VPN service and
 * `QUERY_ALL_PACKAGES` (see the `USE_EXACT_ALARM` removal in the changelog), and
 * an updater is not worth re-earning that flag. The download lands in the user's
 * Downloads folder and they tap it themselves.
 *
 * Channels come from [BuildConfig.CHANNEL] and are identified differently
 * because they are versioned differently: stable releases use the unified
 * repository CalVer tag (`v26.11.0`, resolved via `/releases/latest`) and
 * compare by version, while every nightly shares the rolling `android-nightly`
 * tag and is identified only by the commit baked into its asset name.
 */
object UpdateChecker {
    private const val TAG = "UpdateChecker"
    private const val REPO = "balookrd/outline-proxy"
    private const val NIGHTLY_TAG = "android-nightly"
    private const val RELEASE_TAG_PREFIX = "v"
    private const val ASSET_SUFFIX = "-arm64-v8a.apk"
    private const val CHECKSUMS_ASSET = "SHA256SUMS.txt"
    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 30_000
    private const val MAX_CONSECUTIVE_STALLS = 6
    private const val MAX_TOTAL_ATTEMPTS = 24
    private const val CHUNK_SIZE_BYTES = 64 * 1024

    internal data class ReleaseAsset(val name: String, val downloadUrl: String)

    internal data class ReleaseMeta(
        val tagName: String,
        val draft: Boolean,
        val body: String,
        val assets: List<ReleaseAsset>,
    )

    /** What a check found. */
    sealed interface Result {
        /** This build is the newest one published for its channel. */
        data object UpToDate : Result

        /** A newer build exists; [label] names it the way its channel does. */
        data class Available(
            val label: String,
            val assetName: String,
            val url: String,
            /** Raw GitHub release body (Markdown); "" when the release has none. */
            val notes: String,
            val checksumsUrl: String? = null,
        ) : Result

        data class Failed(val reason: String) : Result
    }

    /**
     * Ask GitHub what the newest build on this channel is. Network work, so it
     * runs off the caller's thread; every failure is reported rather than thrown
     * — an updater must never be the reason the app misbehaves.
     */
    suspend fun check(): Result = withContext(Dispatchers.IO) {
        try {
            runInterruptible {
                if (BuildConfig.CHANNEL == "release") checkRelease() else checkNightly()
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (error: Throwable) {
            Log.w(TAG, "update check failed", error)
            Result.Failed(error.message ?: error.javaClass.simpleName)
        }
    }

    /**
     * Nightlies all publish under one rolling tag, so "newer" cannot be a version
     * comparison — it is "the published asset was built from a different commit
     * than this build". The commit rides in the asset name
     * (`outline-proxy-nightly-<sha>-arm64-v8a.apk`), which is why it is stamped
     * there in the first place.
     */
    private fun checkNightly(): Result {
        val release = JSONObject(get("https://api.github.com/repos/$REPO/releases/tags/$NIGHTLY_TAG"))
        val asset = apkAsset(release) ?: return Result.Failed("no APK in the nightly release")
        val name = asset.getString("name")
        val sha = name.removePrefix("outline-proxy-nightly-").removeSuffix(ASSET_SUFFIX)
        val checksumsUrl = release.optJSONArray("assets")?.let { assets ->
            (0 until assets.length())
                .map { assets.getJSONObject(it) }
                .firstOrNull { it.optString("name").equals(CHECKSUMS_ASSET, ignoreCase = true) }
                ?.optString("browser_download_url")
                ?.takeIf { it.isNotBlank() }
        }
        return if (sha.isNotEmpty() && sha == BuildConfig.GIT_SHA) {
            Result.UpToDate
        } else {
            Result.Available(
                "nightly · $sha",
                name,
                asset.getString("browser_download_url"),
                release.optString("body"),
                checksumsUrl,
            )
        }
    }

    /**
     * Stable releases share one unified CalVer tag (`v26.11.0`) published as the
     * repository's `/releases/latest`.
     */
    private fun checkRelease(): Result {
        val release = JSONObject(get("https://api.github.com/repos/$REPO/releases/latest"))
        return evaluateRelease(releaseMeta(release), BuildConfig.VERSION_NAME)
    }

    internal fun evaluateRelease(release: ReleaseMeta, currentVersion: String): Result {
        val tag = release.tagName
        if (release.draft || !tag.startsWith(RELEASE_TAG_PREFIX) || tag.length <= RELEASE_TAG_PREFIX.length || !tag[RELEASE_TAG_PREFIX.length].isDigit()) {
            return Result.Failed("no ${RELEASE_TAG_PREFIX}* release published yet")
        }
        val remoteVersion = tag.removePrefix(RELEASE_TAG_PREFIX)
        if (compareVersions(versionParts(remoteVersion), versionParts(currentVersion)) <= 0) {
            return Result.UpToDate
        }
        val asset = release.assets.firstOrNull { it.name.endsWith(ASSET_SUFFIX) }
            ?: return Result.Failed("no APK in $tag")
        val checksumsUrl = release.assets
            .firstOrNull { it.name.equals(CHECKSUMS_ASSET, ignoreCase = true) }
            ?.downloadUrl
            ?.takeIf { it.isNotBlank() }
        return Result.Available(
            tag,
            asset.name,
            asset.downloadUrl,
            release.body,
            checksumsUrl,
        )
    }

    private fun releaseMeta(release: JSONObject): ReleaseMeta {
        val assetsJson = release.optJSONArray("assets")
        val assets = buildList {
            if (assetsJson != null) {
                for (i in 0 until assetsJson.length()) {
                    val asset = assetsJson.getJSONObject(i)
                    add(ReleaseAsset(asset.optString("name"), asset.optString("browser_download_url")))
                }
            }
        }
        return ReleaseMeta(
            tagName = release.optString("tag_name"),
            draft = release.optBoolean("draft"),
            body = release.optString("body"),
            assets = assets,
        )
    }

    /** Where a fetched APK ended up, or why it did not. */
    sealed interface Download {
        /** [uri] is the saved APK, ready to be handed to an installer. */
        data class Saved(val uri: String) : Download

        data class Failed(val reason: String) : Download
    }

    /**
     * Fetch the APK into the user's Downloads folder.
     *
     * Deliberately not `DownloadManager`: that runs in another app, so with the
     * tunnel up its traffic is captured by the VPN like any other app's, and an
     * update download then depends on the very link the user may be updating to
     * fix. This app excludes its own package from the tunnel (see
     * `OutlineVpnService.applySplitTunnel`), so fetching in-process always goes
     * out on the underlying network.
     */
    suspend fun download(
        context: Context,
        update: Result.Available,
        onProgress: (Int) -> Unit = {},
    ): Download =
        withContext(Dispatchers.IO) {
            try {
                runInterruptible { save(context, update, onProgress) }
            } catch (ce: CancellationException) {
                throw ce
            } catch (error: Throwable) {
                Log.w(TAG, "update download failed", error)
                Download.Failed(error.message ?: error.javaClass.simpleName)
            }
        }

    internal data class ContentRange(val start: Long, val end: Long, val total: Long)

    internal fun parseContentRange(header: String?): ContentRange? {
        val raw = header?.trim() ?: return null
        if (!raw.startsWith("bytes ", ignoreCase = true)) return null
        val spec = raw.substring(6).trim()
        val slash = spec.indexOf('/')
        if (slash <= 0) return null
        val rangePart = spec.substring(0, slash).trim()
        val totalPart = spec.substring(slash + 1).trim()
        if (totalPart == "*") return null
        val total = totalPart.toLongOrNull()?.takeIf { it > 0 } ?: return null
        val dash = rangePart.indexOf('-')
        if (dash <= 0) return null
        val start = rangePart.substring(0, dash).trim().toLongOrNull()?.takeIf { it >= 0 } ?: return null
        val end = rangePart.substring(dash + 1).trim().toLongOrNull()?.takeIf { it >= start && it < total } ?: return null
        return ContentRange(start, end, total)
    }

    internal fun expectedDigest(checksums: String, assetName: String): String? {
        val targetName = assetName.substringAfterLast('/').substringAfterLast('\\')
        for (line in checksums.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val firstWs = trimmed.indexOfFirst { it.isWhitespace() }
            if (firstWs <= 0) continue
            val hash = trimmed.substring(0, firstWs)
            if (hash.length != 64 || !hash.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                continue
            }
            val rest = trimmed.substring(firstWs).trimStart()
            val name = (if (rest.startsWith("*")) rest.substring(1) else rest).trim()
            val basename = name.substringAfterLast('/').substringAfterLast('\\')
            if (basename.equals(targetName, ignoreCase = true)) {
                return hash.lowercase(Locale.ROOT)
            }
        }
        return null
    }

    internal fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(CHUNK_SIZE_BYTES)
        file.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                if (read > 0) digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { String.format(Locale.ROOT, "%02x", it) }
    }

    private fun save(
        context: Context,
        update: Result.Available,
        onProgress: (Int) -> Unit,
    ): Download {
        val checksumsUrl = update.checksumsUrl?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("release is missing $CHECKSUMS_ASSET")
        val sumsText = getWithRetry(checksumsUrl, acceptJson = false)
        val expectedHash = expectedDigest(sumsText, update.assetName)
            ?: throw IllegalStateException("checksum not found in $CHECKSUMS_ASSET for ${update.assetName}")

        val tmpFile = File(context.cacheDir, "outline-update-${System.nanoTime()}.apk.part")
        try {
            downloadResumableToFile(update.url, tmpFile, onProgress)
            val actualHash = sha256Hex(tmpFile)
            if (!actualHash.equals(expectedHash, ignoreCase = true)) {
                throw IllegalStateException("APK checksum mismatch")
            }
            return publishToDownloads(context, update.assetName, tmpFile)
        } finally {
            tmpFile.delete()
        }
    }

    internal fun downloadResumableToFile(
        url: String,
        targetFile: File,
        onProgress: (Int) -> Unit = {},
        connectTimeoutMs: Int = CONNECT_TIMEOUT_MS,
        readTimeoutMs: Int = READ_TIMEOUT_MS,
        maxConsecutiveStalls: Int = MAX_CONSECUTIVE_STALLS,
        maxTotalAttempts: Int = MAX_TOTAL_ATTEMPTS,
        sleepFn: (Long) -> Unit = Thread::sleep,
    ): Long {
        var downloaded = 0L
        var expectedTotal = -1L
        var pinnedETag: String? = null
        var consecutiveStalls = 0
        var totalAttempts = 0
        var lastPercent = -2
        var lastError: Throwable? = null
        val buffer = ByteArray(CHUNK_SIZE_BYTES)

        fun reportProgress() {
            val percent = if (expectedTotal > 0) {
                ((downloaded * 100) / expectedTotal).toInt().coerceIn(0, 100)
            } else {
                -1
            }
            if (percent != lastPercent) {
                lastPercent = percent
                onProgress(percent)
            }
        }

        fun resetPartial() {
            downloaded = 0L
            expectedTotal = -1L
            pinnedETag = null
            lastPercent = -2
            if (targetFile.exists()) {
                FileOutputStream(targetFile, false).use { it.channel.truncate(0) }
            }
        }

        while (true) {
            if (Thread.currentThread().isInterrupted) {
                throw InterruptedException("download cancelled")
            }
            totalAttempts += 1
            if (totalAttempts > maxTotalAttempts) {
                throw IllegalStateException(
                    "download exceeded $maxTotalAttempts attempts" +
                        (lastError?.message?.let { ": $it" } ?: "")
                )
            }

            var bytesThisAttempt = 0L
            var connection: HttpURLConnection? = null
            var attemptError: Throwable? = null
            var cleanEof = false

            try {
                connection = (URL(url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = connectTimeoutMs
                    readTimeout = readTimeoutMs
                    instanceFollowRedirects = true
                    setRequestProperty("Accept-Encoding", "identity")
                    if (downloaded > 0) {
                        setRequestProperty("Range", "bytes=$downloaded-")
                        pinnedETag?.let { setRequestProperty("If-Range", it) }
                    }
                }

                val code = connection.responseCode
                val strongETag = connection.getHeaderField("ETag")
                    ?.trim()
                    ?.takeIf { it.isNotEmpty() && !it.startsWith("W/") }
                when {
                    code == HttpURLConnection.HTTP_PARTIAL -> {
                        val cr = parseContentRange(connection.getHeaderField("Content-Range"))
                        val eTagMismatch = pinnedETag != null && strongETag != null && strongETag != pinnedETag
                        if (eTagMismatch || cr == null || cr.start != downloaded || (expectedTotal > 0 && cr.total != expectedTotal)) {
                            resetPartial()
                            attemptError = IllegalStateException(
                                if (eTagMismatch) "server returned mismatched ETag on 206"
                                else "server returned mismatched Content-Range"
                            )
                        } else {
                            if (pinnedETag == null) pinnedETag = strongETag
                            expectedTotal = cr.total
                            reportProgress()
                            connection.inputStream.use { body ->
                                FileOutputStream(targetFile, true).use { out ->
                                    while (true) {
                                        val read = body.read(buffer)
                                        if (read < 0) {
                                            cleanEof = true
                                            break
                                        }
                                        if (read > 0) {
                                            out.write(buffer, 0, read)
                                            downloaded += read
                                            bytesThisAttempt += read
                                            reportProgress()
                                        }
                                    }
                                    out.flush()
                                }
                            }
                        }
                    }

                    code == HttpURLConnection.HTTP_OK -> {
                        if (downloaded > 0) {
                            resetPartial()
                        }
                        pinnedETag = strongETag
                        val len = connection.contentLengthLong
                        expectedTotal = if (len > 0) len else -1L
                        reportProgress()
                        connection.inputStream.use { body ->
                            FileOutputStream(targetFile, false).use { out ->
                                while (true) {
                                    val read = body.read(buffer)
                                    if (read < 0) {
                                        cleanEof = true
                                        break
                                    }
                                    if (read > 0) {
                                        out.write(buffer, 0, read)
                                        downloaded += read
                                        bytesThisAttempt += read
                                        reportProgress()
                                    }
                                }
                                out.flush()
                            }
                        }
                    }

                    code == 416 -> {
                        if (expectedTotal > 0 && downloaded == expectedTotal) {
                            reportProgress()
                            return downloaded
                        }
                        resetPartial()
                        attemptError = IllegalStateException("HTTP 416")
                    }

                    code == 408 || code == 429 || code in 500..599 -> {
                        attemptError = IllegalStateException("HTTP $code")
                    }

                    code in 400..499 -> {
                        throw IllegalStateException("HTTP $code")
                    }

                    else -> {
                        attemptError = IllegalStateException("HTTP $code")
                    }
                }
            } catch (e: IOException) {
                attemptError = e
            } finally {
                connection?.disconnect()
            }

            if (attemptError == null && cleanEof) {
                if (expectedTotal > 0 && downloaded == expectedTotal) {
                    reportProgress()
                    return downloaded
                }
                if (expectedTotal > 0 && downloaded > expectedTotal) {
                    resetPartial()
                    attemptError = IllegalStateException("downloaded bytes exceeded Content-Length")
                } else if (expectedTotal <= 0 && downloaded > 0) {
                    return downloaded
                } else {
                    attemptError = IllegalStateException(
                        "premature EOF ($downloaded/${if (expectedTotal > 0) expectedTotal else "?"})"
                    )
                }
            }

            lastError = attemptError ?: IllegalStateException("incomplete download")
            if (bytesThisAttempt > 0) {
                consecutiveStalls = 0
                if (totalAttempts < maxTotalAttempts) {
                    sleepFn(500L)
                }
            } else {
                consecutiveStalls += 1
                if (consecutiveStalls >= maxConsecutiveStalls) {
                    throw IllegalStateException(
                        "download stalled after $consecutiveStalls attempts: ${lastError.message}",
                        lastError,
                    )
                }
                val backoffMs = (1000L shl (consecutiveStalls - 1).coerceAtMost(3)).coerceAtMost(8000L)
                if (totalAttempts < maxTotalAttempts) {
                    sleepFn(backoffMs)
                }
            }
        }
    }

    /**
     * Sanitize an asset filename from GitHub to prevent path traversal or invalid names.
     */
    fun sanitizeFilename(raw: String): String {
        val stripped = raw.substringAfterLast('/').substringAfterLast('\\')
            .replace("..", "")
            .filter { it.code >= 32 && it != '/' && it != '\\' }
            .trim()
        return if (stripped.endsWith(".apk", ignoreCase = true) && stripped.length > 4) {
            stripped
        } else {
            "outline-proxy-update.apk"
        }
    }

    /**
     * Publish the APK where the user can find and tap it. From API 29 that is
     * the shared Downloads collection through MediaStore, which needs no storage
     * permission; older devices would need `WRITE_EXTERNAL_STORAGE` for the same
     * place, so they get the app's own external files directory instead — a new
     * permission is not worth it for a two-release tail.
     */
    private fun publishToDownloads(
        context: Context,
        name: String,
        sourceFile: File,
    ): Download {
        val safeName = sanitizeFilename(name)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val resolver = context.contentResolver
            val pending = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                put(MediaStore.Downloads.MIME_TYPE, "application/vnd.android.package-archive")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                put(MediaStore.Downloads.IS_PENDING, 1)
            }
            val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, pending)
                ?: throw IllegalStateException("MediaStore refused the download entry")
            // IS_PENDING hides the half-written file from other apps; clearing it
            // is what publishes the APK, so it must happen only after the copy.
            try {
                resolver.openOutputStream(uri).use { out ->
                    requireNotNull(out) { "no output stream for $uri" }
                    sourceFile.inputStream().use { input -> input.copyTo(out, CHUNK_SIZE_BYTES) }
                    out.flush()
                }
                resolver.update(uri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
            } catch (t: Throwable) {
                runCatching { resolver.delete(uri, null, null) }
                throw t
            }
            Log.i(TAG, "saved update to $uri ($safeName)")
            return Download.Saved(uri.toString())
        }
        val dir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            ?: throw IllegalStateException("no external files directory")
        val file = File(dir, safeName)
        val tmpDest = File(dir, "$safeName.part")
        try {
            sourceFile.inputStream().use { input ->
                tmpDest.outputStream().use { out ->
                    input.copyTo(out, CHUNK_SIZE_BYTES)
                    out.flush()
                }
            }
            if (file.exists()) file.delete()
            if (!tmpDest.renameTo(file)) {
                throw IllegalStateException("failed to rename ${tmpDest.absolutePath} to ${file.absolutePath}")
            }
        } catch (t: Throwable) {
            tmpDest.delete()
            throw t
        }
        Log.i(TAG, "saved update to ${file.absolutePath}")
        return Download.Saved(android.net.Uri.fromFile(file).toString())
    }

    /**
     * Hand the downloaded APK to whatever can install it.
     *
     * Preferred route is the system Downloads UI: it is a permitted install
     * source, so tapping the APK there installs it, whereas launching the
     * installer from here would dead-end on devices where this app — which
     * deliberately does not hold `REQUEST_INSTALL_PACKAGES` — is not an allowed
     * source. `ACTION_VIEW` on the file is the fallback for devices with no
     * Downloads UI.
     */
    fun openForInstall(context: Context, uri: String) {
        val downloads = Intent(DownloadManager.ACTION_VIEW_DOWNLOADS)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (downloads.resolveActivity(context.packageManager) != null) {
            context.startActivity(downloads)
            return
        }
        val view = Intent(Intent.ACTION_VIEW)
            .setDataAndType(android.net.Uri.parse(uri), "application/vnd.android.package-archive")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        context.startActivity(view)
    }

    private fun apkAsset(release: JSONObject): JSONObject? {
        val assets = release.optJSONArray("assets") ?: return null
        for (i in 0 until assets.length()) {
            val asset = assets.getJSONObject(i)
            if (asset.optString("name").endsWith(ASSET_SUFFIX)) return asset
        }
        return null
    }

    private class FatalHttpException(code: Int) : IllegalStateException("HTTP $code")

    private fun getWithRetry(
        url: String,
        maxAttempts: Int = 3,
        acceptJson: Boolean = true,
    ): String {
        var lastError: Throwable? = null
        for (attempt in 1..maxAttempts) {
            if (Thread.currentThread().isInterrupted) {
                throw InterruptedException("request cancelled")
            }
            try {
                return get(url, acceptJson = acceptJson)
            } catch (ce: CancellationException) {
                throw ce
            } catch (ie: InterruptedException) {
                throw ie
            } catch (fatal: FatalHttpException) {
                throw fatal
            } catch (t: Throwable) {
                lastError = t
                if (attempt < maxAttempts) {
                    Thread.sleep(500L * attempt)
                }
            }
        }
        throw lastError ?: IllegalStateException("GET failed")
    }

    private fun get(url: String, acceptJson: Boolean = true): String {
        var connection: HttpURLConnection? = null
        try {
            connection = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = READ_TIMEOUT_MS
                instanceFollowRedirects = true
                if (acceptJson) {
                    setRequestProperty("Accept", "application/vnd.github+json")
                }
            }
            val code = connection.responseCode
            if (code in 400..499 && code != 408 && code != 429) {
                throw FatalHttpException(code)
            }
            if (code != HttpURLConnection.HTTP_OK) throw IllegalStateException("HTTP $code")
            return connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection?.disconnect()
        }
    }

    /** `1.1.2` → `[1, 1, 2]`; non-numeric parts (a `-rc1` suffix) stop the parse. */
    private fun versionParts(version: String): List<Int> =
        version.split('.').map { part -> part.takeWhile(Char::isDigit).toIntOrNull() ?: 0 }

    private fun compareVersions(a: List<Int>, b: List<Int>): Int {
        for (i in 0 until maxOf(a.size, b.size)) {
            val diff = (a.getOrElse(i) { 0 }) - (b.getOrElse(i) { 0 })
            if (diff != 0) return diff
        }
        return 0
    }
}
