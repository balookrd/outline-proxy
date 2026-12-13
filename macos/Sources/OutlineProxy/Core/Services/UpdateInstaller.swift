import AppKit
import CryptoKit
import Foundation

/// Fetches, verifies and installs an update found by [UpdateChecker].
///
/// Unlike Android, macOS lets the app replace itself: the bundle is ad-hoc
/// signed, not sandboxed and not notarized, and a file this process downloads
/// carries no quarantine flag, so a swapped-in bundle launches without a
/// Gatekeeper prompt. The swap itself is done by a tiny shell script that waits
/// for the app to quit — a running bundle is not replaced from inside itself.
///
/// When the bundle cannot be replaced in place (no write access to its folder,
/// App Translocation, a development run outside an `.app`) the verified DMG is
/// put into ~/Downloads and opened instead, the same hand-off the Android
/// client does with its APK.
public enum UpdateInstaller {
    static let stagingPrefix = ".outline-proxy-update-"

    /// A downloaded update, verified and unpacked next to the installed bundle.
    public struct Staged: Sendable {
        let stagingDir: URL
        let newApp: URL
        let target: URL
    }

    // MARK: - Download

    /// Download the DMG of [update] and check it against the release's
    /// `SHA256SUMS.txt`. Returns the DMG in a temporary location.
    public static func download(
        _ update: UpdateChecker.Update,
        onProgress: @escaping @Sendable (Int) -> Void
    ) async throws -> URL {
        guard let checksumsURL = update.checksumsURL else {
            throw failure("в релизе нет \(UpdateChecker.checksumsAsset) — непроверенную сборку не ставим")
        }
        let text = try await fetchChecksumsWithRetry(from: checksumsURL)
        guard let expected = UpdateChecker.expectedDigest(in: text, for: update.assetName) else {
            throw failure("в \(UpdateChecker.checksumsAsset) нет суммы для \(update.assetName)")
        }

        let dmg = try await downloadFile(update.assetURL, onProgress: onProgress)
        let digest = try sha256Hex(of: dmg)
        guard digest == expected else {
            try? FileManager.default.removeItem(at: dmg)
            throw failure("контрольная сумма DMG не совпала")
        }
        return dmg
    }

    private struct FatalHttpError: Error {
        let underlying: Error
    }

    private static func fetchChecksumsWithRetry(from url: URL, maxAttempts: Int = 3) async throws -> String {
        var lastError: Error?
        for attempt in 1...maxAttempts {
            do {
                let (sums, response) = try await UpdateNetwork.session.data(from: url)
                let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                if code == 200, let text = String(data: sums, encoding: .utf8) {
                    return text
                }
                let err = failure("не удалось получить контрольные суммы (HTTP \(code))")
                if (400...499).contains(code) && code != 408 && code != 429 {
                    throw FatalHttpError(underlying: err)
                }
                lastError = err
            } catch let fatal as FatalHttpError {
                throw fatal.underlying
            } catch {
                lastError = error
            }
            if attempt < maxAttempts {
                try await Task.sleep(nanoseconds: UInt64(attempt) * 500_000_000)
            }
        }
        throw lastError ?? failure("не удалось получить контрольные суммы")
    }

    public static func parseContentRange(_ header: String?) -> (start: Int64, end: Int64, total: Int64)? {
        guard let raw = header?.trimmingCharacters(in: .whitespacesAndNewlines),
              raw.lowercased().hasPrefix("bytes ") else {
            return nil
        }
        let spec = raw.dropFirst(6).trimmingCharacters(in: .whitespaces)
        let slashParts = spec.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard slashParts.count == 2 else { return nil }
        let totalStr = slashParts[1].trimmingCharacters(in: .whitespaces)
        guard totalStr != "*", let total = Int64(totalStr), total > 0 else { return nil }
        let rangeParts = slashParts[0].split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
        guard rangeParts.count == 2,
              let start = Int64(rangeParts[0].trimmingCharacters(in: .whitespaces)),
              let end = Int64(rangeParts[1].trimmingCharacters(in: .whitespaces)),
              start >= 0, end >= start, end < total else {
            return nil
        }
        return (start, end, total)
    }

    public static func downloadFile(
        _ url: URL,
        maxConsecutiveStalls: Int = 6,
        maxTotalAttempts: Int = 24,
        sleepNanoseconds: (@Sendable (UInt64) async throws -> Void)? = nil,
        onProgress: @escaping @Sendable (Int) -> Void
    ) async throws -> URL {
        try await ResumableDownloader.fetch(
            url,
            maxConsecutiveStalls: maxConsecutiveStalls,
            maxTotalAttempts: maxTotalAttempts,
            sleepNanoseconds: sleepNanoseconds,
            onProgress: onProgress
        )
    }

    // MARK: - In-place install

    /// Why the running bundle cannot be replaced in place, or nil when it can.
    public static func inPlaceBlocker() -> String? {
        let target = Bundle.main.bundleURL
        guard target.pathExtension == "app" else {
            return "приложение запущено не из .app-бандла"
        }
        if target.path.contains("/AppTranslocation/") {
            return "macOS запустила изолированную копию приложения — перенесите его в «Программы»"
        }
        let parent = target.deletingLastPathComponent()
        let fm = FileManager.default
        guard fm.isWritableFile(atPath: parent.path), fm.isWritableFile(atPath: target.path) else {
            return "нет прав на запись в \(parent.path)"
        }
        return nil
    }

    /// Mount [dmg], copy its app next to the installed bundle and check that it
    /// is an intact build of this same app. The DMG is removed afterwards.
    public static func stage(dmg: URL) throws -> Staged {
        let fm = FileManager.default
        let target = Bundle.main.bundleURL
        // Same volume as the target, so the final swap is two renames.
        let staging = target.deletingLastPathComponent()
            .appendingPathComponent(stagingPrefix + UUID().uuidString, isDirectory: true)
        let mountPoint = fm.temporaryDirectory
            .appendingPathComponent("outline-proxy-mnt-" + UUID().uuidString, isDirectory: true)

        try fm.createDirectory(at: staging, withIntermediateDirectories: false)
        var mounted = false
        do {
            try fm.createDirectory(at: mountPoint, withIntermediateDirectories: true)
            // The image is already checked against SHA256SUMS, so hdiutil's own
            // verify pass would only add time.
            try run("/usr/bin/hdiutil", ["attach", "-nobrowse", "-readonly", "-noautoopen", "-noverify",
                                         "-mountpoint", mountPoint.path, dmg.path])
            mounted = true

            let contents = try fm.contentsOfDirectory(at: mountPoint, includingPropertiesForKeys: nil)
            guard let source = contents.first(where: { $0.pathExtension == "app" }) else {
                throw failure("в DMG нет приложения")
            }
            let newApp = staging.appendingPathComponent(target.lastPathComponent)
            try run("/usr/bin/ditto", [source.path, newApp.path])
            _ = try? run("/usr/bin/hdiutil", ["detach", mountPoint.path, "-force"])
            mounted = false

            // Belt and braces: a quarantined ad-hoc bundle would be refused by
            // Gatekeeper on relaunch.
            _ = try? run("/usr/bin/xattr", ["-dr", "com.apple.quarantine", newApp.path])
            do {
                try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", newApp.path])
            } catch {
                throw failure("подпись нового бандла не прошла проверку")
            }
            let newId = Bundle(url: newApp)?.bundleIdentifier
            guard newId != nil, newId == Bundle.main.bundleIdentifier else {
                throw failure("в DMG другое приложение (\(newId ?? "без идентификатора"))")
            }

            try? fm.removeItem(at: dmg)
            try? fm.removeItem(at: mountPoint)
            return Staged(stagingDir: staging, newApp: newApp, target: target)
        } catch {
            if mounted { _ = try? run("/usr/bin/hdiutil", ["detach", mountPoint.path, "-force"]) }
            try? fm.removeItem(at: mountPoint)
            try? fm.removeItem(at: staging)
            throw error
        }
    }

    /// Start the script that swaps the bundles once this process exits and then
    /// relaunches the app. The caller quits right after.
    public static func launchSwapper(for staged: Staged) throws {
        let script = staged.stagingDir.appendingPathComponent("swap.sh")
        try swapScript.write(to: script, atomically: true, encoding: .utf8)

        let logDir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/OutlineProxy", isDirectory: true)
        try? FileManager.default.createDirectory(at: logDir, withIntermediateDirectories: true)
        let logURL = logDir.appendingPathComponent("update.log")
        if !FileManager.default.fileExists(atPath: logURL.path) {
            FileManager.default.createFile(atPath: logURL.path, contents: nil)
        }
        let log = try FileHandle(forWritingTo: logURL)
        log.seekToEndOfFile()

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/sh")
        proc.arguments = [
            script.path,
            String(ProcessInfo.processInfo.processIdentifier),
            staged.target.path,
            staged.newApp.path,
            staged.stagingDir.path,
        ]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = log
        proc.standardError = log
        try proc.run()
    }

    /// Drop staging folders a failed or interrupted update left behind.
    public static func cleanupLeftovers() {
        let fm = FileManager.default
        let parent = Bundle.main.bundleURL.deletingLastPathComponent()
        guard let items = try? fm.contentsOfDirectory(atPath: parent.path) else { return }
        for item in items where item.hasPrefix(stagingPrefix) {
            try? fm.removeItem(at: parent.appendingPathComponent(item))
        }
    }

    /// The swap runs outside the app: it waits for the app's pid to go away,
    /// moves the old bundle aside, moves the new one in (restoring the old one
    /// if that fails) and relaunches whichever bundle ended up in place.
    static let swapScript = """
    #!/bin/sh
    PID="$1"; TARGET="$2"; NEW="$3"; STAGE="$4"
    log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }
    i=0
    while kill -0 "$PID" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 3000 ]; then
            log "app did not quit within 5 minutes, update aborted"
            rm -rf "$STAGE"
            exit 1
        fi
        sleep 0.1
    done
    BACKUP="$STAGE/previous.app"
    if ! mv "$TARGET" "$BACKUP"; then
        log "cannot move the old bundle aside, update aborted"
        open "$TARGET"
        exit 1
    fi
    if mv "$NEW" "$TARGET"; then
        log "installed update into $TARGET"
        rm -rf "$STAGE"
    else
        log "cannot move the new bundle in, restoring the old one"
        mv "$BACKUP" "$TARGET"
    fi
    /System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$TARGET" >/dev/null 2>&1 || true
    open "$TARGET"
    """

    // MARK: - Manual install

    /// Put the verified DMG into ~/Downloads and open it in Finder, leaving the
    /// drag into Applications to the user.
    public static func handOff(dmg: URL, assetName: String) throws -> URL {
        let fm = FileManager.default
        let downloads = fm.urls(for: .downloadsDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")

        // Sanitize assetName: forbid path traversal characters and ensure valid .dmg filename
        let trimmedName = assetName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty,
              !trimmedName.contains("/"),
              !trimmedName.contains("\\"),
              !trimmedName.contains(".."),
              trimmedName != ".",
              trimmedName.lowercased().hasSuffix(".dmg") else {
            throw failure("Недопустимое имя файла обновления: \(assetName)")
        }

        let destination = downloads.appendingPathComponent(trimmedName)
        try? fm.removeItem(at: destination)
        try fm.moveItem(at: dmg, to: destination)
        NSWorkspace.shared.open(destination)
        return destination
    }

    // MARK: - Helpers

    static func sha256Hex(of file: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try handle.read(upToCount: 1 << 20), !chunk.isEmpty {
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    @discardableResult
    static func run(_ path: String, _ arguments: [String]) throws -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: path)
        proc.arguments = arguments
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        try proc.run()
        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            let name = (path as NSString).lastPathComponent
            throw failure("\(name) завершился с кодом \(proc.terminationStatus): \(output.trimmingCharacters(in: .whitespacesAndNewlines))")
        }
        return output
    }

    static func failure(_ message: String) -> NSError {
        NSError(domain: "UpdateInstaller", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

/// Resumable chunked downloader using `URLSessionDataDelegate` + `FileHandle`
/// with HTTP `Range` continuation and exponential backoff on transient failures.
private final class ResumableDownloader: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private enum AttemptOutcome {
        case completed(bytesWritten: Int64, expectedTotal: Int64?, resetFromZero: Bool, etag: String?)
        case retryableFailure(Error, bytesWritten: Int64, expectedTotal: Int64?, resetPartial: Bool, resetFromZero: Bool, etag: String?)
        case fatalFailure(Error)
    }

    private let partURL: URL
    private let expectedETag: String?
    private let onProgress: @Sendable (Int) -> Void
    private let lock = NSLock()
    private var continuation: CheckedContinuation<AttemptOutcome, Never>?

    private var fileHandle: FileHandle?
    private var currentOffset: Int64
    private var expectedTotal: Int64?
    private var bytesThisAttempt: Int64 = 0
    private var lastPercent: Int
    private var statusCode: Int = 0
    private var rejectBody = false
    private var resetPartialOnRetry = false
    private var resetFromZero = false
    private var responseETag: String?
    private var hasReceivedResponse = false
    private var earlyOutcome: AttemptOutcome?

    private init(
        partURL: URL,
        currentOffset: Int64,
        expectedTotal: Int64?,
        expectedETag: String?,
        lastPercent: Int,
        onProgress: @escaping @Sendable (Int) -> Void
    ) {
        self.partURL = partURL
        self.currentOffset = currentOffset
        self.expectedTotal = expectedTotal
        self.expectedETag = expectedETag
        self.lastPercent = lastPercent
        self.onProgress = onProgress
    }

    static func fetch(
        _ url: URL,
        maxConsecutiveStalls: Int,
        maxTotalAttempts: Int,
        sleepNanoseconds: (@Sendable (UInt64) async throws -> Void)?,
        onProgress: @escaping @Sendable (Int) -> Void
    ) async throws -> URL {
        let fm = FileManager.default
        let baseName = "outline-proxy-update-\(UUID().uuidString)"
        let partURL = fm.temporaryDirectory.appendingPathComponent(baseName + ".dmg.part")
        let finalURL = fm.temporaryDirectory.appendingPathComponent(baseName + ".dmg")
        fm.createFile(atPath: partURL.path, contents: nil)

        var downloaded: Int64 = 0
        var expectedTotal: Int64?
        var pinnedETag: String?
        var consecutiveStalls = 0
        var totalAttempts = 0
        var lastPercent = -1
        var lastError: Error = UpdateInstaller.failure("не удалось скачать обновление")

        let sleeper: @Sendable (UInt64) async throws -> Void = sleepNanoseconds ?? { ns in
            try await Task.sleep(nanoseconds: ns)
        }

        do {
            while true {
                totalAttempts += 1
                if totalAttempts > maxTotalAttempts {
                    throw UpdateInstaller.failure("загрузка превысила лимит попыток (\(maxTotalAttempts)): \(lastError.localizedDescription)")
                }

                let attempt = ResumableDownloader(
                    partURL: partURL,
                    currentOffset: downloaded,
                    expectedTotal: expectedTotal,
                    expectedETag: pinnedETag,
                    lastPercent: lastPercent,
                    onProgress: onProgress
                )
                let outcome = await attempt.runOnce(url: url)

                switch outcome {
                case .fatalFailure(let error):
                    throw error

                case .completed(let bytesWritten, let newExpectedTotal, let didResetFromZero, let etag):
                    if didResetFromZero {
                        downloaded = 0
                        expectedTotal = nil
                        lastPercent = -1
                        pinnedETag = nil
                    }
                    downloaded += bytesWritten
                    if let newExpectedTotal { expectedTotal = newExpectedTotal }
                    if let etag, pinnedETag == nil { pinnedETag = etag }
                    if attempt.lastPercent > lastPercent { lastPercent = attempt.lastPercent }

                    if let total = expectedTotal, total > 0 {
                        if downloaded == total {
                            try? fm.removeItem(at: finalURL)
                            try fm.moveItem(at: partURL, to: finalURL)
                            return finalURL
                        } else if downloaded > total {
                            try? truncatePart(partURL)
                            downloaded = 0
                            expectedTotal = nil
                            pinnedETag = nil
                            lastPercent = -1
                            lastError = UpdateInstaller.failure("размер загруженного файла превысил ожидаемый")
                        } else {
                            // Premature EOF: continue via Range
                            lastError = UpdateInstaller.failure("обрыв загрузки (\(downloaded)/\(total))")
                        }
                    } else if downloaded > 0 {
                        try? fm.removeItem(at: finalURL)
                        try fm.moveItem(at: partURL, to: finalURL)
                        return finalURL
                    } else {
                        lastError = UpdateInstaller.failure("сервер вернул пустой ответ")
                    }

                    if bytesWritten > 0 {
                        consecutiveStalls = 0
                        if totalAttempts < maxTotalAttempts {
                            try await sleeper(500_000_000)
                        }
                    } else {
                        consecutiveStalls += 1
                        if consecutiveStalls >= maxConsecutiveStalls {
                            throw lastError
                        }
                        let shift = min(consecutiveStalls - 1, 3)
                        let delayNs = UInt64(1_000_000_000) << UInt64(shift)
                        if totalAttempts < maxTotalAttempts {
                            try await sleeper(min(delayNs, 8_000_000_000))
                        }
                    }

                case .retryableFailure(let error, let bytesWritten, let newExpectedTotal, let resetPartial, let didResetFromZero, let etag):
                    lastError = error
                    if resetPartial {
                        try? truncatePart(partURL)
                        downloaded = 0
                        expectedTotal = nil
                        pinnedETag = nil
                        lastPercent = -1
                    } else {
                        if didResetFromZero {
                            downloaded = 0
                            expectedTotal = nil
                            pinnedETag = nil
                            lastPercent = -1
                        }
                        downloaded += bytesWritten
                        if let newExpectedTotal { expectedTotal = newExpectedTotal }
                        if let etag, pinnedETag == nil { pinnedETag = etag }
                        if attempt.lastPercent > lastPercent { lastPercent = attempt.lastPercent }
                    }

                    if bytesWritten > 0 && !resetPartial {
                        consecutiveStalls = 0
                        if totalAttempts < maxTotalAttempts {
                            try await sleeper(500_000_000)
                        }
                    } else {
                        consecutiveStalls += 1
                        if consecutiveStalls >= maxConsecutiveStalls {
                            throw error
                        }
                        let shift = min(consecutiveStalls - 1, 3)
                        let delayNs = UInt64(1_000_000_000) << UInt64(shift)
                        if totalAttempts < maxTotalAttempts {
                            try await sleeper(min(delayNs, 8_000_000_000))
                        }
                    }
                }
            }
        } catch {
            try? fm.removeItem(at: partURL)
            throw error
        }
    }

    private static func truncatePart(_ url: URL) throws {
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        try handle.truncate(atOffset: 0)
    }

    private func runOnce(url: URL) async -> AttemptOutcome {
        let session = URLSession(configuration: UpdateNetwork.configuration(), delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        return await withCheckedContinuation { continuation in
            self.continuation = continuation
            var request = URLRequest(url: url)
            request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
            if currentOffset > 0 {
                request.setValue("bytes=\(currentOffset)-", forHTTPHeaderField: "Range")
                if let expectedETag {
                    request.setValue(expectedETag, forHTTPHeaderField: "If-Range")
                }
            }
            session.dataTask(with: request).resume()
        }
    }

    private func finish(_ outcome: AttemptOutcome) {
        lock.lock()
        try? fileHandle?.close()
        fileHandle = nil
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(returning: outcome)
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        if hasReceivedResponse {
            rejectBody = true
            earlyOutcome = .retryableFailure(
                UpdateInstaller.failure("повторный ответ CFNetwork на ту же попытку докачки"),
                bytesWritten: bytesThisAttempt,
                expectedTotal: expectedTotal,
                resetPartial: false,
                resetFromZero: self.resetFromZero,
                etag: responseETag
            )
            completionHandler(.cancel)
            return
        }
        hasReceivedResponse = true
        guard let http = response as? HTTPURLResponse else {
            earlyOutcome = .retryableFailure(
                UpdateInstaller.failure("некорректный ответ сервера"),
                bytesWritten: 0,
                expectedTotal: expectedTotal,
                resetPartial: false,
                resetFromZero: false,
                etag: nil
            )
            rejectBody = true
            completionHandler(.cancel)
            return
        }
        statusCode = http.statusCode

        let strongETag = http.value(forHTTPHeaderField: "ETag").flatMap { raw -> String? in
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            return (!trimmed.isEmpty && !trimmed.hasPrefix("W/")) ? trimmed : nil
        }

        switch http.statusCode {
        case 206:
            let header = http.value(forHTTPHeaderField: "Content-Range")
            guard let cr = UpdateInstaller.parseContentRange(header),
                  cr.start == currentOffset,
                  (expectedTotal == nil || expectedTotal == cr.total) else {
                resetPartialOnRetry = true
                rejectBody = true
                earlyOutcome = .retryableFailure(
                    UpdateInstaller.failure("несовпадение Content-Range при докачке"),
                    bytesWritten: 0,
                    expectedTotal: nil,
                    resetPartial: true,
                    resetFromZero: false,
                    etag: nil
                )
                completionHandler(.cancel)
                return
            }
            responseETag = strongETag
            expectedTotal = cr.total
            do {
                let handle = try FileHandle(forWritingTo: partURL)
                try handle.seekToEnd()
                fileHandle = handle
                completionHandler(.allow)
            } catch {
                earlyOutcome = .fatalFailure(error)
                rejectBody = true
                completionHandler(.cancel)
            }

        case 200:
            do {
                let handle = try FileHandle(forWritingTo: partURL)
                try handle.truncate(atOffset: 0)
                if currentOffset > 0 {
                    currentOffset = 0
                    lastPercent = -1
                    resetFromZero = true
                }
                responseETag = strongETag
                expectedTotal = http.expectedContentLength > 0 ? http.expectedContentLength : nil
                fileHandle = handle
                completionHandler(.allow)
            } catch {
                earlyOutcome = .fatalFailure(error)
                rejectBody = true
                completionHandler(.cancel)
            }

        case 416:
            rejectBody = true
            if let total = expectedTotal, total > 0, currentOffset == total {
                earlyOutcome = .completed(bytesWritten: 0, expectedTotal: total, resetFromZero: false, etag: nil)
            } else {
                earlyOutcome = .retryableFailure(
                    UpdateInstaller.failure("HTTP 416"),
                    bytesWritten: 0,
                    expectedTotal: nil,
                    resetPartial: true,
                    resetFromZero: false,
                    etag: nil
                )
            }
            completionHandler(.cancel)

        case 408, 429, 500...599:
            rejectBody = true
            earlyOutcome = .retryableFailure(
                UpdateInstaller.failure("HTTP \(http.statusCode)"),
                bytesWritten: 0,
                expectedTotal: expectedTotal,
                resetPartial: false,
                resetFromZero: false,
                etag: nil
            )
            completionHandler(.cancel)

        case 400...499:
            rejectBody = true
            earlyOutcome = .fatalFailure(UpdateInstaller.failure("HTTP \(http.statusCode)"))
            completionHandler(.cancel)

        default:
            rejectBody = true
            earlyOutcome = .retryableFailure(
                UpdateInstaller.failure("HTTP \(http.statusCode)"),
                bytesWritten: 0,
                expectedTotal: expectedTotal,
                resetPartial: false,
                resetFromZero: false,
                etag: nil
            )
            completionHandler(.cancel)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        if rejectBody || data.isEmpty { return }
        do {
            try fileHandle?.write(contentsOf: data)
            bytesThisAttempt += Int64(data.count)
            let totalWritten = currentOffset + bytesThisAttempt
            if let total = expectedTotal, total > 0 {
                let percent = Int(min(100, max(0, totalWritten * 100 / total)))
                if percent != lastPercent {
                    lastPercent = percent
                    onProgress(percent)
                }
            }
        } catch {
            earlyOutcome = .fatalFailure(error)
            dataTask.cancel()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let early = earlyOutcome {
            finish(early)
            return
        }
        if let error {
            finish(.retryableFailure(
                error,
                bytesWritten: bytesThisAttempt,
                expectedTotal: expectedTotal,
                resetPartial: resetPartialOnRetry,
                resetFromZero: resetFromZero,
                etag: responseETag
            ))
            return
        }
        finish(.completed(
            bytesWritten: bytesThisAttempt,
            expectedTotal: expectedTotal,
            resetFromZero: resetFromZero,
            etag: responseETag
        ))
    }
}
