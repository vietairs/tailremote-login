import CommonCrypto
import CTailRTC
import Foundation

extension AppUpdater {

    // MARK: - Networking & Verification

    func fetchManifest(
        completion: @escaping @MainActor (Result<UpdateManifest, Error>) -> Void
    ) {
        let config = makeSessionConfiguration()
        let endpoint = manifestEndpoint, keys = updateKeys
        Task.detached(priority: .utility) {
            let result: Result<UpdateManifest, Error>
            do {
                let file = try await Self.loadList(from: endpoint, config: config)
                result = .success(try UpdateManifest(data: Self.openList(file, keys: keys)))
            } catch {
                result = .failure(error)
            }
            await completion(result)
        }
    }

    private nonisolated static func loadList(from endpoint: URL, config: URLSessionConfiguration) async throws -> Data {
        let limit = 256 * 1024 // the same as in update_list_open
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 15
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: endpoint)
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "TailRemoteUpdater", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Update server returned an unexpected response."
            ])
        }
        var file = Data()
        for try await byte in bytes {
            guard file.count < limit else {
                throw NSError(domain: "TailRemoteUpdater", code: 13, userInfo: [
                    NSLocalizedDescriptionKey: "The update list is too large."
                ])
            }
            file.append(byte)
        }
        return file
    }

    /// The signed part of the update list. Nothing else of the file may be read.
    private nonisolated static func openList(_ file: Data, keys: [String]) throws -> Data {
        let copies = keys.map { strdup($0) }
        defer { copies.forEach { free($0) } }
        let list = file.withUnsafeBytes { raw -> Data? in
            var size = 0
            let start = update_list_open(
                raw.bindMemory(to: CChar.self).baseAddress, raw.count, copies.map { UnsafePointer($0) } + [nil], &size
            )
            return start.map { Data(bytes: $0, count: size) }
        }
        guard let list else {
            throw NSError(domain: "TailRemoteUpdater", code: 14, userInfo: [
                NSLocalizedDescriptionKey: "The update list is not signed for this version of TailRemote."
            ])
        }
        return list
    }

    func downloadWithFallback(
        urls: [URL],
        index: Int,
        lastError: Error?,
        opID: UInt64,
        onProgress: @escaping @Sendable (Double) -> Void,
        completion: @escaping @MainActor (Result<URL, Error>) -> Void
    ) {
        guard operationID == opID else {
            completion(.failure(URLError(.cancelled)))
            return
        }
        guard index < urls.count else {
            let err = lastError ?? NSError(domain: "TailRemoteUpdater", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "No download URL available."
            ])
            completion(.failure(err))
            return
        }
        let url = urls[index]
        let task = downloadSingle(url: url, onProgress: onProgress) { [weak self] result in
            guard let self else {
                if case .success(let dest) = result { try? FileManager.default.removeItem(at: dest) }
                return
            }
            switch result {
            case .success(let dest):
                completion(.success(dest))
            case .failure(let error):
                if let urlError = error as? URLError, urlError.code == .cancelled {
                    completion(.failure(urlError))
                    return
                }
                NSLog("TailRemote updater: download failed from %@ (%@), trying fallback…",
                      url.absoluteString, error.localizedDescription)
                self.downloadWithFallback(
                    urls: urls,
                    index: index + 1,
                    lastError: error,
                    opID: opID,
                    onProgress: onProgress,
                    completion: completion
                )
            }
        }
        activeCancel = { task.cancel() }
    }

    private func downloadSingle(
        url: URL,
        onProgress: @escaping @Sendable (Double) -> Void,
        completion: @escaping @MainActor (Result<URL, Error>) -> Void
    ) -> URLSessionDownloadTask {
        final class ProgressState: @unchecked Sendable {
            let lock = NSLock()
            var lastReport = Date.distantPast
            var observations: [NSKeyValueObservation] = []
            var tooLarge = false
        }

        let config = makeSessionConfiguration()
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 300
        let state = ProgressState(), limit = packageLimit
        let session = URLSession(configuration: config)
        let task = session.downloadTask(with: url) { location, response, error in
            let stopped = state.lock.withLock { () -> Bool in
                state.observations.forEach { $0.invalidate() }
                state.observations = []
                return state.tooLarge
            }
            let size = location.flatMap { try? $0.resourceValues(forKeys: [.fileSizeKey]).fileSize } ?? 0
            let result: Result<URL, Error>
            if stopped || Int64(size) > limit {
                result = .failure(NSError(domain: "TailRemoteUpdater", code: 13, userInfo: [
                    NSLocalizedDescriptionKey: "The update is too large."
                ]))
            } else if let error {
                result = .failure(error)
            } else if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                result = .failure(NSError(domain: "TailRemoteUpdater", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Download failed with HTTP status \(http.statusCode)."
                ]))
            } else if let location {
                let ext = url.lastPathComponent.hasSuffix(".tar.xz") ? "tar.xz" : "zip"
                let dest = FileManager.default.temporaryDirectory
                    .appendingPathComponent("TailRemote-download-\(UUID().uuidString).\(ext)")
                do {
                    try FileManager.default.moveItem(at: location, to: dest)
                    onProgress(1.0)
                    result = .success(dest)
                } catch {
                    result = .failure(error)
                }
            } else {
                result = .failure(NSError(domain: "TailRemoteUpdater", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Download did not produce a file."
                ]))
            }
            DispatchQueue.main.async {
                completion(result)
            }
        }
        let obs = task.progress.observe(\.fractionCompleted) { progress, _ in
            guard progress.totalUnitCount > 0 else { return }
            let now = Date()
            let shouldReport = state.lock.withLock { () -> Bool in
                guard now.timeIntervalSince(state.lastReport) >= 0.12 else { return false }
                state.lastReport = now
                return true
            }
            if shouldReport {
                onProgress(min(1.0, progress.fractionCompleted))
            }
        }
        let sizeObs = task.observe(\.countOfBytesReceived) { task, _ in
            guard task.countOfBytesReceived > limit else { return }
            state.lock.withLock { state.tooLarge = true }
            task.cancel()
        }
        state.lock.withLock { state.observations = [obs, sizeObs] }
        task.resume()
        session.finishTasksAndInvalidate()
        return task
    }

    /// Checks the package and copies its app beside the installed one. All of this happens while
    /// the installed app still runs, so a full disk or a damaged package changes nothing.
    /// Keep the lock until the helper has it.
    nonisolated static func prepareUpdate(
        zipURL: URL, expectedHex: String, installedApp: InstalledAppBundle, lockFolder: URL
    ) throws -> (app: InstalledAppBundle, lock: FileHandle?) {
        let lock = try lockUpdates(in: lockFolder)
        removeLeftovers(of: installedApp.bundleURL)
        let staged = try verifyAndStageUpdate(zipURL: zipURL, expectedHex: expectedHex, installedApp: installedApp)
        defer { try? FileManager.default.removeItem(at: staged.stageDir) }
        return (try placeBeside(staged.extractedApp, installedApp: installedApp), lock)
    }

    /// Only one update at a time. The helper of the last one may still need the old app, and two helpers
    /// would each put another version back. The lock is on a file that only this account can open. On the
    /// folder of the app, every account of this Mac could hold it. The system takes the lock away with the
    /// last process that has the file open. Some disks know no locks.
    nonisolated static func lockUpdates(in folder: URL) throws -> FileHandle? {
        try? FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]
        )
        let file = open(folder.appendingPathComponent("update.lock").path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { return nil }
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: true)
        if flock(file, LOCK_EX | LOCK_NB) == 0 { return handle }
        guard errno == EWOULDBLOCK else { return nil }
        throw NSError(domain: "TailRemoteUpdater", code: 18, userInfo: [
            NSLocalizedDescriptionKey: "The last update is still being checked. Try again in a few minutes."
        ])
    }

    /// Removes the copies of an update that was stopped, for example by a shutdown. Only with the lock.
    private nonisolated static func removeLeftovers(of app: URL) {
        let folder = app.deletingLastPathComponent(), fm = FileManager.default
        let id = "[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}"
        let new = NSRegularExpression.escapedPattern(for: app.deletingPathExtension().lastPathComponent) + "\\.new-([0-9]+-)?\(id)\\.app"
        let backup = NSRegularExpression.escapedPattern(for: app.lastPathComponent) + "\\.backup-[0-9]+-\(id)"
        for name in (try? fm.contentsOfDirectory(atPath: folder.path)) ?? []
        where name.range(of: "^(\(new)|\(backup))$", options: .regularExpression) != nil {
            let file = folder.appendingPathComponent(name)
            guard (try? fm.attributesOfItem(atPath: file.path))?[.type] as? FileAttributeType == .typeDirectory else { continue }
            try? fm.removeItem(at: file)
        }
    }

    /// Checks the copy, not only the app that it was made from. That one is in a folder for temporary files.
    nonisolated static func placeBeside(
        _ newApp: URL, installedApp: InstalledAppBundle
    ) throws -> InstalledAppBundle {
        let target = installedApp.bundleURL
        let copy = target.deletingLastPathComponent().appendingPathComponent(
            "\(target.deletingPathExtension().lastPathComponent).new-\(UUID().uuidString).app", isDirectory: true
        )
        do {
            let ditto = Process()
            ditto.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
            ditto.arguments = [newApp.path, copy.path]
            try ditto.run()
            ditto.waitUntilExit()
            guard ditto.terminationStatus == 0, let placed = InstalledAppBundle.validate(appBundleURL: copy) else {
                throw NSError(domain: "TailRemoteUpdater", code: 17, userInfo: [
                    NSLocalizedDescriptionKey: "Could not copy the update to \(target.deletingLastPathComponent().path). Is the disk full?"
                ])
            }
            try checkUpdate(placed, installedApp: installedApp)
            try writeOut(copy)
            return placed
        } catch {
            try? FileManager.default.removeItem(at: copy)
            throw error
        }
    }

    /// Returns after the disk has the files, also if the power goes out next.
    private nonisolated static func writeOut(_ file: URL) throws {
        let result = sync_volume_np(file.path, SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT)
        guard result != 0 else { return }
        let code = result == -1 ? errno : result
        guard code != EIO, code != ENOSPC else { throw NSError(domain: NSPOSIXErrorDomain, code: Int(code)) }
        sync() // a disk that does not know the call above
    }

    @inline(never)
    nonisolated static func verifyAndStageUpdate(
        zipURL: URL, expectedHex: String, installedApp: InstalledAppBundle
    ) throws -> (stageDir: URL, extractedApp: URL) {
        try verifySHA256(fileURL: zipURL, expectedHex: expectedHex)
        let stageDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-Update-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: stageDir, withIntermediateDirectories: true)
        do {
            let extractedApp = try extractAndVerifyApp(zipURL: zipURL, into: stageDir, installedApp: installedApp)
            return (stageDir, extractedApp)
        } catch {
            try? FileManager.default.removeItem(at: stageDir)
            throw error
        }
    }

    private nonisolated static func verifySHA256(fileURL: URL, expectedHex: String) throws {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var ctx = CC_SHA256_CTX()
        CC_SHA256_Init(&ctx)
        while autoreleasepool(invoking: {
            let chunk = (try? handle.read(upToCount: 256 * 1024)) ?? Data()
            if chunk.isEmpty { return false }
            chunk.withUnsafeBytes { ptr in
                if let base = ptr.baseAddress {
                    _ = CC_SHA256_Update(&ctx, base, CC_LONG(ptr.count))
                }
            }
            return true
        }) {}
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CC_SHA256_Final(&digest, &ctx)
        let actual = digest.map { String(format: "%02x", $0) }.joined()
        guard actual.caseInsensitiveCompare(expectedHex) == .orderedSame else {
            throw NSError(domain: "TailRemoteUpdater", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "Downloaded update failed SHA-256 integrity check."
            ])
        }
    }

    private nonisolated static func extractAndVerifyApp(
        zipURL: URL, into stageDir: URL, installedApp: InstalledAppBundle
    ) throws -> URL {
        let unzip = Process()
        if zipURL.lastPathComponent.hasSuffix(".tar.xz") {
            unzip.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            unzip.arguments = ["-xJf", zipURL.path, "-C", stageDir.path]
        } else {
            unzip.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
            unzip.arguments = ["-xk", zipURL.path, stageDir.path]
        }
        try unzip.run()
        unzip.waitUntilExit()
        guard unzip.terminationStatus == 0 else {
            throw NSError(domain: "TailRemoteUpdater", code: 5, userInfo: [
                NSLocalizedDescriptionKey: "Could not extract update archive."
            ])
        }

        let items = try FileManager.default.contentsOfDirectory(at: stageDir, includingPropertiesForKeys: nil)
        guard let newApp = items.first(where: { $0.pathExtension == "app" }) else {
            throw NSError(domain: "TailRemoteUpdater", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Update archive did not contain TailRemote.app."
            ])
        }
        guard let stagedBundle = InstalledAppBundle.validate(appBundleURL: newApp) else {
            throw NSError(domain: "TailRemoteUpdater", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Update archive did not contain a valid TailRemote.app bundle."
            ])
        }
        try checkUpdate(stagedBundle, installedApp: installedApp)
        return newApp
    }

    /// A newer version, whole as it was signed, and from the same Apple team as the installed app.
    private nonisolated static func checkUpdate(
        _ new: InstalledAppBundle, installedApp: InstalledAppBundle
    ) throws {
        guard SemVer.isNewer(new.version, than: installedApp.version) else {
            throw NSError(domain: "TailRemoteUpdater", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Update archive version \(new.version) is not newer than installed version \(installedApp.version)."
            ])
        }
        // An app without an Apple Team ID, as a build from source, has no team to ask for.
        let team = codeSigningTeamID(for: installedApp.bundleURL)
        try verifySignature(of: new.bundleURL, requirement: team.map(teamRequirement))
    }

    /// Asks for a certificate that Apple gave this team. The team that a signature names is only a text.
    /// The same as in release/inspect-package.mjs.
    nonisolated static func teamRequirement(_ team: String) throws -> String {
        guard team.range(of: "\\A[A-Z0-9]{10}\\z", options: .regularExpression) != nil else {
            throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                NSLocalizedDescriptionKey: "The installed app has no valid Team ID. Install the update manually."
            ])
        }
        return "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"\(team)\""
    }

    private nonisolated static func verifySignature(of app: URL, requirement: String?) throws {
        let verify = Process()
        verify.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        verify.arguments = ["--verify", "--deep", "--strict"] + (requirement.map { ["-R=\($0)"] } ?? []) + [app.path]
        try verify.run()
        verify.waitUntilExit()
        // codesign ends with 3 if the signature is good and only the requirement is not met.
        if requirement != nil, verify.terminationStatus == 3 {
            throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                NSLocalizedDescriptionKey: "Update signature Team ID does not match the installed app."
            ])
        }
        guard verify.terminationStatus == 0 else {
            throw NSError(domain: "TailRemoteUpdater", code: 7, userInfo: [
                NSLocalizedDescriptionKey: "Update package failed macOS code signature verification."
            ])
        }
    }

    /// The team that the signature names. This does not prove who signed the app.
    nonisolated static func codeSigningTeamID(for appURL: URL) -> String? {
        let proc = Process()
        let pipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        proc.arguments = ["-dv", "--verbose=2", appURL.path]
        proc.standardError = pipe
        proc.standardOutput = Pipe()
        do {
            try proc.run()
            proc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let output = String(data: data, encoding: .utf8) ?? ""
            for line in output.split(separator: "\n") {
                if line.hasPrefix("TeamIdentifier=") {
                    let value = line.dropFirst("TeamIdentifier=".count).trimmingCharacters(in: .whitespaces)
                    return value == "not set" ? nil : value
                }
            }
        } catch {}
        return nil
    }

    nonisolated static func checkInstallWritable(for target: InstalledAppBundle) throws {
        let targetApp = target.bundleURL
        let parentDir = targetApp.deletingLastPathComponent()
        let fm = FileManager.default
        guard fm.isWritableFile(atPath: parentDir.path) && fm.isWritableFile(atPath: targetApp.path) else {
            throw NSError(domain: "TailRemoteUpdater", code: 9, userInfo: [
                NSLocalizedDescriptionKey: "Cannot update \(targetApp.lastPathComponent) in \(parentDir.path) without write permission. Move TailRemote.app to ~/Applications or install the update manually."
            ])
        }
    }

    /// Starts the helper that exchanges the two apps after this program has ended. `newAppURL` is the
    /// copy from `placeBeside`. The old app stays on the disk until its own program, `--prove-update`,
    /// has seen that the new one runs. Without that the helper puts the old app back and starts it
    /// until it answers. The helper holds `lock` for all that time.
    @discardableResult
    nonisolated static func launchSwapHelper(
        newAppURL: URL,
        targetAppURL: URL,
        version: String,
        ways: WaysIn,
        lock: FileHandle? = nil,
        pid: Int32 = ProcessInfo.processInfo.processIdentifier,
        quitTicks: Int = 150, // of 0.2 seconds
        relaunchExecutable: String = "/usr/bin/open",
        proofExecutable: String? = nil
    ) throws -> Process {
        let script = """
        PID="$1";NEW_APP="$2";TARGET_APP="$3";VERSION="$4";WAYS="$5";QUIT_TICKS="$6";RELAUNCH_BIN="$7";CHECK_BIN="$8"
        is_beside(){
        case "$NEW_APP" in "${TARGET_APP%.app}.new-"*.app)return 0;;esac
        return 1
        }
        drop_new(){
        is_beside && [ -d "$NEW_APP" ] && [ ! -L "$NEW_APP" ] && /bin/rm -rf -- "$NEW_APP" 2>/dev/null || true
        }
        validate_app(){
        app="$1"
        case "$app" in /*.app);;*)return 1;;esac
        base=$(/usr/bin/basename -- "$app" 2>/dev/null || true)
        [ "$base" != ".app" ] || return 1
        [ -d "$app" ] && [ ! -L "$app" ] || return 1
        [ -d "$app/Contents" ] && [ ! -L "$app/Contents" ] || return 1
        [ -d "$app/Contents/MacOS" ] && [ ! -L "$app/Contents/MacOS" ] || return 1
        plist="$app/Contents/Info.plist"
        [ -f "$plist" ] && [ ! -L "$plist" ] || return 1
        bid=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$plist" 2>/dev/null) || return 1
        [ "$bid" = "com.reddawn.tailremote" ] || return 1
        ptype=$(/usr/libexec/PlistBuddy -c "Print :CFBundlePackageType" "$plist" 2>/dev/null) || return 1
        [ "$ptype" = "APPL" ] || return 1
        exec_name=$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$plist" 2>/dev/null) || return 1
        case "$exec_name" in ""|"."|".."|*/*)return 1;;esac
        [ -f "$app/Contents/MacOS/$exec_name" ] && [ ! -L "$app/Contents/MacOS/$exec_name" ] || return 1
        return 0
        }
        start_app(){
        tries=0
        until "$RELAUNCH_BIN" "$TARGET_APP" 2>/dev/null; do
        tries=$((tries + 1))
        [ "$tries" -ge 3 ] && return 1
        /bin/sleep 1
        done
        }
        old_program(){
        if [ -n "$CHECK_BIN" ]; then "$CHECK_BIN" "$@"; else "$OLD_APP/Contents/MacOS/$OLD_NAME" "$@"; fi
        }
        prove(){
        old_program --prove-update "$VERSION" "$WAYS" "$TARGET_APP"
        result=$?
        # A check that was ended from outside, as a shutdown does, says nothing about the new version.
        [ "$result" -gt 128 ] || return "$result"
        /bin/sleep 1
        old_program --prove-update "$VERSION" "$WAYS" "$TARGET_APP"
        }
        case "$PID" in ""|*[!0-9]*)drop_new;exit 1;;esac
        [ "$PID" -le 0 ] 2>/dev/null && { drop_new;exit 1; }
        ticks=0
        while /bin/kill -0 "$PID" 2>/dev/null; do
        ticks=$((ticks + 1))
        [ "$ticks" -eq "$QUIT_TICKS" ] && /bin/kill -9 "$PID" 2>/dev/null
        [ "$ticks" -ge $((QUIT_TICKS + 25)) ] && break
        /bin/sleep 0.2
        done
        if ! validate_app "$TARGET_APP"; then drop_new;exit 1; fi
        BACKUP="${TARGET_APP}.backup-$$-$(/usr/bin/uuidgen)"
        OLD_APP="$TARGET_APP";OLD_NAME="$exec_name"
        if is_beside && validate_app "$NEW_APP" && [ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ] && /bin/mv -- "$TARGET_APP" "$BACKUP" 2>/dev/null; then
        OLD_APP="$BACKUP"
        if [ ! -e "$TARGET_APP" ] && [ ! -L "$TARGET_APP" ] && /bin/mv -- "$NEW_APP" "$TARGET_APP" 2>/dev/null; then
        if start_app; then
        if prove; then /bin/rm -rf -- "$BACKUP";exit 0; fi
        else
        old_program --prove-update "$TARGET_APP"
        fi
        /bin/mv -- "$TARGET_APP" "$NEW_APP" 2>/dev/null || /bin/rm -rf -- "$TARGET_APP"
        fi
        [ ! -e "$TARGET_APP" ] && [ ! -L "$TARGET_APP" ] && /bin/mv -- "$BACKUP" "$TARGET_APP" 2>/dev/null && OLD_APP="$TARGET_APP"
        back=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$TARGET_APP/Contents/Info.plist" 2>/dev/null)
        /usr/bin/logger -t TailRemote "The update to version $VERSION did not work. Version $back is back." 2>/dev/null
        fi
        start_app
        # `open` can succeed without a start while the system still sees the ended program.
        # The command `start` waits for the host and ends with 0 once it answers.
        tries=0
        until old_program start >/dev/null 2>&1; do
        tries=$((tries + 1))
        [ "$tries" -ge 10 ] && break
        /bin/sleep "$tries"
        done
        drop_new
        exit 1
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/sh")
        proc.arguments = [
            "-c", script, "tailremote-updater",
            String(pid), newAppURL.path, targetAppURL.path, version, ways.word, String(quitTicks),
            relaunchExecutable, proofExecutable ?? ""
        ]
        if let lock { proc.standardInput = lock }
        try proc.run()
        return proc
    }
}
