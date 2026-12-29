import AppKit
import Foundation
import XCTest
@testable import TailRemote

@MainActor
extension UpdaterMenuTests {
    private struct UpdateServer {
        let list: URL
        let base: String
        let clock = Locked(Date())
        let downloads: Locked<[String]>

        func json(_ version: String, notes: String = "") throws -> Data {
            let asset: [String: Any] = [
                "version": version, "url": "\(base)api/\(version).zip",
                "sha256": String(repeating: "a", count: 64)
            ]
            return try JSONSerialization.data(withJSONObject: ["version": version, "notes": notes, "platforms": ["macos": asset]])
        }
    }

    private func withUpdateServer(
        _ body: (AppUpdater, UpdateServer) async throws -> Void
    ) async throws {
        let webRoot = fixtureRoot.appendingPathComponent("manifest")
        try FileManager.default.createDirectory(at: webRoot, withIntermediateDirectories: true)
        let manifest = webRoot.appendingPathComponent("update-list.txt")
        let requests = Locked<[String]>([])
        let server = TailHTTPServer(host: "127.0.0.1", port: 0)
        let task = Task {
            try await server.run { request in
                if request.path == "/update-list.txt" {
                    return HostResponse(status: 200, type: "text/plain", body: (try? Data(contentsOf: manifest)) ?? Data())
                }
                requests.withLock { $0.append(request.path) }
                return HostResponse(status: 404, type: "text/plain", body: Data())
            }
        }
        try await server.waitUntilListening()
        let listeningPort = await server.listeningPort
        let port = try XCTUnwrap(listeningPort)
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Fresh.app"), version: "2.3.0")
        let executable = app.appendingPathComponent("Contents/MacOS/TailRemote")
        let served = UpdateServer(list: manifest, base: "http://127.0.0.1:\(port)/", downloads: requests)
        let updater = AppUpdater(
            manifestURL: URL(string: "\(served.base)update-list.txt")!,
            updateKeys: updateKeys,
            filesURL: served.base,
            now: { served.clock.value }, executableURLProvider: { executable }
        )
        do {
            try await body(updater, served)
        } catch {
            await server.stop()
            task.cancel()
            _ = await task.result
            throw error
        }
        await server.stop()
        task.cancel()
        _ = await task.result
    }

    private func withAdvancingManifest(
        _ body: (AppUpdater, URL, Locked<Date>, Locked<[String]>) async throws -> Void
    ) async throws {
        try await withUpdateServer { updater, server in
            try signedList(server.json("2.3.1")).write(to: server.list, options: .atomic)
            await updater.checkForUpdates(manual: false, showAlerts: false)
            XCTAssertEqual(updater.availableRelease?.version, "2.3.1")
            try signedList(server.json("2.4.0")).write(to: server.list, options: .atomic)
            try await body(updater, server.list, server.clock, server.downloads)
        }
    }

    func testListIsOfferedOnlyWithASignatureOfOneOfOurKeys() async throws {
        try await withUpdateServer { updater, server in
            let list = try server.json("2.3.1")
            var changed = try signedList(list)
            changed[changed.count - 1] ^= 1
            let refused = [
                "no signature": list,
                "one changed byte": changed,
                "foreign signature": try signedList(list, by: .init()),
                "signature of another list": try signedList(server.json("2.3.2")).prefix { $0 != 10 } + Data("\n".utf8) + list,
                "empty": Data()
            ]
            for (name, file) in refused {
                try file.write(to: server.list, options: .atomic)
                await updater.checkForUpdates(manual: false, showAlerts: false)
                XCTAssertEqual(updater.state, .idle, name)
                let error = await updater.checkForUpdates(manual: true, showAlerts: false)
                XCTAssertEqual(error, "The update list is not signed for this version of TailRemote.", name)
                XCTAssertEqual(updater.state, .idle, name)
                XCTAssertFalse(updater.installAvailableForRemote(), name)
            }
            XCTAssertEqual(server.downloads.value, [])

            for (key, version) in [(updateKey, "2.3.1"), (spareKey, "2.3.2")] {
                try signedList(server.json(version), by: key).write(to: server.list, options: .atomic)
                let error = await updater.checkForUpdates(manual: true, showAlerts: false)
                XCTAssertNil(error)
                XCTAssertEqual(updater.availableRelease?.version, version)
            }
        }
    }

    func testAListWithoutAnyKeyIsRefused() async throws {
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("NoKey.app"), version: "2.3.0")
        let list = manifestJSON(version: "2.3.1")
        StubUpdaterURLProtocol.installHandler { _, proto in proto.respond(data: list) }
        for keys in [[], [""], [String(repeating: "0", count: 182)]] {
            let updater = AppUpdater(
                updateKeys: keys,
                makeSessionConfiguration: {
                    let config = URLSessionConfiguration.ephemeral
                    config.protocolClasses = [StubUpdaterURLProtocol.self]
                    return config
                },
                executableURLProvider: { app.appendingPathComponent("Contents/MacOS/TailRemote") }
            )
            let error = await updater.checkForUpdates(manual: true, showAlerts: false)
            XCTAssertEqual(error, "The update list is not signed for this version of TailRemote.", "\(keys)")
            XCTAssertNil(updater.lastAvailableRelease)
        }
    }

    func testListIsRefusedWhenItIsTooLarge() async throws {
        try await withUpdateServer { updater, server in
            let list = try signedList(server.json("2.3.1", notes: String(repeating: "x", count: 300 * 1024)))
            try list.write(to: server.list, options: .atomic)
            let error = await updater.checkForUpdates(manual: true, showAlerts: false)
            XCTAssertEqual(error, "The update list is too large.")
            XCTAssertEqual(updater.state, .idle)
            XCTAssertNil(updater.lastAvailableRelease)
        }
    }

    func testListThatNeverEndsIsStoppedWhileItArrives() async throws {
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Endless.app"), version: "2.3.0")
        let updater = makeTestUpdater(executableURL: app.appendingPathComponent("Contents/MacOS/TailRemote"))
        StubUpdaterURLProtocol.installHandler { _, proto in
            proto.respond(data: Data(repeating: 0x20, count: 300 * 1024), finish: false)
        }
        let error = await updater.checkForUpdates(manual: true, showAlerts: false)
        XCTAssertEqual(error, "The update list is too large.")
    }

    func testPackageThatNeverEndsIsStoppedWhileItArrives() async throws {
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Large.app"), version: "2.3.0")
        let updater = makeTestUpdater(executableURL: app.appendingPathComponent("Contents/MacOS/TailRemote"), packageLimit: 1024)
        StubUpdaterURLProtocol.installHandler { _, proto in
            proto.respond(data: Data(repeating: 0x41, count: 64 * 1024), finish: false)
        }
        updater.install(release: UpdateRelease(
            version: "2.3.1", notes: "", urls: [URL(string: "\(AppUpdater.filesURL)v2.3.1/x.zip")!],
            sha256: String(repeating: "a", count: 64)
        ))
        _ = await waitUntil(timeout: 12) { if case .error = updater.state { return true }; return false }
        XCTAssertEqual(updater.state, .error("The update is too large."))
    }

    func testOnlyFilesOfOurReleasesAreOffered() async throws {
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Address.app"), version: "2.3.0")
        let updater = makeTestUpdater(executableURL: app.appendingPathComponent("Contents/MacOS/TailRemote"))
        let files = AppUpdater.filesURL, good = "\(files)v2.3.1/x.zip"
        XCTAssertTrue(files.hasPrefix("https://"))
        let refused: [[String: Any]] = [
            ["url": "https://example.com/x.zip"],
            ["url": good.replacingOccurrences(of: "https://", with: "http://")],
            ["url": "\(files)../../x.zip"],
            ["url": "\(good)\0@example.com"],
            ["url": ""],
            ["urls": [good, "https://example.com/x.zip"]],
            ["url": good, "urls": [good, ""]],
            ["url": good, "xzUrl": "https://example.com/x.tar.xz"],
            ["url": good, "xzArm64Urls": ["https://example.com/x.tar.xz"]]
        ]
        let served = Locked(Data()), requests = Locked(0)
        StubUpdaterURLProtocol.installHandler { _, proto in
            requests.withLock { $0 += 1 }
            proto.respond(data: served.value)
        }
        for asset in refused {
            served.value = try signedList(listJSON(version: "2.3.1", asset: asset))
            let error = await updater.checkForUpdates(manual: true, showAlerts: false)
            XCTAssertEqual(error, "The update list names a file outside our releases.", "\(asset)")
            XCTAssertEqual(updater.state, .idle, "\(asset)")
            XCTAssertNil(updater.lastAvailableRelease, "\(asset)")
        }
        XCTAssertEqual(requests.value, refused.count, "Only the list was asked for.")

        served.value = try signedList(listJSON(version: "2.3.1", asset: ["url": good, "xzUrl": ""]))
        let error = await updater.checkForUpdates(manual: true, showAlerts: false)
        XCTAssertNil(error)
        XCTAssertEqual(updater.availableRelease?.urls.map(\.absoluteString), [good])
    }

    func testAListWithADamagedEntryIsAFaultAndNotUpToDate() async throws {
        let app = try createAppBundle(at: fixtureRoot.appendingPathComponent("Damaged.app"), version: "2.3.0")
        let updater = makeTestUpdater(executableURL: app.appendingPathComponent("Contents/MacOS/TailRemote"))
        let good = "\(AppUpdater.filesURL)v2.3.1/x.zip"
        let unreadable = "Invalid update manifest.", incomplete = "The update list is not complete for this Mac."
        let served = Locked(Data())
        StubUpdaterURLProtocol.installHandler { _, proto in proto.respond(data: served.value) }
        let damaged: [([String: Any], String)] = [
            (["url": good, "version": "soon"], unreadable),
            (["url": good, "version": "2.3.1\0"], unreadable),
            ([:], incomplete),
            (["urls": [good, 5] as [Any]], incomplete),
            (["url": good, "sha256": 5], incomplete),
            (["url": good, "sha256": ""], incomplete),
            (["url": good, "sha256": String(repeating: "g", count: 64)], incomplete)
        ]
        for (asset, expected) in damaged {
            served.value = try signedList(listJSON(version: "2.3.1", asset: asset))
            let error = await updater.checkForUpdates(manual: true, showAlerts: false)
            XCTAssertEqual(error, expected, "\(asset)")
            XCTAssertEqual(updater.state, .idle, "\(asset)")
            XCTAssertNil(updater.lastAvailableRelease, "\(asset)")
        }

        // A list for other systems only: its version must be readable all the same.
        for (version, expected) in [("2.3.1", nil), ("soon", unreadable)] {
            served.value = try signedList(Data(#"{"version":"\#(version)","platforms":{"windows-x64":{}}}"#.utf8))
            let error = await updater.checkForUpdates(manual: true, showAlerts: false)
            XCTAssertEqual(error, expected)
            XCTAssertNil(updater.lastAvailableRelease)
        }
    }

    func testAvailableReleaseRefreshesFromLoopbackWhenStale() async throws {
        try await withAdvancingManifest { updater, _, clock, _ in
            clock.value = clock.value.addingTimeInterval(301)
            updater.checkIfStale()
            let refreshed = await waitUntil { updater.availableRelease?.version == "2.4.0" }
            XCTAssertTrue(refreshed)
        }
    }

    func testManualPromptRefreshesCachedReleaseFromLoopback() async throws {
        try await withAdvancingManifest { updater, _, clock, downloads in
            clock.value = clock.value.addingTimeInterval(61)
            updater.presentAvailableUpdate(try XCTUnwrap(updater.availableRelease))
            let shown = await waitUntil { NonModalAlert.activeAlert(tag: "update-available") != nil }
            XCTAssertTrue(shown)
            XCTAssertEqual(updater.availableRelease?.version, "2.4.0")
            XCTAssertEqual(NonModalAlert.activeAlert(tag: "update-available")?.messageText,
                           AppLanguage.t("update.availableTitle", ["version": "2.4.0"]))
            XCTAssertTrue(NonModalAlert.clickButton(tag: "update-available", index: 0))
            let started = await waitUntil { downloads.value.contains("/api/2.4.0.zip") }
            XCTAssertTrue(started)
            XCTAssertFalse(downloads.value.contains("/api/2.3.1.zip"))
            _ = await waitUntil { if case .error = updater.state { return true }; return false }
        }
    }

    func testRemoteInstallRefreshesCachedReleaseFromLoopback() async throws {
        try await withAdvancingManifest { updater, _, clock, downloads in
            clock.value = clock.value.addingTimeInterval(61)
            XCTAssertTrue(updater.installAvailableForRemote())
            let started = await waitUntil { downloads.value.contains("/api/2.4.0.zip") }
            XCTAssertTrue(started)
            XCTAssertEqual(updater.lastAvailableRelease?.version, "2.4.0")
            XCTAssertFalse(downloads.value.contains("/api/2.3.1.zip"))
            _ = await waitUntil { if case .error = updater.state { return true }; return false }
        }
    }

    func testManualPromptUsesCachedReleaseAfterManifestFailure() async throws {
        try await withAdvancingManifest { updater, manifest, clock, _ in
            try Data("invalid manifest".utf8).write(to: manifest)
            clock.value = clock.value.addingTimeInterval(61)
            updater.presentAvailableUpdate(try XCTUnwrap(updater.availableRelease))
            let shown = await waitUntil { NonModalAlert.activeAlert(tag: "update-available") != nil }
            XCTAssertTrue(shown)
            XCTAssertEqual(NonModalAlert.activeAlert(tag: "update-available")?.messageText,
                           AppLanguage.t("update.availableTitle", ["version": "2.3.1"]))
            NonModalAlert.dismiss(tag: "update-available")
        }
    }

    func testRemoteInstallWaitsForActiveBackgroundRefresh() async throws {
        try await withAdvancingManifest { updater, _, clock, downloads in
            clock.value = clock.value.addingTimeInterval(301)
            updater.checkIfStale()
            XCTAssertTrue(updater.installAvailableForRemote())
            XCTAssertTrue(updater.installAvailableForRemote())
            let started = await waitUntil { downloads.value.contains("/api/2.4.0.zip") }
            XCTAssertTrue(started)
            _ = await waitUntil { if case .error = updater.state { return true }; return false }
            XCTAssertEqual(downloads.value.filter { $0 == "/api/2.4.0.zip" }.count, 1)
            XCTAssertFalse(downloads.value.contains("/api/2.3.1.zip"))
        }
    }

    func testManualCheckDuringBackgroundRefreshShowsAvailableAlert() async throws {
        try await withAdvancingManifest { updater, _, clock, _ in
            clock.value = clock.value.addingTimeInterval(301)
            updater.checkIfStale()
            updater.checkForUpdates(manual: true, showAlerts: true, completion: nil)
            let shown = await waitUntil { NonModalAlert.activeAlert(tag: "update-available") != nil }
            XCTAssertTrue(shown)
            XCTAssertEqual(NonModalAlert.activeAlert(tag: "update-available")?.messageText,
                           AppLanguage.t("update.availableTitle", ["version": "2.4.0"]))
            NonModalAlert.dismiss(tag: "update-available")
        }
    }

    func testManualCheckDuringBackgroundRefreshShowsUpToDateAlert() async throws {
        try await withAdvancingManifest { updater, manifest, clock, _ in
            try signedList(Data(#"{"version":"2.3.0","platforms":{}}"#.utf8)).write(to: manifest)
            clock.value = clock.value.addingTimeInterval(301)
            updater.checkIfStale()
            updater.checkForUpdates(manual: true, showAlerts: true, completion: nil)
            let shown = await waitUntil { NonModalAlert.activeAlert(tag: "update-info") != nil }
            XCTAssertTrue(shown)
            XCTAssertEqual(NonModalAlert.activeAlert(tag: "update-info")?.messageText,
                           AppLanguage.t("update.upToDateTitle"))
            NonModalAlert.dismiss(tag: "update-info")
        }
    }

    func testManualCheckDuringBackgroundRefreshShowsErrorAlert() async throws {
        try await withAdvancingManifest { updater, manifest, clock, _ in
            try Data("invalid manifest".utf8).write(to: manifest)
            clock.value = clock.value.addingTimeInterval(301)
            updater.checkIfStale()
            updater.checkForUpdates(manual: true, showAlerts: true, completion: nil)
            let shown = await waitUntil { NonModalAlert.activeAlert(tag: "update-error") != nil }
            XCTAssertTrue(shown)
            XCTAssertEqual(NonModalAlert.activeAlert(tag: "update-error")?.messageText,
                           AppLanguage.t("update.checkFailedTitle"))
            NonModalAlert.dismiss(tag: "update-error")
        }
    }

    func testRemoteInstallUsesCachedReleaseAfterManifestFailure() async throws {
        try await withAdvancingManifest { updater, manifest, clock, downloads in
            try Data("invalid manifest".utf8).write(to: manifest)
            clock.value = clock.value.addingTimeInterval(61)
            XCTAssertTrue(updater.installAvailableForRemote())
            let started = await waitUntil { downloads.value.contains("/api/2.3.1.zip") }
            XCTAssertTrue(started)
            XCTAssertEqual(updater.lastAvailableRelease?.version, "2.3.1")
            _ = await waitUntil { if case .error = updater.state { return true }; return false }
        }
    }
}
