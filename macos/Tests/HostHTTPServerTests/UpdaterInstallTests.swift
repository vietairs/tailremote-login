import Foundation
import XCTest
@testable import TailRemote

extension UpdaterMenuTests {
    func testSemVerStrictness() {
        XCTAssertFalse(SemVer.isNewer("2.0.0", than: "2.0.0"))
        XCTAssertFalse(SemVer.isNewer("1.9.9", than: "2.0.0"))
        XCTAssertTrue(SemVer.isNewer("2.0.1", than: "2.0.0"))
        XCTAssertTrue(SemVer.isNewer("v2.1.0", than: "2.0.0"))
        XCTAssertFalse(SemVer.isNewer("2.0.0", than: ""))
        XCTAssertFalse(SemVer.isNewer("2.0.0", than: "unknown"))
        XCTAssertFalse(SemVer.isNewer("2.0.0", than: "1..0"))
        XCTAssertFalse(SemVer.isNewer("2.0.0", than: "garbage"))
        XCTAssertFalse(SemVer.isNewer("garbage", than: "2.0.0"))
    }

    func testOurLaterBuildOfTheSameVersionIsNewer() throws {
        func offered(_ version: String, to installedVersion: String) throws -> String? {
            let app = try createAppBundle(
                at: fixtureRoot.appendingPathComponent("\(UUID().uuidString)/TailRemote.app", isDirectory: true),
                version: installedVersion
            )
            let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: app))
            let list = try UpdateManifest(data: listJSON(version: version, asset: ["url": "\(AppUpdater.filesURL)v2/x.zip"]))
            return try makeTestUpdater(executableURL: nil).release(from: list, installed: installed)?.version
        }
        XCTAssertEqual(try offered("2.5.1-login.2", to: "2.5.1-login.1"), "2.5.1-login.2")
        XCTAssertEqual(try offered("2.5.1-login.10", to: "2.5.1-login.9"), "2.5.1-login.10")
        XCTAssertEqual(try offered(" v2.5.1-login.2 ", to: "2.5.1-login.1"), "2.5.1-login.2", "The name is the cleaned one.")
        XCTAssertNil(try offered("2.5.1-login.1", to: "2.5.1-login.2"))
        XCTAssertNil(try offered("2.5.1-login.1", to: "2.5.1-login.1"))
        XCTAssertThrowsError(try offered("2.5.1-login.2\0", to: "2.5.1-login.1"), "A C text ends at the zero.")
        XCTAssertThrowsError(try offered("2.5.1-login.2/../x", to: "2.5.1-login.1"))
    }

    func testExecutableSymlinkResolutionAndEqualVersionRejection() async throws {
        let fm = FileManager.default
        let realAppsDir = fixtureRoot.appendingPathComponent("RealApps", isDirectory: true)
        let realApp = try createAppBundle(
            at: realAppsDir.appendingPathComponent("TailRemote.app", isDirectory: true),
            version: "2.0.0"
        )
        let realExec = realApp.appendingPathComponent("Contents/MacOS/TailRemote")
        let brewBin = fixtureRoot.appendingPathComponent("homebrew/bin", isDirectory: true)
        try fm.createDirectory(at: brewBin, withIntermediateDirectories: true)

        // Direct symlink from homebrew/bin/tailremote -> RealApps/TailRemote.app/Contents/MacOS/TailRemote
        let directLink = brewBin.appendingPathComponent("tailremote")
        try fm.createSymbolicLink(at: directLink, withDestinationURL: realExec)

        // Chained symlink
        let chainedLink = brewBin.appendingPathComponent("tailremote-chain")
        try fm.createSymbolicLink(at: chainedLink, withDestinationURL: directLink)

        // Symlinked .app parent directory
        let linkedAppsDir = fixtureRoot.appendingPathComponent("LinkedApps", isDirectory: true)
        try fm.createSymbolicLink(at: linkedAppsDir, withDestinationURL: realAppsDir)
        let viaLinkedApp = linkedAppsDir.appendingPathComponent("TailRemote.app/Contents/MacOS/TailRemote")

        let expectedCanonicalApp = try XCTUnwrap(InstalledAppBundle.resolve(executableURL: realExec))
        for candidate in [directLink, chainedLink, viaLinkedApp] {
            let resolved = InstalledAppBundle.resolve(executableURL: candidate)
            XCTAssertEqual(resolved, expectedCanonicalApp)
            XCTAssertEqual(resolved?.version, "2.0.0")
        }

        let symlinkUpdater = makeTestUpdater(executableURL: directLink)
        XCTAssertEqual(symlinkUpdater.currentVersion, "2.0.0")

        // Equal version (2.0.0) must stay idle
        let equalManifest = manifestJSON(version: "2.0.0")
        StubUpdaterURLProtocol.installHandler { _, proto in
            proto.respond(headers: ["Content-Type": "application/json"], data: equalManifest)
        }
        await symlinkUpdater.checkForUpdates(manual: false, showAlerts: false)
        XCTAssertEqual(symlinkUpdater.state, .idle)

        // Newer version (2.1.0) must become available
        let newerManifest = manifestJSON(version: "2.1.0")
        StubUpdaterURLProtocol.installHandler { _, proto in
            proto.respond(headers: ["Content-Type": "application/json"], data: newerManifest)
        }
        await symlinkUpdater.checkForUpdates(manual: false, showAlerts: false)
        XCTAssertEqual(symlinkUpdater.availableRelease?.version, "2.1.0")
    }

    func testOrdinaryDirectoryAndMalformedBundlesAreRejected() async throws {
        let fm = FileManager.default
        let brewBin = fixtureRoot.appendingPathComponent("ordinary/homebrew/bin", isDirectory: true)
        try fm.createDirectory(at: brewBin, withIntermediateDirectories: true)
        let standaloneExec = brewBin.appendingPathComponent("tailremote")
        let brewSentinel = brewBin.appendingPathComponent("brew")
        let gitSentinel = brewBin.appendingPathComponent("git")
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: standaloneExec)
        try Data("brew-sentinel".utf8).write(to: brewSentinel)
        try Data("git-sentinel".utf8).write(to: gitSentinel)

        XCTAssertNil(InstalledAppBundle.resolve(executableURL: standaloneExec))
        let standaloneUpdater = makeTestUpdater(executableURL: standaloneExec)
        XCTAssertNotEqual(standaloneUpdater.currentVersion, "1.0.0")

        let networkHit = Locked(false)
        StubUpdaterURLProtocol.installHandler { _, proto in
            networkHit.value = true
            proto.respond(headers: ["Content-Type": "application/json"], data: Data())
        }

        // Automatic check stays quietly .idle without hitting network
        await standaloneUpdater.checkForUpdates(manual: false, showAlerts: false)
        XCTAssertEqual(standaloneUpdater.state, .idle)
        XCTAssertFalse(networkHit.value)

        // Manual check returns clear error without hitting network
        let manualError = await standaloneUpdater.checkForUpdates(manual: true, showAlerts: false)
        XCTAssertNotNil(manualError)
        XCTAssertEqual(standaloneUpdater.state, .idle)
        XCTAssertFalse(networkHit.value)

        // Direct install fails immediately before download and leaves sentinel files untouched
        let fakeRelease = UpdateRelease(
            version: "99.0.0",
            notes: "",
            urls: [URL(string: "\(AppUpdater.filesURL)v99.0.0/TailRemote-99.0.0.zip")!],
            sha256: String(repeating: "a", count: 64)
        )
        standaloneUpdater.install(release: fakeRelease)
        if case .error = standaloneUpdater.state {} else {
            XCTFail("Expected .error when installing outside valid TailRemote.app, got \(standaloneUpdater.state)")
        }
        XCTAssertFalse(networkHit.value)
        XCTAssertEqual(try String(contentsOf: brewSentinel, encoding: .utf8), "brew-sentinel")
        XCTAssertEqual(try String(contentsOf: gitSentinel, encoding: .utf8), "git-sentinel")

        // Malformed bundles must be rejected
        let wrongID = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("WrongID.app", isDirectory: true),
            bundleID: "com.example.other"
        )
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: wrongID))

        let wrongType = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("WrongType.app", isDirectory: true),
            packageType: "FMWK"
        )
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: wrongType))

        let traversalExec = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("TraversalExec.app", isDirectory: true),
            executableName: "../MacOS/TailRemote",
            actualExecutableName: "TailRemote"
        )
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: traversalExec))

        let missingVersion = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("MissingVer.app", isDirectory: true),
            version: nil
        )
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: missingVersion))

        let badVersion = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("BadVer.app", isDirectory: true),
            version: "not-a-semver"
        )
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: badVersion))

        // Symlinked Info.plist must be rejected
        let symlinkPlistApp = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("SymlinkPlist.app", isDirectory: true)
        )
        let realPlistCopy = fixtureRoot.appendingPathComponent("external-Info.plist")
        let plistPath = symlinkPlistApp.appendingPathComponent("Contents/Info.plist")
        try fm.moveItem(at: plistPath, to: realPlistCopy)
        try fm.createSymbolicLink(at: plistPath, withDestinationURL: realPlistCopy)
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: symlinkPlistApp))

        // Symlinked .app bundle itself must be rejected by validate()
        let symlinkedApp = fixtureRoot.appendingPathComponent("Symlinked.app")
        try fm.createSymbolicLink(
            at: symlinkedApp,
            withDestinationURL: fixtureRoot.appendingPathComponent("Applications/TailRemote.app")
        )
        XCTAssertNil(InstalledAppBundle.validate(appBundleURL: symlinkedApp))
    }

    /// In place of the folder with the settings of this account.
    private var lockFolder: URL { fixtureRoot.appendingPathComponent("settings", isDirectory: true) }

    /// A new app as `placeBeside` leaves it: in the folder of the installed one.
    private func placedApp(beside target: URL, version: String = "2.1.0") throws -> URL {
        let name = "\(target.deletingPathExtension().lastPathComponent).new-\(UUID().uuidString).app"
        return try createAppBundle(at: target.deletingLastPathComponent().appendingPathComponent(name, isDirectory: true), version: version)
    }

    private func script(_ name: String, _ text: String) throws -> URL {
        let file = fixtureRoot.appendingPathComponent(name)
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("#!/bin/sh\n\(text)\n".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: file.path)
        return file
    }

    private func entries(_ folder: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
    }

    /// Runs the helper on an installed 2.0.0 and a new 2.1.0. The log has one line for each start
    /// and each check, with the installed version and the number of apps in the folder at that moment.
    /// `answer` stands for the command `start` of the old program, which ends with 0 once it is reached.
    private func swap(
        _ name: String, start: String = "", check: String = "", answer: String = "", pid: Int32? = nil, quitTicks: Int = 150,
        damage: (URL) throws -> Void = { _ in }
    ) throws -> (status: Int32, log: [String], target: URL) {
        let folder = fixtureRoot.appendingPathComponent(name, isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("Applications/TailRemote.app", isDirectory: true), version: "2.0.0")
        let newApp = try placedApp(beside: target)
        try damage(newApp)
        let log = folder.appendingPathComponent("log.txt")
        let state = """
        now="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' '\(target.path)/Contents/Info.plist') $(ls '\(target.deletingLastPathComponent().path)' | wc -l | tr -d ' ')"
        """
        let starter = try script("\(name)/start.sh", "\(state)\necho \"start $now\" >> '\(log.path)'\n[ \"$1\" = '\(target.path)' ] || exit 1\n\(start)")
        let checker = try script("\(name)/check.sh", "\(state)\necho \"check $now $*\" >> '\(log.path)'\nif [ \"$1\" = start ]; then\n\(answer)\nexit 0\nfi\n\(check)")
        let helper = try AppUpdater.launchSwapHelper(
            newAppURL: newApp, targetAppURL: target, version: "2.1.0", ways: WaysIn(tailscale: true, direct: false),
            pid: pid ?? exitedPID(), quitTicks: quitTicks, relaunchExecutable: starter.path, proofExecutable: checker.path
        )
        helper.waitUntilExit()
        let lines = ((try? String(contentsOf: log, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
        return (helper.terminationStatus, lines, target)
    }

    func testSwapHelperRejectsOrdinaryDirectorySymlinkAndWrongBundleID() throws {
        let fm = FileManager.default
        func refuses(_ target: URL) throws {
            let newApp = try placedApp(beside: target), before = try entries(target.deletingLastPathComponent())
            let helper = try AppUpdater.launchSwapHelper(
                newAppURL: newApp, targetAppURL: target, version: "2.1.0", ways: WaysIn(), pid: exitedPID(),
                relaunchExecutable: "/usr/bin/true", proofExecutable: "/usr/bin/true"
            )
            helper.waitUntilExit()
            XCTAssertNotEqual(helper.terminationStatus, 0)
            XCTAssertEqual(try entries(target.deletingLastPathComponent()), before.filter { $0 != newApp.lastPathComponent })
        }

        // 1. Ordinary directory (homebrew/bin with sentinel files)
        let brewBin = fixtureRoot.appendingPathComponent("swap-reject/homebrew/bin", isDirectory: true)
        try fm.createDirectory(at: brewBin, withIntermediateDirectories: true)
        let brewSentinel = brewBin.appendingPathComponent("brew")
        let gitSentinel = brewBin.appendingPathComponent("git")
        try Data("brew-ok".utf8).write(to: brewSentinel)
        try Data("git-ok".utf8).write(to: gitSentinel)
        try refuses(brewBin)
        XCTAssertEqual(try String(contentsOf: brewSentinel, encoding: .utf8), "brew-ok")
        XCTAssertEqual(try String(contentsOf: gitSentinel, encoding: .utf8), "git-ok")

        // 2. Symlinked .app target
        let realTarget = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("swap-symlink/Real.app", isDirectory: true),
            version: "2.0.0"
        )
        let symlinkTarget = fixtureRoot.appendingPathComponent("swap-symlink/TailRemote.app")
        try fm.createSymbolicLink(at: symlinkTarget, withDestinationURL: realTarget)
        try refuses(symlinkTarget)
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: realTarget)?.version, "2.0.0")

        // 3. Wrong bundle ID .app target
        let otherApp = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("swap-wrongid/Other.app", isDirectory: true),
            version: "2.0.0",
            bundleID: "com.example.not-tailremote"
        )
        try refuses(otherApp)
        XCTAssertTrue(fm.fileExists(atPath: otherApp.appendingPathComponent("Contents/Info.plist").path))
    }

    func testSwapHelperKeepsTheOldAppUntilTheNewOneHasProvenThatItRuns() throws {
        let done = try swap("swap-ok")
        XCTAssertEqual(done.log, ["start 2.1.0 2", "check 2.1.0 2 --prove-update 2.1.0 tailscale \(done.target.path)"])
        XCTAssertEqual(done.status, 0)
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: done.target)?.version, "2.1.0")
        XCTAssertEqual(try entries(done.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    func testSwapHelperKeepsNeighboursAndTheCommandLink() throws {
        let fm = FileManager.default
        let bin = fixtureRoot.appendingPathComponent("swap-link/bin", isDirectory: true)
        try fm.createDirectory(at: bin, withIntermediateDirectories: true)
        let link = bin.appendingPathComponent("tailremote")
        try fm.createSymbolicLink(
            at: link, withDestinationURL: fixtureRoot.appendingPathComponent("swap-link/Applications/TailRemote.app/Contents/MacOS/TailRemote")
        )
        XCTAssertEqual(try swap("swap-link").status, 0)
        XCTAssertEqual(InstalledAppBundle.resolve(executableURL: link)?.version, "2.1.0")
        XCTAssertEqual(try entries(bin), ["tailremote"])
    }

    func testSwapHelperBringsTheOldAppBackWithoutProof() throws {
        let back = try swap("swap-back", check: "exit 1")
        XCTAssertNotEqual(back.status, 0)
        XCTAssertEqual(back.log, [
            "start 2.1.0 2", "check 2.1.0 2 --prove-update 2.1.0 tailscale \(back.target.path)",
            "start 2.0.0 2", "check 2.0.0 2 start", // the new app is deleted only after the start of the old one
        ])
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: back.target)?.version, "2.0.0")
        XCTAssertEqual(try entries(back.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    func testSwapHelperBringsTheOldAppBackWhenTheNewOneDoesNotStart() throws {
        let back = try swap("swap-nostart", start: "case \"$now\" in 2.1.0*) exit 1;; esac")
        XCTAssertNotEqual(back.status, 0)
        XCTAssertEqual(Set(back.log.prefix { $0.hasPrefix("start") }), ["start 2.1.0 2"])
        // Without a version there is nothing to prove, but a new app that runs all the same must end.
        XCTAssertEqual(back.log.suffix(3), ["check 2.1.0 2 --prove-update \(back.target.path)", "start 2.0.0 2", "check 2.0.0 2 start"])
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: back.target)?.version, "2.0.0")
        XCTAssertEqual(try entries(back.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    func testSwapHelperTriesAgainWhenTheOldAppDoesNotStartAtOnce() throws {
        let once = fixtureRoot.appendingPathComponent("tried-once").path
        let back = try swap("swap-again", start: "case \"$now\" in 2.0.0*) [ -e '\(once)' ] || { touch '\(once)'; exit 1; };; esac", check: "exit 1")
        XCTAssertEqual(back.log.suffix(3), ["start 2.0.0 2", "start 2.0.0 2", "check 2.0.0 2 start"])
        XCTAssertEqual(try entries(back.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    /// `open` can say that it started an app while the system still believes that the ended one runs.
    func testSwapHelperStartsTheOldAppUntilItAnswers() throws {
        let twice = fixtureRoot.appendingPathComponent("tried-twice").path
        let back = try swap("swap-silent", check: "exit 1", answer: "echo >> '\(twice)'; [ $(wc -l < '\(twice)') -gt 2 ] || exit 1")
        XCTAssertEqual(back.log.suffix(4), ["start 2.0.0 2"] + Array(repeating: "check 2.0.0 2 start", count: 3))
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: back.target)?.version, "2.0.0")
        XCTAssertEqual(try entries(back.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    /// A shutdown ends all programs at once. The end of the check says nothing about the new version.
    func testACheckThatIsEndedFromOutsideIsDoneAgain() throws {
        let once = fixtureRoot.appendingPathComponent("ended-once").path
        let done = try swap("swap-ended", check: "[ -e '\(once)' ] || { touch '\(once)'; kill -9 $$; }")
        XCTAssertEqual(done.status, 0)
        XCTAssertEqual(done.log.count, 3)
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: done.target)?.version, "2.1.0")
        XCTAssertEqual(try entries(done.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    /// Two helpers at once would each put another version back.
    func testNoSecondUpdateStartsBeforeTheHelperOfTheFirstHasEnded() throws {
        let folder = fixtureRoot.appendingPathComponent("two/Applications", isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("TailRemote.app", isDirectory: true), version: "2.0.0")
        let source = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("two/TailRemote.app", isDirectory: true), version: "2.2.0", adHocSign: true
        )
        let zip = fixtureRoot.appendingPathComponent("two/new.zip")
        try zipDirectory(source, to: zip)
        let go = fixtureRoot.appendingPathComponent("two/go")
        let checker = try script("two/check.sh", "for i in $(seq 300); do [ -e '\(go.path)' ] && exit 0; sleep 0.1; done; exit 1")

        var lock = try AppUpdater.lockUpdates(in: lockFolder)
        XCTAssertNotNil(lock)
        XCTAssertThrowsError(try AppUpdater.lockUpdates(in: lockFolder))
        let helper = try AppUpdater.launchSwapHelper(
            newAppURL: placedApp(beside: target), targetAppURL: target, version: "2.1.0", ways: WaysIn(), lock: lock,
            pid: exitedPID(), relaunchExecutable: "/usr/bin/true", proofExecutable: checker.path
        )
        try lock?.close() // as when the old program ends
        lock = nil
        func isNew() -> Bool { InstalledAppBundle.validate(appBundleURL: target)?.version == "2.1.0" }
        for _ in 0..<200 where !isNew() { Thread.sleep(forTimeInterval: 0.05) }
        let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: target)), before = try entries(folder)
        XCTAssertEqual(before.count, 2)
        XCTAssertThrowsError(try AppUpdater.prepareUpdate(zipURL: zip, expectedHex: sha256Hex(of: zip), installedApp: installed, lockFolder: lockFolder))
        XCTAssertEqual(try entries(folder), before, "The first update still needs the old version.")

        try Data().write(to: go)
        helper.waitUntilExit()
        XCTAssertEqual(helper.terminationStatus, 0)
        let next = try AppUpdater.prepareUpdate(zipURL: zip, expectedHex: sha256Hex(of: zip), installedApp: installed, lockFolder: lockFolder)
        XCTAssertEqual(next.app.version, "2.2.0")
    }

    /// Every account can open the folder of the app, and hold a lock on it for as long as it likes.
    func testOnlyThisAccountCanHoldTheLockOfAnUpdate() throws {
        let folder = fixtureRoot.appendingPathComponent("lock/Applications", isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("TailRemote.app", isDirectory: true), version: "2.0.0")
        let source = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("lock/TailRemote.app", isDirectory: true), version: "2.1.0", adHocSign: true
        )
        let zip = fixtureRoot.appendingPathComponent("lock/new.zip")
        try zipDirectory(source, to: zip)
        let foreign = open(folder.path, O_RDONLY | O_DIRECTORY)
        defer { close(foreign) }
        XCTAssertEqual(flock(foreign, LOCK_EX | LOCK_NB), 0)

        let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: target))
        let new = try AppUpdater.prepareUpdate(zipURL: zip, expectedHex: sha256Hex(of: zip), installedApp: installed, lockFolder: lockFolder)
        XCTAssertNotNil(new.lock)
        for (path, mode) in [(lockFolder.path, 0o700), (lockFolder.appendingPathComponent("update.lock").path, 0o600)] {
            XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int, mode, path)
        }
    }

    /// The team in a signature is only a text. An app that names our team must also have a certificate of it.
    /// These apps have no certificate, so an installed app with a team takes none of them.
    func testAnAppWithoutACertificateOfOurTeamIsRefusedInTheArchiveAndInTheCopy() throws {
        func app(_ path: String, _ version: String, team: String?) throws -> URL {
            let url = fixtureRoot.appendingPathComponent("team/\(path)/TailRemote.app", isDirectory: true)
            let made = try createAppBundle(at: url, version: version, adHocSign: true, madeUpTeam: team)
            XCTAssertEqual(AppUpdater.codeSigningTeamID(for: made), team)
            return made
        }
        let cases: [(installed: String?, new: String?, good: Bool)] = [
            ("OURTEAM123", "OURTEAM123", false), ("OURTEAM123", "OTHERTEAM1", false), ("OURTEAM123", nil, false),
            ("short", "short", false), // no form of a team of Apple
            (nil, nil, true), (nil, "OURTEAM123", true), // a build from source has no team to ask for
        ]
        for (number, (team, newTeam, good)) in cases.enumerated() {
            let name = "\(newTeam ?? "none") for \(team ?? "none")"
            let target = try app("\(number)/Applications", "2.0.0", team: team), folder = target.deletingLastPathComponent()
            let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: target))
            let source = try app("\(number)/new", "2.1.0", team: newTeam)
            let zip = fixtureRoot.appendingPathComponent("team/\(number)/new.zip")
            try zipDirectory(source, to: zip)
            let hex = try sha256Hex(of: zip)
            func check(_ step: String, _ body: () throws -> URL) {
                switch Result(catching: body) {
                case .success(let made):
                    XCTAssertTrue(good, "\(step) took the team \(name)")
                    try? FileManager.default.removeItem(at: made)
                case .failure(let error):
                    XCTAssertFalse(good, "\(step), \(name): \(error)")
                    XCTAssertTrue(error.localizedDescription.contains("Team ID"), "\(step), \(name): \(error)")
                }
            }
            check("archive") { try AppUpdater.verifyAndStageUpdate(zipURL: zip, expectedHex: hex, installedApp: installed).stageDir }
            check("copy") { try AppUpdater.placeBeside(source, installedApp: installed).bundleURL }
            XCTAssertEqual(try entries(folder), ["TailRemote.app"])
        }
    }

    func testOnlyATeamOfTheRightFormGetsIntoTheRequirement() throws {
        var requirement: SecRequirement?
        let text = try AppUpdater.teamRequirement("OURTEAM123")
        XCTAssertEqual(text, "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
            + " and certificate leaf[subject.OU] = \"OURTEAM123\"")
        XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess)
        for team in ["", "OURTEAM12", "OURTEAM1234", "ourteam123", "OURTEAM12É", "OURTEAM123\n", "A\" or \"A\"=\"A"] {
            XCTAssertThrowsError(try AppUpdater.teamRequirement(team), team)
        }
    }

    func testTheCopyMustBeNewerToo() throws {
        let folder = fixtureRoot.appendingPathComponent("older/Applications", isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("TailRemote.app", isDirectory: true), version: "2.0.0")
        let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: target))
        let older = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("older/TailRemote.app", isDirectory: true), version: "1.9.0", adHocSign: true
        )
        XCTAssertThrowsError(try AppUpdater.placeBeside(older, installedApp: installed))
        XCTAssertEqual(try entries(folder), ["TailRemote.app"])
    }

    func testTheNextUpdateRemovesWhatAStoppedOneLeft() throws {
        let fm = FileManager.default
        let folder = fixtureRoot.appendingPathComponent("left/Applications", isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("TailRemote.app", isDirectory: true), version: "2.0.0")
        let source = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("left/TailRemote.app", isDirectory: true), version: "2.1.0", adHocSign: true
        )
        let zip = fixtureRoot.appendingPathComponent("left/new.zip")
        try zipDirectory(source, to: zip)
        let id = UUID().uuidString
        for name in ["TailRemote.new-\(id).app", "TailRemote.new-417-\(id).app", "TailRemote.app.backup-417-\(id)"] {
            try fm.createDirectory(at: folder.appendingPathComponent("\(name)/Contents"), withIntermediateDirectories: true)
        }
        let foreign = ["TailRemote.app.backup-mine", "TailRemote.new-look.app", "Other.app.backup-417-\(id)", "TailRemote.app.backup-417-\(id)-2"]
        for name in foreign { try fm.createDirectory(at: folder.appendingPathComponent(name), withIntermediateDirectories: true) }
        let link = "TailRemote.app.backup-418-\(id)"
        try fm.createSymbolicLink(at: folder.appendingPathComponent(link), withDestinationURL: source)

        let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: target))
        let new = try AppUpdater.prepareUpdate(zipURL: zip, expectedHex: sha256Hex(of: zip), installedApp: installed, lockFolder: lockFolder)
        XCTAssertEqual(try entries(folder), (["TailRemote.app", new.app.bundleURL.lastPathComponent, link] + foreign).sorted())
        XCTAssertTrue(fm.fileExists(atPath: source.path))
    }

    func testSwapHelperLetsTheOldProgramCheckTheNewOne() throws {
        let folder = fixtureRoot.appendingPathComponent("swap-default", isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("Applications/TailRemote.app", isDirectory: true), version: "2.0.0")
        let log = folder.appendingPathComponent("log.txt")
        _ = try script("swap-default/Applications/TailRemote.app/Contents/MacOS/TailRemote", "echo \"$0|$*\" > '\(log.path)'")
        let helper = try AppUpdater.launchSwapHelper(
            newAppURL: placedApp(beside: target), targetAppURL: target, version: "2.1.0", ways: WaysIn(tailscale: true, direct: true),
            pid: exitedPID(), relaunchExecutable: "/usr/bin/true"
        )
        helper.waitUntilExit()
        XCTAssertEqual(helper.terminationStatus, 0)
        let seen = try String(contentsOf: log, encoding: .utf8)
        XCTAssertTrue(seen.hasPrefix("\(target.path).backup-"), seen)
        XCTAssertTrue(seen.hasSuffix("/Contents/MacOS/TailRemote|--prove-update 2.1.0 tailscale+direct \(target.path)\n"), seen)
    }

    func testAnOldProgramThatDoesNotQuitDoesNotStopTheUpdate() throws {
        let old = Process()
        old.executableURL = URL(fileURLWithPath: "/bin/sleep")
        old.arguments = ["60"]
        try old.run()
        defer { if old.isRunning { old.terminate() } }
        let done = try swap("swap-stuck", pid: old.processIdentifier, quitTicks: 3)
        XCTAssertFalse(old.isRunning)
        XCTAssertEqual(done.status, 0)
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: done.target)?.version, "2.1.0")
    }

    func testSwapHelperStartsTheOldAppAgainWhenTheNewOneIsDamagedAfterTheCheck() throws {
        let back = try swap("swap-damaged") {
            try FileManager.default.removeItem(at: $0.appendingPathComponent("Contents/MacOS/TailRemote"))
        }
        XCTAssertNotEqual(back.status, 0)
        XCTAssertEqual(back.log, ["start 2.0.0 2", "check 2.0.0 2 start"], "Without it the computer is cut off.")
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: back.target)?.version, "2.0.0")
        XCTAssertEqual(try entries(back.target.deletingLastPathComponent()), ["TailRemote.app"])
    }

    func testTheNewAppIsCompleteBesideTheOldOneBeforeTheOldOneEnds() throws {
        let fm = FileManager.default
        let folder = fixtureRoot.appendingPathComponent("prepare/Applications", isDirectory: true)
        let target = try createAppBundle(at: folder.appendingPathComponent("TailRemote.app", isDirectory: true), version: "2.0.0")
        let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: target))
        let source = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("prepare/TailRemote.app", isDirectory: true), version: "2.1.0", adHocSign: true
        )
        let zip = fixtureRoot.appendingPathComponent("prepare/new.zip")
        try zipDirectory(source, to: zip)

        let placed = try AppUpdater.prepareUpdate(zipURL: zip, expectedHex: sha256Hex(of: zip), installedApp: installed, lockFolder: lockFolder).app
        XCTAssertEqual(placed.version, "2.1.0")
        XCTAssertEqual(placed.bundleURL.deletingLastPathComponent().path, folder.path)
        XCTAssertEqual(try entries(folder), ["TailRemote.app", placed.bundleURL.lastPathComponent].sorted())
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: target)?.version, "2.0.0")
        try fm.removeItem(at: placed.bundleURL)

        // A copy that fails, here for a file that nobody can read, is an error of the running app.
        let unreadable = source.appendingPathComponent("Contents/unreadable.bin")
        try Data("x".utf8).write(to: unreadable)
        try fm.setAttributes([.posixPermissions: 0o000], ofItemAtPath: unreadable.path)
        defer { try? fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: unreadable.path) }
        XCTAssertThrowsError(try AppUpdater.placeBeside(source, installedApp: installed))
        XCTAssertEqual(try entries(folder), ["TailRemote.app"])

        // So is one that is not what was signed.
        try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: unreadable.path)
        XCTAssertThrowsError(try AppUpdater.placeBeside(source, installedApp: installed))
        XCTAssertEqual(try entries(folder), ["TailRemote.app"])
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: target)?.version, "2.0.0")
    }

    func testVerifyAndStageUpdateAcceptsSignedNewerAppAndRejectsInvalidArchive() throws {
        let fm = FileManager.default
        let installedAppURL = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("archive-test/Installed/TailRemote.app", isDirectory: true),
            version: "2.0.0",
            adHocSign: true
        )
        let installed = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: installedAppURL))

        // Valid ad-hoc signed 2.1.0 archive
        let validApp = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("archive-test/ValidSrc/TailRemote.app", isDirectory: true),
            version: "2.1.0",
            adHocSign: true
        )
        let validZip = fixtureRoot.appendingPathComponent("archive-test/valid.zip")
        try zipDirectory(validApp, to: validZip)
        let validHex = try sha256Hex(of: validZip)
        let staged = try AppUpdater.verifyAndStageUpdate(zipURL: validZip, expectedHex: validHex, installedApp: installed)
        defer { try? fm.removeItem(at: staged.stageDir) }
        XCTAssertEqual(InstalledAppBundle.validate(appBundleURL: staged.extractedApp)?.version, "2.1.0")

        // The next of our own builds of one version is newer, and the earlier one is not
        for (installedVersion, archived, good) in [("2.5.1-login.1", "2.5.1-login.2", true), ("2.5.1-login.2", "2.5.1-login.1", false)] {
            let source = fixtureRoot.appendingPathComponent("archive-test/\(archived)", isDirectory: true)
            let from = try createAppBundle(at: source.appendingPathComponent("Installed/TailRemote.app", isDirectory: true), version: installedVersion)
            let to = try createAppBundle(at: source.appendingPathComponent("TailRemote.app", isDirectory: true), version: archived, adHocSign: true)
            let zip = source.appendingPathComponent("app.zip")
            try zipDirectory(to, to: zip)
            let result = Result { [hex = try sha256Hex(of: zip), old = try XCTUnwrap(InstalledAppBundle.validate(appBundleURL: from))] in
                try AppUpdater.verifyAndStageUpdate(zipURL: zip, expectedHex: hex, installedApp: old)
            }
            switch result {
            case .success(let staged):
                try? fm.removeItem(at: staged.stageDir)
                XCTAssertTrue(good, "\(archived) replaced \(installedVersion)")
            case .failure(let error):
                XCTAssertFalse(good, "\(archived) did not replace \(installedVersion): \(error)")
                XCTAssertTrue(error.localizedDescription.contains("is not newer"), "\(error)")
            }
        }

        // Wrong bundle ID archive must be rejected
        let wrongIDApp = try createAppBundle(
            at: fixtureRoot.appendingPathComponent("archive-test/WrongIDSrc/TailRemote.app", isDirectory: true),
            version: "2.1.0",
            bundleID: "com.example.imposter",
            adHocSign: true
        )
        let wrongIDZip = fixtureRoot.appendingPathComponent("archive-test/wrong-id.zip")
        try zipDirectory(wrongIDApp, to: wrongIDZip)
        let wrongIDHex = try sha256Hex(of: wrongIDZip)
        XCTAssertThrowsError(try AppUpdater.verifyAndStageUpdate(zipURL: wrongIDZip, expectedHex: wrongIDHex, installedApp: installed))

        // Symlinked .app inside archive must be rejected
        let symlinkSrcDir = fixtureRoot.appendingPathComponent("archive-test/SymlinkSrc", isDirectory: true)
        try fm.createDirectory(at: symlinkSrcDir, withIntermediateDirectories: true)
        let symlinkedApp = symlinkSrcDir.appendingPathComponent("TailRemote.app")
        try fm.createSymbolicLink(at: symlinkedApp, withDestinationURL: validApp)
        let symlinkZip = fixtureRoot.appendingPathComponent("archive-test/symlink.zip")
        let zipProc = Process()
        zipProc.executableURL = URL(fileURLWithPath: "/usr/bin/zip")
        zipProc.currentDirectoryURL = symlinkSrcDir
        zipProc.arguments = ["-y", symlinkZip.path, "TailRemote.app"]
        try zipProc.run()
        zipProc.waitUntilExit()
        XCTAssertEqual(zipProc.terminationStatus, 0, "Expected zip -y to preserve symlink entry")
        let symlinkHex = try sha256Hex(of: symlinkZip)
        XCTAssertThrowsError(try AppUpdater.verifyAndStageUpdate(zipURL: symlinkZip, expectedHex: symlinkHex, installedApp: installed))
    }
}
