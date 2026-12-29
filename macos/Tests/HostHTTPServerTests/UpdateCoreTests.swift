import CTailRTC
import Foundation
import XCTest

/// Runs the shared update test data through the same calls that the Mac host makes.
/// `tests/vectors/test_update.c` runs it on every system, and covers the rest of the rules.
final class UpdateCoreTests: XCTestCase {
    private typealias Row = [String: Any]

    private var vectors: Row = [:]

    override func setUpWithError() throws {
        let file = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("tests/vectors/update-vectors.json")
        vectors = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? Row)
    }

    private func rows(_ name: String) throws -> [Row] {
        let rows = try XCTUnwrap(vectors[name] as? [Row])
        XCTAssertFalse(rows.isEmpty)
        return rows
    }

    private func text(_ row: Row, _ key: String) throws -> String { try XCTUnwrap(row[key] as? String) }
    private func flag(_ row: Row, _ key: String) throws -> Bool { try XCTUnwrap(row[key] as? Bool) }

    /// The bytes after line 1, or nil when the list is refused.
    private func open(_ file: Data, keys: [String]) throws -> Data? {
        let copies = keys.map { strdup($0) }
        defer { copies.forEach { free($0) } }
        let table: [UnsafePointer<CChar>?] = copies.map { UnsafePointer($0) } + [nil]
        return try file.withUnsafeBytes { bytes in
            let start = bytes.bindMemory(to: CChar.self).baseAddress
            var count = 1
            guard let list = update_list_open(start, file.count, table, &count) else {
                XCTAssertEqual(count, 0)
                return nil
            }
            XCTAssertEqual(try XCTUnwrap(start).distance(to: list) + count, file.count)
            return Data(bytes: list, count: count)
        }
    }

    func testVersionOrder() throws {
        for row in try rows("versions") {
            let offered = try text(row, "offered"), installed = try text(row, "installed")
            XCTAssertEqual(update_version_newer(offered, installed), try flag(row, "newer"), "\(offered) over \(installed)")
        }
    }

    func testVersionTexts() throws {
        for row in try rows("versionTexts") {
            let raw = try text(row, "raw")
            var clean = [CChar](repeating: 1, count: Int(UPDATE_VERSION_SIZE))
            XCTAssertEqual(update_version_read(raw, &clean), try flag(row, "ok"), raw)
            XCTAssertEqual(String(cString: clean), try text(row, "clean"), raw)
        }
    }

    func testSignedLists() throws {
        let keys = try XCTUnwrap(vectors["keys"] as? [String])
        XCTAssertEqual(keys.count, 2)
        for row in try rows("lists") + rows("hostLists") {
            let name = try text(row, "name")
            var file = Data(try text(row, "file").utf8)
            if let size = row["fillTo"] as? Int, size > file.count {
                file.append(Data(repeating: UInt8(ascii: " "), count: size - file.count))
            }
            let list = try open(file, keys: keys)
            XCTAssertEqual(list != nil, try flag(row, "ok"), name)
            if let list, let line = file.firstIndex(of: UInt8(ascii: "\n")) {
                XCTAssertEqual(list, file[(line + 1)...], name)
                XCTAssertNoThrow(try JSONSerialization.jsonObject(with: list), name)
            }
        }
    }

    func testOnlyTheGivenKeysCount() throws {
        let keys = try XCTUnwrap(vectors["keys"] as? [String])
        let good = Data(try text(try XCTUnwrap(rows("lists").first), "file").utf8)
        XCTAssertNotNil(try open(good, keys: [keys[0]]))
        XCTAssertNotNil(try open(good, keys: ["", "3059", keys[0] + "00", keys[0]]))
        XCTAssertNil(try open(good, keys: [keys[1]]))
        XCTAssertNil(try open(good, keys: []))
        XCTAssertNil(try open(Data(), keys: keys))
    }

    func testFileAddresses() throws {
        for row in try rows("addresses") {
            let name = try text(row, "name"), url = try text(row, "url"), base = try text(row, "base")
            XCTAssertEqual(update_file_url_ok(url, base), try flag(row, "ok"), name)
        }
    }

    func testBuiltInAddresses() {
        let releases = "https://github.com/vietairs/tailremote-login/releases"
        XCTAssertEqual(String(cString: update_list_url()), releases + "/latest/download/update-list.txt")
        XCTAssertEqual(String(cString: update_release_url()), releases)
        XCTAssertEqual(String(cString: update_files_url()), releases + "/download/")
        XCTAssertEqual(String(cString: update_guide_url()), "https://github.com/vietairs/tailremote-login/blob/main/SKILL.md")
    }
}
