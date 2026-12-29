import AppKit
import XCTest
@testable import TailRemote

/// Reads the shared input messages of `contract/vectors/input-frames.json` with the Mac host's own decoder.
final class ContractVectorsTests: XCTestCase {
    private struct InputFile: Decodable {
        let cases: [Case]
        let arrivals: [Arrival]
    }

    private struct Case: Decodable {
        let name: String
        let sent: [Message]
    }

    private struct Arrival: Decodable {
        let name: String
        let differsOn: [String: String]?
        let messages: [Message]
    }

    private struct Message: Decodable {
        let bytes: String?
        let text: String?
        let means: Means?
        let takesEffect: Bool?
    }

    private struct Means: Decodable {
        let kind: String
        let modifiers: UInt8?
        let button: UInt8?
        let down: Bool?
        let `repeat`: Bool?
        let pixels: Bool?
        let hasPosition: Bool?
        let phase: String?
        let x: UInt16?
        let y: UInt16?
        let sequence: UInt32?
        let dx: Float?
        let dy: Float?
        let amount: Float?
        let code: String?
        let text: String?

        /// The frame that the host must read. A field that is missing in the file fails the test.
        func frame() throws -> BinaryInputFrame {
            switch kind {
            case "move":
                return try .mouseMove(modifiers: XCTUnwrap(modifiers), x: XCTUnwrap(x), y: XCTUnwrap(y), seq: XCTUnwrap(sequence))
            case "button":
                return try .mouseButton(
                    down: XCTUnwrap(down), modifiers: XCTUnwrap(modifiers), button: XCTUnwrap(button),
                    x: XCTUnwrap(x), y: XCTUnwrap(y), seq: XCTUnwrap(sequence)
                )
            case "wheel":
                return try .wheel(
                    modifiers: XCTUnwrap(modifiers), isPixel: XCTUnwrap(pixels), hasCoords: XCTUnwrap(hasPosition),
                    x: XCTUnwrap(x), y: XCTUnwrap(y), dx: XCTUnwrap(dx), dy: XCTUnwrap(dy)
                )
            case "key":
                return try .key(
                    down: XCTUnwrap(down), modifiers: XCTUnwrap(modifiers), isRepeat: XCTUnwrap(`repeat`), code: XCTUnwrap(code)
                )
            case "text":
                return try .text(XCTUnwrap(text))
            case "magnify":
                let phases: [String: UInt8] = ["begin": 0, "change": 1, "end": 2]
                return try .magnify(
                    phase: XCTUnwrap(phases[XCTUnwrap(phase)]), hasPos: XCTUnwrap(hasPosition),
                    x: XCTUnwrap(x), y: XCTUnwrap(y), amount: XCTUnwrap(amount)
                )
            default:
                throw UnknownKind(kind: kind)
            }
        }
    }

    private struct UnknownKind: Error {
        let kind: String
    }

    private func load() throws -> InputFile {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("contract/vectors/input-frames.json")
        return try JSONDecoder().decode(InputFile.self, from: Data(contentsOf: url))
    }

    private func data(_ hex: String) throws -> Data {
        let digits = Array(hex)
        XCTAssertEqual(digits.count % 2, 0)
        return try Data(stride(from: 0, to: digits.count, by: 2).map {
            try XCTUnwrap(UInt8(String(digits[$0...($0 + 1)]), radix: 16))
        })
    }

    func testEveryInputMessageMeansTheSame() throws {
        var kinds: Set<String> = []
        for item in try load().cases {
            for (index, message) in item.sent.enumerated() {
                guard let bytes = message.bytes else {
                    // Text messages are not input frames. The decoder must leave them alone.
                    XCTAssertNil(try BinaryInputFrame.decode(Data(XCTUnwrap(message.text).utf8)), item.name)
                    continue
                }
                let means = try XCTUnwrap(message.means)
                kinds.insert(means.kind)
                XCTAssertEqual(try BinaryInputFrame.decode(data(bytes)), try means.frame(), "\(item.name), message \(index + 1)")
            }
        }
        XCTAssertEqual(kinds, ["move", "button", "wheel", "key", "text", "magnify"])
    }

    @MainActor
    func testMessagesTakeEffectInTheRightOrder() throws {
        for item in try load().arrivals {
            var posted: [CGEvent] = []
            let session = PlatformInputSession(bounds: CGRect(x: 0, y: 0, width: 65536, height: 65536)) { posted.append($0) }
            var agrees = true
            for message in item.messages {
                posted.removeAll()
                try session.handleDirect(data(XCTUnwrap(message.bytes)))
                let means = try XCTUnwrap(message.means)
                let place = try CGPoint(x: Double(XCTUnwrap(means.x)), y: Double(XCTUnwrap(means.y)))
                let moved = posted.contains { hypot($0.location.x - place.x, $0.location.y - place.y) < 1 }
                XCTAssertLessThanOrEqual(posted.count, 1, item.name)
                if try moved != XCTUnwrap(message.takesEffect) { agrees = false }
            }
            XCTAssertEqual(agrees, item.differsOn?["macos"] == nil, item.name)
        }
    }
}
