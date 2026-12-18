import Foundation
import XCTest
import ZIPFoundation
@testable import SigningLabCore

final class InspectorTests: XCTestCase {
    private let prefix = "Payload/Fixture.app/"
    private let identifier = "dev.example.fixture"
    private let expiry = Date(timeIntervalSince1970: 2_000_000_000)

    func testNativeSecurityProbe() throws {
        let result = try SigningProbe.run()
        XCTAssertTrue(result.passed)
        XCTAssertEqual(result.signatureBytes, 256)
    }

    func testUnsignedMetadataAndMissingProfile() throws {
        try fixture { url in
            let summary = try IPAInspector.inspect(url)
            XCTAssertEqual(summary.identifier, identifier)
            XCTAssertEqual(summary.name, "Fixture")
            XCTAssertEqual(summary.version, "1.2")
            XCTAssertEqual(summary.minimumOS, "17.0")
            XCTAssertTrue(summary.executablePresent)
            XCTAssertFalse(summary.profilePresent)
            XCTAssertFalse(summary.signatureResourcesPresent)
            XCTAssertNil(summary.profileExpiration)
            XCTAssertEqual(summary.profileBundleMatch, .unavailable)
        }
    }

    func testDeclaredProfileMetadataNotTrusted() throws {
        let profile = try cmsPlist(["ExpirationDate": expiry, "Entitlements": ["application-identifier": "TESTTEAM." + identifier]])
        try fixture(extra: [(prefix + "embedded.mobileprovision", profile),
                            (prefix + "_CodeSignature/CodeResources", Data("not a real signature".utf8))]) { url in
            let summary = try IPAInspector.inspect(url)
            XCTAssertTrue(summary.profilePresent)
            XCTAssertTrue(summary.signatureResourcesPresent)
            XCTAssertEqual(summary.profileExpiration, expiry)
            XCTAssertEqual(summary.profileBundleMatch, .exact)
            XCTAssertTrue(summary.profileNote.contains("未驗證"))
        }
    }

    func testMismatchedProfile() throws {
        let profile = try cmsPlist(["Entitlements": ["application-identifier": "TESTTEAM.dev.other"]])
        try fixture(extra: [(prefix + "embedded.mobileprovision", profile)]) { url in
            XCTAssertEqual(try IPAInspector.inspect(url).profileBundleMatch, .mismatch)
        }
    }

    func testMalformedProfileDoesNotClaimValidity() throws {
        try fixture(extra: [(prefix + "embedded.mobileprovision", Data([0x30, 0x80, 0, 0]))]) { url in
            let summary = try IPAInspector.inspect(url)
            XCTAssertTrue(summary.profilePresent)
            XCTAssertNil(summary.profileExpiration)
            XCTAssertEqual(summary.profileBundleMatch, .unavailable)
        }
    }

    func testWildcardRules() {
        XCTAssertEqual(ProfileBundleMatch.compare(applicationIdentifier: "T.*", bundleID: identifier), .wildcard)
        XCTAssertEqual(ProfileBundleMatch.compare(applicationIdentifier: "T.dev.example.*", bundleID: identifier), .wildcard)
        XCTAssertEqual(ProfileBundleMatch.compare(applicationIdentifier: "T.dev.examples.*", bundleID: identifier), .mismatch)
        XCTAssertEqual(ProfileBundleMatch.compare(applicationIdentifier: "T.dev.*.fixture", bundleID: identifier), .unavailable)
        XCTAssertEqual(ProfileBundleMatch.compare(applicationIdentifier: "T", bundleID: identifier), .unavailable)
    }

    func testRejectMultipleApps() throws {
        try fixture(extra: [("Payload/Other.app/Info.plist", try info())]) { url in
            XCTAssertThrowsError(try IPAInspector.inspect(url))
        }
    }

    func testRejectInvalidExecutableName() throws {
        try fixture(infoData: try info(executable: "../Fixture")) { url in
            XCTAssertThrowsError(try IPAInspector.inspect(url))
        }
    }

    func testRejectOversizedInfo() throws {
        try fixture(infoData: Data(repeating: 0, count: 4*1024*1024+1)) { url in
            XCTAssertThrowsError(try IPAInspector.inspect(url))
        }
    }

    func testRejectMalformedInfo() throws {
        try fixture(infoData: Data("not a plist".utf8)) { url in
            XCTAssertThrowsError(try IPAInspector.inspect(url))
        }
    }

    func testRejectFakeIPA() throws {
        try temporaryURL { url in
            try Data("not a zip".utf8).write(to: url)
            XCTAssertThrowsError(try IPAInspector.inspect(url))
        }
    }

    func testRejectMissingInfo() throws {
        try temporaryURL { url in
            let archive = try Archive(url: url, accessMode: .create)
            try add(archive, prefix + "Fixture", Data([1]))
            XCTAssertThrowsError(try IPAInspector.inspect(url))
        }
    }

    private func info(executable: String = "Fixture") throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleDisplayName": "Fixture", "CFBundleIdentifier": identifier,
            "CFBundleExecutable": executable, "CFBundleShortVersionString": "1.2",
            "MinimumOSVersion": "17.0"
        ], format: .binary, options: 0)
    }

    private func temporaryURL(_ block: (URL) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try block(root.appendingPathComponent("fixture.ipa"))
    }

    private func fixture(infoData: Data? = nil, extra: [(String, Data)] = [], block: (URL) throws -> Void) throws {
        try temporaryURL { url in
            let archive = try Archive(url: url, accessMode: .create)
            try add(archive, prefix + "Info.plist", infoData ?? info())
            try add(archive, prefix + "Fixture", Data("this file is not executable code".utf8))
            for (path, data) in extra { try add(archive, path, data) }
            try block(url)
        }
    }

    private func add(_ archive: Archive, _ path: String, _ data: Data) throws {
        try archive.addEntry(with: path, type: .file, uncompressedSize: Int64(data.count), compressionMethod: .deflate, provider: { position, size in
            let start = Int(position)
            return data.subdata(in: start..<(start + size))
        })
    }

    // Deliberately synthetic CMS structure: no signature/certificate. Test metadata only.
    private func cmsPlist(_ plist: [String: Any]) throws -> Data {
        let bytes = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        let signedOID = Data([0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02])
        let dataOID = Data([0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01])
        let eci = tlv(0x30, tlv(0x06, dataOID) + tlv(0xa0, tlv(0x04, bytes)))
        let sd = tlv(0x30, tlv(0x02, Data([1])) + tlv(0x31, Data()) + eci + tlv(0x31, Data()))
        return tlv(0x30, tlv(0x06, signedOID) + tlv(0xa0, sd))
    }

    private func tlv(_ tag: UInt8, _ data: Data) -> Data {
        if data.count < 128 { return Data([tag, UInt8(data.count)]) + data }
        var len = data.count
        var bytes: [UInt8] = []
        while len > 0 { bytes.insert(UInt8(len & 0xff), at: 0); len >>= 8 }
        return Data([tag, UInt8(0x80 | bytes.count)] + bytes) + data
    }
}
