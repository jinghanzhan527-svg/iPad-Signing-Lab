import Foundation
import ZIPFoundation

struct IPAReport: Sendable {
    let name: String
    let identifier: String
    let version: String
    let minimumOS: String
    let executablePresent: Bool
    let signatureResourcesPresent: Bool
    let profilePresent: Bool
    let profileExpiration: Date?
    let profileNote: String
}

enum InspectionError: LocalizedError {
    case rejected(String)
    var errorDescription: String? {
        switch self { case .rejected(let reason): return reason }
    }
}

enum IPAInspector {
    private static let entryLimit = 4 * 1024 * 1024
    private static let archiveLimit: Int64 = 8 * 1024 * 1024 * 1024
    static func inspect(_ url: URL) throws -> IPAReport {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        guard url.pathExtension.lowercased() == "ipa" else {
            throw InspectionError.rejected("請選擇 .ipa 檔案。")
        }
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile == true, let size = values.fileSize,
              size > 0, Int64(size) <= archiveLimit else {
            throw InspectionError.rejected("檔案不可讀、不是一般檔案或超過 8 GiB。")
        }
        let archive = try Archive(url: url, accessMode: .read)
        var rootInfo: Entry?
        var rootNames = Set<String>()
        var relevant = [String: Entry]()
        var count = 0
        for entry in archive {
            count += 1
            if count > 100_000 { throw InspectionError.rejected("壓縮檔項目數超過限制。") }
            let path = entry.path
            let pieces = path.split(separator: "/", omittingEmptySubsequences: false)
            guard pieces.count >= 3, pieces[0] == "Payload",
                  pieces[1].hasSuffix(".app"), pieces[1].count > 4,
                  !pieces.contains(".."), !pieces.contains("."), !path.contains("\\")
            else { continue }
            rootNames.insert(String(pieces[1]))
            // Only index direct child files and signature resource marker.
            guard pieces.count == 3 ||
                    (pieces.count == 4 && pieces[2] == "_CodeSignature" && pieces[3] == "CodeResources")
            else { continue }
            if entry.type != .file { continue }
            guard relevant[path] == nil else { throw InspectionError.rejected("IPA 內有重複的 App 檔案路徑。") }
            relevant[path] = entry
            if pieces.count == 3 && pieces[2] == "Info.plist" {
                guard rootInfo == nil else { throw InspectionError.rejected("發現多個主 App，無法確定檢查對象。") }
                rootInfo = entry
            }
        }
        guard rootNames.count == 1, let app = rootNames.first, let info = rootInfo else {
            throw InspectionError.rejected("未找到唯一的 Payload/*.app/Info.plist。")
        }
        let plist = try dictionary(read(info, from: archive))
        func string(_ key: String) -> String? {
            guard let s = plist[key] as? String, !s.isEmpty else { return nil }
            return String(s.prefix(512))
        }
        guard let identifier = string("CFBundleIdentifier"), let executable = string("CFBundleExecutable"),
              !executable.contains("/"), !executable.contains("\\"), executable != ".", executable != ".." else {
            throw InspectionError.rejected("Info.plist 缺少有效的 App 識別碼或執行檔名稱。")
        }
        let prefix = "Payload/\(app)/"
        let profile = relevant[prefix + "embedded.mobileprovision"]
        var expiry: Date?
        var profileNote = "未找到內嵌描述檔。部分合法分發類型不一定包含它。"
        if let profile {
            do {
                let content = try CMSMetadata.payload(read(profile, from: archive))
                let metadata = try dictionary(content)
                expiry = metadata["ExpirationDate"] as? Date
                profileNote = expiry == nil ? "讀到描述檔，但未找到到期日。" : "已讀取描述檔宣告的到期日，未驗證 CMS 信任。"
            } catch {
                profileNote = "描述檔存在，但無法安全解析；不判定有效。"
            }
        }
        return IPAReport(name: string("CFBundleDisplayName") ?? string("CFBundleName") ?? app,
                         identifier: identifier,
                         version: string("CFBundleShortVersionString") ?? "未提供",
                         minimumOS: string("MinimumOSVersion") ?? "未提供",
                         executablePresent: relevant[prefix + executable] != nil,
                         signatureResourcesPresent: relevant[prefix + "_CodeSignature/CodeResources"] != nil,
                         profilePresent: profile != nil, profileExpiration: expiry,
                         profileNote: profileNote)
    }
    private static func read(_ entry: Entry, from archive: Archive) throws -> Data {
        guard UInt64(entry.uncompressedSize) <= UInt64(entryLimit) else {
            throw InspectionError.rejected("單一中繼資料檔案超過 4 MiB。")
        }
        var data = Data()
        let crc = try archive.extract(entry, consumer: { chunk in
            guard chunk.count <= entryLimit - data.count else {
                throw InspectionError.rejected("解壓後的資料超過限制。")
            }
            data.append(chunk)
        })
        guard crc == entry.checksum, UInt64(data.count) == UInt64(entry.uncompressedSize) else {
            throw InspectionError.rejected("壓縮檔內容大小或 CRC 不符。")
        }
        return data
    }
    private static func dictionary(_ data: Data) throws -> [String: Any] {
        guard let value = try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            throw InspectionError.rejected("中繼資料不是有效的 property list 字典。")
        }
        return value
    }
}

// Read only the encapsulated data of a bounded, definite-length CMS SignedData.
// This does NOT authenticate certificates, signatures, entitlements, or the file.
enum CMSMetadata {
    private struct TLV { let tag: UInt8; let value: Range<Int> }
    private static let signedDataOID: [UInt8] = [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x02]
    private static let dataOID: [UInt8] = [0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x07,0x01]
    private static var invalid: InspectionError { .rejected("不支援的 CMS 封裝。") }
    static func payload(_ data: Data) throws -> Data {
        let b = Array(data)
        func next(_ cursor: inout Int, _ end: Int, _ expected: UInt8) throws -> TLV {
            guard cursor >= 0, end <= b.count, cursor < end, end - cursor >= 2 else { throw invalid }
            let tag = b[cursor]; cursor += 1
            guard tag == expected else { throw invalid }
            let first = Int(b[cursor]); cursor += 1
            var length = first
            if first & 0x80 != 0 {
                let n = first & 0x7f
                guard (1...4).contains(n), n <= end - cursor else { throw invalid }
                length = 0
                for _ in 0..<n { length = length * 256 + Int(b[cursor]); cursor += 1 }
            }
            guard length <= end - cursor else { throw invalid }
            let value = cursor..<(cursor + length)
            cursor += length
            return TLV(tag: tag, value: value)
        }
        var p = 0
        let outer = try next(&p, b.count, 0x30)
        guard p == b.count else { throw invalid }
        p = outer.value.lowerBound
        let oid = try next(&p, outer.value.upperBound, 0x06)
        guard Array(b[oid.value]) == signedDataOID else { throw invalid }
        let wrapper = try next(&p, outer.value.upperBound, 0xa0)
        guard p == outer.value.upperBound else { throw invalid }
        p = wrapper.value.lowerBound
        let sd = try next(&p, wrapper.value.upperBound, 0x30)
        guard p == wrapper.value.upperBound else { throw invalid }
        p = sd.value.lowerBound
        _ = try next(&p, sd.value.upperBound, 0x02) // version
        _ = try next(&p, sd.value.upperBound, 0x31) // digest algorithms
        let eci = try next(&p, sd.value.upperBound, 0x30)
        p = eci.value.lowerBound
        let contentType = try next(&p, eci.value.upperBound, 0x06)
        guard Array(b[contentType.value]) == dataOID else { throw invalid }
        let contents = try next(&p, eci.value.upperBound, 0xa0)
        guard p == eci.value.upperBound else { throw invalid }
        p = contents.value.lowerBound
        let octets = try next(&p, contents.value.upperBound, 0x04)
        guard p == contents.value.upperBound else { throw invalid }
        return Data(b[octets.value])
    }
}
