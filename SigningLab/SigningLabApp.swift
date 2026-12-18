import SwiftUI
import UniformTypeIdentifiers

@main
struct SigningLabApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

struct ContentView: View {
    @State private var result: ProbeResult?
    @State private var errorText: String?
    @State private var testing = false
    @State private var showImporter = false
    @State private var inspecting = false
    @State private var report: IPAReport?
    @State private var inspectionError: String?

    var body: some View {
        NavigationStack {
            List {
                Section("裝置端密碼學測試") {
                    Button(testing ? "測試中…" : "執行本機簽章測試") {
                        testing = true
                        result = nil
                        errorText = nil
                        Task { @MainActor in
                            defer { testing = false }
                            do {
                                result = try await Task.detached(priority: .userInitiated) {
                                    try SigningProbe.run()
                                }.value
                            } catch {
                                errorText = error.localizedDescription
                            }
                        }
                    }.disabled(testing)
                    if let result {
                        LabeledContent("簽章大小", value: "\(result.signatureBytes) bytes")
                        check("原始資料驗證", result.originalAccepted)
                        check("拒絕修改資料", result.tamperedRejected)
                        check("拒絕錯誤公開金鑰", result.otherKeyRejected)
                        Text(result.passed ? "密碼學測試通過" : "測試未通過")
                            .foregroundStyle(result.passed ? Color.green : Color.red)
                    }
                    if let errorText { Text(errorText).foregroundStyle(.red) }
                }
                Section("IPA 唯讀檢查") {
                    Button(inspecting ? "檢查中…" : "選擇 IPA 檔案") {
                        showImporter = true
                    }.disabled(inspecting)
                    if let report {
                        LabeledContent("App", value: report.name)
                        LabeledContent("Bundle ID", value: report.identifier)
                        LabeledContent("版本", value: report.version)
                        LabeledContent("最低系統需求", value: report.minimumOS)
                        LabeledContent("執行檔項目", value: report.executablePresent ? "存在" : "未找到")
                        LabeledContent("簽章資源檔", value: report.signatureResourcesPresent ? "存在" : "未找到")
                        LabeledContent("內嵌描述檔", value: report.profilePresent ? "存在" : "未找到")
                        if let expiry = report.profileExpiration {
                            LabeledContent("描述檔宣告到期日") {
                                Text(expiry, format: .dateTime.year().month().day().hour().minute())
                            }
                            Text(expiry <= Date() ? "宣告日期已到期" : "宣告日期尚未到期")
                        }
                        LabeledContent("描述檔 App ID 比對", value: report.profileBundleMatch.rawValue)
                        Text(report.profileNote).font(.footnote)
                        Text("僅比對描述檔宣告的資訊，未驗證程式碼簽章、憑證信任、裝置授權或可安裝性。").font(.footnote)
                    }
                    if let inspectionError { Text(inspectionError).foregroundStyle(.red) }
                }
                Section("尚未實作") {
                    Text("Apple 開發者憑證及授權描述檔取得")
                    Text("IPA 完整程式碼簽署")
                    Text("授權安裝、背景續簽及自身續簽")
                    Text("此 App 只簽署內建測試訊息、唯讀檢查 IPA，不安裝或修改其他 App。").font(.footnote)
                }
            }
            .navigationTitle("Signing Lab")
            .fileImporter(isPresented: $showImporter,
                          allowedContentTypes: [UTType(filenameExtension: "ipa") ?? .data],
                          allowsMultipleSelection: false) { outcome in
                switch outcome {
                case .failure(let error):
                    inspectionError = error.localizedDescription
                case .success(let urls):
                    guard let url = urls.first else { return }
                    report = nil
                    inspectionError = nil
                    inspecting = true
                    Task { @MainActor in
                        defer { inspecting = false }
                        do {
                            report = try await Task.detached(priority: .userInitiated) {
                                try IPAInspector.inspect(url)
                            }.value
                        } catch {
                            inspectionError = error.localizedDescription
                        }
                    }
                }
            }
        }
    }
    private func check(_ label: String, _ passed: Bool) -> some View {
        LabeledContent(label, value: passed ? "通過" : "失敗")
    }
}
