# iPad Signing Lab · v0.0.2（IPA 唯讀檢查）

承接 v0.0.1 的 Apple Security 臨時金鑰測試。獨立於 Android Runtime 專案。

## 新增
- 從 iPad 檔案選擇器選擇 IPA，僅讀取主 App 的 Info.plist、描述檔及資源檔存在狀態。
- 顯示名稱、Bundle ID、版本、最低系統需求。
- 辨識執行檔、_CodeSignature/CodeResources 與 embedded.mobileprovision 是否存在。
- 對支援的 definite-length CMS 封裝，讀取描述檔內宣告的 ExpirationDate；不驗證 CMS 憑證鏈或信任。
- 固定 ZIPFoundation 0.9.20、限制檔案尺寸/數量/單筆解壓大小；不將 ZIP 內容寫入磁碟，不執行 IPA 中的任何檔案，不上傳資料。
- 保留舊版 RSA 測試以及手動觸發或主分支程式碼更新觸發的 unsigned iPadOS build workflow。

## 必須注意
資料只是封裝內容的宣告，**不代表真正的程式碼簽章有效、相容、可信任或可安裝**。找不到描述檔不一定表示未簽署；找到資源檔也不代表已簽署。部分 CMS 編碼（例如 BER indefinite-length 或 constructed OCTET STRING）不支援，將明確顯示無法解析。檢查不會簽署、續簽、安裝或修改 IPA；不取得 Apple ID、憑證、配對資料或裝置權限。

一般 iPadOS App 不能透過公開 API 任意安裝其他 App；正常的開發者簽署及部署必須遵循 Apple 授權與裝置擁有者同意。v0.0.2 不嘗試繞過任何安全限制。

## 編譯與驗證
本機為 Linux，沒有 Xcode 或 Swift 工具鏈；尚未完成 iPadOS 編譯或實機驗證。此壓縮包是原始碼，不是 IPA。使用有授權的 macOS/Xcode，解析固定 SPM 依賴後，使用原專案的手動 build workflow，或在 Xcode 使用 Signing Lab scheme。本公開儲存庫使用標準 macOS runner 驗證；實際執行結果請查看 Actions。依賴來源：https://github.com/weichsel/ZIPFoundation/releases/tag/0.9.20

tests/test_crypto.py 是原有 OpenSSL 合成密碼學測試，並非 Swift 實機測試。tests/test_project.py 驗證專案結構及建立合成 IPA 測試檔，不能取代真實 Swift 編譯。實機驗證清單見 tests/DEVICE_TESTS.md。
