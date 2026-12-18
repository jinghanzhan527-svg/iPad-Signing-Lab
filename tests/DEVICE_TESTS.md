# 待執行（真正的 Swift/iPadOS 測試）
1. Xcode 編譯 iPhoneOS ARM64；確認 ZIPFoundation package resolution 與 Swift API 型別相容。
2. 初次以具授權的 Apple 開發者方式部署；先執行 v0.0.1 本機探針，三項應通過。
3. 匯入參考用合法 IPA：App 名稱、版本、Bundle ID 應和 Info.plist 一致；重複選擇應更新介面。
4. 對無描述檔、有合成描述檔、損毀描述檔、無簽章資源、重複路徑、超過 4 MiB 的 plist、非 ZIP 假 IPA 分別測試。資訊檢查不得聲稱通過簽章驗證。
5. 含合成 CodeResources 檔但沒有有效程式碼簽章的測試檔，只能顯示資源檔存在。
6. 確認檔案只讀、安全作用域權限有釋放，介面不顯示或儲存私鑰、裝置識別碼及憑證資料。
