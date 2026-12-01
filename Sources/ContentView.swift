import SwiftUI
import UIKit
import UniformTypeIdentifiers
import SWSign

struct DocumentFilePicker: UIViewControllerRepresentable {
    let contentTypes: [UTType]
    let onPick: (URL) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (URL) -> Void
        init(onPick: @escaping (URL) -> Void) { self.onPick = onPick }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let url = urls.first {
                onPick(url)
            }
        }
    }
}

private extension UTType {
    static var ipaTypes: [UTType] {
        [UTType(filenameExtension: "ipa"), .zip, .item].compactMap { $0 }
    }

    static var pairingTypes: [UTType] {
        [UTType(filenameExtension: "mobiledevicepairing"), .propertyList, .xml, .data, .item].compactMap { $0 }
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let items: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: items, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}

struct TwoFactorSheet: View {
    @ObservedObject var manager: SideloadManager
    let prompt: TwoFactorPromptState
    @State private var code: String = ""

    var body: some View {
        NavigationView {
            Form {
                switch prompt.request {
                case .selectDeliveryMethod(_, let phones):
                    Section(header: Text("Chọn phương thức nhận mã 2FA")) {
                        Button("Nhận mã qua Thiết bị tin cậy (Trusted Device)") {
                            manager.submitTwoFactorResponse(.requestTrustedDevice)
                        }
                        if phones.isEmpty {
                            Button("Gửi mã qua SMS (SĐT mặc định)") {
                                manager.submitTwoFactorResponse(.requestSMS(phoneID: "1"))
                            }
                        } else {
                            ForEach(phones) { phone in
                                Button("Gửi SMS tới \(phone.number)") {
                                    manager.submitTwoFactorResponse(.requestSMS(phoneID: phone.id))
                                }
                            }
                        }
                    }

                case .trustedDevice(let error):
                    if let error, !error.isEmpty {
                        Section {
                            Text(error).foregroundColor(.red)
                        }
                    }
                    Section(
                        header: Text("Nhập mã xác minh 6 số"),
                        footer: Text("Nếu không thấy thông báo popup 6 số trên máy, hãy bấm gửi lại hoặc chuyển sang nhận mã qua SMS.")
                    ) {
                        TextField("123456", text: $code)
                            .keyboardType(.numberPad)
                            .font(.title2.monospacedDigit())
                    }
                    Section {
                        Button("Xác nhận") {
                            manager.submitTwoFactorResponse(.verificationCode(code.trimmingCharacters(in: .whitespacesAndNewlines)))
                        }
                        .disabled(code.trimmingCharacters(in: .whitespacesAndNewlines).count < 6)
                    }
                    Section(header: Text("Chưa nhận được mã?")) {
                        Button("Gửi lại mã về Thiết bị tin cậy") {
                            manager.submitTwoFactorResponse(.requestTrustedDevice)
                        }
                        Button("Gửi mã qua SMS (SĐT mặc định)") {
                            manager.submitTwoFactorResponse(.requestSMS(phoneID: "1"))
                        }
                    }

                case .sms(let phones, let activeID, let error), .voice(let phones, let activeID, let error):
                    if let error, !error.isEmpty {
                        Section {
                            Text(error).foregroundColor(.red)
                        }
                    }
                    Section(header: Text("Nhập mã xác minh 6 số (SMS/Thoại)")) {
                        TextField("123456", text: $code)
                            .keyboardType(.numberPad)
                            .font(.title2.monospacedDigit())
                    }
                    Section {
                        Button("Xác nhận") {
                            manager.submitTwoFactorResponse(.verificationCode(code.trimmingCharacters(in: .whitespacesAndNewlines)))
                        }
                        .disabled(code.trimmingCharacters(in: .whitespacesAndNewlines).count < 6)
                    }
                    Section(header: Text("Thử lại phương thức khác")) {
                        Button("Gửi lại SMS (ID: \(activeID))") {
                            manager.submitTwoFactorResponse(.requestSMS(phoneID: activeID))
                        }
                        ForEach(phones.filter { $0.id != activeID }) { phone in
                            Button("Gửi SMS tới \(phone.number)") {
                                manager.submitTwoFactorResponse(.requestSMS(phoneID: phone.id))
                            }
                        }
                        Button("Gửi qua Thiết bị tin cậy") {
                            manager.submitTwoFactorResponse(.requestTrustedDevice)
                        }
                    }
                }
            }
            .navigationTitle("Xác thực 2 lớp")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Huỷ") {
                        manager.submitTwoFactorResponse(.cancel)
                    }
                }
            }
        }
    }
}

struct ContentView: View {
    @StateObject private var manager = SideloadManager()
    @State private var showSignerPicker = false
    @State private var showQuickInstallPicker = false
    @State private var showPairingPicker = false
    @State private var shareURL: URL?

    var body: some View {
        TabView {
            sideloadTab
                .tabItem {
                    Label("Sideload", systemImage: "square.and.arrow.down.on.square")
                }

            accountTab
                .tabItem {
                    Label("Tài khoản", systemImage: "person.crop.circle")
                }

            toolsTab
                .tabItem {
                    Label("Công cụ", systemImage: "wrench.and.screwdriver")
                }
        }
        .sheet(item: $manager.twoFactorPrompt) { prompt in
            TwoFactorSheet(manager: manager, prompt: prompt)
        }
        .sheet(isPresented: $showSignerPicker) {
            DocumentFilePicker(contentTypes: UTType.ipaTypes) { url in
                manager.pickIPA(from: url)
            }
        }
        .sheet(isPresented: $showQuickInstallPicker) {
            DocumentFilePicker(contentTypes: UTType.ipaTypes) { url in
                Task {
                    await manager.installIPAWithMinimuxer(url: url)
                }
            }
        }
        .sheet(isPresented: $showPairingPicker) {
            DocumentFilePicker(contentTypes: UTType.pairingTypes) { url in
                manager.importPairingFile(from: url)
            }
        }
        .sheet(isPresented: Binding(
            get: { shareURL != nil },
            set: { if !$0 { shareURL = nil } }
        )) {
            if let shareURL {
                ShareSheet(items: [shareURL])
            }
        }
    }

    // MARK: - Tab 1: Sideload

    private var sideloadTab: some View {
        NavigationView {
            Form {
                Section(header: Text("1. Chọn file IPA")) {
                    Button {
                        showSignerPicker = true
                    } label: {
                        Label(manager.selectedIPAURL?.lastPathComponent ?? "Chọn file .ipa từ Files...", systemImage: "doc.badge.plus")
                    }

                    if !manager.inspectedBundleID.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Tên gốc: \(manager.inspectedAppName)")
                            Text("Bundle ID: \(manager.inspectedBundleID)").font(.caption).foregroundColor(.secondary)
                            Text("Phiên bản: \(manager.inspectedVersion)").font(.caption).foregroundColor(.secondary)
                        }
                    }
                }

                if manager.selectedIPAURL != nil {
                    Section(header: Text("2. Tuỳ chỉnh trước khi ký")) {
                        TextField("Tên ứng dụng", text: $manager.customAppName)
                        TextField("Bundle ID", text: $manager.customBundleID)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button("Random hậu tố Bundle ID (tránh trùng 9401)") {
                            manager.randomizeBundleID()
                        }
                        if !manager.existingAppIDs.isEmpty {
                            Menu("Chọn App ID sẵn có trên Team (\(manager.existingAppIDs.count))") {
                                ForEach(manager.existingAppIDs) { item in
                                    Button("\(item.bundleIdentifier)") {
                                        manager.customBundleID = item.bundleIdentifier
                                    }
                                }
                            }
                        }
                    }

                    Section(header: Text("3. Ký & Cài đặt")) {
                        Button {
                            Task { await manager.signSelectedIPA(autoInstall: true) }
                        } label: {
                            HStack {
                                Label("Ký Apple ID & Cài bằng Minimuxer", systemImage: "signature")
                                Spacer()
                                if manager.isBusy { ProgressView() }
                            }
                        }
                        .disabled(manager.isBusy || manager.authSession == nil || manager.pairingSummary == nil)

                        Button {
                            Task { await manager.signSelectedIPA(autoInstall: false) }
                        } label: {
                            Label("Chỉ ký & Xuất file IPA", systemImage: "doc.zipper")
                        }
                        .disabled(manager.isBusy || manager.authSession == nil)

                        if manager.authSession == nil {
                            Text("Chưa đăng nhập Apple ID (vào tab Tài khoản để đăng nhập).")
                                .font(.caption)
                                .foregroundColor(.orange)
                        }
                        if manager.pairingSummary == nil {
                            Text("Chưa có file Pairing (.mobiledevicepairing) — vào tab Công cụ để chọn file pairing.")
                                .font(.caption)
                                .foregroundColor(.orange)
                        }
                    }
                }

                if let signedURL = manager.signedIPAURL {
                    Section(header: Text("Kết quả IPA đã ký")) {
                        Text(signedURL.lastPathComponent).font(.subheadline.bold())

                        Button {
                            Task { await manager.installIPAWithMinimuxer(url: signedURL, bundleIDHint: manager.customBundleID) }
                        } label: {
                            Label("Cài đặt ngay qua Minimuxer", systemImage: "arrow.down.app")
                        }
                        .disabled(manager.isBusy || manager.pairingSummary == nil)

                        Button {
                            shareURL = signedURL
                        } label: {
                            Label("Chia sẻ / Lưu file IPA đã ký", systemImage: "square.and.arrow.up")
                        }
                    }
                }

                logSection
            }
            .navigationTitle("SWSideload")
        }
        .navigationViewStyle(.stack)
    }

    // MARK: - Tab 2: Account

    private var accountTab: some View {
        NavigationView {
            Form {
                if let auth = manager.authSession {
                    Section(header: Text("Đã đăng nhập")) {
                        KeyValueRow("Apple ID", value: auth.account.appleID)
                        KeyValueRow("Tên", value: auth.account.name.isEmpty ? "-" : auth.account.name)
                        KeyValueRow("DSID", value: auth.session.dsid)
                        Button("Đồng bộ Team & Cert") {
                            Task { await manager.refreshAccountResources() }
                        }
                        .disabled(manager.isBusy)

                        Button("Đăng xuất", role: .destructive) {
                            manager.signOut()
                        }
                    }

                    Section(header: Text("Team & Chứng chỉ")) {
                        if !manager.teams.isEmpty {
                            Picker("Developer Team", selection: $manager.selectedTeamID) {
                                ForEach(manager.teams) { t in
                                    Text("\(t.name) (\(t.type.displayName))").tag(t.identifier)
                                }
                            }
                        }
                        if let cert = manager.activeCertificate {
                            KeyValueRow("Certificate", value: cert.name)
                            KeyValueRow("Serial", value: cert.serialNumber)
                        } else {
                            Text("Chưa có chứng chỉ Development trong phiên này.")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        Button("Tạo / Cấp lại chứng chỉ Development") {
                            Task { await manager.recreateCertificate() }
                        }
                        .disabled(manager.isBusy || manager.selectedTeam == nil)
                    }

                    Section(header: Text("Thiết bị")) {
                        TextField("Device UDID", text: $manager.deviceUDID)
                            .font(.caption.monospaced())
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        KeyValueRow("Trạng thái", value: manager.isDeviceRegistered ? "Đã đăng ký" : "Chưa kiểm tra/đăng ký")
                        Button("Đăng ký thiết bị vào Team") {
                            Task { await manager.registerCurrentDevice() }
                        }
                        .disabled(manager.isBusy || manager.selectedTeam == nil)
                    }
                } else {
                    Section(header: Text("Đăng nhập Apple ID (On-device Anisette)")) {
                        TextField("Apple ID (Email)", text: $manager.appleID)
                            .keyboardType(.emailAddress)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        SecureField("Mật khẩu", text: $manager.password)
                        Button {
                            Task { await manager.signIn() }
                        } label: {
                            HStack {
                                Text("Đăng nhập")
                                Spacer()
                                if manager.isBusy { ProgressView() }
                            }
                        }
                        .disabled(manager.isBusy)
                    }
                }

                logSection
            }
            .navigationTitle("Tài khoản Apple")
        }
        .navigationViewStyle(.stack)
    }

    // MARK: - Tab 3: Tools & Anisette Server

    private var toolsTab: some View {
        NavigationView {
            Form {
                Section(header: Text("Cài đặt IPA qua Minimuxer")) {
                    if let summary = manager.pairingSummary {
                        KeyValueRow("File Pairing", value: "\(summary.protocolDisplayName) · \(summary.sourceDescription)")
                        if !summary.udid.isEmpty {
                            KeyValueRow("UDID Pairing", value: summary.udid)
                        }
                    } else {
                        KeyValueRow("File Pairing", value: "Chưa có")
                    }

                    Button {
                        showPairingPicker = true
                    } label: {
                        Label("Chọn file Pairing (.mobiledevicepairing)", systemImage: "doc.badge.gearshape")
                    }
                    .disabled(manager.isBusy)

                    Picker("Chế độ kết nối", selection: $manager.minimuxerMode) {
                        ForEach(MinimuxerConnectionModeOption.allCases) { option in
                            Text(option.displayName).tag(option)
                        }
                    }

                    if manager.minimuxerMode == .remoteServer {
                        TextField("IP thiết bị / Server (vd: 10.7.0.1)", text: $manager.minimuxerRemoteIP)
                            .keyboardType(.numbersAndPunctuation)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    } else {
                        TextField("Override Peer IP (để trống = tự tìm utun VPN)", text: $manager.minimuxerOverridePeerIP)
                            .keyboardType(.numbersAndPunctuation)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                    }

                    Button {
                        Task { await manager.testMinimuxerConnection() }
                    } label: {
                        Label("Kiểm tra kết nối Minimuxer", systemImage: "checkmark.shield")
                    }
                    .disabled(manager.isBusy || manager.pairingSummary == nil)

                    Button {
                        showQuickInstallPicker = true
                    } label: {
                        Label("Chọn IPA cài thẳng bằng Minimuxer", systemImage: "bolt.fill")
                    }
                    .disabled(manager.isBusy || manager.pairingSummary == nil)

                    if manager.pairingSummary?.isSavedInApp == true {
                        Button("Xoá file Pairing đã lưu", role: .destructive) {
                            manager.clearSavedPairingFile()
                        }
                        .disabled(manager.isBusy)
                    }

                    Text("Dùng Minimuxer + file pairing (.mobiledevicepairing) và LocalDevVPN / SideStore VPN để cài IPA qua AFC + installation_proxy mà không cần root.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Section(header: Text("Anisette Local HTTP Server")) {
                    Toggle("Client-Info Mac (MacBookPro18,1 / macOS 14.5)", isOn: $manager.anisetteUseMacProfile)
                        .disabled(manager.anisetteServerRunning)
                    Toggle("Bind LAN (0.0.0.0)", isOn: $manager.anisetteBindAll)
                        .disabled(manager.anisetteServerRunning)
                    TextField("Port", text: $manager.anisetteServerPort)
                        .keyboardType(.numberPad)
                        .disabled(manager.anisetteServerRunning)
                    Button(manager.anisetteServerRunning ? "Dừng Anisette Server" : "Bật Anisette Server") {
                        Task { await manager.toggleAnisetteServer() }
                    }
                    .disabled(manager.isBusy)
                }

                logSection
            }
            .navigationTitle("Công cụ")
        }
        .navigationViewStyle(.stack)
    }

    private var logSection: some View {
        Section(header: Text("Nhật ký (\(manager.statusText))")) {
            if manager.logs.isEmpty {
                Text("Chưa có log.").font(.caption).foregroundColor(.secondary)
            } else {
                ForEach(Array(manager.logs.reversed().enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                }
            }
        }
    }
}

private struct KeyValueRow: View {
    let title: String
    let value: String

    init(_ title: String, value: String) {
        self.title = title
        self.value = value
    }

    var body: some View {
        HStack {
            Text(title)
            Spacer()
            Text(value).foregroundColor(.secondary).multilineTextAlignment(.trailing)
        }
    }
}
