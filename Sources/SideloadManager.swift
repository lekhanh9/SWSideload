import Foundation
import UIKit
import SwiftUI
import AnisetteToolkit
import SWSign

struct TwoFactorPromptState: Identifiable {
    let id = UUID()
    let request: TwoFactorRequest
}

@MainActor
final class SideloadManager: ObservableObject {
    // Account & Auth state
    @Published var appleID: String = UserDefaults.standard.string(forKey: "sw_apple_id") ?? ""
    @Published var password: String = ""
    @Published var authSession: AuthSession?
    @Published var teams: [Team] = []
    @Published var selectedTeamID: String = ""
    @Published var activeCertificate: X509Certificate?
    @Published var activeKeyStore: KeyStore?
    @Published var deviceUDID: String = ""
    @Published var isDeviceRegistered: Bool = false
    @Published var existingAppIDs: [AppID] = []

    // 2FA interactive prompt
    @Published var twoFactorPrompt: TwoFactorPromptState?
    private var twoFactorContinuation: CheckedContinuation<TwoFactorResponse, Never>?

    // IPA Selection & Signing options
    @Published var selectedIPAURL: URL?
    @Published var inspectedAppName: String = ""
    @Published var inspectedBundleID: String = ""
    @Published var inspectedVersion: String = ""
    @Published var customAppName: String = ""
    @Published var customBundleID: String = ""
    @Published var signedIPAURL: URL?

    // Tooling & Status
    @Published var isBusy: Bool = false
    @Published var statusText: String = "Sẵn sàng"
    @Published var logs: [String] = []

    // Minimuxer Installer
    @Published var pairingSummary: MinimuxerInstaller.PairingSummary?
    @Published var minimuxerMode: MinimuxerConnectionModeOption = MinimuxerConnectionModeOption(
        rawValue: UserDefaults.standard.string(forKey: "sw_minimuxer_mode") ?? ""
    ) ?? .localVPN {
        didSet {
            UserDefaults.standard.set(minimuxerMode.rawValue, forKey: "sw_minimuxer_mode")
            syncMinimuxerRuntimeConfig()
        }
    }
    @Published var minimuxerRemoteIP: String = UserDefaults.standard.string(forKey: "sw_minimuxer_remote_ip") ?? "" {
        didSet {
            UserDefaults.standard.set(minimuxerRemoteIP, forKey: "sw_minimuxer_remote_ip")
            syncMinimuxerRuntimeConfig()
        }
    }
    @Published var minimuxerOverridePeerIP: String = UserDefaults.standard.string(forKey: "sw_minimuxer_override_peer_ip") ?? "" {
        didSet {
            UserDefaults.standard.set(minimuxerOverridePeerIP, forKey: "sw_minimuxer_override_peer_ip")
            syncMinimuxerRuntimeConfig()
        }
    }

    // Local Anisette Server (Tab 3)
    @Published var anisetteServerRunning: Bool = false
    @Published var anisetteServerPort: String = "6969"
    @Published var anisetteBindAll: Bool = false
    @Published var anisetteUseMacProfile: Bool = true
    private var localServer: AnisetteLocalServer?

    private var anisetteClient: AnisetteToolkit.AnisetteClient?
    private let fm = FileManager.default

    static let macClientInfo = "<MacBookPro18,1> <Mac OS X;14.5;23F79> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    static let macUserAgent = "akd/1.0 CFNetwork/1410.0.3 Darwin/22.6.0"

    var selectedTeam: Team? {
        teams.first(where: { $0.identifier == selectedTeamID }) ?? teams.first
    }

    init() {
        syncMinimuxerRuntimeConfig()
        self.pairingSummary = MinimuxerInstaller.loadPairingFile(appSupportDir: Self.appSupportDir)
        let baseStorage = Self.appSupportDir.appendingPathComponent("Anisette", isDirectory: true)
        self.deviceUDID = MinimuxerInstaller.detectDeviceUDID(
            storageDirectory: baseStorage,
            appSupportDir: Self.appSupportDir
        )
        loadSavedSessionIfAny()
    }

    private func syncMinimuxerRuntimeConfig() {
        MinimuxerRuntimeConfig.shared.update(
            mode: minimuxerMode,
            remoteServerIP: minimuxerRemoteIP,
            overridePeerIP: minimuxerOverridePeerIP
        )
    }

    private static var appSupportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = base.appendingPathComponent("SWSideload", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private static var documentsDir: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? appSupportDir
    }

    private static var signedOutputDir: URL {
        let dir = documentsDir.appendingPathComponent("Signed", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private static var certsDir: URL {
        let dir = appSupportDir.appendingPathComponent("Certs", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func sessionFileURL() -> URL {
        Self.appSupportDir.appendingPathComponent("session.json")
    }

    func log(_ message: String) {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        let line = "[\(df.string(from: Date()))] \(message)"
        logs.append(line)
        if logs.count > 200 {
            logs.removeFirst(logs.count - 200)
        }
        statusText = message
        let logURL = Self.appSupportDir.appendingPathComponent("swsideload.log")
        if let lineData = (line + "\n").data(using: .utf8) {
            if fm.fileExists(atPath: logURL.path), let fh = try? FileHandle(forWritingTo: logURL) {
                _ = try? fh.seekToEnd()
                try? fh.write(contentsOf: lineData)
                try? fh.close()
            } else {
                try? lineData.write(to: logURL, options: .atomic)
            }
        }
    }

    private func loadSavedSessionIfAny() {
        guard let data = try? Data(contentsOf: sessionFileURL()),
              let saved = try? JSONDecoder().decode(AuthSession.self, from: data) else {
            return
        }
        self.authSession = saved
        self.appleID = saved.account.appleID
        log("Đã tải session đã lưu cho \(saved.account.appleID).")
        Task {
            await self.refreshAccountResources()
        }
    }

    private func saveSession(_ session: AuthSession) {
        if let data = try? JSONEncoder().encode(session) {
            try? data.write(to: sessionFileURL(), options: .atomic)
        }
    }

    // MARK: - Anisette

    private func ensureAnisetteClient() async throws -> AnisetteToolkit.AnisetteClient {
        if let existing = anisetteClient, existing.isReady {
            return existing
        }
        let base = Self.appSupportDir.appendingPathComponent("Anisette", isDirectory: true)
        let bins = base.appendingPathComponent("bins", isDirectory: true)
        try? fm.createDirectory(at: bins, withIntermediateDirectories: true)

        // Match SideSign AnisetteDataManager: provision CoreADI (`adid`) with native iOS ClientInfo/UserAgent
        // and persist a 36-char UUID + Base64(UUID) localUserID to avoid GrandSlam -22410 in Phase 1 and Phase 2.
        let uuidFile = base.appendingPathComponent("uuid_device_id.txt")
        let uuidDeviceID: String = {
            if let existing = try? String(contentsOf: uuidFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !existing.isEmpty {
                return existing
            }
            let generated = UUID().uuidString.uppercased()
            try? generated.write(to: uuidFile, atomically: true, encoding: .utf8)
            return generated
        }()
        let localUserID = Data(uuidDeviceID.utf8).base64EncodedString()

        let config = AnisetteClientConfig(
            binariesDirectory: bins,
            storageDirectory: base,
            deviceID: uuidDeviceID,
            localUserID: localUserID
        )
        let client = AnisetteToolkit.AnisetteClient(config: config)

        let ready = AnisetteBinaryManager.areBinariesReady(in: bins)
        log(ready ? "Đang khởi động CoreADI Unicorn TCI..." : "Lần đầu: đang tải CoreADI (adid/akd ~10MB) từ Apple CDN...")
        try await client.prepareAndInitialize(from: ready ? .localDirectory(bins) : .appleOfficialIPSW())
        self.anisetteClient = client
        return client
    }

    private func fetchSWAnisette() async throws -> SWSign.AnisetteData {
        let client = try await ensureAnisetteClient()
        let d = try await client.getAnisetteData(dsid: 0, autoProvision: true)
        return SWSign.AnisetteData(
            machineID: d.machineID,
            oneTimePassword: d.oneTimePassword,
            localUserID: d.localUserID,
            routingInfo: String(d.routingInfo),
            deviceID: d.deviceUniqueIdentifier,
            serialNumber: d.deviceSerialNumber,
            clientInfo: d.deviceDescription,
            userAgent: client.config.userAgent,
            clientTime: d.clientTimeString,
            locale: d.locale,
            timeZone: d.timeZone
        )
    }

    // MARK: - Sign In & Account Setup

    func signIn() async {
        let trimmedID = appleID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedID.isEmpty, !password.isEmpty else {
            log("Vui lòng nhập đủ Apple ID và mật khẩu.")
            return
        }
        isBusy = true
        defer { isBusy = false }

        do {
            UserDefaults.standard.set(trimmedID, forKey: "sw_apple_id")
            let anisette = try await fetchSWAnisette()
            log("Đang xác thực Apple ID (\(trimmedID))...")

            let auth = try await DeveloperPortal.shared.authenticate(
                appleID: trimmedID,
                password: password,
                anisetteData: anisette,
                verificationHandler: { [weak self] request in
                    guard let self else { return .cancel }
                    return await self.requestTwoFactor(request)
                },
                anisetteRefresher: { [weak self] in
                    guard let self else { throw DeveloperPortalError.invalidAnisetteData(cause: "Deallocated") }
                    return try await self.fetchSWAnisette()
                }
            )

            self.authSession = auth
            saveSession(auth)
            log("Đăng nhập thành công: \(auth.account.appleID) (DSID: \(auth.session.dsid))")
            await refreshAccountResources()
        } catch {
            log("Lỗi đăng nhập: \(error.localizedDescription)")
        }
    }

    func signOut() {
        authSession = nil
        teams = []
        selectedTeamID = ""
        activeCertificate = nil
        activeKeyStore = nil
        isDeviceRegistered = false
        try? fm.removeItem(at: sessionFileURL())
        log("Đã đăng xuất.")
    }

    private func requestTwoFactor(_ request: TwoFactorRequest) async -> TwoFactorResponse {
        switch request {
        case .selectDeliveryMethod(let mode, let phones):
            log("2FA yêu cầu chọn phương thức (gợi ý: \(mode.rawValue), SĐT: \(phones.count))")
        case .trustedDevice(let err):
            log("2FA Trusted Device\(err.map { ": \($0)" } ?? " (đang chờ mã 6 số)")")
        case .sms(let phones, let activeID, let err):
            log("2FA SMS (\(activeID), \(phones.count) SĐT)\(err.map { ": \($0)" } ?? "")")
        case .voice(_, let activeID, let err):
            log("2FA Voice (\(activeID))\(err.map { ": \($0)" } ?? "")")
        }
        return await withCheckedContinuation { continuation in
            self.twoFactorContinuation = continuation
            self.twoFactorPrompt = TwoFactorPromptState(request: request)
        }
    }

    func submitTwoFactorResponse(_ response: TwoFactorResponse) {
        switch response {
        case .requestTrustedDevice:
            log("Đang gửi yêu cầu mã tới Thiết bị tin cậy...")
        case .requestSMS(let phoneID):
            log("Đang gửi yêu cầu mã SMS (phoneID: \(phoneID))...")
        case .requestVoice(let phoneID):
            log("Đang gửi yêu cầu cuộc gọi thoại (phoneID: \(phoneID))...")
        case .verificationCode:
            log("Đang xác minh mã 2FA...")
        case .cancel:
            log("Người dùng huỷ xác thực 2FA.")
        }
        twoFactorPrompt = nil
        twoFactorContinuation?.resume(returning: response)
        twoFactorContinuation = nil
    }

    /// Runs a Developer Portal operation with a freshly generated Anisette OTP and
    /// automatically renews `com.apple.gs.xcode.auth` via `refreshAuthToken` on HTTP 401 / error 1100.
    private func withFreshPortalSession<T>(_ operation: (Account, Session) async throws -> T) async throws -> T {
        guard let currentAuth = authSession else {
            throw DeveloperPortalError.requiresTwoFactorAuthentication
        }

        let rawAnisette = try await fetchSWAnisette()
        let macAnisette = SWSign.AnisetteData(
            machineID: rawAnisette.machineID,
            oneTimePassword: rawAnisette.oneTimePassword,
            localUserID: rawAnisette.localUserID,
            routingInfo: rawAnisette.routingInfo,
            deviceID: rawAnisette.deviceID,
            serialNumber: rawAnisette.serialNumber,
            clientInfo: currentAuth.session.anisetteData.clientInfo,
            userAgent: currentAuth.session.anisetteData.userAgent,
            clientTime: rawAnisette.clientTime,
            locale: rawAnisette.locale,
            timeZone: rawAnisette.timeZone
        )

        var activeSession = currentAuth.session
        activeSession.anisetteData = macAnisette

        do {
            let result = try await operation(currentAuth.account, activeSession)
            let updated = AuthSession(account: currentAuth.account, session: activeSession)
            self.authSession = updated
            saveSession(updated)
            return result
        } catch {
            guard DeveloperPortal.isSessionExpiredError(error) else {
                throw error
            }
            log("Session hết hạn (1100), đang làm mới Xcode auth token...")
            let renewedRaw = try await fetchSWAnisette()
            let renewed = try await DeveloperPortal.shared.refreshAuthToken(
                session: activeSession,
                anisetteData: renewedRaw,
                verificationHandler: { [weak self] request in
                    guard let self else { return .cancel }
                    return await self.requestTwoFactor(request)
                }
            )
            let updatedAuth = AuthSession(account: currentAuth.account, session: renewed)
            self.authSession = updatedAuth
            saveSession(updatedAuth)
            log("Làm mới session thành công, đang thử lại...")
            return try await operation(updatedAuth.account, renewed)
        }
    }

    func refreshAccountResources() async {
        guard authSession != nil else { return }
        isBusy = true
        defer { isBusy = false }

        do {
            log("Đang tải danh sách Developer Team...")
            let fetchedTeams = try await withFreshPortalSession { account, session in
                try await DeveloperPortal.shared.fetchTeams(for: account, session: session)
            }
            self.teams = fetchedTeams
            if selectedTeamID.isEmpty || !fetchedTeams.contains(where: { $0.identifier == selectedTeamID }) {
                selectedTeamID = fetchedTeams.first?.identifier ?? ""
            }
            guard let team = selectedTeam else { return }
            log("Team: \(team.name) (\(team.identifier), \(team.type.displayName))")

            try await withFreshPortalSession { _, session in
                try await self.ensureDevelopmentCertificate(for: team, session: session, forceRecreate: false)
                try await self.checkAndRegisterDevice(for: team, session: session, registerIfMissing: true)
                let portalAppIDs = try await DeveloperPortal.shared.fetchAppIDs(for: team, session: session)
                self.existingAppIDs = portalAppIDs
                self.log("Đã tải \(portalAppIDs.count) App ID sẵn có trên Team.")
            }
        } catch {
            log("Lỗi đồng bộ tài khoản: \(error.localizedDescription)")
        }
    }

    private func certP12URL(teamID: String) -> URL {
        Self.certsDir.appendingPathComponent("\(teamID).p12")
    }

    func recreateCertificate() async {
        guard authSession != nil, let team = selectedTeam else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            try await withFreshPortalSession { _, session in
                try await self.ensureDevelopmentCertificate(for: team, session: session, forceRecreate: true)
            }
        } catch {
            log("Lỗi tạo chứng chỉ: \(error.localizedDescription)")
        }
    }

    private func ensureDevelopmentCertificate(for team: Team, session: Session, forceRecreate: Bool) async throws {
        let portal = DeveloperPortal.shared
        let remoteCerts = try await portal.fetchCertificates(for: team, session: session)
        let p12URL = certP12URL(teamID: team.identifier)

        if !forceRecreate,
           let p12Data = try? Data(contentsOf: p12URL),
           let localKS = try? KeyStore(p12Data: p12Data, password: ""),
           remoteCerts.contains(where: { $0.serialNumber.caseInsensitiveCompare(localKS.certificate.serialNumber) == .orderedSame }) {
            self.activeKeyStore = localKS
            self.activeCertificate = localKS.certificate
            log("Đang dùng chứng chỉ sẵn có (serial: \(localKS.certificate.serialNumber)).")
            return
        }

        if forceRecreate {
            for cert in remoteCerts {
                _ = try? await portal.revokeCertificate(cert, for: team, session: session)
            }
        }

        do {
            log("Đang tạo chứng chỉ Development mới trên Apple Portal...")
            let ks = try await portal.addCertificate(machineName: "SWSideload", type: .development, to: team, session: session)
            let p12 = try ks.exportP12(password: "")
            try p12.write(to: p12URL, options: .atomic)
            self.activeKeyStore = ks
            self.activeCertificate = ks.certificate
            log("Đã tạo chứng chỉ mới: \(ks.certificate.serialNumber)")
        } catch DeveloperPortalError.tooManyCertificates {
            if let oldest = remoteCerts.first {
                log("Đạt giới hạn chứng chỉ — đang thu hồi chứng chỉ cũ nhất...")
                _ = try await portal.revokeCertificate(oldest, for: team, session: session)
                let ks = try await portal.addCertificate(machineName: "SWSideload", type: .development, to: team, session: session)
                let p12 = try ks.exportP12(password: "")
                try p12.write(to: p12URL, options: .atomic)
                self.activeKeyStore = ks
                self.activeCertificate = ks.certificate
                log("Đã cấp lại chứng chỉ mới: \(ks.certificate.serialNumber)")
            } else {
                throw DeveloperPortalError.tooManyCertificates(cause: "Too many certificates")
            }
        }
    }

    func registerCurrentDevice() async {
        guard authSession != nil, let team = selectedTeam else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            try await withFreshPortalSession { _, session in
                try await self.checkAndRegisterDevice(for: team, session: session, registerIfMissing: true)
            }
        } catch {
            log("Lỗi đăng ký thiết bị: \(error.localizedDescription)")
        }
    }

    private func checkAndRegisterDevice(for team: Team, session: Session, registerIfMissing: Bool) async throws {
        let udid = deviceUDID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !udid.isEmpty else { return }
        let devices = try await DeveloperPortal.shared.fetchDevices(for: team, types: .iPhone, session: session)
        if devices.contains(where: { $0.identifier.caseInsensitiveCompare(udid) == .orderedSame }) {
            isDeviceRegistered = true
            log("Thiết bị \(udid) đã được đăng ký trong Team.")
            return
        }
        guard registerIfMissing else {
            isDeviceRegistered = false
            return
        }
        log("Đang đăng ký thiết bị \(UIDevice.current.name) (\(udid))...")
        let reg = try await DeveloperPortal.shared.registerDevice(
            name: UIDevice.current.name,
            identifier: udid,
            type: .iPhone,
            team: team,
            session: session
        )
        isDeviceRegistered = true
        log("Đã đăng ký thiết bị: \(reg.name) (\(reg.identifier))")
    }

    // MARK: - IPA Handling & Signing

    func pickIPA(from pickedURL: URL) {
        let access = pickedURL.startAccessingSecurityScopedResource()
        defer {
            if access { pickedURL.stopAccessingSecurityScopedResource() }
        }

        let stagingDir = fm.temporaryDirectory.appendingPathComponent("PickedIPA", isDirectory: true)
        try? fm.createDirectory(at: stagingDir, withIntermediateDirectories: true)
        let localCopy = stagingDir.appendingPathComponent(pickedURL.lastPathComponent)
        try? fm.removeItem(at: localCopy)

        do {
            try fm.copyItem(at: pickedURL, to: localCopy)
            self.selectedIPAURL = localCopy
            self.signedIPAURL = nil
            inspectSelectedIPA(at: localCopy)
        } catch {
            log("Không thể đọc file IPA: \(error.localizedDescription)")
        }
    }

    private func inspectSelectedIPA(at ipaURL: URL) {
        let inspectDir = fm.temporaryDirectory.appendingPathComponent("Inspect-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: inspectDir) }
        do {
            try fm.createDirectory(at: inspectDir, withIntermediateDirectories: true)
            let appURL = try fm.unzipAppBundle(at: ipaURL, to: inspectDir)
            guard let bundle = AppBundle(fileURL: appURL) else {
                log("Không đọc được Info.plist từ .ipa")
                return
            }
            inspectedAppName = bundle.name
            inspectedBundleID = bundle.bundleIdentifier
            inspectedVersion = "\(bundle.version) (\(bundle.buildVersion))"
            customAppName = bundle.name
            if let team = selectedTeam {
                let candidate: String
                if bundle.bundleIdentifier.lowercased().hasSuffix(".\(team.identifier.lowercased())") {
                    candidate = bundle.bundleIdentifier
                } else {
                    candidate = "\(bundle.bundleIdentifier).\(team.identifier)"
                }
                if let existing = existingAppIDs.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(candidate) == .orderedSame }) {
                    customBundleID = existing.bundleIdentifier
                } else {
                    customBundleID = candidate
                }
            } else {
                customBundleID = bundle.bundleIdentifier
            }
            log("Đã chọn: \(bundle.name) [\(bundle.bundleIdentifier)] v\(inspectedVersion)")
        } catch {
            log("Lỗi giải nén kiểm tra IPA: \(error.localizedDescription)")
        }
    }

    func randomizeBundleID() {
        let base = inspectedBundleID.isEmpty ? "com.lekhanh9.app" : inspectedBundleID
        let teamSuffix = selectedTeam.map { ".\($0.identifier)" } ?? ""
        let token = String(UUID().uuidString.prefix(6)).lowercased()
        customBundleID = "\(base).\(token)\(teamSuffix)"
    }

    func signSelectedIPA(autoInstall: Bool) async {
        guard let ipaURL = selectedIPAURL else {
            log("Chưa chọn file .ipa.")
            return
        }
        guard authSession != nil, let team = selectedTeam else {
            log("Vui lòng đăng nhập Apple ID ở tab Tài khoản trước.")
            return
        }

        isBusy = true
        defer { isBusy = false }

        let workDir = fm.temporaryDirectory.appendingPathComponent("SignWork-\(UUID().uuidString)", isDirectory: true)
        defer { try? fm.removeItem(at: workDir) }

        do {
            if activeKeyStore == nil {
                try await withFreshPortalSession { _, session in
                    try await self.ensureDevelopmentCertificate(for: team, session: session, forceRecreate: false)
                }
            }
            guard let keyStore = activeKeyStore else {
                log("Thiếu chứng chỉ Development.")
                return
            }
            if !isDeviceRegistered {
                try await withFreshPortalSession { _, session in
                    try await self.checkAndRegisterDevice(for: team, session: session, registerIfMissing: true)
                }
            }

            try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
            log("1/5 Giải nén IPA...")
            let appURL = try fm.unzipAppBundle(at: ipaURL, to: workDir)
            guard let origBundle = AppBundle(fileURL: appURL) else {
                throw SignerError.invalidApp(cause: "Bundle không hợp lệ")
            }

            var targetBundleID = customBundleID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ? origBundle.bundleIdentifier
                : customBundleID.trimmingCharacters(in: .whitespacesAndNewlines)
            let targetAppName = customAppName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ? origBundle.name
                : customAppName.trimmingCharacters(in: .whitespacesAndNewlines)

            log("2/5 Đồng bộ App ID trên Apple Portal...")
            let portalAppIDs: [AppID] = try await withFreshPortalSession { _, session in
                try await DeveloperPortal.shared.fetchAppIDs(for: team, session: session)
            }
            self.existingAppIDs = portalAppIDs

            if let matchedMain = portalAppIDs.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(targetBundleID) == .orderedSame }) {
                targetBundleID = matchedMain.bundleIdentifier
                self.customBundleID = matchedMain.bundleIdentifier
            }

            log("3/5 Cập nhật Info.plist -> \(targetBundleID)...")
            try rewriteBundleMetadata(appURL: appURL, origBundleID: origBundle.bundleIdentifier, newBundleID: targetBundleID, newAppName: targetAppName)
            guard let updatedBundle = AppBundle(fileURL: appURL) else {
                throw SignerError.invalidApp(cause: "Không đọc lại được AppBundle sau khi sửa")
            }

            log("4/5 Đăng ký App ID & tải Provisioning Profile...")
            let profiles: [ProvisioningProfile] = try await withFreshPortalSession { _, session in
                var collected: [ProvisioningProfile] = []

                let bundlesToProvision = [updatedBundle] + Array(updatedBundle.appExtensions).sorted(by: { $0.bundleIdentifier < $1.bundleIdentifier })
                for item in bundlesToProvision {
                    let appID: AppID
                    if let matched = portalAppIDs.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(item.bundleIdentifier) == .orderedSame }) {
                        self.log("  = Dùng App ID sẵn có: \(matched.bundleIdentifier)")
                        appID = matched
                    } else {
                        let sanitized = self.sanitizeAppIDName(item.name)
                        self.log("  + Đăng ký App ID mới: \(item.bundleIdentifier)")
                        do {
                            appID = try await DeveloperPortal.shared.addAppID(
                                withName: sanitized,
                                bundleIdentifier: item.bundleIdentifier,
                                team: team,
                                session: session
                            )
                        } catch DeveloperPortalError.bundleIdentifierUnavailable(let cause) {
                            throw DeveloperPortalError.bundleIdentifierUnavailable(
                                cause: "\(cause) -> Hãy bấm 'Random hậu tố' hoặc chọn App ID sẵn có trên Team."
                            )
                        }
                    }
                    let profile = try await DeveloperPortal.shared.downloadProvisioningProfile(
                        for: appID,
                        isTeamProfile: true,
                        deviceType: .iPhone,
                        team: team,
                        session: session
                    )
                    collected.append(profile)
                }
                return collected
            }

            log("5/5 Ký Mach-O, Frameworks & PlugIns bằng GhostCode...")
            let signer = AppBundleSigner(team: team, keyStore: keyStore)
            try await signer.signApp(at: appURL, provisioningProfiles: profiles)

            log("Đang đóng gói IPA đã ký...")
            let safeFileName = targetAppName.replacingOccurrences(of: "/", with: "_")
            let outIPA = Self.signedOutputDir.appendingPathComponent("\(safeFileName)-signed.ipa")
            let zippedURL = try fm.zipAppBundle(at: appURL, to: outIPA)
            self.signedIPAURL = zippedURL
            log("Ký xong: \(zippedURL.lastPathComponent)")

            if autoInstall {
                await installIPAWithMinimuxer(url: zippedURL, bundleIDHint: targetBundleID)
            }
        } catch {
            log("Lỗi ký IPA: \(error.localizedDescription)")
        }
    }

    private func rewriteBundleMetadata(appURL: URL, origBundleID: String, newBundleID: String, newAppName: String) throws {
        var mainParser = try InfoPlistParser(bundleURL: appURL)
        mainParser.set(value: newBundleID, for: "CFBundleIdentifier")
        mainParser.set(value: newAppName, for: "CFBundleDisplayName")
        let plistURL = InfoPlistParser.resolveInfoPlistURL(for: appURL)
        try mainParser.write(to: plistURL)

        let oldCodeSig = appURL.appendingPathComponent("_CodeSignature")
        if fm.fileExists(atPath: oldCodeSig.path) {
            try? fm.removeItem(at: oldCodeSig)
        }

        let pluginsURL = appURL.appendingPathComponent("PlugIns")
        if let items = try? fm.contentsOfDirectory(at: pluginsURL, includingPropertiesForKeys: nil) {
            for extURL in items where extURL.pathExtension.lowercased() == "appex" {
                var extParser = try InfoPlistParser(bundleURL: extURL)
                let oldExtID = extParser.bundleIdentifier ?? extURL.deletingPathExtension().lastPathComponent
                let suffix = oldExtID.hasPrefix(origBundleID + ".")
                    ? String(oldExtID.dropFirst(origBundleID.count + 1))
                    : extURL.deletingPathExtension().lastPathComponent
                let cleanSuffix = suffix.replacingOccurrences(of: " ", with: "")
                extParser.set(value: "\(newBundleID).\(cleanSuffix)", for: "CFBundleIdentifier")
                try extParser.write(to: InfoPlistParser.resolveInfoPlistURL(for: extURL))

                let extCodeSig = extURL.appendingPathComponent("_CodeSignature")
                if fm.fileExists(atPath: extCodeSig.path) {
                    try? fm.removeItem(at: extCodeSig)
                }
            }
        }
    }

    private func sanitizeAppIDName(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(.whitespaces)
        let scalars = raw.unicodeScalars.filter { allowed.contains($0) }
        let cleaned = String(String.UnicodeScalarView(scalars)).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "SWSideloadApp" : String(cleaned.prefix(40))
    }

    // MARK: - Minimuxer Pairing & Install

    func refreshPairingStatus() {
        self.pairingSummary = MinimuxerInstaller.loadPairingFile(appSupportDir: Self.appSupportDir)
        if let summary = pairingSummary, !summary.udid.isEmpty, summary.udid != "RemotePairing" {
            self.deviceUDID = summary.udid
        }
    }

    func importPairingFile(from url: URL) {
        do {
            let summary = try MinimuxerInstaller.importPairingFile(from: url, appSupportDir: Self.appSupportDir)
            self.pairingSummary = summary
            if !summary.udid.isEmpty, summary.udid != "RemotePairing" {
                self.deviceUDID = summary.udid
            }
            log("Đã nhập file Pairing (\(summary.protocolDisplayName)): \(summary.udid)")
        } catch {
            log("Lỗi nhập file Pairing: \(error.localizedDescription)")
        }
    }

    func clearSavedPairingFile() {
        MinimuxerInstaller.deleteSavedPairingFile(appSupportDir: Self.appSupportDir)
        self.pairingSummary = MinimuxerInstaller.loadPairingFile(appSupportDir: Self.appSupportDir)
        log("Đã xoá file Pairing đã lưu trong app.")
    }

    func testMinimuxerConnection() async {
        isBusy = true
        defer { isBusy = false }
        syncMinimuxerRuntimeConfig()
        log("Đang kiểm tra kết nối Minimuxer...")
        do {
            let message = try await MinimuxerInstaller.testConnection(
                appSupportDir: Self.appSupportDir,
                documentsDir: Self.documentsDir
            )
            refreshPairingStatus()
            log(message)
        } catch {
            log("Kiểm tra Minimuxer thất bại: \(error.localizedDescription)")
        }
    }

    func installIPAWithMinimuxer(url: URL, bundleIDHint: String? = nil) async {
        isBusy = true
        defer { isBusy = false }
        syncMinimuxerRuntimeConfig()
        log("Đang chuẩn bị cài \(url.lastPathComponent) qua Minimuxer...")
        do {
            let output = try await MinimuxerInstaller.install(
                ipaURL: url,
                bundleIDHint: bundleIDHint,
                appSupportDir: Self.appSupportDir,
                documentsDir: Self.documentsDir
            ) { status in
                self.log(status)
            }
            log(output)
        } catch {
            log("Cài đặt thất bại: \(error.localizedDescription)")
        }
    }

    // MARK: - Embedded Local Anisette Server

    func toggleAnisetteServer() async {
        if anisetteServerRunning {
            localServer?.stop()
            localServer = nil
            anisetteServerRunning = false
            log("Đã dừng Anisette Local Server.")
            return
        }

        isBusy = true
        defer { isBusy = false }
        do {
            let base = Self.appSupportDir.appendingPathComponent("Anisette", isDirectory: true)
            let bins = base.appendingPathComponent("bins", isDirectory: true)
            let cfg = AnisetteClientConfig(
                binariesDirectory: bins,
                storageDirectory: base,
                clientInfo: anisetteUseMacProfile ? Self.macClientInfo : nil,
                userAgent: anisetteUseMacProfile ? Self.macUserAgent : nil
            )
            let srvClient = AnisetteToolkit.AnisetteClient(config: cfg)
            let ready = AnisetteBinaryManager.areBinariesReady(in: bins)
            try await srvClient.prepareAndInitialize(from: ready ? .localDirectory(bins) : .appleOfficialIPSW())

            let port = UInt16(anisetteServerPort) ?? 6969
            let host = anisetteBindAll ? "0.0.0.0" : "127.0.0.1"
            let server = AnisetteLocalServer(client: srvClient, host: host, port: port)
            try server.start()
            self.localServer = server
            self.anisetteServerRunning = true
            log("Anisette Server đang chạy tại http://\(host):\(port) (\(anisetteUseMacProfile ? "MacClientInfo" : "iOS"))")
        } catch {
            log("Không bật được Anisette Server: \(error.localizedDescription)")
        }
    }
}
