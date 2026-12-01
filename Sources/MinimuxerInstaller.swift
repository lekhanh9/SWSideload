import Foundation
import Darwin
import AnisetteToolkit
import Minimuxer

enum MinimuxerConnectionModeOption: String, CaseIterable, Identifiable, Sendable {
    case localVPN
    case remoteServer

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .localVPN:
            return "VPN (LocalDevVPN / SideStore)"
        case .remoteServer:
            return "Remote IP"
        }
    }

    var minimuxerMode: DeviceConnectionMode {
        switch self {
        case .localVPN:
            return .localVPN
        case .remoteServer:
            return .remoteServer
        }
    }
}

enum MinimuxerInstallerError: LocalizedError {
    case missingPairingFile
    case invalidPairingFile(String)
    case minimuxerError(MinimuxerError)

    var errorDescription: String? {
        switch self {
        case .missingPairingFile:
            return "Chưa có file Pairing (.mobiledevicepairing). Hãy vào tab Công cụ để chọn file pairing."
        case .invalidPairingFile(let reason):
            return "File Pairing không hợp lệ: \(reason)"
        case .minimuxerError(let err):
            let desc = Minimuxer.shared.core.describeError(err)
            switch err {
            case .noVPN, .invalidVPN:
                return "\(desc) — Hãy bật LocalDevVPN / SideStore VPN trước."
            case .noDevice, .notReachable:
                return "\(desc) — Kiểm tra VPN và file pairing của thiết bị."
            default:
                return desc
            }
        }
    }
}

final class MinimuxerRuntimeConfig: @unchecked Sendable {
    static let shared = MinimuxerRuntimeConfig()

    private let lock = NSLock()
    private var modeOption: MinimuxerConnectionModeOption = .localVPN
    private var remoteServerIP: String = ""
    private var overridePeerIP: String = ""
    private var lastStartedPairingContent: String?
    private var lastStartedMode: MinimuxerConnectionModeOption?

    func update(
        mode: MinimuxerConnectionModeOption,
        remoteServerIP: String,
        overridePeerIP: String
    ) {
        lock.lock()
        defer { lock.unlock() }
        self.modeOption = mode
        self.remoteServerIP = remoteServerIP.trimmingCharacters(in: .whitespacesAndNewlines)
        self.overridePeerIP = overridePeerIP.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    func snapshot() -> (mode: MinimuxerConnectionModeOption, remoteServerIP: String, overridePeerIP: String) {
        lock.lock()
        defer { lock.unlock() }
        return (modeOption, remoteServerIP, overridePeerIP)
    }

    func markStarted(pairingContent: String, mode: MinimuxerConnectionModeOption) {
        lock.lock()
        defer { lock.unlock() }
        self.lastStartedPairingContent = pairingContent
        self.lastStartedMode = mode
    }

    func clearStartedState() {
        lock.lock()
        defer { lock.unlock() }
        self.lastStartedPairingContent = nil
        self.lastStartedMode = nil
    }

    func needsRestart(for pairingContent: String, mode: MinimuxerConnectionModeOption) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return lastStartedPairingContent != pairingContent || lastStartedMode != mode
    }
}

struct MinimuxerInstaller: Sendable {
    enum PairingKind: String, Sendable, Equatable {
        case lockdown
        case rppairing

        var displayName: String {
            switch self {
            case .lockdown:
                return "Lockdown"
            case .rppairing:
                return "RemotePairing"
            }
        }
    }

    struct PairingSummary: Sendable, Equatable {
        let protocolType: PairingKind
        let udid: String
        let sourceDescription: String
        let rawContent: String
        let isSavedInApp: Bool

        var protocolDisplayName: String {
            protocolType.displayName
        }
    }

    private static let savedFileName = "pairing.mobiledevicepairing"

    private static func pairingDirectory(in appSupportDir: URL) -> URL {
        let dir = appSupportDir.appendingPathComponent("Pairing", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static func savedPairingFileURL(in appSupportDir: URL) -> URL {
        pairingDirectory(in: appSupportDir).appendingPathComponent(savedFileName)
    }

    static func detectDeviceUDID(storageDirectory: URL, appSupportDir: URL? = nil) -> String {
        if let handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY),
           let sym = dlsym(handle, "MGCopyAnswer") {
            typealias MGCopyAnswerFn = @convention(c) (CFString) -> Unmanaged<CFTypeRef>?
            let fn = unsafeBitCast(sym, to: MGCopyAnswerFn.self)
            if let value = fn("UniqueDeviceID" as CFString)?.takeRetainedValue() as? String {
                let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    return trimmed
                }
            }
        }
        if let appSupportDir,
           let summary = loadPairingFile(appSupportDir: appSupportDir),
           !summary.udid.isEmpty,
           summary.udid != "RemotePairing" {
            return summary.udid
        }
        return AnisetteDeviceIdentity.current(storageDirectory: storageDirectory).deviceID
    }

    static func parsePairingInfo(from content: String) throws -> (protocolType: PairingKind, udid: String) {
        guard let data = content.data(using: .utf8) ?? content.data(using: .isoLatin1),
              let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            throw MinimuxerInstallerError.invalidPairingFile("Không đọc được plist.")
        }

        let lockdownKeys = [
            "WiFiMACAddress", "SystemBUID", "RootPrivateKey", "HostPrivateKey",
            "HostID", "RootCertificate", "UDID", "EscrowBag",
            "HostCertificate", "DeviceCertificate"
        ]
        if lockdownKeys.allSatisfy({ plist[$0] != nil }) {
            let udid = (plist["UDID"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return (.lockdown, udid)
        }

        let rpKeys = ["private_key", "public_key", "identifier"]
        if rpKeys.allSatisfy({ plist[$0] != nil }) {
            let udid = (plist["UDID"] as? String)
                ?? (plist["identifier"] as? String)
                ?? "RemotePairing"
            return (.rppairing, udid)
        }

        throw MinimuxerInstallerError.invalidPairingFile("Thiếu khoá Lockdown hoặc RemotePairing bắt buộc.")
    }

    static func importPairingFile(from url: URL, appSupportDir: URL) throws -> PairingSummary {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        let data = try Data(contentsOf: url)
        guard let content = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
            throw MinimuxerInstallerError.invalidPairingFile("Không đọc được nội dung UTF-8/Latin1.")
        }
        let parsed = try parsePairingInfo(from: content)
        let destURL = savedPairingFileURL(in: appSupportDir)
        try content.write(to: destURL, atomically: true, encoding: .utf8)
        MinimuxerRuntimeConfig.shared.clearStartedState()
        return PairingSummary(
            protocolType: parsed.protocolType,
            udid: parsed.udid,
            sourceDescription: "Đã lưu (\(url.lastPathComponent))",
            rawContent: content,
            isSavedInApp: true
        )
    }

    static func deleteSavedPairingFile(appSupportDir: URL) {
        let destURL = savedPairingFileURL(in: appSupportDir)
        try? FileManager.default.removeItem(at: destURL)
        MinimuxerRuntimeConfig.shared.clearStartedState()
    }

    static func loadPairingFile(appSupportDir: URL) -> PairingSummary? {
        let savedURL = savedPairingFileURL(in: appSupportDir)
        if let content = try? String(contentsOf: savedURL, encoding: .utf8),
           !content.isEmpty,
           let parsed = try? parsePairingInfo(from: content) {
            return PairingSummary(
                protocolType: parsed.protocolType,
                udid: parsed.udid,
                sourceDescription: "Đã lưu trong app",
                rawContent: content,
                isSavedInApp: true
            )
        }

        // When running with non-sandboxed entitlements, auto-discover existing device pairing files.
        for candidateURL in discoverDevicePairingCandidates() {
            if let data = try? Data(contentsOf: candidateURL),
               let content = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1),
               let parsed = try? parsePairingInfo(from: content) {
                return PairingSummary(
                    protocolType: parsed.protocolType,
                    udid: parsed.udid,
                    sourceDescription: "Tự nhận diện (\(candidateURL.lastPathComponent))",
                    rawContent: content,
                    isSavedInApp: false
                )
            }
        }
        return nil
    }

    private static func discoverDevicePairingCandidates() -> [URL] {
        let fm = FileManager.default
        var found: [URL] = []

        let appGroupBase = "/private/var/mobile/Containers/Shared/AppGroup"
        if let groups = try? fm.contentsOfDirectory(atPath: appGroupBase) {
            for group in groups {
                let fpDir = URL(fileURLWithPath: appGroupBase)
                    .appendingPathComponent(group, isDirectory: true)
                    .appendingPathComponent("File Provider Storage", isDirectory: true)
                if let items = try? fm.contentsOfDirectory(at: fpDir, includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles]) {
                    found.append(contentsOf: items.filter {
                        $0.pathExtension.lowercased() == "mobiledevicepairing"
                    })
                }
            }
        }

        let appDataBase = "/private/var/mobile/Containers/Data/Application"
        if let containers = try? fm.contentsOfDirectory(atPath: appDataBase) {
            for container in containers {
                let docsDir = URL(fileURLWithPath: appDataBase)
                    .appendingPathComponent(container, isDirectory: true)
                    .appendingPathComponent("Documents", isDirectory: true)
                if let items = try? fm.contentsOfDirectory(at: docsDir, includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles]) {
                    found.append(contentsOf: items.filter {
                        let name = $0.lastPathComponent.lowercased()
                        return name.hasSuffix(".mobiledevicepairing") || name == "pairingfile.plist"
                    })
                }
            }
        }

        return found.sorted { a, b in
            let da = (try? fm.attributesOfItem(atPath: a.path)[.modificationDate] as? Date) ?? .distantPast
            let db = (try? fm.attributesOfItem(atPath: b.path)[.modificationDate] as? Date) ?? .distantPast
            return da > db
        }
    }

    private static func bindConnectionConfig() async {
        let runtime = MinimuxerRuntimeConfig.shared
        let binding = ConnectionConfigBinding(
            setTunnelIfaceIp: { _ in },
            setTunnelPeerIp: { _ in },
            setTunnelPeerSubnetMask: { _ in },
            setTunnelPeerReachable: { _ in },
            setTunnelIfaceSubnetMask: { _ in },
            getRemoteServerIp: { runtime.snapshot().remoteServerIP },
            setRemoteReachable: { _ in },
            getOverrideTunnelPeerIp: { runtime.snapshot().overridePeerIP },
            setOverrideTunnelPeerReachable: { _ in },
            getConnectionMode: { runtime.snapshot().mode.minimuxerMode }
        )
        await Minimuxer.shared.core.bindConnectionConfig(binding)
    }

    private static func ensureStartedAndReady(
        pairingContent: String,
        documentsDir: URL
    ) async throws {
        let runtime = MinimuxerRuntimeConfig.shared
        let snap = runtime.snapshot()

        Minimuxer.shared.set(MinimuxerParams(backend: .idevice))
        Minimuxer.shared.core.setLogging(false)
        await bindConnectionConfig()

        let needRestart = runtime.needsRestart(for: pairingContent, mode: snap.mode)
        if !needRestart && Minimuxer.shared.core.isPairingFileLoaded {
            if case .success(true) = await Minimuxer.shared.core.isReady(withNetworkCheck: false, withDDIMountCheck: false) {
                return
            }
        }

        if Minimuxer.shared.core.isPairingFileLoaded {
            try? await Minimuxer.shared.core.stop()
        }

        do {
            try await Minimuxer.shared.core.start(
                pairingFile: pairingContent,
                mountPath: documentsDir.path,
                preferred: nil
            )
        } catch let err as MinimuxerError {
            runtime.clearStartedState()
            throw MinimuxerInstallerError.minimuxerError(err)
        }

        let ready = await Minimuxer.shared.core.isReady(withNetworkCheck: false, withDDIMountCheck: false)
        if case .failure(let err) = ready {
            runtime.clearStartedState()
            throw MinimuxerInstallerError.minimuxerError(err)
        }

        runtime.markStarted(pairingContent: pairingContent, mode: snap.mode)
    }

    static func testConnection(appSupportDir: URL, documentsDir: URL) async throws -> String {
        guard let pairing = loadPairingFile(appSupportDir: appSupportDir) else {
            throw MinimuxerInstallerError.missingPairingFile
        }
        try await ensureStartedAndReady(pairingContent: pairing.rawContent, documentsDir: documentsDir)
        do {
            let udid = try await Minimuxer.shared.core.fetchUDID()
            return "Minimuxer sẵn sàng (\(pairing.protocolDisplayName)) — UDID: \(udid)"
        } catch let err as MinimuxerError {
            throw MinimuxerInstallerError.minimuxerError(err)
        }
    }

    private static func sanitizedStagingID(_ raw: String?) -> String {
        let trimmed = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return "com.lekhanh9.swsideload.\(String(UUID().uuidString.prefix(8)).lowercased())"
        }
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-_"))
        let scalars = trimmed.unicodeScalars.filter { allowed.contains($0) }
        let cleaned = String(String.UnicodeScalarView(scalars))
        return cleaned.isEmpty ? "com.lekhanh9.swsideload.stage" : cleaned
    }

    static func install(
        ipaURL: URL,
        bundleIDHint: String? = nil,
        appSupportDir: URL,
        documentsDir: URL,
        onProgress: (@MainActor @Sendable (String) -> Void)? = nil
    ) async throws -> String {
        guard let pairing = loadPairingFile(appSupportDir: appSupportDir) else {
            throw MinimuxerInstallerError.missingPairingFile
        }

        await onProgress?("Đang kết nối Minimuxer (\(pairing.protocolDisplayName))...")
        try await ensureStartedAndReady(pairingContent: pairing.rawContent, documentsDir: documentsDir)

        let stagingID = sanitizedStagingID(bundleIDHint)
        let ipaData = try Data(contentsOf: ipaURL, options: .mappedIfSafe)
        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(ipaData.count), countStyle: .file)

        do {
            await onProgress?("Đang gửi \(ipaURL.lastPathComponent) (\(sizeText)) qua AFC...")
            try await Minimuxer.shared.core.sendIpaAfc(bundleId: stagingID, ipaBytes: ipaData)

            await onProgress?("Đang cài đặt ứng dụng qua installation_proxy...")
            try await Minimuxer.shared.core.installIpa(bundleId: stagingID)
        } catch let err as MinimuxerError {
            throw MinimuxerInstallerError.minimuxerError(err)
        }

        return "Đã cài đặt \(ipaURL.lastPathComponent) qua Minimuxer (\(pairing.protocolDisplayName))."
    }
}
