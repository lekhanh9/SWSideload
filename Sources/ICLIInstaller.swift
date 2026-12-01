import Foundation
import Darwin
import AnisetteToolkit

enum ICLIInstallerError: LocalizedError {
    case icliNotFound
    case installFailed(exitCode: Int32, output: String)

    var errorDescription: String? {
        switch self {
        case .icliNotFound:
            return "Không tìm thấy binary 'icli' trong .jbroot-*/usr/bin hoặc /var/jb/usr/bin."
        case .installFailed(let code, let output):
            return "icli thoát với mã \(code): \(output)"
        }
    }
}

struct ICLIInstaller: Sendable {
    static func findICLIPath() -> String? {
        let fm = FileManager.default
        let appsDir = "/private/var/containers/Bundle/Application"
        if let entries = try? fm.contentsOfDirectory(atPath: appsDir) {
            let candidates = entries
                .filter { $0.hasPrefix(".jbroot-") }
                .map { "\(appsDir)/\($0)/usr/bin/icli" }
                .filter { fm.isExecutableFile(atPath: $0) }
                .sorted { a, b in
                    let da = (try? fm.attributesOfItem(atPath: a)[.modificationDate] as? Date) ?? .distantPast
                    let db = (try? fm.attributesOfItem(atPath: b)[.modificationDate] as? Date) ?? .distantPast
                    return da > db
                }
            if let first = candidates.first {
                return first
            }
        }
        for path in ["/var/jb/usr/bin/icli", "/usr/bin/icli"] {
            if fm.isExecutableFile(atPath: path) {
                return path
            }
        }
        return nil
    }

    static func detectDeviceUDID(storageDirectory: URL) -> String {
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
        return AnisetteDeviceIdentity.current(storageDirectory: storageDirectory).deviceID
    }

    static func install(ipaURL: URL, useContainer: Bool = true) async throws -> String {
        guard let icliPath = findICLIPath() else {
            throw ICLIInstallerError.icliNotFound
        }

        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    var pipeFDs: [Int32] = [0, 0]
                    guard Darwin.pipe(&pipeFDs) == 0 else {
                        throw ICLIInstallerError.installFailed(exitCode: errno, output: "pipe() failed")
                    }
                    let readFD = pipeFDs[0]
                    let writeFD = pipeFDs[1]

                    var fileActions: posix_spawn_file_actions_t?
                    posix_spawn_file_actions_init(&fileActions)
                    posix_spawn_file_actions_addclose(&fileActions, readFD)
                    posix_spawn_file_actions_adddup2(&fileActions, writeFD, STDOUT_FILENO)
                    posix_spawn_file_actions_adddup2(&fileActions, writeFD, STDERR_FILENO)
                    posix_spawn_file_actions_addclose(&fileActions, writeFD)

                    var args = [icliPath, "app", "install", ipaURL.path]
                    if useContainer {
                        args.append("--container")
                    }
                    args.append("--human")

                    var cArgs: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
                    cArgs.append(nil)
                    defer {
                        for ptr in cArgs where ptr != nil {
                            free(ptr)
                        }
                        posix_spawn_file_actions_destroy(&fileActions)
                    }

                    var pid: pid_t = 0
                    let spawnRC = posix_spawn(&pid, icliPath, &fileActions, nil, &cArgs, nil)
                    Darwin.close(writeFD)

                    if spawnRC != 0 {
                        Darwin.close(readFD)
                        throw ICLIInstallerError.installFailed(
                            exitCode: spawnRC,
                            output: String(cString: strerror(spawnRC))
                        )
                    }

                    var outputData = Data()
                    var buffer = [UInt8](repeating: 0, count: 4096)
                    while true {
                        let count = Darwin.read(readFD, &buffer, buffer.count)
                        if count > 0 {
                            outputData.append(buffer, count: count)
                        } else if count == 0 {
                            break
                        } else if errno != EINTR {
                            break
                        }
                    }
                    Darwin.close(readFD)

                    var status: Int32 = 0
                    _ = Darwin.waitpid(pid, &status, 0)
                    let exitCode = (status >> 8) & 0xFF
                    let outputText = String(decoding: outputData, as: UTF8.self)
                        .trimmingCharacters(in: .whitespacesAndNewlines)

                    if (status & 0x7F) == 0 && exitCode == 0 {
                        continuation.resume(returning: outputText.isEmpty ? "Installed successfully." : outputText)
                    } else {
                        continuation.resume(
                            throwing: ICLIInstallerError.installFailed(
                                exitCode: exitCode,
                                output: outputText.isEmpty ? "Unknown error (status=\(status))" : outputText
                            )
                        )
                    }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
