import AppKit
import CryptoKit
import Foundation
import Security

enum ProviderProtocol {
    static let appGroup = "group.earu.vigil.app"
    static let socketName = "provider.sock"
    static let tokenName = "provider.token"
    static let authAction = "vigil-provider-auth"
    static let serverLabel = "vigil-provider-server:"
    static let clientLabel = "vigil-provider-client:"
    static let maxLineBytes = 1 << 20
    static let launchTimeout: TimeInterval = 30
    // Vigil's main process, which serves the socket. The token alone does not
    // identify it: on macOS 14 any process of this user can read the group
    // container, and would then be free to answer in Vigil's place
    static let hostIdentifier = "earu.vigil.app"
    static let hostApplicationIdentifier = "HYFL5TVM3Y.earu.vigil.app"
}

enum VigilConnectionError: Error {
    case noContainer
    case notListening
    case untrustedPeer
    case handshakeFailed
    case closed
    case malformed
    case cancelled
}

final class VigilConnection: @unchecked Sendable {
    private let fd: Int32
    private var buffer = Data()

    init(socketPath: String) throws {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw VigilConnectionError.notListening }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            close(fd)
            throw VigilConnectionError.notListening
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: pathBytes) }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connected == 0 else {
            close(fd)
            throw VigilConnectionError.notListening
        }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        self.fd = fd
    }

    deinit {
        close(fd)
    }

    func interrupt() {
        shutdown(fd, SHUT_RDWR)
    }

    // Whether the peer is Vigil, asked of the kernel through the socket's
    // audit token, which names the process as it was when it accepted, so a
    // pid recycled since cannot stand in for it. SecCodeCheckValidity would
    // read the app from disk, which the sandbox refuses outside /Applications.
    // The application-identifier entitlement carries the team: the system
    // kills at launch any process that claims it without a provisioning
    // profile issued to that team for that App ID
    func peerIsHost() -> Bool {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0,
              length == socklen_t(MemoryLayout<audit_token_t>.size),
              let task = SecTaskCreateWithAuditToken(nil, token),
              let identifier = SecTaskCopySigningIdentifier(task, nil) as String?,
              let applicationIdentifier = SecTaskCopyValueForEntitlement(
                  task, "com.apple.application-identifier" as CFString, nil) as? String
        else { return false }
        return identifier == ProviderProtocol.hostIdentifier
            && applicationIdentifier == ProviderProtocol.hostApplicationIdentifier
    }

    func send(_ object: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: object)
        data.append(0x0A)
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let written = write(fd, base + offset, raw.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw VigilConnectionError.closed
                }
                offset += written
            }
        }
    }

    func receive() throws -> [String: Any] {
        var chunk = [UInt8](repeating: 0, count: 16384)
        while true {
            if let newline = buffer.firstIndex(of: 0x0A) {
                let line = Data(buffer[buffer.startIndex..<newline])
                buffer.removeSubrange(buffer.startIndex...newline)
                guard let object = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else {
                    throw VigilConnectionError.malformed
                }
                return object
            }
            guard buffer.count < ProviderProtocol.maxLineBytes else { throw VigilConnectionError.malformed }
            let count = read(fd, &chunk, chunk.count)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw VigilConnectionError.closed }
            buffer.append(contentsOf: chunk[0..<count])
        }
    }

    // Same mutual handshake as the browser proxy (electron/src/browser-socket.ts),
    // under its own labels and token
    func authenticate(token: SymmetricKey) throws {
        var nonce = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, nonce.count, &nonce) == errSecSuccess else {
            throw VigilConnectionError.handshakeFailed
        }
        let challenge = Data(nonce).base64EncodedString()
        try send(["action": ProviderProtocol.authAction, "challenge": challenge])
        let reply = try receive()
        guard reply["action"] as? String == ProviderProtocol.authAction,
              let response = reply["response"] as? String,
              let proof = Data(hex: response),
              HMAC<SHA256>.isValidAuthenticationCode(
                  proof,
                  authenticating: Data((ProviderProtocol.serverLabel + challenge).utf8),
                  using: token),
              let serverChallenge = reply["challenge"] as? String,
              !serverChallenge.isEmpty
        else { throw VigilConnectionError.handshakeFailed }
        let answer = HMAC<SHA256>.authenticationCode(
            for: Data((ProviderProtocol.clientLabel + serverChallenge).utf8),
            using: token)
        try send(["action": ProviderProtocol.authAction, "response": Data(answer).hexString])
    }

    static func readToken(at url: URL) throws -> SymmetricKey {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { throw VigilConnectionError.notListening }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0,
              (info.st_mode & S_IFMT) == S_IFREG,
              info.st_uid == getuid(),
              (info.st_mode & 0o077) == 0
        else { throw VigilConnectionError.handshakeFailed }
        var bytes = [UInt8](repeating: 0, count: 256)
        let count = read(fd, &bytes, bytes.count)
        guard count > 0,
              let text = String(bytes: bytes[0..<count], encoding: .utf8)?
                  .trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty
        else { throw VigilConnectionError.handshakeFailed }
        return SymmetricKey(data: Data(text.utf8))
    }
}

// One request to Vigil: connect (starting Vigil if it is not running),
// authenticate, send, wait for the answer. Blocking; run off the main thread
final class ProviderSession: @unchecked Sendable {
    private let lock = NSLock()
    private var connection: VigilConnection?
    private var cancelled = false

    func cancel() {
        lock.withLock {
            cancelled = true
            connection?.interrupt()
        }
    }

    func run(_ request: Data, hostApp: URL, status: @escaping @Sendable (ProviderStatus) -> Void) throws -> Data {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: ProviderProtocol.appGroup)
        else { throw VigilConnectionError.noContainer }
        let socketPath = container.appendingPathComponent(ProviderProtocol.socketName).path
        let connection = try connect(socketPath: socketPath, hostApp: hostApp, status: status)
        try lock.withLock {
            if cancelled { throw VigilConnectionError.cancelled }
            self.connection = connection
        }
        do {
            guard connection.peerIsHost() else {
                throw VigilConnectionError.untrustedPeer
            }
            try connection.authenticate(
                token: VigilConnection.readToken(at: container.appendingPathComponent(ProviderProtocol.tokenName)))
            guard let object = try JSONSerialization.jsonObject(with: request) as? [String: Any] else {
                throw VigilConnectionError.malformed
            }
            status(.waitingForApproval)
            try connection.send(object)
            let reply = try connection.receive()
            return try JSONSerialization.data(withJSONObject: reply)
        } catch {
            if lock.withLock({ cancelled }) { throw VigilConnectionError.cancelled }
            throw error
        }
    }

    private func connect(socketPath: String, hostApp: URL, status: @Sendable (ProviderStatus) -> Void) throws -> VigilConnection {
        if let connection = try? VigilConnection(socketPath: socketPath) { return connection }
        status(.launching)
        DispatchQueue.main.async {
            let configuration = NSWorkspace.OpenConfiguration()
            configuration.activates = true
            NSWorkspace.shared.openApplication(at: hostApp, configuration: configuration)
        }
        let deadline = Date().addingTimeInterval(ProviderProtocol.launchTimeout)
        while Date() < deadline {
            if lock.withLock({ cancelled }) { throw VigilConnectionError.cancelled }
            Thread.sleep(forTimeInterval: 0.25)
            if let connection = try? VigilConnection(socketPath: socketPath) { return connection }
        }
        throw VigilConnectionError.notListening
    }
}

enum ProviderStatus: Sendable {
    case launching
    case waitingForApproval
}

extension Data {
    init?(hex: String) {
        guard hex.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }

    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
