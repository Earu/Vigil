import AppKit
import AuthenticationServices
import LocalAuthentication
import os

private enum Verification {
    case verified
    case skipped
    case refused(ASExtensionError.Code)
}

@objc(VigilCredentialProviderViewController)
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private nonisolated static let log = Logger(subsystem: "earu.vigil.app.credential-provider", category: "provider")
    private let statusLabel = NSTextField(wrappingLabelWithString: "Connecting to Vigil…")
    private var session: ProviderSession?

    private var hostApp: URL {
        Bundle.main.bundleURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    override func loadView() {
        let title = NSTextField(labelWithString: "Vigil")
        title.font = .boldSystemFont(ofSize: 15)
        statusLabel.alignment = .center
        let cancel = NSButton(title: "Cancel", target: self, action: #selector(cancelPressed))
        cancel.keyEquivalent = "\u{1b}"
        let stack = NSStackView(views: [title, statusLabel, cancel])
        stack.orientation = .vertical
        stack.alignment = .centerX
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 24, bottom: 20, right: 24)
        stack.translatesAutoresizingMaskIntoConstraints = false
        let root = NSView()
        root.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: root.topAnchor),
            stack.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            root.widthAnchor.constraint(equalToConstant: 360),
        ])
        view = root
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        let request: [String: Any] = [
            "action": "passkey-get",
            "rpId": requestParameters.relyingPartyIdentifier,
            "clientDataHash": requestParameters.clientDataHash.base64EncodedString(),
            "allowCredentials": requestParameters.allowedCredentials.map { $0.base64EncodedString() },
        ]
        forward(
            request,
            verification: requestParameters.userVerificationPreference,
            reason: "use a passkey for \(requestParameters.relyingPartyIdentifier)"
        ) { reply in
            guard let credentialID = Self.bytes(reply["credentialId"]),
                  let userHandle = Self.bytes(reply["userHandle"]),
                  let authenticatorData = Self.bytes(reply["authenticatorData"]),
                  let signature = Self.bytes(reply["signature"])
            else { return self.fail(.failed) }
            self.extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
                userHandle: userHandle,
                relyingParty: requestParameters.relyingPartyIdentifier,
                signature: signature,
                clientDataHash: requestParameters.clientDataHash,
                authenticatorData: authenticatorData,
                credentialID: credentialID))
        }
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity
        else { return fail(.failed) }
        var message: [String: Any] = [
            "action": "passkey-register",
            "rpId": identity.relyingPartyIdentifier,
            "userName": identity.userName,
            "userHandle": identity.userHandle.base64EncodedString(),
            "clientDataHash": request.clientDataHash.base64EncodedString(),
            "algorithms": request.supportedAlgorithms.map { $0.rawValue },
        ]
        if #available(macOS 15.0, *) {
            message["excludeCredentials"] = (request.excludedCredentials ?? []).map {
                $0.credentialID.base64EncodedString()
            }
        }
        forward(
            message,
            verification: request.userVerificationPreference,
            reason: "save a passkey for \(identity.relyingPartyIdentifier)"
        ) { reply in
            guard let credentialID = Self.bytes(reply["credentialId"]),
                  let attestationObject = Self.bytes(reply["attestationObject"])
            else { return self.fail(.failed) }
            self.extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(
                relyingParty: identity.relyingPartyIdentifier,
                clientDataHash: request.clientDataHash,
                credentialID: credentialID,
                attestationObject: attestationObject))
        }
    }

    @objc private func cancelPressed() {
        if let session {
            session.cancel()
        } else {
            fail(.userCanceled)
        }
    }

    private func forward(
        _ request: [String: Any],
        verification: ASAuthorizationPublicKeyCredentialUserVerificationPreference,
        reason: String,
        then complete: @escaping ([String: Any]) -> Void
    ) {
        let session = ProviderSession()
        self.session = session
        let hostApp = self.hostApp
        let status: @Sendable (ProviderStatus) -> Void = { [weak self] status in
            DispatchQueue.main.async { self?.show(status) }
        }
        Task {
            var message = request
            switch await Self.verifyUser(verification, reason: reason) {
            case .verified: message["userVerified"] = true
            case .skipped: message["userVerified"] = false
            case .refused(let code):
                self.session = nil
                return fail(code)
            }
            guard let body = try? JSONSerialization.data(withJSONObject: message) else { return fail(.failed) }
            let result = await Self.perform(session, body: body, hostApp: hostApp, status: status)
            self.session = nil
            switch result {
            case .success(let data):
                guard let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    return fail(.failed)
                }
                if let error = reply["error"] as? String { return fail(Self.code(for: error)) }
                complete(reply)
            case .failure(VigilConnectionError.cancelled):
                fail(.userCanceled)
            case .failure(let error):
                Self.log.error("Request failed: \(String(describing: error), privacy: .public)")
                fail(.failed)
            }
        }
    }

    // Touch ID or the device password, unless the site asked for no
    // verification. Vigil sets the UV flag only when this ran, so a site that
    // requires it gets a real check rather than the click in Vigil's dialog.
    // A Mac that can do neither still serves a site that merely prefers it
    private nonisolated static func verifyUser(
        _ preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference,
        reason: String
    ) async -> Verification {
        if preference == .discouraged { return .skipped }
        let context = LAContext()
        var unavailable: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &unavailable) else {
            return preference == .required ? .refused(.failed) : .skipped
        }
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            return .verified
        } catch let error as LAError where [.userCancel, .systemCancel, .appCancel].contains(error.code) {
            return .refused(.userCanceled)
        } catch {
            log.error("User verification failed: \(String(describing: error), privacy: .public)")
            return .refused(.failed)
        }
    }

    private nonisolated static func perform(
        _ session: ProviderSession,
        body: Data,
        hostApp: URL,
        status: @escaping @Sendable (ProviderStatus) -> Void
    ) async -> Result<Data, Error> {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: Result { try session.run(body, hostApp: hostApp, status: status) })
            }
        }
    }

    private func show(_ status: ProviderStatus) {
        switch status {
        case .launching: statusLabel.stringValue = "Starting Vigil…"
        case .waitingForApproval: statusLabel.stringValue = "Approve the request in Vigil."
        }
    }

    private func fail(_ code: ASExtensionError.Code) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private static func code(for error: String) -> ASExtensionError.Code {
        switch error {
        case "cancelled": return .userCanceled
        case "no-match": return .credentialIdentityNotFound
        case "excluded":
            if #available(macOS 15.0, *) { return .matchedExcludedCredential }
            return .failed
        default: return .failed
        }
    }

    private static func bytes(_ value: Any?) -> Data? {
        guard let text = value as? String else { return nil }
        return Data(base64Encoded: text)
    }
}
