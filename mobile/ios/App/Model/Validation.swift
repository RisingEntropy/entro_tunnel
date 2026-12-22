import Foundation

/// Input checks. Each returns a message for the user, or nil when valid.
enum Validation {
    static func isIPv4(_ text: String) -> Bool {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            // No leading zeros: some parsers read them as octal, the core rejects them.
            (1...3).contains(part.count) && part.allSatisfy(\.isASCIIDigit)
                && Int(part)! <= 255 && (part.count == 1 || part.first != "0")
        }
    }

    static func isIPv6(_ text: String) -> Bool {
        var address = in6_addr()
        return !text.contains("%") && inet_pton(AF_INET6, text, &address) == 1
    }

    static func isDomain(_ text: String) -> Bool {
        let name = text.hasSuffix(".") ? text.dropLast() : Substring(text)
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard !name.isEmpty, name.count <= 253, let last = labels.last else { return false }
        // An all-numeric last label is a mistyped address, not a domain.
        guard !last.allSatisfy(\.isASCIIDigit) else { return false }
        return labels.allSatisfy { label in
            (1...63).contains(label.count) && label.first != "-" && label.last != "-"
                && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }
    }

    static func host(_ text: String) -> String? {
        if text.isEmpty { return String(localized: "Enter the server's address.") }
        if isIPv4(text) || isIPv6(text) || isDomain(text) { return nil }
        return String(localized: "Enter a domain name or an IP address, without a scheme or port.")
    }

    static func port(_ text: String) -> String? {
        guard text.allSatisfy(\.isASCIIDigit), let port = UInt16(text), port > 0 else {
            return String(localized: "Enter a port from 1 to 65535.")
        }
        return nil
    }

    static func token(_ text: String) -> String? {
        text.isEmpty ? String(localized: "Enter the token of this device.") : nil
    }

    /// Only TCP uses the PSK; TLS secures the other transports.
    static func psk(_ text: String, transport: Transport) -> String? {
        guard transport == .tcp else { return nil }
        if text.isEmpty { return String(localized: "TCP + Noise needs the server's PSK.") }
        return Core.isValidPSK(text) ? nil : String(localized: "The PSK must be 32 bytes in base64 (44 characters).")
    }

    static func problem(with server: ServerEntry) -> String? {
        host(server.host) ?? port(String(server.port)) ?? token(server.token)
            ?? psk(server.noisePSK, transport: server.transport)
    }

    static func name(_ text: String, taken: Set<String>) -> String? {
        if text.isEmpty { return String(localized: "Enter a name.") }
        return taken.contains(text) ? String(localized: "This name is already in use.") : nil
    }

    static func chainProblem(_ hops: [ServerEntry]) -> String? {
        guard let late = hops.dropFirst().first(where: { $0.transport == .quic }) else { return nil }
        return String(localized: "\(late.name) uses QUIC, which only works as the first hop.")
    }

    static func ruleTarget(_ text: String) -> String? {
        if text.isEmpty { return String(localized: "Enter a domain, an IP address or a range.") }
        if text.contains("://") { return String(localized: "Enter only the domain, without https:// or a path.") }
        if text.contains("*") { return String(localized: "Wildcards are not supported. Add each domain separately.") }
        if let slash = text.firstIndex(of: "/") {
            let address = String(text[..<slash]), prefix = text[text.index(after: slash)...]
            let limit = isIPv4(address) ? 32 : isIPv6(address) ? 128 : -1
            if !prefix.isEmpty, prefix.allSatisfy(\.isASCIIDigit), let bits = Int(prefix), bits <= limit { return nil }
            return String(localized: "This is not a valid range. Example: 192.168.0.0/16")
        }
        if isIPv4(text) || isIPv6(text) || isDomain(text) { return nil }
        return String(localized: "This is not a valid domain or IP address.")
    }
}

private extension Character {
    var isASCIIDigit: Bool { ("0"..."9").contains(self) }
}

extension String {
    var trimmed: String { trimmingCharacters(in: .whitespacesAndNewlines) }
}
