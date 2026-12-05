import Foundation

/// Server settings for the native iOS wrapper.
///
/// The iPhone does NOT solve PQSB puzzles itself: the solver is Python/C
/// desktop code and a level-80 solve is ~6-7 billion tries. The app is a
/// client to the user's own wallet server (their PC, or a server they run
/// on their own LAN / VPN). Never point this at a public or untrusted
/// server: whoever runs that server holds the encrypted vault store.
final class ServerSettings: ObservableObject {
    @Published var serverURLString: String {
        didSet { UserDefaults.standard.set(serverURLString, forKey: "serverURL") }
    }

    static let defaultURL = "http://127.0.0.1:8765/"

    init() {
        self.serverURLString = UserDefaults.standard.string(forKey: "serverURL")
            ?? Self.defaultURL
    }

    /// Normalised URL, or nil if the stored string is not a usable http(s) URL.
    var url: URL? {
        var s = serverURLString.trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.hasPrefix("http://") && !s.hasPrefix("https://") {
            s = "http://" + s
        }
        if !s.hasSuffix("/") { s += "/" }
        return URL(string: s)
    }

    var isLocal: Bool {
        guard let host = url?.host else { return false }
        return host == "127.0.0.1" || host == "localhost"
            || host.hasPrefix("192.168.") || host.hasPrefix("10.")
            || host.hasPrefix("172.16.") || host.hasPrefix("172.17.")
            || host.hasPrefix("172.18.") || host.hasPrefix("172.19.")
            || host.hasPrefix("172.2") || host.hasPrefix("172.30.")
            || host.hasPrefix("172.31.")
    }
}
