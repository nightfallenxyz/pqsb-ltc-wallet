import SwiftUI

struct ContentView: View {
    @StateObject private var settings = ServerSettings()
    @State private var showingSettings = false
    @State private var isLoading = true
    @State private var loadError: String?
    @State private var reloadToken = 0

    var body: some View {
        NavigationView {
            ZStack {
                if let url = settings.url {
                    WalletWebView(url: url, reloadToken: reloadToken, isLoading: $isLoading, loadError: $loadError)
                        .ignoresSafeArea(edges: .bottom)
                    if isLoading {
                        ProgressView("Connecting to wallet server…")
                            .padding()
                            .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                    }
                    if let error = loadError {
                        VStack(spacing: 12) {
                            Text("Could not reach the wallet server")
                                .font(.headline)
                            Text(error)
                                .font(.caption)
                                .foregroundColor(.secondary)
                                .multilineTextAlignment(.center)
                            Text("Check the server is running on your PC (python3 web/server.py) and that this phone is on the same network / VPN, then check Settings → Server URL.")
                                .font(.caption)
                                .multilineTextAlignment(.center)
                            Button("Open Settings") { showingSettings = true }
                                .buttonStyle(.borderedProminent)
                        }
                        .padding()
                        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                        .padding()
                    }
                } else {
                    VStack(spacing: 12) {
                        Text("No valid server URL")
                            .font(.headline)
                        Text("Set your wallet server address in Settings. It must be your own server — never a public or untrusted one.")
                            .font(.caption)
                            .multilineTextAlignment(.center)
                        Button("Open Settings") { showingSettings = true }
                            .buttonStyle(.borderedProminent)
                    }
                    .padding()
                }
            }
            .navigationTitle("PQSB Wallet")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Settings") { showingSettings = true }
                }
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Reload") { reloadToken += 1 }
                }
            }
            .sheet(isPresented: $showingSettings) {
                SettingsView(settings: settings)
            }
        }
        .navigationViewStyle(.stack)
    }
}

struct SettingsView: View {
    @ObservedObject var settings: ServerSettings
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("Wallet server")) {
                    TextField("http://127.0.0.1:8765/", text: $settings.serverURLString)
                        .keyboardType(.URL)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Text("Default is your PC's local server. On your iPhone, use your PC's LAN address, e.g. http://192.168.1.20:8765/ — 127.0.0.1 on the phone means the phone itself, not your PC.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    if !settings.isLocal {
                        Label("This is not a local address. Only use a server you run and trust — whoever runs it holds your encrypted vault store.", systemImage: "exclamationmark.triangle")
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                }
                Section(header: Text("About this app")) {
                    Text("Quantum-resistant, PQSB level 80 — not uncrackable, not quantum-proof, not ECDSA-free. Every send is a level-80 PQSB spend, solved on your server (~7–13 min). Experimental, unaudited — do not trust it with coins you cannot afford to lose. Loss of your encrypted vault backup = funds locked forever. There is no seed phrase and no password recovery.")
                        .font(.caption)
                    Text("The iPhone does not solve PQSB puzzles itself. Solving is CPU-heavy desktop code; the phone is a client to your own server.")
                        .font(.caption)
                }
                Section {
                    Button("Done") { dismiss() }
                }
            }
            .navigationTitle("Settings")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

struct ContentView_Previews: PreviewProvider {
    static var previews: some View {
        ContentView()
    }
}
