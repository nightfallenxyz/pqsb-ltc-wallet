import SwiftUI
import CoreImage

/// Litecoin blue, used as the app accent.
private let litecoinBlue = Color(red: 0.20, green: 0.36, blue: 0.61)

/// QR code image for a receive address, generated on-device with
/// CoreImage — no network, no library.
func qrImage(for string: String) -> UIImage? {
    guard let data = string.data(using: .utf8),
          let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
    filter.setValue(data, forKey: "inputMessage")
    filter.setValue("M", forKey: "inputCorrectionLevel")
    guard let output = filter.outputImage else { return nil }
    let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
    let context = CIContext()
    guard let cg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
    return UIImage(cgImage: cg)
}

func shortAddress(_ address: String) -> String {
    guard address.count > 16 else { return address }
    return "\(address.prefix(8))…\(address.suffix(6))"
}

func shortTxid(_ txid: String) -> String {
    guard txid.count > 16 else { return txid }
    return "\(txid.prefix(8))…\(txid.suffix(6))"
}

// MARK: - App root

struct ContentView: View {
    @StateObject private var model = WalletModel()
    @StateObject private var solver = SolveEngine()

    var body: some View {
        Group {
            if model.isUnlocked {
                MainTabs(model: model, solver: solver)
            } else {
                LockView(model: model)
            }
        }
    }
}

// MARK: - Lock screen

struct LockView: View {
    @ObservedObject var model: WalletModel
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var busy = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 20) {
                    VStack(spacing: 8) {
                        Text("Litecoin")
                            .font(.system(size: 34, weight: .bold))
                        Text("Quantum-resistant wallet")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                        Text("PQSB level 80 • solved on this phone")
                            .font(.caption)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(litecoinBlue.opacity(0.12), in: Capsule())
                            .foregroundColor(litecoinBlue)
                    }
                    .padding(.top, 32)
                    VStack(spacing: 12) {
                        if model.storeExists() {
                            SecureField("Password", text: $password)
                                .textFieldStyle(.roundedBorder)
                                .textContentType(.password)
                            Button("Unlock") {
                                busy = true
                                if model.unlock(password: password) { password = "" }
                                busy = false
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(litecoinBlue)
                            .controlSize(.large)
                            .disabled(password.isEmpty || busy)
                            if model.faceIDAvailable {
                                // One tap, one prompt: the button is
                                // disabled while an attempt is in flight,
                                // and a failed attempt never re-prompts
                                // on its own — the password field below
                                // is always there as the fallback.
                                // This reads the model's cached flag,
                                // never Keychain.hasDerivedKey() inline:
                                // calling that in the body ran a
                                // biometric Keychain query on every
                                // re-render, so every keystroke in the
                                // password field prompted Face ID, and
                                // the stray prompts broke the real
                                // unlock attempt too.
                                Button {
                                    Task {
                                        if await model.unlockWithFaceID() { password = "" }
                                        else { model.lastError = "Face ID unlock failed. Use your password." }
                                    }
                                } label: {
                                    if model.faceIDInFlight {
                                        ProgressView()
                                    } else {
                                        Text("Unlock with Face ID")
                                    }
                                }
                                .buttonStyle(.bordered)
                                .disabled(model.faceIDInFlight)
                            }
                        } else {
                            Text("Create your wallet. Choose a password — it encrypts everything on this phone.")
                                .font(.subheadline)
                                .foregroundColor(.secondary)
                                .multilineTextAlignment(.center)
                            SecureField("Password (8+ characters)", text: $password)
                                .textFieldStyle(.roundedBorder)
                                .textContentType(.newPassword)
                            SecureField("Repeat password", text: $confirmPassword)
                                .textFieldStyle(.roundedBorder)
                                .textContentType(.newPassword)
                            Button("Create wallet") {
                                guard password == confirmPassword else {
                                    model.lastError = "Passwords do not match."
                                    return
                                }
                                busy = true
                                if model.unlock(password: password) { password = ""; confirmPassword = "" }
                                busy = false
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(litecoinBlue)
                            .controlSize(.large)
                            .disabled(password.count < 8 || password != confirmPassword || busy)
                        }
                        if let error = model.lastError {
                            Text(error).foregroundColor(.red).font(.callout)
                        }
                    }
                    .padding()
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 16))
                    VStack(spacing: 8) {
                        Text("Losing your password locks your funds forever. There is no recovery, no seed phrase, and no support that can get them back. Write the password down and keep it somewhere safe.")
                            .font(.callout)
                            .foregroundColor(.secondary)
                        Text("Experimental software. PQSB is unaudited research with no machine-checked proof. It is quantum-resistant, not uncrackable, and it still uses ECDSA checks inside the puzzle. Never put in more than you can afford to lose.")
                            .font(.callout)
                            .foregroundColor(.secondary)
                    }
                }
                .padding()
            }
            .navigationTitle("PQSB Wallet")
            .navigationBarTitleDisplayMode(.inline)
        }
        // Refresh the cached Face ID flag ONCE when the lock screen
        // appears. onAppear does not re-run on keystrokes or body
        // re-renders, so typing the password never prompts Face ID.
        .onAppear { model.refreshFaceIDAvailability() }
    }
}

// MARK: - Main tabs

struct MainTabs: View {
    @ObservedObject var model: WalletModel
    @ObservedObject var solver: SolveEngine
    @Environment(\.scenePhase) private var scenePhase
    @State private var selectedTab = 0

    var body: some View {
        TabView(selection: $selectedTab) {
            HomeView(model: model, selectedTab: $selectedTab)
                .tabItem { Label("Home", systemImage: "house") }
                .tag(0)
            SendView(model: model, solver: solver)
                .tabItem { Label("Send", systemImage: "paperplane") }
                .tag(1)
            ReceiveView(model: model)
                .tabItem { Label("Receive", systemImage: "qrcode") }
                .tag(2)
            SettingsView(model: model)
                .tabItem { Label("Settings", systemImage: "gearshape") }
                .tag(3)
        }
        // Auto vault management, foreground leg: every time the app
        // comes to the foreground, re-check every vault against the
        // explorer. Background tasks do the same while the app is
        // suspended, but iOS decides their schedule — foreground is
        // the reliable one.
        .onChange(of: scenePhase) { phase in
            if phase == .active {
                Task { await model.refreshBalances() }
            }
        }
    }
}

// MARK: - Home

struct HomeView: View {
    @ObservedObject var model: WalletModel
    @Binding var selectedTab: Int

    /// Recent activity, newest first: sends from history, receives
    /// from funded vaults (funding txid). Receives carry no date —
    /// the vault's creation date is not the funding date — so the row
    /// shows the funding txid instead.
    private var activity: [ActivityRow] {
        var rows: [ActivityRow] = model.store.history.map {
            ActivityRow(date: $0.date, title: "Sent", amount: -$0.amountLitoshis, txid: $0.txid, isSend: true)
        }
        for vault in model.networkVaults where vault.fundingTxid != nil && (vault.fundingAmount ?? 0) > 0 && !vault.isSpent {
            rows.append(ActivityRow(date: nil, title: "Received", amount: vault.fundingAmount ?? 0,
                                    txid: vault.fundingTxid!, isSend: false))
        }
        return rows.sorted { ($0.date ?? .distantPast) > ($1.date ?? .distantPast) }
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    // Balance card — one balance, nothing else.
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Balance")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                        Text(LTC.format(model.confirmedBalance))
                            .font(.system(size: 44, weight: .bold, design: .rounded))
                            .lineLimit(1)
                            .minimumScaleFactor(0.6)
                        if let price = model.ltcPriceUSD {
                            let usd = Double(model.confirmedBalance) / 100_000_000 * price
                            Text("≈ $\(usd, specifier: "%.2f")")
                                .font(.title3)
                                .foregroundColor(.secondary)
                        }
                        if model.unconfirmedBalance > 0 {
                            Text("Pending: \(LTC.format(model.unconfirmedBalance))")
                                .font(.callout)
                                .foregroundColor(.orange)
                        }
                        HStack(spacing: 6) {
                            Text(model.network.displayName)
                            Text("•")
                            Text("Quantum-resistant • PQSB level 80")
                        }
                        .font(.caption)
                        .foregroundColor(.secondary)
                    }
                    .padding()
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 20))

                    HStack(spacing: 12) {
                        Button {
                            selectedTab = 1
                        } label: {
                            Label("Send", systemImage: "paperplane.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(litecoinBlue)
                        .controlSize(.large)
                        Button {
                            selectedTab = 2
                        } label: {
                            Label("Receive", systemImage: "qrcode")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                    }

                    if !model.retiredVaultsWithIncoming.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("⚠ Funds sent to a retired address")
                                .font(.callout).bold()
                                .foregroundColor(.red)
                            ForEach(model.retiredVaultsWithIncoming) { vault in
                                Text("\(LTC.format(vault.retiredIncomingAmount ?? 0)) arrived at \(shortAddress(vault.address)) after it was spent. It is not in your balance — do not send more to that address.")
                                    .font(.callout)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .padding()
                        .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 16))
                    }

                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Recent activity")
                                .font(.headline)
                            Spacer()
                            NavigationLink("See all") { HistoryView(model: model) }
                                .font(.callout)
                        }
                        if activity.isEmpty {
                            Text("No transactions yet. Tap Receive to get your first address.")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        }
                        ForEach(activity.prefix(5)) { row in
                            HStack {
                                Image(systemName: row.isSend ? "arrow.up.circle.fill" : "arrow.down.circle.fill")
                                    .foregroundColor(row.isSend ? .secondary : .green)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(row.title)
                                        .font(.callout).bold()
                                    Text(shortTxid(row.txid))
                                        .font(.system(.caption, design: .monospaced))
                                        .foregroundColor(.secondary)
                                }
                                Spacer()
                                Text("\(row.amount < 0 ? "−" : "+")\(LTC.format(abs(row.amount)))")
                                    .font(.callout).bold()
                                    .foregroundColor(row.isSend ? .primary : .green)
                            }
                            .padding(.vertical, 6)
                            Divider()
                        }
                    }

                    if let last = model.store.lastBackgroundRefreshAt {
                        Text("Balances refresh automatically in the background. Last checked \(last, style: .relative) ago.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    } else {
                        Text("Balances refresh automatically in the background.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    if let error = model.lastError {
                        Text(error).foregroundColor(.red).font(.callout)
                    }
                }
                .padding()
            }
            .navigationTitle("Litecoin")
            .toolbar {
                Button("Refresh") {
                    Task { await model.refreshBalances() }
                }
            }
            .refreshable { await model.refreshBalances() }
            .task {
                await model.refreshBalances()
                await model.fetchPrice()
            }
            .alert("Wallet", isPresented: .constant(model.lastError != nil)) {
                Button("OK") { model.lastError = nil }
            } message: {
                Text(model.lastError ?? "")
            }
        }
    }
}

private struct ActivityRow: Identifiable {
    var id: String { txid + title }
    var date: Date?
    var title: String
    var amount: Int64
    var txid: String
    var isSend: Bool
}

// MARK: - Receive

struct ReceiveView: View {
    @ObservedObject var model: WalletModel
    @State private var copied = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 20) {
                    if let vault = model.currentReceiveVault {
                        VStack(spacing: 16) {
                            if let qr = qrImage(for: vault.address) {
                                Image(uiImage: qr)
                                    .interpolation(.none)
                                    .resizable()
                                    .scaledToFit()
                                    .frame(width: 220, height: 220)
                                    .padding()
                                    .background(Color.white, in: RoundedRectangle(cornerRadius: 16))
                            }
                            Text(vault.address)
                                .font(.system(.body, design: .monospaced))
                                .padding()
                                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
                            HStack(spacing: 12) {
                                Button(copied ? "Copied" : "Copy address") {
                                    UIPasteboard.general.string = vault.address
                                    copied = true
                                    DispatchQueue.main.asyncAfter(deadline: .now() + 2) { copied = false }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(litecoinBlue)
                                Button("New address") { model.makeNewReceiveVault() }
                                    .buttonStyle(.bordered)
                            }
                        }
                        Text("\(model.network.displayName) • a new address is made for every receive")
                            .font(.callout)
                            .foregroundColor(.secondary)
                    } else {
                        Button("Make my first address") { model.ensureFreshReceiveVault() }
                            .buttonStyle(.borderedProminent)
                            .tint(litecoinBlue)
                            .controlSize(.large)
                    }
                    if let error = model.lastError {
                        Text(error).foregroundColor(.red).font(.callout)
                    }
                    Text("Only send Litecoin to this address, on the network shown above. Sending anything else can lose funds.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                }
                .padding()
            }
            .navigationTitle("Receive")
            .onAppear {
                model.ensureFreshReceiveVault()
                Task { await model.refreshBalances() }
            }
        }
    }
}

// MARK: - Send

struct SendView: View {
    @ObservedObject var model: WalletModel
    @ObservedObject var solver: SolveEngine

    @State private var destination = ""
    @State private var amountText = ""
    @State private var phase: Phase = .form
    @State private var showConfirm = false
    @State private var pendingPlan: [VaultAllocation]?
    @State private var pendingDestination = ""
    @State private var pendingAmount: Int64 = 0
    @State private var resultMessage = ""
    @State private var failedMessage: String?
    @State private var sentResults: [SentResult] = []
    @State private var currentVaultIndex = 0
    @State private var totalVaults = 0

    enum Phase { case form, solving, broadcasting, done, failed }

    struct SentResult: Identifiable {
        var id = UUID()
        var txid: String
        var amount: Int64
    }

    private var enteredAmount: Int64? { LTC.parse(amountText) }

    private var previewPlan: [VaultAllocation]? {
        guard let amount = enteredAmount, amount > 0 else { return nil }
        return MultiVaultPlanner.plan(amount: amount, vaults: model.networkVaults)
    }

    private var maxSend: (amount: Int64, vaultCount: Int) {
        MultiVaultPlanner.maxSendable(vaults: model.networkVaults)
    }

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch phase {
                    case .form:
                        sendForm
                    case .solving:
                        solvingView
                    case .broadcasting:
                        VStack(spacing: 12) {
                            ProgressView("Broadcasting vault \(currentVaultIndex) of \(totalVaults)…")
                            if !sentResults.isEmpty {
                                Text("\(sentResults.count) of \(totalVaults) sent so far.")
                                    .font(.callout)
                                    .foregroundColor(.secondary)
                            }
                        }
                        .padding()
                    case .done:
                        doneView
                    case .failed:
                        failedView
                    }
                }
                .padding()
            }
            .navigationTitle("Send")
            .sheet(isPresented: $showConfirm) {
                if let plan = pendingPlan {
                    confirmationSheet(plan: plan)
                }
            }
        }
    }

    @ViewBuilder
    private var sendForm: some View {
        Text("Send Litecoin")
            .font(.title2).bold()
        if model.spendableVaults.isEmpty {
            if model.fundedVaults.isEmpty {
                Text("No funds yet. Receive Litecoin first, then come back here.")
                    .foregroundColor(.secondary)
            } else {
                Text("Your funds are still confirming — only confirmed vaults can be spent. Wait for a block, then come back here.")
                    .foregroundColor(.secondary)
            }
        } else {
            VStack(alignment: .leading, spacing: 12) {
                Text("To")
                    .font(.callout)
                    .foregroundColor(.secondary)
                TextField("Litecoin address", text: $destination)
                    .textFieldStyle(.roundedBorder)
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                Text("Amount")
                    .font(.callout)
                    .foregroundColor(.secondary)
                HStack {
                    TextField("0.00", text: $amountText)
                        .textFieldStyle(.roundedBorder)
                        .keyboardType(.decimalPad)
                    Button("MAX") {
                        amountText = LTC.format(maxSend.amount)
                            .replacingOccurrences(of: " LTC", with: "")
                    }
                    .buttonStyle(.bordered)
                    .tint(litecoinBlue)
                }
                Text("Available to send (confirmed): \(LTC.format(model.confirmedBalance))" +
                     (model.unconfirmedBalance > 0 ? " • Pending: \(LTC.format(model.unconfirmedBalance))" : "") +
                     (maxSend.vaultCount > 0 ? " • Max send: \(LTC.format(maxSend.amount))" : ""))
                    .font(.callout)
                    .foregroundColor(.secondary)
                if let amount = enteredAmount, amount > 0 {
                    if let plan = previewPlan {
                        let fee = Int64(plan.count) * PQSBC.fee
                        Text("Fee: \(LTC.format(fee)) (\(plan.count) vault\(plan.count == 1 ? "" : "s") × \(LTC.format(PQSBC.fee))) • You receive: \(LTC.format(amount))")
                            .font(.callout)
                            .foregroundColor(.secondary)
                    } else {
                        Text("This amount can't be sent — max send is \(LTC.format(maxSend.amount)) across \(maxSend.vaultCount) vault\(maxSend.vaultCount == 1 ? "" : "s"). Adjust the amount, or use MAX.")
                            .font(.callout)
                            .foregroundColor(.red)
                    }
                }
            }
            if ProcessInfo.processInfo.isLowPowerModeEnabled {
                Text("Low Power Mode is on. Solving is CPU-heavy and will be slower and may be paused by the system. Turn it off and plug the phone in before sending.")
                    .foregroundColor(.orange)
                    .font(.callout)
            }
            Text("Each send is a level-80 PQSB spend, solved on this phone. You can cancel before anything is broadcast — cancelling loses nothing; a vault stays funded until its transaction goes out.")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("Review send") { reviewSend() }
                .buttonStyle(.borderedProminent)
                .tint(litecoinBlue)
                .controlSize(.large)
                .disabled(destination.isEmpty || amountText.isEmpty)
            if let error = model.lastError {
                Text(error).foregroundColor(.red).font(.callout)
            }
        }
    }

    @ViewBuilder
    private func confirmationSheet(plan: [VaultAllocation]) -> some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Confirm send")
                        .font(.title2).bold()
                    VStack(alignment: .leading, spacing: 8) {
                        row(label: "To", value: shortAddress(pendingDestination))
                        row(label: "Amount", value: LTC.format(pendingAmount))
                        row(label: "Fee", value: LTC.format(Int64(plan.count) * PQSBC.fee))
                        row(label: "Total", value: LTC.format(pendingAmount))
                        row(label: "Vaults used", value: "\(plan.count) — each spent by its own PQSB transaction")
                    }
                    .padding()
                    .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 16))
                    VStack(alignment: .leading, spacing: 8) {
                        Text("How it will be sent")
                            .font(.headline)
                        ForEach(plan.indices, id: \.self) { i in
                            let alloc = plan[i]
                            Text("Vault \(i + 1): \(LTC.format(alloc.destAmount)) to the destination" +
                                 (alloc.changeAmount > 0 ? ", \(LTC.format(alloc.changeAmount)) change to a fresh vault" : ", no change") +
                                 ", fee \(LTC.format(PQSBC.fee))")
                                .font(.callout)
                                .foregroundColor(.secondary)
                        }
                    }
                    Text("Each vault is its own transaction. If one vault fails after earlier ones have gone out, those stay sent — the app shows which ones went out and which failed, and the failed vault stays funded so you can retry it. Nothing is rolled back.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                    Button("Send \(LTC.format(pendingAmount))") {
                        showConfirm = false
                        Task { await executeSend(plan: plan) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(litecoinBlue)
                    .controlSize(.large)
                    Button("Cancel") { showConfirm = false }
                        .buttonStyle(.bordered)
                        .frame(maxWidth: .infinity)
                }
                .padding()
            }
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private func row(label: String, value: String) -> some View {
        HStack {
            Text(label).foregroundColor(.secondary)
            Spacer()
            Text(value).bold()
        }
        .font(.callout)
    }

    private var solvingView: some View {
        Group {
            Text(solver.signing ? "Signing the solution…" : "Solving the PQSB puzzle on this phone")
                .font(.headline)
            Text("Vault \(currentVaultIndex) of \(totalVaults) • sequence \(solver.currentSequence)")
                .font(.callout)
                .foregroundColor(.secondary)
            if solver.resumedSolve {
                Text("Resumed from where the last attempt stopped — the app was interrupted during this send, so the solve picked up instead of starting over.")
                    .font(.callout)
                    .foregroundColor(.secondary)
            }
            ProgressView(value: solver.progress)
            Text("\(solver.searched.formatted()) / \(solver.total.formatted()) tries in this sequence")
                .font(.callout)
                .foregroundColor(.secondary)
            Text("Elapsed: \(Int(solver.elapsed))s" + (solver.triesPerSecond > 0 ? "  •  \(Int(solver.triesPerSecond / 1_000_000))M tries/s" : ""))
                .font(.callout)
                .foregroundColor(.secondary)
            if !solver.lastProgressLine.isEmpty {
                Text(solver.lastProgressLine)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Text("A real level-80 solve takes minutes, not seconds — the puzzle needs about 3.7 billion tries on average, and desktop solves took 162–806 s. Do not close the app while it solves. If it is killed, retrying the same send resumes from where it stopped. A solution the solver finds does not always pass verification — if one doesn't, the app keeps searching past it automatically, so a solve can take a little longer.")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("Cancel send") {
                solver.cancel()
            }
            .buttonStyle(.bordered)
        }
    }

    private var doneView: some View {
        Group {
            Text("Sent")
                .font(.title2).bold()
            Text(resultMessage)
            ForEach(sentResults) { result in
                VStack(alignment: .leading, spacing: 4) {
                    Text("\(LTC.format(result.amount))")
                        .font(.callout).bold()
                    Link("View on the explorer: \(shortTxid(result.txid))",
                         destination: ExplorerAPI.explorerTxURL(txid: result.txid, network: model.network))
                        .font(.callout)
                }
                .padding(.vertical, 4)
            }
            if let failed = failedMessage {
                Text(failed)
                    .foregroundColor(.orange)
                    .font(.callout)
            }
            Button("Done") {
                phase = .form
                destination = ""
                amountText = ""
                sentResults = []
                failedMessage = nil
            }
            .buttonStyle(.borderedProminent)
            .tint(litecoinBlue)
        }
    }

    private var failedView: some View {
        Group {
            Text("Send failed")
                .font(.title2).bold()
            if !sentResults.isEmpty {
                Text("These vaults DID go out — they are not rolled back:")
                    .font(.callout)
                ForEach(sentResults) { result in
                    Link("Sent \(LTC.format(result.amount)): \(shortTxid(result.txid))",
                         destination: ExplorerAPI.explorerTxURL(txid: result.txid, network: model.network))
                        .font(.callout)
                }
            }
            Text(failedMessage ?? "The send failed.")
                .foregroundColor(.red)
            Text("The vault that failed is still funded — you can retry it. Nothing was broadcast for it unless the explorer shows its transaction.")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("Back") {
                phase = .form
                sentResults = []
                failedMessage = nil
            }
            .buttonStyle(.borderedProminent)
            .tint(litecoinBlue)
        }
    }

    private func reviewSend() {
        guard let amount = LTC.parse(amountText), amount > 0,
              PQSBC.script(for: destination, network: model.network) != nil else {
            model.lastError = "Check the destination address and amount."
            return
        }
        guard let plan = MultiVaultPlanner.plan(amount: amount, vaults: model.networkVaults) else {
            let max = maxSend
            model.lastError = "This amount can't be sent. Max send is \(LTC.format(max.amount)) across \(max.vaultCount) vault\(max.vaultCount == 1 ? "" : "s") — adjust the amount, or tap MAX."
            return
        }
        pendingPlan = plan
        pendingDestination = destination
        pendingAmount = amount
        showConfirm = true
    }

    /// Run a multi-vault send: one level-80 PQSB transaction per
    /// vault, in order, each solved and broadcast before the next
    /// starts. Failure semantics, by design: a vault that already
    /// broadcast is NOT rolled back — its txid is recorded and its
    /// vault retired. A vault that fails (solve, sign, or broadcast)
    /// stops the sequence, stays funded, and is reported as failed
    /// with the reason, so the user can retry just the remainder.
    /// A change vault is created per vault before its solve, and
    /// discarded if that vault's send never broadcasts — unless the
    /// broadcast actually went out (see the outspend check below),
    /// in which case the change vault is KEPT and funded by it.
    private func executeSend(plan: [VaultAllocation]) async {
        guard let destScript = PQSBC.script(for: pendingDestination, network: model.network) else {
            model.lastError = "Check the destination address."
            return
        }
        phase = .solving
        sentResults = []
        failedMessage = nil
        totalVaults = plan.count
        for (index, alloc) in plan.enumerated() {
            currentVaultIndex = index + 1
            let vault = alloc.vault
            guard let fundingTxidHex = vault.fundingTxid,
                  let fundingTxid = Data(hex: fundingTxidHex),
                  let fundingVout = vault.fundingVout,
                  let fundingAmount = vault.fundingAmount else {
                failedMessage = "Vault \(index + 1) of \(plan.count): its funding is missing. The vaults before it, if any, already went out."
                phase = .failed
                return
            }
            // Live check against the explorer, right before solving:
            // the funding UTXO must still exist and be exactly the
            // cached value. A stale balance must never reach the solver.
            // An unreachable explorer is an outage, not changed funding.
            switch await model.validateFundingUTXO(vault) {
            case .ok:
                break
            case .changed:
                // The funding is gone. Before calling it changed,
                // check whether it was spent by this wallet's own
                // send: if a previous attempt crashed AFTER the
                // broadcast but BEFORE the spend was recorded, the
                // transaction is already out — record it as sent and
                // move on instead of failing, and never solve (or
                // broadcast) a second spend of the same vault. The
                // change vault from that attempt carries the pending
                // txid and is reconciled by the refresh at the end.
                if let txid = await alreadyBroadcastTxid(vault: vault) {
                    // The spend went out in an earlier attempt. Find
                    // THAT attempt's change vault and fund it — do
                    // not record the spend with no change vault, or
                    // the change is funded on-chain with no record in
                    // the app (spend ea7c8b1a…, Dec 6: the input vault
                    // was recorded spent, the 4,998,000-litoshi
                    // change vault never appeared).
                    let recoveredChange = await changeVaultForSpend(txid: txid, destination: pendingDestination)
                    recordBroadcast(vault: vault, changeVault: recoveredChange, alloc: alloc, txid: txid, index: index)
                    sentResults.append(SentResult(txid: txid, amount: alloc.destAmount))
                    continue
                }
                await model.refreshBalances()
                failedMessage = "Vault \(index + 1) of \(plan.count): its funding changed — balances were refreshed. Retry the send; the vaults before it, if any, already went out."
                phase = .failed
                return
            case .unreachable:
                failedMessage = "Vault \(index + 1) of \(plan.count): the explorer could not be reached, so the funding could not be checked. Nothing was broadcast for this vault — check your connection and retry; the vaults before it, if any, already went out."
                phase = .failed
                return
            }
            guard let secret = model.decryptSecret(for: vault) else {
                failedMessage = "Vault \(index + 1) of \(plan.count): could not decrypt the vault. Lock and unlock the wallet and try again."
                phase = .failed
                return
            }
            // Change goes to a fresh vault, created before the spend.
            var changeVault: Vault?
            var changeScript: Data?
            if alloc.changeAmount > 0 {
                guard let created = model.createVault() else {
                    failedMessage = "Vault \(index + 1) of \(plan.count): could not create a change vault."
                    phase = .failed
                    return
                }
                changeVault = created
                changeScript = PQSBC.script(for: created.address, network: model.network)
                guard changeScript != nil else {
                    // The change vault stays in the store as an
                    // unfunded vault — it is never discarded here.
                    // Deleting unfunded change vaults is how change
                    // was lost (Dec 6); an orphan costs nothing and
                    // the refresh reconciles it if funds ever arrive.
                    failedMessage = "Vault \(index + 1) of \(plan.count): could not build the change address."
                    phase = .failed
                    return
                }
            }
            let limits = vault.effectiveLimits
            let templateKey = "\(vault.id.uuidString)-\(pendingDestination)-\(alloc.destAmount)-\(alloc.changeAmount)-\(changeVault?.address ?? "nochange")"
            // One job per sequence number; real level 80 needs ~3.7B
            // tries against 2^29 per sequence, so the solver advances
            // through sequences until a HIT signs (see SolveEngine).
            let result = await solver.solveAndSignSequences(templateKey: templateKey, jobBuilder: { sequence in
                PQSBC.buildJob(secret: secret, fundingTxid: fundingTxid,
                               fundingVout: UInt32(fundingVout), fundingAmount: fundingAmount,
                               destScript: destScript, destAmount: alloc.destAmount,
                               changeScript: changeScript, changeAmount: alloc.changeAmount,
                               sequence: 0x80000000 | sequence, limits: limits)
            }) { sequence, locktime in
                let (raw, rc) = PQSBC.signSpendDetailed(secret: secret, fundingTxid: fundingTxid,
                                fundingVout: UInt32(fundingVout), fundingAmount: fundingAmount,
                                destScript: destScript, destAmount: alloc.destAmount,
                                changeScript: changeScript, changeAmount: alloc.changeAmount,
                                sequence: 0x80000000 | sequence, locktime: locktime, limits: limits)
                switch rc {
                case 0:
                    return raw.map { SignOutcome.signed($0.hexString) } ?? .failed("Signing returned success but no transaction. Nothing was broadcast; the vault is still funded.")
                case -2:
                    // The solver's HIT did not pass try_tx at this
                    // locktime (pins unmet or arrangements over the
                    // cutoff). Not a template error — skip this HIT
                    // and keep searching; see SignOutcome.
                    return .badHit
                case -3:
                    // The HIT passed try_tx but the built witness
                    // failed the C model check (or the serialised
                    // spend did not fit). Usually a per-HIT problem
                    // — one locktime's witness — so skip it and keep
                    // searching past it; the engine stops the send
                    // after a few model failures if the template
                    // itself will not sign. Nothing was broadcast;
                    // the vault is still funded.
                    return .modelFailed
                default:
                    return .failed("Signing failed (error \(rc)). Nothing was broadcast; the vault is still funded.")
                }
            }
            switch result {
            case .failure(let failure):
                // The change vault is NEVER discarded on a solve
                // failure: nothing was broadcast for this vault, so
                // the vault is a harmless unfunded record — and
                // deleting it on failure paths is what lost change
                // vaults before. The refresh leaves it unfunded.
                if failure == .cancelled && sentResults.isEmpty {
                    phase = .form
                    model.lastError = "Send cancelled. Nothing was broadcast."
                } else {
                    failedMessage = "Vault \(index + 1) of \(plan.count) \(failure == .cancelled ? "was cancelled" : "failed: \(failure.description)")" +
                        (sentResults.isEmpty ? "" : " The vaults before it already went out — see above.")
                    phase = .failed
                }
                return
            case .success(let rawHex):
                // The spend is signed. Before ANYTHING else — before
                // the post-solve re-validation, before broadcast —
                // record its txid on the change vault and save. The
                // txid is computed from the signed raw transaction
                // itself, so it is known before the broadcast call.
                // From this point on the change vault is NEVER
                // discarded: the transaction may already be on the
                // chain even if the broadcast call below throws (the
                // explorer can lag the mempool), and the next refresh
                // reconciles the pending vault against that txid. The
                // Dec 6 loss (44,985,470 litoshis to ltc1qdyr…) was a
                // change vault discarded after a broadcast that had
                // actually gone out — this ordering makes that
                // impossible: the vault is saved as pending before the
                // broadcast is even attempted.
                let pendingTxid = ExplorerAPI.txid(ofRawHex: rawHex)
                if let changeVault, let pendingTxid {
                    if let idx = model.store.vaults.firstIndex(where: { $0.id == changeVault.id }) {
                        model.store.vaults[idx].pendingFundingTxid = pendingTxid
                        model.store.vaults[idx].pendingParentTxid = fundingTxidHex
                        model.store.vaults[idx].pendingParentVout = fundingVout
                    } else {
                        // The change vault record is missing from the
                        // store (a refresh replaced the vault list, or
                        // an earlier save was lost). Re-append it from
                        // the local copy — it carries its encrypted
                        // secret — rather than letting the funding
                        // txid point at a vault that does not exist.
                        var restored = changeVault
                        restored.pendingFundingTxid = pendingTxid
                        restored.pendingParentTxid = fundingTxidHex
                        restored.pendingParentVout = fundingVout
                        model.store.vaults.append(restored)
                    }
                    model.saveStore()
                }
                // Post-solve re-validation (TOCTOU): the funding UTXO
                // must still be exactly as cached right before
                // broadcast. If it changed during the minutes-long
                // solve, the signed tx is stale — do not broadcast it.
                // The change vault stays pending (never discarded
                // here): the next refresh clears it, because the
                // pending tx will not be found on-chain and the
                // parent UTXO is still unspent.
                switch await model.validateFundingUTXO(vault) {
                case .ok:
                    break
                case .changed:
                    // Same crash-after-broadcast check as before the
                    // solve, but here the change vault for THIS
                    // attempt already carries the pending txid: if
                    // the spend went out, record it with that change
                    // vault instead of failing.
                    if let txid = await alreadyBroadcastTxid(vault: vault) {
                        recordBroadcast(vault: vault, changeVault: changeVault, alloc: alloc, txid: txid, index: index)
                        sentResults.append(SentResult(txid: txid, amount: alloc.destAmount))
                        phase = .solving
                        continue
                    }
                    // The change vault is kept (pending): its signed
                    // spend was never broadcast, so the vault is an
                    // unfunded record — never discarded. The refresh
                    // clears its pending flag because the parent UTXO
                    // is now spent by another transaction.
                    await model.refreshBalances()
                    failedMessage = "Vault \(index + 1) of \(plan.count): its funding changed during the solve — balances were refreshed. Nothing was broadcast for this vault; retry the send."
                    phase = .failed
                    return
                case .unreachable:
                    // Nothing was broadcast; the change vault stays
                    // as a pending/unfunded record, never discarded.
                    failedMessage = "Vault \(index + 1) of \(plan.count): the explorer could not be reached after the solve, so the funding could not be re-checked. Nothing was broadcast for this vault — check your connection and retry."
                    phase = .failed
                    return
                }
                phase = .broadcasting
                do {
                    let txid = try await ExplorerAPI.broadcast(rawHex: rawHex, network: model.network)
                    recordBroadcast(vault: vault, changeVault: changeVault, alloc: alloc, txid: txid, index: index)
                    sentResults.append(SentResult(txid: txid, amount: alloc.destAmount))
                    phase = .solving
                } catch {
                    // Broadcast ambiguity: both routes failed, but the
                    // transaction may still have gone out (e.g. XChain
                    // accepted it and its response was unparseable, so
                    // the litecoinspace retry failed "already in
                    // mempool"). Check the chain before reporting
                    // failure: if the funding UTXO is now spent, the
                    // spend IS out — record it as a success, keep the
                    // change vault, and never retry (a retry would
                    // conflict with the tx already out).
                    // The check is retried: the explorer can lag the
                    // mempool by seconds, and a single immediate check
                    // that misses a just-broadcast tx is what lost the
                    // Dec 6 change vault (44,985,470 litoshis to
                    // ltc1qdyr… from spend c7a93c1d…).
                    var foundTxid: String?
                    for _ in 0..<3 {
                        if let txid = await model.checkSpendBroadcast(fundingTxid: fundingTxidHex, fundingVout: fundingVout, network: model.network) {
                            foundTxid = txid
                            break
                        }
                        try? await Task.sleep(nanoseconds: 2_000_000_000)
                    }
                    if let txid = foundTxid {
                        recordBroadcast(vault: vault, changeVault: changeVault, alloc: alloc, txid: txid, index: index)
                        sentResults.append(SentResult(txid: txid, amount: alloc.destAmount))
                        phase = .solving
                        continue
                    }
                    // The broadcast failed AND the chain does not show
                    // the spend (yet). The change vault is KEPT as
                    // pending — never discarded here. If the tx turns
                    // up on-chain, the next refresh funds it from the
                    // pending txid; if it never appears and the parent
                    // UTXO is still unspent, the refresh clears the
                    // pending flag and the vault is safe to retry or
                    // discard then. Deleting it now, on a single
                    // missed outspend check, is how funds were lost.
                    failedMessage = "Vault \(index + 1) of \(plan.count): the spend was signed but the broadcast failed: \(error.localizedDescription). The chain does not show the spend yet, so the vault is still funded and the change vault is kept as pending — check again in a minute before retrying."
                    phase = .failed
                    return
                }
            }
        }
        let totalSent = sentResults.reduce(Int64(0)) { $0 + $1.amount }
        resultMessage = "Sent \(LTC.format(totalSent)) in \(sentResults.count) PQSB transaction\(sentResults.count == 1 ? "" : "s"). Change, if any, is in fresh vaults."
        phase = .done
        Task { await model.refreshBalances() }
    }

    /// If this vault's funding UTXO is already spent, return the
    /// spending transaction's id — the spend already went out. Used
    /// when the funding check says "changed": a previous attempt
    /// may have crashed after broadcast but before the spend was
    /// recorded (the Dec 6 crash: freeze at solve completion, app
    /// gone, no Sent screen). Returning the txid lets the caller
    /// record the send as a success instead of failing — or solving
    /// and broadcasting a second spend of the same vault, which
    /// would conflict with the one already out. Nil when the UTXO
    /// is still unspent or the explorer cannot be reached.
    private func alreadyBroadcastTxid(vault: Vault) async -> String? {
        guard let txid = vault.fundingTxid, let vout = vault.fundingVout else { return nil }
        return await model.checkSpendBroadcast(fundingTxid: txid, fundingVout: vout, network: vault.network)
    }

    /// Find the change vault for a spend that already went out in an
    /// earlier attempt. First by pending txid (the change vault that
    /// attempt created carries it), then by matching the spend's
    /// P2WSH outputs against vault addresses. Returns nil only when
    /// no record of the change vault exists in the store at all — in
    /// which case recordBroadcast still records the spend, and the
    /// refresh's reconcileSpendOutputs flags the unclaimed change
    /// output as unrecovered change.
    private func changeVaultForSpend(txid: String, destination: String) async -> Vault? {
        if let v = model.store.vaults.first(where: { $0.pendingFundingTxid == txid }) { return v }
        let tx: ExplorerAPI.TxInfo?
        do {
            tx = try await ExplorerAPI.fetchTx(txid: txid, network: model.network)
        } catch {
            return nil
        }
        guard let tx = tx else { return nil }
        for vout in tx.vout {
            guard vout.scriptpubkey_type == "v0_p2wsh",
                  let address = vout.scriptpubkey_address,
                  address != destination,
                  let v = model.store.vaults.first(where: { $0.address == address }) else { continue }
            return v
        }
        return nil
    }

    /// Record a broadcast spend: retire the spent vault, fund the
    /// change vault from the spend's change output, add history.
    /// Called both on a clean broadcast return and when the outspend
    /// check proves a "failed" broadcast actually went out. The
    /// funding UTXO was re-validated immediately before broadcast
    /// (see executeSend); this records the outcome.
    private func recordBroadcast(vault: Vault, changeVault: Vault?, alloc: VaultAllocation, txid: String, index: Int) {
        if let idx = model.store.vaults.firstIndex(where: { $0.id == vault.id }) {
            model.store.vaults[idx].isSpent = true
            model.store.vaults[idx].spendTxid = txid
            model.store.vaults[idx].fundingAmount = 0
        }
        if let changeVault {
            if let idx = model.store.vaults.firstIndex(where: { $0.id == changeVault.id }) {
                model.store.vaults[idx].fundingTxid = txid
                model.store.vaults[idx].fundingVout = 1
                model.store.vaults[idx].fundingAmount = alloc.changeAmount
                model.store.vaults[idx].isChange = true
                model.store.vaults[idx].fundingConfirmed = false
                model.store.vaults[idx].confirmedAmount = 0
                model.store.vaults[idx].unconfirmedAmount = alloc.changeAmount
                // The spend is now on-chain: the pending flag has done its
                // job and is cleared. (vout 1 is the change output in this
                // construction — dest is vout 0 — verified against the real
                // spends; the refresh reconciliation matches by address
                // and would correct this if it were ever wrong.)
                model.store.vaults[idx].pendingFundingTxid = nil
                model.store.vaults[idx].pendingParentTxid = nil
                model.store.vaults[idx].pendingParentVout = nil
            } else {
                // The change vault record is not in the store. Do NOT
                // silently skip it — that is how a change vault ends
                // up funded on-chain with no record in the app (spend
                // ea7c8b1a…, Dec 6). Re-append it from the local copy,
                // funded, with its encrypted secret.
                var restored = changeVault
                restored.fundingTxid = txid
                restored.fundingVout = 1
                restored.fundingAmount = alloc.changeAmount
                restored.isChange = true
                restored.fundingConfirmed = false
                restored.confirmedAmount = 0
                restored.unconfirmedAmount = alloc.changeAmount
                restored.pendingFundingTxid = nil
                restored.pendingParentTxid = nil
                restored.pendingParentVout = nil
                model.store.vaults.append(restored)
            }
        }
        model.store.history.append(HistoryEntry(id: UUID(), date: Date(), kind: "send", txid: txid,
                                                amountLitoshis: alloc.destAmount,
                                                note: "PQSB level-80 spend, vault \(index + 1) of \(totalVaults), fee \(PQSBC.fee) litoshis",
                                                destination: pendingDestination))
        model.saveStore()
    }
}

// MARK: - History

struct HistoryView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        NavigationView {
            List {
                Section("Sends") {
                    if model.store.history.isEmpty {
                        Text("No sends yet.")
                            .foregroundColor(.secondary)
                    }
                    ForEach(model.store.history.reversed()) { entry in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("Sent")
                                Spacer()
                                Text("−\(LTC.format(entry.amountLitoshis))")
                                    .bold()
                            }
                            Link(shortTxid(entry.txid),
                                 destination: ExplorerAPI.explorerTxURL(txid: entry.txid, network: model.network))
                                .font(.system(.caption, design: .monospaced))
                            Text(entry.note)
                                .font(.caption)
                                .foregroundColor(.secondary)
                            Text(entry.date, style: .date)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
                Section("Receives") {
                    let received = model.networkVaults.filter { $0.fundingTxid != nil && ($0.fundingAmount ?? 0) > 0 }
                    if received.isEmpty {
                        Text("No receives yet.")
                            .foregroundColor(.secondary)
                    }
                    ForEach(received) { vault in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("Received")
                                Spacer()
                                Text("+\(LTC.format(vault.fundingAmount ?? 0))")
                                    .bold()
                                    .foregroundColor(.green)
                            }
                            Text(shortAddress(vault.address))
                                .font(.system(.caption, design: .monospaced))
                                .foregroundColor(.secondary)
                            if let fundingTxid = vault.fundingTxid {
                                Link("Funding: \(shortTxid(fundingTxid))",
                                     destination: ExplorerAPI.explorerTxURL(txid: fundingTxid, network: model.network))
                                    .font(.caption)
                            }
                        }
                    }
                }
            }
            .navigationTitle("History")
        }
    }
}

// MARK: - Settings (vaults hidden here, under Advanced)

struct SettingsView: View {
    @ObservedObject var model: WalletModel
    @State private var faceIDMessage: String?

    var body: some View {
        NavigationView {
            List {
                Section("Network") {
                    Picker("Network", selection: Binding(
                        get: { model.store.network },
                        set: { model.setNetwork($0) })) {
                        ForEach(PQSBNetwork.allCases, id: \.self) { network in
                            Text(network.displayName).tag(network)
                        }
                    }
                    .pickerStyle(.segmented)
                    Text("Testnet is the default. Switch to mainnet only when you are ready to move real Litecoin with experimental software.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                Section("Security") {
                    Button("Enable Face ID unlock") {
                        faceIDMessage = model.enableFaceID()
                            ? "Face ID unlock is on. Your password still works as a fallback."
                            : "Could not enable Face ID unlock. Unlock with your password first."
                    }
                    if let message = faceIDMessage {
                        Text(message).font(.callout).foregroundColor(.secondary)
                    }
                    Button("Lock wallet", role: .destructive) { model.lock() }
                    Text("The password encrypts every vault. Losing it locks your funds forever — there is no recovery.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                Section("Backup") {
                    ShareLink(item: model.storeFileURL, preview: SharePreview("pqsb-wallet-store.json")) {
                        Label("Back up wallet data", systemImage: "square.and.arrow.up")
                    }
                    Text("Exports your wallet data as a file. It contains no plaintext secrets — vaults are encrypted with your password, which you will still need to open it. Keep a copy somewhere safe: if this phone is lost, this backup is the only way back to your vaults.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                Section("Advanced") {
                    NavigationLink("Vaults") { VaultsView(model: model) }
                    Text("Vaults are the one-use PQSB locks your funds sit in. They are managed automatically — you normally never need to look at them.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                Section("What this is") {
                    Text("A Litecoin wallet where every send is a level-80 PQSB spend: the funds sit in hash-based vaults, and spending means solving a puzzle on this phone and revealing the secret numbers. A send can use several vaults when one is not enough — each vault is its own transaction, with its own fee and its own solve. Vaults are auto-managed in the background: the app checks every vault against the explorer when it opens and while it is suspended, retires spent vaults, tracks change vaults, and always offers a fresh address for each receive. The Home screen shows one total — confirmed and unconfirmed (pending) separately. No private server is involved — the phone talks only to public Litecoin explorer APIs for balances and broadcast.")
                    Text("Honest limits: PQSB is experimental, unaudited research with no machine-checked proof. It is quantum-resistant, not uncrackable and not quantum-proof. The puzzle mechanism itself uses ECDSA verification to read the transaction — there is a normal ECDSA signature in every PQSB spend. Grover's algorithm would in theory square-root a brute-force search, so the 2^-80 figure is classical. Never put in more than you can afford to lose.")
                    Text("Each vault is one-use. The solve takes time, the phone gets warm, and a send cannot be fee-bumped once broadcast. Version 0.2.0 — all local.")
                }
            }
            .navigationTitle("Settings")
        }
    }
}

// MARK: - Vaults (Advanced, hidden from Home)

struct VaultsView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        List {
            Section {
                Text("Every vault holds one UTXO and is spent once, then retired. You do not need to manage these — the app does it automatically. They are listed here so you can check an address or a transaction.")
                    .font(.callout)
                    .foregroundColor(.secondary)
            }
            if !model.store.lostChange.isEmpty {
                Section("Unrecovered change") {
                    Text("These outputs look like change from your sends, but this wallet has no record of the vault that holds them, so they cannot be spent from here and are not counted in your balance.")
                        .font(.callout)
                        .foregroundColor(.red)
                    ForEach(model.store.lostChange) { lost in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Unrecovered change: \(shortAddress(lost.address)), \(LTC.format(lost.amountLitoshis)) — no vault record for this address, so it cannot be spent from this wallet.")
                                .font(.callout)
                                .foregroundColor(.red)
                            Link("Spend \(shortTxid(lost.spendTxid))",
                                 destination: ExplorerAPI.explorerTxURL(txid: lost.spendTxid, network: lost.network ?? .mainnet))
                                .font(.caption)
                        }
                    }
                }
            }
            Section("Vaults") {
                if model.store.vaults.isEmpty {
                    Text("No vaults yet.")
                        .foregroundColor(.secondary)
                }
                ForEach(model.store.vaults) { vault in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(shortAddress(vault.address))
                            .font(.system(.callout, design: .monospaced))
                        Text("\(LTC.format(vault.balanceLitoshis)) • \(vault.network.displayName) • \(vault.statusLabel)")
                            .font(.callout)
                            .foregroundColor(.secondary)
                        if let fundingTxid = vault.fundingTxid {
                            Link("Funding \(shortTxid(fundingTxid))",
                                 destination: ExplorerAPI.explorerTxURL(txid: fundingTxid, network: vault.network))
                                .font(.caption)
                        }
                        if let spendTxid = vault.spendTxid {
                            Link("Spend \(shortTxid(spendTxid))",
                                 destination: ExplorerAPI.explorerTxURL(txid: spendTxid, network: vault.network))
                                .font(.caption)
                        }
                        if let checked = vault.lastCheckedAt {
                            Text("Last checked \(checked, style: .relative) ago")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle("Vaults")
    }
}
