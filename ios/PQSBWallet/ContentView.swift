import SwiftUI
import CoreImage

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
                VStack(alignment: .leading, spacing: 16) {
                    Text("PQSB Wallet")
                        .font(.largeTitle).bold()
                    Text("Quantum-resistant Litecoin wallet. Every send is a level-80 PQSB spend, solved on this phone.")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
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
                        .disabled(password.isEmpty || busy)
                        if Keychain.hasDerivedKey() {
                            Button("Unlock with Face ID") {
                                Task {
                                    if await model.unlockWithFaceID() { password = "" }
                                    else { model.lastError = "Face ID unlock failed. Use your password." }
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                    } else {
                        Text("Create your wallet. Choose a password — it encrypts every vault on this phone.")
                            .font(.subheadline)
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
                        .disabled(password.count < 8 || password != confirmPassword || busy)
                    }
                    if let error = model.lastError {
                        Text(error).foregroundColor(.red).font(.callout)
                    }
                    Divider()
                    Text("Losing your password locks your funds forever. There is no recovery, no seed phrase, and no support that can get them back. Write the password down and keep it somewhere safe.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                    Text("Experimental software. PQSB is unaudited research with no machine-checked proof. It is quantum-resistant, not uncrackable, and it still uses ECDSA checks inside the puzzle. Never put in more than you can afford to lose.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                .padding()
            }
            .navigationTitle("PQSB Wallet")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

// MARK: - Main tabs

struct MainTabs: View {
    @ObservedObject var model: WalletModel
    @ObservedObject var solver: SolveEngine
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        TabView {
            BalanceView(model: model)
                .tabItem { Label("Balance", systemImage: "bitcoinsign.circle") }
            ReceiveView(model: model)
                .tabItem { Label("Receive", systemImage: "qrcode") }
            SendView(model: model, solver: solver)
                .tabItem { Label("Send", systemImage: "paperplane") }
            HistoryView(model: model)
                .tabItem { Label("History", systemImage: "clock") }
            AboutView(model: model)
                .tabItem { Label("About", systemImage: "info.circle") }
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

// MARK: - Balance

struct BalanceView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        NavigationView {
            List {
                Section {
                    // ONE unified balance: every unspent vault, added
                    // together. Confirmed and unconfirmed (mempool) are
                    // shown separately — pending is never counted as
                    // confirmed. The per-vault breakdown is below, not
                    // the headline.
                    Text(LTC.format(model.confirmedBalance))
                        .font(.largeTitle).bold()
                    if model.unconfirmedBalance > 0 {
                        Text("Pending (unconfirmed): \(LTC.format(model.unconfirmedBalance))")
                            .font(.callout)
                            .foregroundColor(.orange)
                    }
                    Text(model.network.displayName)
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                    if let last = model.store.lastBackgroundRefreshAt {
                        Text("Vaults auto-managed in the background. Last checked \(last, style: .relative) ago.")
                            .font(.callout)
                            .foregroundColor(.secondary)
                    } else {
                        Text("Vaults auto-managed in the background — balances refresh when the app opens and while it is suspended.")
                            .font(.callout)
                            .foregroundColor(.secondary)
                    }
                    Text("Funds sit in one-use PQSB vaults, not normal addresses. Each vault holds one UTXO and is spent once, then retired.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                    Text("The total above is across all vaults — a single send can only spend one vault at a time.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                if !model.retiredVaultsWithIncoming.isEmpty {
                    Section {
                        ForEach(model.retiredVaultsWithIncoming) { vault in
                            VStack(alignment: .leading, spacing: 4) {
                                Text("⚠ Funds sent to a retired vault")
                                    .font(.callout).bold()
                                    .foregroundColor(.red)
                                Text(vault.address)
                                    .font(.system(.callout, design: .monospaced))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text("\(LTC.format(vault.retiredIncomingAmount ?? 0)) arrived after this vault was spent. It is not in your balance above, and the app does not re-spend retired vaults — do not send more to this address.")
                                    .font(.callout)
                                    .foregroundColor(.secondary)
                            }
                        }
                    }
                }
                Section("Vaults") {
                    if model.store.vaults.isEmpty {
                        Text("No vaults yet. Go to Receive to make your first one.")
                            .foregroundColor(.secondary)
                    }
                    ForEach(model.store.vaults) { vault in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(vault.address)
                                .font(.system(.callout, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            HStack {
                                Text(LTC.format(vault.balanceLitoshis))
                                Spacer()
                                Text(vault.statusLabel)
                                    .foregroundColor(vault.isSpent ? .secondary : .green)
                            }
                            .font(.callout)
                        }
                    }
                }
            }
            .navigationTitle("Balance")
            .toolbar {
                Button("Refresh") {
                    Task { await model.refreshBalances() }
                }
            }
            .refreshable { await model.refreshBalances() }
            .task { await model.refreshBalances() }
            .alert("Wallet", isPresented: .constant(model.lastError != nil)) {
                Button("OK") { model.lastError = nil }
            } message: {
                Text(model.lastError ?? "")
            }
        }
    }
}

// MARK: - Receive

struct ReceiveView: View {
    @ObservedObject var model: WalletModel
    @State private var copied = false

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Receive into a fresh PQSB vault")
                        .font(.headline)
                    Text("A new address is made for every receive — each receipt gets its own level-80 vault. A vault holds one UTXO and is spent once — change from a send goes to a new vault, never back to a spent one. The last address stays valid until it is spent, but this screen always offers a new one.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                    if let vault = model.currentReceiveVault {
                        if let qr = qrImage(for: vault.address) {
                            Image(uiImage: qr)
                                .interpolation(.none)
                                .resizable()
                                .scaledToFit()
                                .frame(width: 220, height: 220)
                                .padding()
                                .background(Color.white, in: RoundedRectangle(cornerRadius: 12))
                                .frame(maxWidth: .infinity, alignment: .center)
                        }
                        Text(vault.address)
                            .font(.system(.body, design: .monospaced))
                            .padding()
                            .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
                        HStack {
                            Button(copied ? "Copied" : "Copy address") {
                                UIPasteboard.general.string = vault.address
                                copied = true
                                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { copied = false }
                            }
                            .buttonStyle(.borderedProminent)
                            Button("New vault") { model.ensureFreshReceiveVault() }
                                .buttonStyle(.bordered)
                        }
                        Text("\(model.network.displayName) • \(vault.statusLabel)")
                            .font(.callout)
                            .foregroundColor(.secondary)
                        Text("This address is checked automatically in the background. Once funds arrive, the next address shown here is a fresh vault.")
                            .font(.callout)
                            .foregroundColor(.secondary)
                    } else {
                        Button("Make my first vault") { model.ensureFreshReceiveVault() }
                            .buttonStyle(.borderedProminent)
                    }
                    if let error = model.lastError {
                        Text(error).foregroundColor(.red).font(.callout)
                    }
                    Text("Only send Litecoin to this address, on the network shown above. Sending anything else, or sending to a vault that is already spent, can lose funds.")
                        .font(.callout)
                        .foregroundColor(.secondary)
                }
                .padding()
            }
            .navigationTitle("Receive")
            .onAppear {
                // Always offer a fresh address: if the current one was
                // funded since last time, this generates the next vault.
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

    @State private var selectedVaultID: UUID?
    @State private var destination = ""
    @State private var amountText = ""
    @State private var phase: Phase = .form
    @State private var resultMessage = ""
    @State private var broadcastTxid: String?

    enum Phase { case form, solving, broadcasting, done, failed }

    private var selectedVault: Vault? {
        model.store.vaults.first { $0.id == selectedVaultID }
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
                        ProgressView("Broadcasting…").padding()
                    case .done:
                        doneView
                    case .failed:
                        failedView
                    }
                }
                .padding()
            }
            .navigationTitle("Send")
        }
    }

    @ViewBuilder
    private var sendForm: some View {
        Text("Send with a level-80 PQSB spend")
            .font(.headline)
        if model.fundedVaults.isEmpty {
            Text("No funded vault yet. Receive Litecoin into a vault first, then come back here.")
                .foregroundColor(.secondary)
        } else {
            vaultMenu
            TextField("Destination Litecoin address", text: $destination)
                .textFieldStyle(.roundedBorder)
                .autocapitalization(.none)
                .disableAutocorrection(true)
            TextField("Amount (LTC)", text: $amountText)
                .textFieldStyle(.roundedBorder)
                .keyboardType(.decimalPad)
            if let vault = selectedVault {
                Text("From this vault: \(LTC.format(vault.fundingAmount ?? 0))  •  Max send: \(LTC.format(max(0, (vault.fundingAmount ?? 0) - PQSBC.fee)))  •  Fee: \(LTC.format(PQSBC.fee))")
                    .font(.callout)
                    .foregroundColor(.secondary)
                Text("Sending the full balance (minus the fee) spends the vault exactly, with no change. Sending less creates a fresh vault for the change. Total across all vaults is \(LTC.format(model.totalBalance)), but one send can only spend a single vault — if this vault is too small, the app picks one that covers the amount, or tells you none can.")
                    .font(.callout)
                    .foregroundColor(.secondary)
            }
            if ProcessInfo.processInfo.isLowPowerModeEnabled {
                Text("Low Power Mode is on. Solving is CPU-heavy and will be slower and may be paused by the system. Turn it off and plug the phone in before sending.")
                    .foregroundColor(.orange)
                    .font(.callout)
            }
            Text("Solving takes minutes and the phone will get warm. Keep it plugged in. You can cancel before anything is broadcast — cancelling loses nothing; the vault stays funded.")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("Solve & send") { Task { await startSend() } }
                .buttonStyle(.borderedProminent)
                .disabled(destination.isEmpty || amountText.isEmpty)
            if let error = model.lastError {
                Text(error).foregroundColor(.red).font(.callout)
            }
        }
    }

    /// Vault picker as a Menu, not a Picker: a Picker with an optional
    /// selection confused the compiler inside this view builder (it fell
    /// back to the Table Group overload and failed to infer its generic).
    private var vaultMenu: some View {
        Menu {
            ForEach(model.fundedVaults) { vault in
                Button("\(vault.address.prefix(12))… — \(LTC.format(vault.fundingAmount ?? 0))") {
                    selectedVaultID = vault.id
                }
            }
        } label: {
            HStack {
                Text(selectedVault.map { "From: \($0.address.prefix(12))…" } ?? "Choose a vault")
                Spacer()
                Image(systemName: "chevron.up.chevron.down")
                    .foregroundColor(.secondary)
            }
            .padding(8)
            .background(Color(.secondarySystemBackground))
            .cornerRadius(8)
        }
        .onAppear {
            if selectedVaultID == nil { selectedVaultID = model.fundedVaults.first?.id }
        }
    }

    private var solvingView: some View {
        Group {
            Text("Solving the PQSB puzzle on this phone")
                .font(.headline)
            ProgressView(value: solver.progress)
            Text("\(solver.searched.formatted()) / \(solver.total.formatted()) tries")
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
            Text("This is an average, not a promise: a level-80 puzzle needs about 4 billion tries. It can take 5–40 minutes depending on the phone and heat. Do not close the app — if it is killed, you can resume the solve from where it stopped.")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("Cancel solve") {
                solver.cancel()
                phase = .form
            }
            .buttonStyle(.bordered)
        }
    }

    private var doneView: some View {
        Group {
            Text("Sent")
                .font(.headline)
            Text(resultMessage)
            if let txid = broadcastTxid {
                Text(txid)
                    .font(.system(.callout, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Link("View on the explorer", destination: ExplorerAPI.explorerTxURL(txid: txid, network: model.network))
            }
            Button("Send another") {
                phase = .form
                destination = ""
                amountText = ""
                broadcastTxid = nil
            }
            .buttonStyle(.borderedProminent)
        }
    }

    private var failedView: some View {
        Group {
            Text("Send failed")
                .font(.headline)
            Text(resultMessage)
                .foregroundColor(.red)
            Text("Nothing was broadcast unless the explorer link above shows the transaction. The vault is still funded if no transaction went out.")
                .font(.callout)
                .foregroundColor(.secondary)
            Button("Back") { phase = .form }
                .buttonStyle(.borderedProminent)
        }
    }

    private func startSend() async {
        guard let amount = LTC.parse(amountText),
              amount > 0,
              let destScript = PQSBC.script(for: destination, network: model.network) else {
            model.lastError = "Check the destination address and amount."
            return
        }
        let fee = PQSBC.fee
        // A PQSB spend has ONE input, so it can only spend ONE vault.
        // If the picked vault is too small, auto-select the smallest
        // vault that covers amount + fee. If no single vault can cover
        // it, refuse outright — never build a spend whose outputs
        // exceed its input (Dec 5: outputs 0.0608 LTC against a
        // 0.0501 LTC input, rejected by both broadcast routes with
        // bad-txns-in-belowout). Multi-vault sends are not supported.
        var vault = selectedVault
        if let v = vault, let fa = v.fundingAmount, amount + fee > fa {
            if let covering = model.vaultCovering(amount: amount) {
                selectedVaultID = covering.id
                vault = covering
            } else {
                model.lastError = "No single vault holds enough — the largest single vault holds \(LTC.format(model.largestSingleVaultBalance)). The total across all vaults is \(LTC.format(model.totalBalance)), but a PQSB spend can only spend one vault at a time, so this amount cannot be sent in one go."
                return
            }
        }
        guard let vault,
              let fundingTxidHex = vault.fundingTxid,
              let fundingTxid = Data(hex: fundingTxidHex),
              let fundingVout = vault.fundingVout,
              let fundingAmount = vault.fundingAmount else {
            model.lastError = "Check the destination address and amount."
            return
        }
        guard amount + fee <= fundingAmount else {
            model.lastError = "Amount plus the \(LTC.format(fee)) fee is more than the vault holds."
            return
        }
        // Live check against the explorer, right before solving: the
        // funding UTXO must still exist and be exactly the cached
        // value. A stale or summed balance must never reach the solver.
        guard await model.validateFundingUTXO(vault) else {
            await model.refreshBalances()
            model.lastError = "The vault's funding changed — balances were refreshed, check the amount and try again."
            return
        }
        let changeAmount = fundingAmount - amount - fee
        guard changeAmount == 0 || changeAmount >= 1_000 else {
            model.lastError = "The change would be dust. Send the full balance minus the fee, or a smaller amount."
            return
        }
        // Invariant: outputs + fee must equal the single input exactly.
        // If this ever fails, the spend is not built.
        guard amount + changeAmount + fee == fundingAmount else {
            model.lastError = "Internal error: the amounts do not add up to the vault's funding. Nothing was built."
            return
        }
        guard let secret = model.decryptSecret(for: vault) else {
            model.lastError = "Could not decrypt the vault. Lock and unlock the wallet and try again."
            return
        }
        // Change goes to a fresh vault, created before the spend.
        var changeVault: Vault?
        var changeScript: Data?
        if changeAmount > 0 {
            guard let created = model.createVault() else {
                model.lastError = "Could not create a change vault."
                return
            }
            changeVault = created
            changeScript = PQSBC.script(for: created.address, network: model.network)
            guard changeScript != nil else {
                model.lastError = "Could not build the change address."
                return
            }
        }
        let sequence: UInt32 = 2_147_483_649
        guard let job = PQSBC.buildJob(secret: secret, fundingTxid: fundingTxid,
                                       fundingVout: UInt32(fundingVout), fundingAmount: fundingAmount,
                                       destScript: destScript, destAmount: amount,
                                       changeScript: changeScript, changeAmount: changeAmount,
                                       sequence: sequence) else {
            if let changeVault { model.discardUnfundedVault(changeVault.id) }
            model.lastError = "Could not build the solver job."
            return
        }
        phase = .solving
        solver.solve(job: job, resumeFrom: 0) { locktime in
            PQSBC.signSpend(secret: secret, fundingTxid: fundingTxid,
                            fundingVout: UInt32(fundingVout), fundingAmount: fundingAmount,
                            destScript: destScript, destAmount: amount,
                            changeScript: changeScript, changeAmount: changeAmount,
                            sequence: sequence, locktime: locktime)?.hexString
        }
        // Watch for the solver finishing, then broadcast.
        Task { @MainActor in
            while true {
                switch solver.state {
                case .done(let locktime, let rawHex):
                    _ = locktime
                    await broadcast(rawHex: rawHex, vault: vault, amount: amount, changeVault: changeVault, changeAmount: changeAmount)
                    return
                case .failed(let message):
                    // The change vault was created before the solve; the
                    // send never broadcast, so discard it rather than
                    // leaving a phantom unfunded vault behind.
                    if let changeVault { model.discardUnfundedVault(changeVault.id) }
                    resultMessage = message
                    phase = .failed
                    return
                case .cancelled:
                    if let changeVault { model.discardUnfundedVault(changeVault.id) }
                    phase = .form
                    return
                default:
                    try? await Task.sleep(nanoseconds: 500_000_000)
                }
            }
        }
    }

    private func broadcast(rawHex: String, vault: Vault, amount: Int64, changeVault: Vault?, changeAmount: Int64) async {
        phase = .broadcasting
        do {
            let txid = try await ExplorerAPI.broadcast(rawHex: rawHex, network: model.network)
            if let index = model.store.vaults.firstIndex(where: { $0.id == vault.id }) {
                model.store.vaults[index].isSpent = true
                model.store.vaults[index].spendTxid = txid
                model.store.vaults[index].fundingAmount = 0
            }
            if let changeVault, let index = model.store.vaults.firstIndex(where: { $0.id == changeVault.id }) {
                model.store.vaults[index].fundingTxid = txid
                model.store.vaults[index].fundingVout = 1
                model.store.vaults[index].fundingAmount = changeAmount
                model.store.vaults[index].isChange = true
                // Change starts unconfirmed: the background refresh
                // confirms it (and tracks the vault) once a block
                // includes the spend.
                model.store.vaults[index].fundingConfirmed = false
                model.store.vaults[index].confirmedAmount = 0
                model.store.vaults[index].unconfirmedAmount = changeAmount
            }
            model.store.history.append(HistoryEntry(id: UUID(), date: Date(), kind: "send", txid: txid,
                                                    amountLitoshis: amount,
                                                    note: "PQSB level-80 spend, fee \(PQSBC.fee) litoshis"))
            model.saveStore()
            broadcastTxid = txid
            resultMessage = "Sent \(LTC.format(amount)) via a level-80 PQSB spend. The vault is retired; the change, if any, is in a fresh vault."
            phase = .done
            Task { await model.refreshBalances() }
        } catch {
            // Nothing broadcast: the vault is still funded, and the
            // change vault created for this send never received funds,
            // so discard it instead of leaving a phantom vault behind.
            if let changeVault { model.discardUnfundedVault(changeVault.id) }
            resultMessage = "The spend was signed but the broadcast failed: \(error.localizedDescription). The raw transaction was not sent; try again. (If the explorer shows the transaction, it did go out.)"
            phase = .failed
        }
    }
}

// MARK: - History

struct HistoryView: View {
    @ObservedObject var model: WalletModel

    var body: some View {
        NavigationView {
            List {
                Section("Vaults") {
                    if model.store.vaults.isEmpty {
                        Text("No vaults yet.")
                            .foregroundColor(.secondary)
                    }
                    ForEach(model.store.vaults) { vault in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(vault.address)
                                .font(.system(.callout, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text("\(LTC.format(vault.balanceLitoshis)) • \(vault.statusLabel)")
                                .font(.callout)
                                .foregroundColor(.secondary)
                            if let fundingTxid = vault.fundingTxid {
                                Link("Funding \(fundingTxid.prefix(12))…",
                                     destination: ExplorerAPI.explorerTxURL(txid: fundingTxid, network: model.network))
                                    .font(.caption)
                            }
                            if let spendTxid = vault.spendTxid {
                                Link("Spend \(spendTxid.prefix(12))…",
                                     destination: ExplorerAPI.explorerTxURL(txid: spendTxid, network: model.network))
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
                Section("Sends") {
                    if model.store.history.isEmpty {
                        Text("No sends yet.")
                            .foregroundColor(.secondary)
                    }
                    ForEach(model.store.history.reversed()) { entry in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(entry.kind.capitalized)
                            Spacer()
                            Text(LTC.format(entry.amountLitoshis))
                        }
                        Text(entry.txid)
                            .font(.system(.caption, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(entry.note)
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Text(entry.date, style: .date)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
                }
            }
            .navigationTitle("History")
        }
    }
}

// MARK: - About / settings

struct AboutView: View {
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
                Section("What this is") {
                    Text("A Litecoin wallet where every send is a level-80 PQSB spend: the funds sit in a hash-based vault, and spending means solving a puzzle on this phone (about 4 billion tries on average) and revealing the secret numbers. Vaults are auto-managed in the background: the app checks every vault against the explorer when it opens and while it is suspended, retires spent vaults, tracks change vaults, and always offers a fresh address for each receive. The Balance tab shows one total — confirmed and unconfirmed (pending) separately. No private server is involved — the phone talks only to public Litecoin explorer APIs for balances and broadcast.")
                    Text("Honest limits: PQSB is experimental, unaudited research with no machine-checked proof. It is quantum-resistant, not uncrackable and not quantum-proof. The puzzle mechanism itself uses ECDSA verification to read the transaction — there is a normal ECDSA signature in every PQSB spend. Grover's algorithm would in theory square-root a brute-force search, so the 2^-80 figure is classical. Never put in more than you can afford to lose.")
                    Text("Each vault is one-use. The solve takes minutes, the phone gets warm, and a send cannot be fee-bumped once broadcast. Version 0.1.0 — all local.")
                }
            }
            .navigationTitle("About")
        }
    }
}
