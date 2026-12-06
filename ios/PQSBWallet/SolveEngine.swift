import Foundation

/// Runs the local PQSB solve for one spend, in chunks, on a background
/// thread — the phone solves the puzzle itself; nothing is sent anywhere
/// until the spend is signed and broadcast.
///
/// How it works: the C core builds a job file for the fixed spend template.
/// The vendored CPU solver searches locktimes in that job. The engine calls
/// it in bounded chunks (16M tries per call, ~1–2 s each on a phone) so the
/// user can cancel between chunks, and it persists the searched offset so a
/// killed app can resume instead of starting over. When a HIT locktime is
/// reported, the C core rebuilds the spend at that locktime, finds the
/// solution, builds the witness, checks it against the C model, and returns
/// the raw transaction — only then is anything broadcast.
///
/// Solve time is honest, not a promise: the puzzle needs ~2^32 tries on
/// average at level 80. Desktop CPU took 162–806 s; on Ash's iPhone a
/// full level-80 solve took about 10 s — but one solve can be a lucky
/// low-try draw (tries are geometrically distributed around ~2^32), so
/// the sustained phone rate is not proven and a later solve can take
/// much longer. The UI shows tries and elapsed time, never a countdown
/// to a promised finish. Solving is CPU-heavy: the phone gets warm and
/// the battery drains. Keep it plugged in, and do not start a send on
/// Low Power Mode.
/// Why a solve failed. `Result` needs an `Error` type — a bare
/// `String` does not conform — so failures carry their message here.
enum SolveFailure: Error, Equatable {
    case message(String)
    case cancelled

    var description: String {
        switch self {
        case .message(let m): return m
        case .cancelled: return "Solve cancelled."
        }
    }
}

@MainActor
final class SolveEngine: ObservableObject {
    enum State {
        case idle
        case solving
        case done(locktime: UInt32, rawTxHex: String)
        case failed(String)
        case cancelled
    }

    @Published var state: State = .idle
    @Published var searched: UInt64 = 0
    @Published var total: UInt64 = 1 << 29
    @Published var triesPerSecond: Double = 0
    @Published var elapsed: TimeInterval = 0
    @Published var lastProgressLine: String = ""

    private var cancelRequested = false
    private var task: Task<Void, Never>?

    static let chunkTries: UInt64 = 16_000_000

    var progress: Double {
        guard total > 0 else { return 0 }
        return min(1, Double(searched) / Double(total))
    }

    var threads: Int {
        max(1, min(8, ProcessInfo.processInfo.processorCount))
    }

    func cancel() {
        cancelRequested = true
        task?.cancel()
    }

    /// Solve a spend. `job` is the job bytes from the C core; `sign` is
    /// called on the main actor with the winning locktime and must return
    /// the raw transaction hex (or nil if signing fails).
    func solve(job: Data, resumeFrom: UInt64, sign: @escaping (UInt32) -> String?) {
        cancelRequested = false
        searched = resumeFrom
        total = UInt64(PQSBC.jobCount)
        elapsed = 0
        state = .solving
        let start = Date()
        task = Task {
            let dir = FileManager.default.temporaryDirectory
            let jobPath = dir.appendingPathComponent("pqsb-solve.job").path
            let outPath = dir.appendingPathComponent("pqsb-solve.out").path
            let errPath = dir.appendingPathComponent("pqsb-solve.err").path
            do { try job.write(to: URL(fileURLWithPath: jobPath), options: [.atomic]) } catch {
                await self.fail("Could not write the solver job file.")
                return
            }
            var from = resumeFrom
            while !Task.isCancelled {
                if cancelRequested { await self.finishCancelled(); return }
                let result = await runChunk(jobPath: jobPath, from: from, outPath: outPath, errPath: errPath)
                guard result.rc == 0 else {
                    await self.fail("The solver stopped with an error. The job file was validated before the run; try again.")
                    return
                }
                from += result.searched
                await self.updateProgress(searched: from, seconds: result.seconds, errPath: errPath, start: start)
                if result.hits > 0 {
                    let locktime = result.hit_locktime
                    if let rawHex = sign(locktime) {
                        await self.finishDone(locktime: locktime, rawTxHex: rawHex)
                    } else {
                        await self.fail("A solution was found, but signing it failed. Nothing was broadcast; the vault is still funded.")
                    }
                    return
                }
                if from >= total {
                    await self.fail("The whole search range was tried without a solution. This should not happen for a fresh vault; try a new vault.")
                    return
                }
            }
            await self.finishCancelled()
        }
    }

    /// Solve one spend and return its raw transaction hex, or a
    /// failure. Awaits the solver instead of polling from the view,
    /// so a multi-vault send can solve one vault after another in a
    /// plain loop: each vault's solve finishes (or fails) before the
    /// next one starts, and a failure stops the sequence without
    /// touching the vaults after it.
    func solveAndSign(job: Data, sign: @escaping (UInt32) -> String?) async -> Result<String, SolveFailure> {
        solve(job: job, resumeFrom: 0, sign: sign)
        while true {
            switch state {
            case .done(_, let rawHex):
                return .success(rawHex)
            case .failed(let message):
                return .failure(.message(message))
            case .cancelled:
                return .failure(.cancelled)
            default:
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
        }
    }

    /// One solver chunk on a background thread (the C call blocks).
    private func runChunk(jobPath: String, from: UInt64, outPath: String, errPath: String) async -> pqsb_solve_result {
        let threadCount = threads // read on the main actor before leaving it
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                var result = pqsb_solve_result()
                let rc = jobPath.withCString { jobPtr in
                    outPath.withCString { outPtr in
                        errPath.withCString { errPtr in
                            pqsb_solve(jobPtr, from, SolveEngine.chunkTries, Int32(threadCount),
                                       outPtr, errPtr, &result)
                        }
                    }
                }
                if rc != 0 { result.rc = -1 }
                continuation.resume(returning: result)
            }
        }
    }

    private func updateProgress(searched: UInt64, seconds: Double, errPath: String, start: Date) {
        self.searched = searched
        self.elapsed = Date().timeIntervalSince(start)
        if seconds > 0 { triesPerSecond = Double(SolveEngine.chunkTries) / seconds }
        if let err = try? String(contentsOfFile: errPath, encoding: .utf8),
           let line = err.split(separator: "\n").last(where: { $0.contains("searched") }) {
            lastProgressLine = String(line)
        }
    }

    private func fail(_ message: String) {
        state = .failed(message)
    }

    private func finishCancelled() {
        state = .cancelled
    }

    private func finishDone(locktime: UInt32, rawTxHex: String) {
        state = .done(locktime: locktime, rawTxHex: rawTxHex)
    }
}
