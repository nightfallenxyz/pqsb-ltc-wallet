import Foundation
import UIKit

/// Runs the local PQSB solve for one spend, in chunks, on a background
/// thread — the phone solves the puzzle itself; nothing is sent anywhere
/// until the spend is signed and broadcast.
///
/// How it works: the C core builds a job file for the fixed spend
/// template. The vendored CPU solver searches locktimes in that job. The
/// engine calls it in bounded chunks (16M tries per call, ~1–2 s each
/// on a phone) so the user can cancel between chunks, and it persists
/// the searched offset (sequence + locktime offset, keyed by the spend
/// template) in UserDefaults so a killed app can resume instead of
/// starting over. When a HIT locktime is reported, the C core rebuilds
/// the spend at that locktime, finds the solution, builds the witness,
/// checks it against the C model, and returns the raw transaction —
/// only then is anything broadcast.
///
/// One job covers ONE sequence number over 2^29 locktimes. Real
/// level 80 needs ~3.7 billion tries on average (qsb2
/// PinLock.owner_tries), so a single sequence (537M tries) is
/// exhausted ~86% of the time.
/// The engine therefore advances through sequence numbers
/// (SEQ_NO_RELATIVE | 1, | 2, …) until a HIT signs, exactly like the
/// Python port's solver.search(). Up to 64 sequences are tried.
///
/// Solve time is honest, not a promise: the puzzle needs ~2^32 tries
/// on average at level 80. Desktop CPU took 162–806 s. The ~10 s
/// iPhone solve Ash saw in December 2025 was NOT the phone being fast
/// and NOT a lucky draw: that vault was an all-59 TEST-limits lock,
/// which needs only ~221 tries — about 17 million times fewer than
/// real level 80. After the limits fix, expect minutes per vault on
/// the phone, with wide variance (tries are geometrically distributed
/// around ~2^32). The UI shows tries and elapsed time, never a
/// countdown to a promised finish. Solving is CPU-heavy: the phone
/// gets warm and the battery drains. Keep it plugged in, and do not
/// start a send on Low Power Mode.
///
/// Safety: the vendored solver calls exit() on a malformed job file.
/// Every job is validated with pqsb_job_validate() before the solver
/// ever runs, and a bad job fails cleanly instead of crashing the app.
///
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

/// What signing at a solver HIT returned. A HIT is not a guarantee:
/// the solver (kernel_pool) only proves that every position has a
/// candidate opening and a distinct placement exists. It does NOT
/// prove the pins can be met or that the arrangements left to a
/// forger are within the cutoff — pqsb_try_tx() enforces both, so
/// signing can fail at a locktime the solver just reported as a HIT.
/// The Python port's own search() (qsb2/solver.py) handles exactly
/// this: it checks every HIT with try_tx + items_ok and SKIPS the
/// ones that do not pass, continuing the search. The app must do the
/// same — a bad HIT is a reason to keep searching, not to fail the
/// send. (Python sampling puts ~5% of solutions over the arrangements
/// cutoff alone; a 4-vault MAX send has ~18% chance of hitting one on
/// at least one vault. That is the Dec 6 failure: vault 1 of 4 found
/// a solution, signing it failed, nothing was broadcast.)
enum SignOutcome {
    /// The spend signed; the raw transaction hex.
    case signed(String)
    /// The HIT did not pass try_tx at this locktime (no solution, pins
    /// unmet, or arrangements over the cutoff). Skip it and resume the
    /// search just past this locktime.
    case badHit
    /// The HIT passed try_tx but the built witness failed the C model
    /// check (or the serialised spend did not fit). This is usually a
    /// per-HIT problem — one locktime's witness — so the search
    /// resumes just past it like a bad HIT. It has its own tight cap
    /// (see maxModelFailures): repeated model failures mean the spend
    /// template itself is broken, and the send must stop with the bug
    /// message instead of burning the whole search on HITs that will
    /// never sign.
    case modelFailed
    /// Signing failed for a reason that resuming will not fix (bad
    /// arguments). Terminal.
    case failed(String)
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
    /// Sequence number currently being searched (1-based). Real
    /// level 80 usually needs several: one sequence is 2^29 tries
    /// against ~2^32 expected.
    @Published var currentSequence: UInt32 = 1
    /// True when this solve resumed from a saved offset — i.e. a
    /// previous attempt at the same send was interrupted (app killed,
    /// phone locked, solve cancelled). Shown in the UI so the user
    /// knows the solve picked up where it stopped instead of
    /// starting over.
    @Published var resumedSolve = false
    /// True while a found solution is being signed and checked on a
    /// background thread. The UI shows "Signing…" during it; the app
    /// used to freeze here for ~3 s because signing ran on the main
    /// thread.
    @Published var signing = false

    private var cancelRequested = false
    /// Background-task assertion held while a solve runs, so a brief
    /// backgrounding (phone locked, user switches apps) does not
    /// suspend the app mid-sign. iOS still only grants ~30 s in the
    /// background; a longer interruption suspends the solve, and the
    /// saved resume offset picks it up on retry. Never 0 while a
    /// solve is running.
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    static let chunkTries: UInt64 = 16_000_000
    /// Most sequences the engine will try before giving up (64 x 2^29
    /// = 34B tries, ~9x the ~3.7B expected at level 80).
    static let maxSequences: UInt32 = 64

    var progress: Double {
        guard total > 0 else { return 0 }
        return min(1, Double(searched) / Double(total))
    }

    /// Solver worker threads. Capped at 4 even on 6-core phones:
    /// 6+ solver threads at 100% CPU plus a main-thread sign left
    /// the phone thermally throttled with no headroom for the UI,
    /// and iOS is quicker to jetsam-kill a hot app running flat out
    /// on every core. 4 threads is what the host tests use, and the
    /// solve is still minutes-long either way.
    var threads: Int {
        max(1, min(4, ProcessInfo.processInfo.processorCount))
    }

    /// Hold a background-task assertion and keep the screen awake
    /// for the duration of a solve. A minutes-long solve is exactly
    /// when the phone would otherwise lock and suspend the app
    /// mid-sign; the assertion covers a brief backgrounding and the
    /// idle timer covers the foreground. Both are released by
    /// endSolveAssertion() on every exit path (see the defer in
    /// solveAndSignSequences).
    private func beginSolveAssertion() {
        UIApplication.shared.isIdleTimerDisabled = true
        guard backgroundTask == .invalid else { return }
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "PQSB solve") { [weak self] in
            // Background time expired: stop cleanly at the next chunk
            // boundary instead of being killed mid-sign. The resume
            // offset is saved after every chunk, so the send retries
            // from where it stopped.
            self?.cancelRequested = true
            self?.endSolveAssertion()
        }
    }

    private func endSolveAssertion() {
        UIApplication.shared.isIdleTimerDisabled = false
        if backgroundTask != .invalid {
            UIApplication.shared.endBackgroundTask(backgroundTask)
            backgroundTask = .invalid
        }
    }

    func cancel() {
        cancelRequested = true
    }

    /// Solve one spend and return its raw transaction hex, or a
    /// failure. Solves sequence by sequence: `jobBuilder` builds the
    /// job for a sequence number (SEQ_NO_RELATIVE | sequence), `sign`
    /// is called with (sequence, locktime) for each HIT and must
    /// return the signing outcome for it. A HIT whose signing returns
    /// `.badHit` is skipped: the search resumes just past that
    /// locktime and keeps going until a HIT signs or the search space
    /// (or the skip cap) is exhausted. A `.failed` outcome ends the
    /// solve at once. `templateKey` identifies the spend template
    /// (vault + destination + amounts); the searched offset is
    /// persisted under it, so killing the app mid-solve and retrying
    /// the same send resumes where it stopped instead of starting
    /// over. A different templateKey starts from scratch.
    /// `maxSkippedHits` bounds the resume loop per sequence: if
    /// signing keeps failing at HIT after HIT, something is wrong
    /// with the spend template itself, not with one locktime, and the
    /// app must say so instead of searching forever.
    static let maxSkippedHits = 10
    /// Model failures (a HIT whose witness failed the C model check)
    /// are resumed past like bad HITs, but with a much tighter cap
    /// across the whole send: one bad witness is a per-HIT problem,
    /// three means the template itself will not sign.
    static let maxModelFailures = 3

    private static func resumeKey(_ templateKey: String) -> String {
        "pqsb-solve-resume-\(templateKey)"
    }

    private func loadResume(templateKey: String) -> (sequence: UInt32, offset: UInt64)? {
        guard let raw = UserDefaults.standard.string(forKey: Self.resumeKey(templateKey)) else { return nil }
        let parts = raw.split(separator: ":").compactMap { UInt64($0) }
        guard parts.count == 2, parts[0] >= 1, parts[0] <= UInt64(Self.maxSequences),
              parts[1] < UInt64(PQSBC.jobCount) else { return nil }
        return (UInt32(parts[0]), parts[1])
    }

    private func saveResume(templateKey: String, sequence: UInt32, offset: UInt64) {
        UserDefaults.standard.set("\(sequence):\(offset)", forKey: Self.resumeKey(templateKey))
    }

    private func clearResume(templateKey: String) {
        UserDefaults.standard.removeObject(forKey: Self.resumeKey(templateKey))
    }

    /// Validate a job before handing it to the solver. The vendored
    /// solver calls exit() on a malformed job — that would kill the
    /// app — so an invalid job fails cleanly here instead.
    private static func jobIsValid(_ job: Data) -> Bool {
        job.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return false }
            return pqsb_job_validate(base.assumingMemoryBound(to: UInt8.self), job.count) != 0
        }
    }

    func solveAndSignSequences(templateKey: String, jobBuilder: @escaping (UInt32) -> Data?,
                               sign: @escaping (UInt32, UInt32) -> SignOutcome) async -> Result<String, SolveFailure> {
        cancelRequested = false
        resumedSolve = false
        signing = false
        state = .solving
        elapsed = 0
        // Keep the phone awake and hold background time for the
        // solve; released on every exit path by the defer below.
        // A minutes-long solve is when the phone would otherwise
        // lock and suspend the app mid-sign — the Dec 6 crash
        // report was a freeze then a kill right at solve completion.
        beginSolveAssertion()
        defer { endSolveAssertion() }
        let start = Date()
        let resume = loadResume(templateKey: templateKey)
        var sequence = resume?.sequence ?? 1
        var from: UInt64 = resume?.offset ?? 0
        /// Model failures across the whole send (not per sequence):
        /// a template whose witnesses keep failing the model check
        /// must stop after a few, not burn every sequence.
        var modelFailures = 0
        if resume != nil {
            searched = from
            currentSequence = sequence
            resumedSolve = true
        } else {
            searched = 0
            currentSequence = 1
        }
        total = UInt64(PQSBC.jobCount)
        while sequence <= Self.maxSequences {
            if Task.isCancelled || cancelRequested {
                // Keep the resume state: the same send can resume later.
                state = .cancelled
                return .failure(.cancelled)
            }
            currentSequence = sequence
            guard let job = jobBuilder(sequence) else {
                clearResume(templateKey: templateKey)
                let msg = "Could not build the solver job for sequence \(sequence). The vault is still funded — try the send again."
                state = .failed(msg)
                return .failure(.message(msg))
            }
            guard Self.jobIsValid(job) else {
                clearResume(templateKey: templateKey)
                let msg = "The solver job failed validation. Nothing was broadcast; the vault is still funded. This is a bug — report it before retrying."
                state = .failed(msg)
                return .failure(.message(msg))
            }
            let dir = FileManager.default.temporaryDirectory
            let jobPath = dir.appendingPathComponent("pqsb-solve.job").path
            let outPath = dir.appendingPathComponent("pqsb-solve.out").path
            let errPath = dir.appendingPathComponent("pqsb-solve.err").path
            do { try job.write(to: URL(fileURLWithPath: jobPath), options: [.atomic]) } catch {
                clearResume(templateKey: templateKey)
                let msg = "Could not write the solver job file."
                state = .failed(msg)
                return .failure(.message(msg))
            }
            var skippedHits = 0
            var sequenceDone = false
            while !sequenceDone {
                if Task.isCancelled || cancelRequested {
                    state = .cancelled
                    return .failure(.cancelled)
                }
                // Never hand the solver an offset at or past the end
                // of the search space: the vendored solver kills the
                // whole process (exit) on that input instead of
                // returning an error. A bad offset here means the
                // searched accounting drifted — fail cleanly and let
                // the user retry instead of dying.
                guard from < total else {
                    sequenceDone = true
                    break
                }
                let result = await runChunk(jobPath: jobPath, from: from, outPath: outPath, errPath: errPath)
                guard result.rc == 0 else {
                    clearResume(templateKey: templateKey)
                    let msg = "The solver stopped with an error. The job file was validated before the run; try again."
                    state = .failed(msg)
                    return .failure(.message(msg))
                }
                // The searched count comes from parsing the solver's
                // stdout. If it is ever nonsense (more than this
                // chunk could have searched, or a HIT with no
                // searched count), do not advance the offset with it:
                // a wrong offset can send the next chunk past the
                // end of the search space, where the solver exits
                // the process instead of failing.
                guard result.searched <= SolveEngine.chunkTries else {
                    clearResume(templateKey: templateKey)
                    let msg = "The solver reported an impossible progress count. Nothing was broadcast; the vault is still funded. Try the send again."
                    state = .failed(msg)
                    return .failure(.message(msg))
                }
                from += result.searched
                saveResume(templateKey: templateKey, sequence: sequence, offset: from)
                await self.updateProgress(searched: from, seconds: result.seconds, errPath: errPath, start: start)
                if result.hits > 0 {
                    let locktime = result.hit_locktime
                    // A HIT outside the job's locktime range is not
                    // a solution — it is a corrupt solver result.
                    // Signing at it would build a spend for a
                    // locktime the job never searched.
                    guard locktime >= PQSBC.jobStart,
                          UInt64(locktime) < UInt64(PQSBC.jobStart) + total else {
                        clearResume(templateKey: templateKey)
                        let msg = "The solver reported a locktime outside the search range. The vault is still funded — try the send again."
                        state = .failed(msg)
                        return .failure(.message(msg))
                    }
                    signing = true
                    let outcome = await runSign(sign: sign, sequence: sequence, locktime: locktime)
                    signing = false
                    switch outcome {
                    case .signed(let rawHex):
                        clearResume(templateKey: templateKey)
                        state = .done(locktime: locktime, rawTxHex: rawHex)
                        return .success(rawHex)
                    case .badHit, .modelFailed:
                        if case .modelFailed = outcome {
                            modelFailures += 1
                            if modelFailures >= SolveEngine.maxModelFailures {
                                clearResume(templateKey: templateKey)
                                let msg = "Several solutions were found but none passed the model check. Nothing was broadcast; the vault is still funded. This is a bug — report it before retrying."
                                state = .failed(msg)
                                return .failure(.message(msg))
                            }
                        } else {
                            skippedHits += 1
                            if skippedHits >= SolveEngine.maxSkippedHits {
                                clearResume(templateKey: templateKey)
                                let msg = "Several solutions were found but none passed verification. The vault is still funded — try the send again."
                                state = .failed(msg)
                                return .failure(.message(msg))
                            }
                        }
                        guard locktime >= PQSBC.jobStart else {
                            clearResume(templateKey: templateKey)
                            let msg = "The solver reported a locktime outside the search range. The vault is still funded — try the send again."
                            state = .failed(msg)
                            return .failure(.message(msg))
                        }
                        let resumeOffset = UInt64(locktime) - UInt64(PQSBC.jobStart) + 1
                        guard resumeOffset < total else {
                            // Past the end of this sequence: move on.
                            sequenceDone = true
                            break
                        }
                        from = resumeOffset
                        saveResume(templateKey: templateKey, sequence: sequence, offset: from)
                        await self.updateProgress(searched: from, seconds: 0, errPath: errPath, start: start)
                        continue
                    case .failed(let message):
                        clearResume(templateKey: templateKey)
                        state = .failed(message)
                        return .failure(.message(message))
                    }
                }
                if from >= total {
                    sequenceDone = true
                }
            }
            // This sequence is exhausted without a signable HIT: try
            // the next sequence number, like the Python port does.
            sequence += 1
            from = 0
            searched = 0
        }
        clearResume(templateKey: templateKey)
        let msg = "The whole search range (\(Self.maxSequences) sequences) was tried without a solution that passes verification. The vault is still funded — try a new vault."
        state = .failed(msg)
        return .failure(.message(msg))
    }

    /// Sign a spend at a solver HIT, OFF the main thread.
    ///
    /// Signing runs try_tx (the full pin/arrangement search), the
    /// witness build, and the C model check — seconds of CPU on the
    /// phone. It used to run on the main actor, so the whole UI
    /// froze for ~3 s at exactly the moment a solve completed — the
    /// freeze Ash reported right before the Dec 6 crash, when the
    /// app died instead of showing the Sent screen. A main-thread
    /// stall that long also leaves the app with no way to cancel and
    /// invites the system (or the user) to kill it. Signing now runs
    /// on a background queue like the solver chunks, and the UI
    /// stays live (with a "Signing…" state) until it returns.
    /// Only one sign runs at a time, and the solver threads have all
    /// joined before it starts, so the C core's process-global
    /// statics (assign-search state, model stack) are never touched
    /// concurrently.
    private func runSign(sign: @escaping (UInt32, UInt32) -> SignOutcome,
                         sequence: UInt32, locktime: UInt32) async -> SignOutcome {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(returning: sign(sequence, locktime))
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
}
