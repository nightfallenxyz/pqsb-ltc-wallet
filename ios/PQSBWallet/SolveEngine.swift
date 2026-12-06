import Foundation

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
    /// Signing failed for a reason that resuming will not fix (bad
    /// arguments, or the built witness failing the C model). Terminal.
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

    private var cancelRequested = false

    static let chunkTries: UInt64 = 16_000_000
    /// Most sequences the engine will try before giving up (64 x 2^29
    /// = 34B tries, ~9x the ~3.7B expected at level 80).
    static let maxSequences: UInt32 = 64

    var progress: Double {
        guard total > 0 else { return 0 }
        return min(1, Double(searched) / Double(total))
    }

    var threads: Int {
        max(1, min(8, ProcessInfo.processInfo.processorCount))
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
        state = .solving
        elapsed = 0
        let start = Date()
        let resume = loadResume(templateKey: templateKey)
        var sequence = resume?.sequence ?? 1
        var from: UInt64 = resume?.offset ?? 0
        if resume != nil {
            searched = from
            currentSequence = sequence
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
                let result = await runChunk(jobPath: jobPath, from: from, outPath: outPath, errPath: errPath)
                guard result.rc == 0 else {
                    clearResume(templateKey: templateKey)
                    let msg = "The solver stopped with an error. The job file was validated before the run; try again."
                    state = .failed(msg)
                    return .failure(.message(msg))
                }
                from += result.searched
                saveResume(templateKey: templateKey, sequence: sequence, offset: from)
                await self.updateProgress(searched: from, seconds: result.seconds, errPath: errPath, start: start)
                if result.hits > 0 {
                    let locktime = result.hit_locktime
                    switch sign(sequence, locktime) {
                    case .signed(let rawHex):
                        clearResume(templateKey: templateKey)
                        state = .done(locktime: locktime, rawTxHex: rawHex)
                        return .success(rawHex)
                    case .badHit:
                        skippedHits += 1
                        if skippedHits >= SolveEngine.maxSkippedHits {
                            clearResume(templateKey: templateKey)
                            let msg = "Several solutions were found but none passed verification. The vault is still funded — try the send again."
                            state = .failed(msg)
                            return .failure(.message(msg))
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
