import Foundation

enum HelperProtocolEvent: Equatable {
    case state(HelperState)
    case log(String, Bool)
}

struct HelperIngestResult: Equatable {
    var event: HelperProtocolEvent? = nil
    var outgoingCommands: [String] = []
}

/// Pure, deterministic Protocol v1/v2 session parser & monotonic freshness tracker (R10/R11/R17-R21).
/// Used both by live HelperClient and directly in unit tests without requiring sockets.
struct HelperProtocolSession {
    static let maxLineBytes = 4096
    static let maxSnapshotBytes = 32768
    static let maxSnapshotInstances = 64
    static let workerStallThresholdMs: Int64 = 6000
    static let silentStaleWallSeconds: TimeInterval = 6.5
    static let minimalLegacyStateKeys = ["sip", "game", "procs", "uncensor", "enabled"]

    private struct PendingSnapshot {
        let epoch: UInt64
        let seq: UInt64
        let expectedCount: Int
        let capTruncated: Bool
        let workerTickSeq: UInt64
        let workerAgeMs: Int64
        let sipStatus: SIPDebugStatus
        let bnetRunning: Bool
        let gameRunning: Bool
        let hasForever: Bool
        let hasRetail: Bool
        let procCount: Int
        let uncensorState: String
        let foreverState: String
        let retailState: String
        let enabled: Bool
        let fastGear: Bool
        let retailPatchState: Int
        let anyPermDenied: Bool
        var instances: [HelperInstanceState] = []
        var seenIds: Set<UInt64> = []
        var totalBytes: Int = 0
    }

    var state = HelperState()
    private var pendingSnapshot: PendingSnapshot? = nil
    private var negotiatedEpoch: UInt64 = 0
    private var committedEpoch: UInt64 = 0
    private var committedSeq: UInt64 = 0
    private var committedPayloadFingerprint: String = ""
    private var lastCommittedWorkerSeq: UInt64 = 0
    private var highWaterWorkerSeq: UInt64 = 0 // R18 C24: highest observed wseq in epoch (even if stale)
    private var lastFreshMonoSec: TimeInterval? = nil
    private var readyMonoSec: TimeInterval? = nil
    private var missedFreshCycles: Int = 0
    private var receivedFreshSinceLastTick: Bool = false
    private var triedV1Fallback: Bool = false
    private var resyncRequestedEpoch: UInt64 = 0
    private var resyncRequestedSeq: UInt64 = 0
    private var lastOrdinalEpoch: UInt64 = 0   // R21 C26: preserve stable ordinals across same-epoch reconnects
    private var flavorOrdinalMap: [String: [UInt64: Int]] = [:]
    private var flavorNextOrdinal: [String: Int] = [:]

    var hasPendingSnapshot: Bool { pendingSnapshot != nil }

    mutating func resetForHandshake() {
        state = HelperState()
        state.phase = .handshaking
        pendingSnapshot = nil
        negotiatedEpoch = 0
        committedEpoch = 0
        committedSeq = 0
        committedPayloadFingerprint = ""
        lastCommittedWorkerSeq = 0
        highWaterWorkerSeq = 0
        lastFreshMonoSec = nil
        readyMonoSec = nil
        missedFreshCycles = 0
        receivedFreshSinceLastTick = false
        triedV1Fallback = false
        resyncRequestedEpoch = 0
        resyncRequestedSeq = 0
        // R21 C26: keep flavorOrdinalMap until READY confirms whether serverEpoch changed
    }

    mutating func discardPendingSnapshot() {
        pendingSnapshot = nil
    }

    /// R25: Clear per-connection negotiation state, pending half-frames, and freshness timers on disconnect.
    mutating func resetForDisconnect() {
        pendingSnapshot = nil
        negotiatedEpoch = 0
        committedEpoch = 0
        committedSeq = 0
        committedPayloadFingerprint = ""
        lastCommittedWorkerSeq = 0
        highWaterWorkerSeq = 0
        lastFreshMonoSec = nil
        readyMonoSec = nil
        missedFreshCycles = 0
        receivedFreshSinceLastTick = false
        triedV1Fallback = false
        resyncRequestedEpoch = 0
        resyncRequestedSeq = 0

        state.phase = .disconnected
        state.wakeGraceUntil = nil
        state.negotiationState = .unnegotiated
        state.negotiatedProto = 1
        state.hasInstanceSnapshots = false
        state.hasReceivedLegacyState = false
        state.hasCompletedInitialScan = false
        state.initialSyncTimedOut = false
        state.peerSnapshotCount = 0
    }

    /// Strict tab-separated `key=value` parser: rejects missing `=`, empty keys, and duplicate keys (§2.2).
    static func parseKeyValueFields(_ tokens: ArraySlice<String>) -> [String: String]? {
        var out: [String: String] = [:]
        out.reserveCapacity(tokens.count)
        for kv in tokens {
            guard let eqIdx = kv.firstIndex(of: "=") else { return nil }
            let key = String(kv[..<eqIdx])
            guard !key.isEmpty, out[key] == nil else { return nil }
            let val = String(kv[kv.index(after: eqIdx)...])
            out[key] = val
        }
        return out
    }

    private static func parseStrictBool(_ raw: String?) -> Bool? {
        guard let raw = raw else { return nil }
        if raw == "1" { return true }
        if raw == "0" { return false }
        return nil
    }

    private static func parseCaps(_ raw: String?) -> Set<String> {
        guard let raw = raw, !raw.isEmpty else { return [] }
        return Set(raw.split(separator: ",").map(String.init).filter { !$0.isEmpty })
    }

    /// Canonical snapshot fingerprint including wseq (R19 C11) while excluding volatile wage_ms.
    private static func snapshotFingerprint(_ snap: PendingSnapshot) -> String {
        var parts: [String] = [
            "wseq=\(snap.workerTickSeq)",
            "sip=\(snap.sipStatus)",
            "bnet=\(snap.bnetRunning)",
            "game=\(snap.gameRunning)",
            "f=\(snap.hasForever)",
            "r=\(snap.hasRetail)",
            "p=\(snap.procCount)",
            "u=\(snap.uncensorState)",
            "fs=\(snap.foreverState)",
            "rs=\(snap.retailState)",
            "en=\(snap.enabled)",
            "fg=\(snap.fastGear)",
            "rp=\(snap.retailPatchState)",
            "pm=\(snap.anyPermDenied)",
            "ct=\(snap.capTruncated)",
            "cnt=\(snap.instances.count)"
        ]
        for inst in snap.instances {
            parts.append("\(inst.id)|\(inst.flavor)|\(inst.state)|\(inst.needRestart)|\(inst.restartReason)|\(inst.persisted)|\(inst.extraCachePending)|\(inst.firstEffect)|\(inst.retailPatch.map(String.init) ?? "na")|\(inst.retailCoverage)|\(inst.retailStability)|\(inst.launchEpoch)|\(inst.confirmEpoch)")
        }
        return parts.joined(separator: ";")
    }

    /// Validates internal summary <-> instances consistency before atomic commit (R19 C08 & C25).
    private static func isSnapshotConsistent(_ snap: PendingSnapshot) -> Bool {
        if snap.expectedCount != snap.procCount { return false }
        if snap.gameRunning != (snap.expectedCount > 0) { return false }
        let hasF = snap.instances.contains(where: { $0.flavor == "forever" })
        let hasR = snap.instances.contains(where: { $0.flavor == "retail" })
        if snap.hasForever != hasF || snap.hasRetail != hasR { return false }
        if !snap.capTruncated {
            if snap.expectedCount == 0 {
                if snap.uncensorState != "idle" && snap.uncensorState != "paused" { return false }
            } else {
                let states = Set(snap.instances.map { $0.state })
                switch snap.uncensorState {
                case "active":
                    if states.contains("failed") || (!states.contains("active") && !states.contains("non_cn")) {
                        return false
                    }
                case "failed":
                    if !states.contains("failed") { return false }
                case "idle":
                    return false
                default:
                    break
                }
            }
        }
        return true
    }

    private mutating func assignStableOrdinals(_ instances: [HelperInstanceState]) -> [UInt64: Int] {
        var out: [UInt64: Int] = [:]
        out.reserveCapacity(instances.count)
        for inst in instances {
            var map = flavorOrdinalMap[inst.flavor] ?? [:]
            if let existing = map[inst.id] {
                out[inst.id] = existing
            } else {
                let next = (flavorNextOrdinal[inst.flavor] ?? 0) + 1
                flavorNextOrdinal[inst.flavor] = next
                map[inst.id] = next
                flavorOrdinalMap[inst.flavor] = map
                out[inst.id] = next
            }
        }
        return out
    }

    /// Parse a single protocol line into this session. Guarantees atomic snapshot commit and strict freshness rules.
    mutating func ingestLine(_ line: String, now: Date = Date(), monoNow: TimeInterval? = nil) -> HelperIngestResult {
        let mono = monoNow ?? now.timeIntervalSinceReferenceDate
        let byteLen = line.utf8.count
        if byteLen == 0 || byteLen > Self.maxLineBytes {
            pendingSnapshot = nil
            return HelperIngestResult()
        }

        let parts = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard let tag = parts.first else { return HelperIngestResult() }

        // LOG & HIST never renew business snapshot freshness or clear isStateStale (§2.2)
        if tag == "LOG" {
            state.lastPeerResponseAt = now
            return HelperIngestResult(event: .log(parts.dropFirst().joined(separator: "\t"), false), outgoingCommands: [])
        }
        if tag == "HIST" {
            state.lastPeerResponseAt = now
            return HelperIngestResult(event: .log(parts.dropFirst().joined(separator: "\t"), true), outgoingCommands: [])
        }

        guard let kv = Self.parseKeyValueFields(parts.dropFirst()) else {
            if tag == "SNAP_BEGIN" || tag == "INST" || tag == "SNAP_END" {
                pendingSnapshot = nil
            }
            return HelperIngestResult()
        }

        switch tag {
        case "READY":
            pendingSnapshot = nil
            committedEpoch = 0
            committedSeq = 0
            committedPayloadFingerprint = ""
            lastCommittedWorkerSeq = 0
            highWaterWorkerSeq = 0
            lastFreshMonoSec = nil
            readyMonoSec = mono
            missedFreshCycles = 0
            receivedFreshSinceLastTick = false
            triedV1Fallback = false
            resyncRequestedEpoch = 0
            resyncRequestedSeq = 0

            let ep = kv["epoch"].flatMap(UInt64.init) ?? 0
            // R21 C26: Preserve stable ordinals when reconnecting to the exact same daemon serverEpoch; clear on epoch change.
            if ep == 0 || ep != lastOrdinalEpoch {
                flavorOrdinalMap = [:]
                flavorNextOrdinal = [:]
                lastOrdinalEpoch = ep
            }

            state.phase = .ready
            state.hasInstanceSnapshots = false
            state.hasReceivedLegacyState = false
            state.hasCompletedInitialScan = false
            state.negotiatedProto = 1
            state.snapshotSeq = 0
            state.lastFreshSnapshotSeq = 0
            state.instances = []
            state.instanceOrdinals = [:]
            state.capTruncated = false
            state.isStateStale = false
            state.wakeGraceUntil = nil
            state.staleReason = ""
            state.initialSyncTimedOut = false
            state.peerSnapshotCount = 0
            state.lastPeerResponseAt = now
            state.lastValidSnapshotAt = nil
            state.helperBuildState = HelperClient.parseBuildState(kv["build"])

            if let v = kv["sip"] { state.sipStatus = HelperClient.parseSIPStatusValue(v) }
            if let v = kv["daemon"] { state.daemonMode = (v == "1") }
            if let v = kv["ver"] { state.helperVersion = v }
            if let v = kv["enabled"] { state.enabled = (v == "1") }
            let advProto = kv["proto"].flatMap(Int.init) ?? 1
            state.serverAdvertisedProto = advProto
            state.serverEpoch = ep
            negotiatedEpoch = ep
            let caps = Self.parseCaps(kv["caps"])
            state.serverAdvertisedInstV1 = caps.contains("inst_v1")

            var outgoing: [String] = []
            if (advProto >= kClientProtocolMajor && state.serverAdvertisedInstV1) || advProto > kClientProtocolMajor {
                // R17: enter explicit negotiatingV2 so compatibility STATE cannot flash green .active before first v2 snapshot
                state.negotiationState = .negotiatingV2
                outgoing.append("HELLO\tproto=\(kClientProtocolMajor)\tcaps=inst_v1")
            } else {
                state.negotiationState = .v1Settled
            }
            return HelperIngestResult(event: .state(state), outgoingCommands: outgoing)

        case "HELLO_OK":
            pendingSnapshot = nil // R19 C27: never carry a partial snapshot across negotiation transitions
            guard state.negotiationState == .negotiatingV2 else { return HelperIngestResult() }
            state.lastPeerResponseAt = now
            guard let proto = kv["proto"].flatMap(Int.init) else {
                return HelperIngestResult()
            }
            if let ep = kv["epoch"].flatMap(UInt64.init), ep > 0 {
                if ep != lastOrdinalEpoch {
                    flavorOrdinalMap = [:]
                    flavorNextOrdinal = [:]
                    lastOrdinalEpoch = ep
                }
                state.serverEpoch = ep
                negotiatedEpoch = ep
            }
            let caps = Self.parseCaps(kv["caps"])
            if proto == kClientProtocolMajor && caps.contains("inst_v1") {
                state.negotiatedProto = kClientProtocolMajor
                state.hasInstanceSnapshots = true
                // Keep .negotiatingV2 until first valid atomic snapshot arrives (R17)
                return HelperIngestResult()
            } else if proto == 1 {
                state.negotiatedProto = 1
                state.hasInstanceSnapshots = false
                state.negotiationState = .v1Settled
                state.initialSyncTimedOut = false
                return HelperIngestResult(event: .state(state), outgoingCommands: ["STATUS"])
            } else {
                state.negotiationState = .incompatible
                state.hasInstanceSnapshots = false
                state.initialSyncTimedOut = false
                return HelperIngestResult(event: .state(state), outgoingCommands: [])
            }

        case "HELLO_ERR":
            pendingSnapshot = nil // R19 C27: invalidate any buffered partial snapshot immediately
            guard state.negotiationState == .negotiatingV2 else { return HelperIngestResult() }
            state.lastPeerResponseAt = now
            let minProto = kv["min_proto"].flatMap(Int.init) ?? 0
            let maxProto = kv["max_proto"].flatMap(Int.init) ?? 0
            if !triedV1Fallback && minProto > 0 && minProto <= 1 && maxProto >= 1 {
                triedV1Fallback = true
                return HelperIngestResult(event: nil, outgoingCommands: ["HELLO\tproto=1"])
            }
            state.negotiationState = .incompatible
            state.hasInstanceSnapshots = false
            state.initialSyncTimedOut = false
            return HelperIngestResult(event: .state(state), outgoingCommands: [])

        case "STATE":
            // R17 & R19 C06: only accept legacy STATE once v1 is settled (never during v2 negotiation or incompatible)
            guard state.negotiationState == .v1Settled else {
                return HelperIngestResult()
            }
            // R19 C12: require minimal core keys so unknown-only STATE cannot wipe trusted state
            guard HelperClient.applyLegacyStateKV(kv, into: &state, requireCoreKeys: true) else {
                return HelperIngestResult()
            }
            state.hasReceivedLegacyState = true
            state.hasCompletedInitialScan = true
            state.peerSnapshotCount &+= 1
            state.lastPeerResponseAt = now
            state.lastValidSnapshotAt = now
            lastFreshMonoSec = mono
            state.isStateStale = false
            state.wakeGraceUntil = nil
            state.staleReason = ""
            missedFreshCycles = 0
            receivedFreshSinceLastTick = true
            return HelperIngestResult(event: .state(state), outgoingCommands: [])

        case "SNAP_BEGIN":
            pendingSnapshot = nil
            // R19 C06: business snapshot frames are strictly forbidden unless v2+inst_v1 is negotiated
            guard (state.negotiationState == .negotiatingV2 && state.hasInstanceSnapshots) ||
                  state.negotiationState == .v2Ready else {
                return HelperIngestResult()
            }
            guard let epoch = kv["epoch"].flatMap(UInt64.init), epoch > 0,
                  let seq = kv["seq"].flatMap(UInt64.init), seq > 0,
                  let count = kv["count"].flatMap(Int.init), count >= 0, count <= Self.maxSnapshotInstances,
                  let sipRaw = kv["sip"],
                  let bnet = Self.parseStrictBool(kv["bnet"]),
                  let game = Self.parseStrictBool(kv["game"]),
                  let forever = Self.parseStrictBool(kv["forever"]),
                  let retail = Self.parseStrictBool(kv["retail"]),
                  let procs = kv["procs"].flatMap(Int.init), procs >= 0,
                  let uncensor = kv["uncensor"],
                  let fstate = kv["fstate"],
                  let rstate = kv["rstate"],
                  let enabled = Self.parseStrictBool(kv["enabled"]),
                  let gear = kv["gear"],
                  let rpatch = kv["rpatch"].flatMap(Int.init),
                  let perm = Self.parseStrictBool(kv["perm"]) else {
                return HelperIngestResult()
            }
            // R19 C07: bind strictly to handshake-negotiated epoch on this connection
            if negotiatedEpoch != 0 && epoch != negotiatedEpoch {
                return HelperIngestResult()
            }
            let capTrunc: Bool
            if let ctRaw = kv["cap_trunc"] {
                guard let ct = Self.parseStrictBool(ctRaw) else { return HelperIngestResult() }
                capTrunc = ct
            } else {
                capTrunc = false
            }
            let wseq: UInt64
            if let wRaw = kv["wseq"] {
                guard let wv = UInt64(wRaw) else { return HelperIngestResult() }
                wseq = wv
            } else {
                wseq = 0
            }
            let wageMs: Int64
            if let waRaw = kv["wage_ms"] {
                guard let wav = Int64(waRaw) else { return HelperIngestResult() }
                wageMs = wav
            } else {
                wageMs = -1
            }

            var p = PendingSnapshot(
                epoch: epoch,
                seq: seq,
                expectedCount: count,
                capTruncated: capTrunc,
                workerTickSeq: wseq,
                workerAgeMs: wageMs,
                sipStatus: HelperClient.parseSIPStatusValue(sipRaw),
                bnetRunning: bnet,
                gameRunning: game,
                hasForever: forever,
                hasRetail: retail,
                procCount: procs,
                uncensorState: uncensor,
                foreverState: fstate,
                retailState: rstate,
                enabled: enabled,
                fastGear: (gear == "fast"),
                retailPatchState: rpatch,
                anyPermDenied: perm
            )
            p.totalBytes = byteLen + 1
            pendingSnapshot = p
            return HelperIngestResult()

        case "INST":
            guard var p = pendingSnapshot else { return HelperIngestResult() }
            p.totalBytes += byteLen + 1
            if p.totalBytes > Self.maxSnapshotBytes {
                pendingSnapshot = nil
                return HelperIngestResult()
            }
            guard let epoch = kv["epoch"].flatMap(UInt64.init), epoch == p.epoch,
                  let seq = kv["seq"].flatMap(UInt64.init), seq == p.seq,
                  let id = kv["id"].flatMap(UInt64.init), id > 0,
                  !p.seenIds.contains(id),
                  p.instances.count < p.expectedCount,
                  let flavor = kv["flavor"],
                  let instState = kv["state"],
                  let needRestart = Self.parseStrictBool(kv["restart"]),
                  let reason = kv["reason"],
                  let persisted = Self.parseStrictBool(kv["persisted"]),
                  let extraPending = Self.parseStrictBool(kv["extra_pending"] ?? "0"),
                  let first = kv["first"],
                  let rpatchRaw = kv["rpatch"],
                  let rcov = kv["rcov"],
                  let rstab = kv["rstab"],
                  let launchTs = kv["launch_ts"].flatMap(Int64.init),
                  let confirmTs = kv["confirm_ts"].flatMap(Int64.init) else {
                pendingSnapshot = nil
                return HelperIngestResult()
            }
            let retailPatch: Int?
            if rpatchRaw == "na" {
                retailPatch = nil
            } else if let rpVal = Int(rpatchRaw) {
                retailPatch = rpVal
            } else {
                pendingSnapshot = nil
                return HelperIngestResult()
            }
            p.seenIds.insert(id)
            p.instances.append(HelperInstanceState(
                id: id,
                flavor: flavor,
                state: instState,
                needRestart: needRestart,
                restartReason: reason,
                persisted: persisted,
                firstEffect: first,
                retailPatch: retailPatch,
                retailCoverage: rcov,
                retailStability: rstab,
                launchEpoch: launchTs,
                confirmEpoch: confirmTs,
                extraCachePending: extraPending
            ))
            pendingSnapshot = p
            return HelperIngestResult()

        case "SNAP_END":
            guard let snap = pendingSnapshot else { return HelperIngestResult() }
            pendingSnapshot = nil
            // R19 C27: Re-verify active v2 negotiation & compatibility at commit time
            guard ((state.negotiationState == .negotiatingV2 && state.hasInstanceSnapshots) ||
                   state.negotiationState == .v2Ready) && !state.protocolIncompatible else {
                return HelperIngestResult()
            }
            if snap.totalBytes + byteLen + 1 > Self.maxSnapshotBytes {
                return HelperIngestResult()
            }
            guard let epoch = kv["epoch"].flatMap(UInt64.init), epoch == snap.epoch,
                  let seq = kv["seq"].flatMap(UInt64.init), seq == snap.seq,
                  let count = kv["count"].flatMap(Int.init),
                  count == snap.expectedCount,
                  snap.instances.count == snap.expectedCount,
                  Self.isSnapshotConsistent(snap) else {
                return HelperIngestResult()
            }
            if negotiatedEpoch != 0 && snap.epoch != negotiatedEpoch {
                return HelperIngestResult()
            }

            state.lastPeerResponseAt = now
            let fp = Self.snapshotFingerprint(snap)

            if committedEpoch != 0 && snap.epoch == committedEpoch {
                if snap.seq < committedSeq {
                    return HelperIngestResult()
                }
                if snap.seq == committedSeq {
                    if fp == committedPayloadFingerprint {
                        // Duplicate identical snapshot (even if wage_ms recalculated): idempotent, NEVER renews freshness (R19 C11)
                        return HelperIngestResult()
                    }
                    var outgoing: [String] = []
                    if resyncRequestedEpoch != snap.epoch || resyncRequestedSeq != snap.seq {
                        resyncRequestedEpoch = snap.epoch
                        resyncRequestedSeq = snap.seq
                        outgoing.append("STATUS")
                    }
                    state.isStateStale = true
                    state.staleReason = "resync"
                    return HelperIngestResult(event: .state(state), outgoingCommands: outgoing)
                }
                // R18 C14/C24 & R19 C10: reject backward wseq regression against highest observed wseq in same epoch (even if prior was stale!)
                let wFloor = max(lastCommittedWorkerSeq, highWaterWorkerSeq)
                if wFloor > 0 && snap.workerTickSeq < wFloor {
                    return HelperIngestResult()
                }
            }

            if negotiatedEpoch == 0 {
                negotiatedEpoch = snap.epoch
            }

            // R18 C01/C23/C24: wseq == 0, negative wage_ms, or non-advancing wseq NEVER counts as fresh business progress!
            let workerTooOld = (snap.workerAgeMs >= Self.workerStallThresholdMs)
            let workerValidAge = (snap.workerAgeMs >= 0 && !workerTooOld)
            let prevFloor = max(lastCommittedWorkerSeq, highWaterWorkerSeq)
            let workerAdvanced = (snap.workerTickSeq > 0 && snap.workerTickSeq > prevFloor)
            let isFresh = workerAdvanced && workerValidAge
            if snap.workerTickSeq > highWaterWorkerSeq {
                highWaterWorkerSeq = snap.workerTickSeq
            }

            let ordinals = assignStableOrdinals(snap.instances)

            state.sipStatus = snap.sipStatus
            state.bnetRunning = snap.bnetRunning
            state.gameRunning = snap.gameRunning
            state.hasForever = snap.hasForever
            state.hasRetail = snap.hasRetail
            state.procCount = snap.procCount
            state.uncensorState = snap.uncensorState
            state.foreverState = snap.foreverState
            state.retailState = snap.retailState
            state.enabled = snap.enabled
            state.fastGear = snap.fastGear
            state.retailPatchState = snap.retailPatchState
            state.anyPermDenied = snap.anyPermDenied
            state.serverEpoch = snap.epoch
            state.snapshotSeq = snap.seq
            state.workerTickSeq = snap.workerTickSeq
            state.workerAgeMs = snap.workerAgeMs
            state.capTruncated = snap.capTruncated
            state.instances = snap.instances
            state.instanceOrdinals = ordinals
            state.hasInstanceSnapshots = true
            state.negotiatedProto = kClientProtocolMajor
            state.negotiationState = .v2Ready
            state.initialSyncTimedOut = false
            state.peerSnapshotCount &+= 1

            committedEpoch = snap.epoch
            committedSeq = snap.seq
            committedPayloadFingerprint = fp

            if isFresh {
                lastCommittedWorkerSeq = snap.workerTickSeq
                state.hasCompletedInitialScan = true
                state.lastValidSnapshotAt = now
                state.lastFreshSnapshotSeq = snap.seq
                lastFreshMonoSec = mono
                state.isStateStale = false
                state.wakeGraceUntil = nil
                state.staleReason = ""
                missedFreshCycles = 0
                receivedFreshSinceLastTick = true
            } else if workerTooOld {
                state.isStateStale = true
                state.staleReason = "worker_stalled"
            } else if snap.workerTickSeq == 0 {
                // Watcher hasn't completed its first scan yet: never renew lastValidSnapshotAt (R18 C01/C22)
                if state.staleReason.isEmpty {
                    state.staleReason = "initial_scan_pending"
                }
            } else if snap.workerAgeMs < 0 {
                // R18 C23: missing or negative worker age MUST NOT yield first success or renew freshness
                state.isStateStale = true
                state.staleReason = "invalid_worker_age"
            }
            return HelperIngestResult(event: .state(state), outgoingCommands: [])

        default:
            return HelperIngestResult()
        }
    }

    /// Periodic 2-second monotonic liveness/freshness evaluation (R11/R18 C01 & C03 / R32).
    /// Evaluates elapsed monotonic time FIRST before consuming `receivedFreshSinceLastTick`.
    mutating func onPingTick(now: Date = Date(), monoNow: TimeInterval? = nil) -> HelperState? {
        guard state.phase == .ready && state.negotiationState != .incompatible else { return nil }
        let mono = monoNow ?? now.timeIntervalSinceReferenceDate

        // R32: Initial v2 sync timeout is tracked independently via `initialSyncTimedOut` so a pre-first-frame
        // system wake (isStateStale=true, staleReason="wake") can NEVER block or erase sync timeout recovery!
        if state.negotiationState == .negotiatingV2 {
            let elapsedTimedOut = (readyMonoSec != nil && mono - readyMonoSec! >= Self.silentStaleWallSeconds)
            if !elapsedTimedOut {
                if receivedFreshSinceLastTick {
                    receivedFreshSinceLastTick = false
                    missedFreshCycles = 0
                    return nil
                }
                missedFreshCycles += 1
            }
            if elapsedTimedOut || missedFreshCycles >= 3 {
                receivedFreshSinceLastTick = false
                if !state.initialSyncTimedOut || !state.isStateStale || state.staleReason != "sync_timeout" {
                    state.initialSyncTimedOut = true
                    state.isStateStale = true
                    state.staleReason = "sync_timeout"
                    return state
                }
            }
            return nil
        }

        // Do not charge the time before sleep to this wake, even if a stale
        // worker frame arrives before the first fresh one.
        if state.isStaleAfterScan, let deadline = state.wakeGraceUntil {
            guard mono >= deadline else { return nil }
            state.wakeGraceUntil = nil
            if state.staleReason == "wake" { state.staleReason = "silent" }
            return state
        }

        // 1. Monotonic elapsed deadline check ALWAYS runs first (R18 C03: delayed timer cannot miss staleness!)
        if let lastMono = lastFreshMonoSec {
            if mono - lastMono >= Self.silentStaleWallSeconds {
                receivedFreshSinceLastTick = false
                if !state.isStateStale {
                    state.isStateStale = true
                    state.staleReason = "silent"
                    return state
                }
                return nil
            }
        } else if let rMono = readyMonoSec {
            if mono - rMono >= Self.silentStaleWallSeconds {
                receivedFreshSinceLastTick = false
                if !state.isStateStale {
                    state.isStateStale = true
                    state.staleReason = "initial_scan_pending"
                    return state
                }
                return nil
            }
        }

        // 2. Cycle counter check for responsive-IPC / silent-worker / initial-scan stall
        if receivedFreshSinceLastTick {
            receivedFreshSinceLastTick = false
            missedFreshCycles = 0
            return nil
        }
        missedFreshCycles += 1
        if missedFreshCycles >= 3 && !state.isStateStale {
            state.isStateStale = true
            state.staleReason = (lastFreshMonoSec == nil) ? "initial_scan_pending" : "silent"
            return state
        }
        return nil
    }

    /// Invoked on system sleep wake: immediately mark stale until a fresh post-wake snapshot arrives (§2.2).
    /// R32: Never clears an already-established `initialSyncTimedOut` and never prematurely sets it.
    mutating func markWakeFromSleep(monoNow: TimeInterval = Date.timeIntervalSinceReferenceDate) -> HelperState? {
        guard state.phase == .ready else { return nil }
        state.wakeGraceUntil = state.hasObservedProcessScan ? monoNow + Self.silentStaleWallSeconds : nil
        pendingSnapshot = nil
        receivedFreshSinceLastTick = false
        state.isStateStale = true
        state.staleReason = "wake"
        return state
    }
}

final class HelperClient {
    private static let maxBufferBytes = 64 * 1024

    private var fd: Int32 = -1
    private var connectGen: UInt64 = 0
    private let genLock = NSLock()
    private var activeGen: UInt64 = 0
    private var pendingDisconnectDelivery = false
    private var readSource: DispatchSourceRead?
    private var buffer = Data()
    private let queue = DispatchQueue(label: "com.cnwow.patcher.ipc")
    private var session = HelperProtocolSession()

    var onState: ((HelperState) -> Void)?
    var onLog: ((String, Bool) -> Void)?
    var onDisconnect: (() -> Void)?

    private func advanceGenerationLocked(clearPendingDisconnect: Bool = false) -> UInt64 {
        connectGen &+= 1
        let g = connectGen
        genLock.lock()
        activeGen = g
        if clearPendingDisconnect { pendingDisconnectDelivery = false }
        genLock.unlock()
        return g
    }

    private func isActiveGeneration(_ gen: UInt64) -> Bool {
        genLock.lock()
        let ok = (activeGen == gen)
        genLock.unlock()
        return ok
    }

    private func markDisconnectPending() {
        genLock.lock()
        pendingDisconnectDelivery = true
        genLock.unlock()
    }

    private func consumePendingDisconnect() -> Bool {
        genLock.lock()
        let had = pendingDisconnectDelivery
        pendingDisconnectDelivery = false
        genLock.unlock()
        return had
    }

    private func finishDisconnectDeliveryIfActive(_ gen: UInt64) -> Bool {
        genLock.lock()
        let ok = (activeGen == gen)
        if ok { pendingDisconnectDelivery = false }
        genLock.unlock()
        return ok
    }

    var isSocketOpen: Bool {
        queue.sync { fd >= 0 }
    }

    var isConnected: Bool {
        queue.sync { fd >= 0 && session.state.phase == .ready }
    }

    /// Connect strictly to root-owned /var/run/cnwow-patcher.sock and verify getpeereid == 0.
    func connect(path: String = kSockPath, requireRootPeer: Bool = true) -> Bool {
        queue.sync { connectLocked(path: path, requireRootPeer: requireRootPeer) }
    }

    private func connectToPath(_ path: String, requireRootPeer: Bool) -> Int32 {
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        guard s >= 0 else { return -1 }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = path.utf8CString
        guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            close(s)
            return -1
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: pathBytes.count) { dst in
                for i in 0..<pathBytes.count { dst[i] = pathBytes[i] }
            }
        }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(s, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else {
            close(s)
            return -1
        }

        if requireRootPeer {
            var peerUid: uid_t = uid_t.max
            var peerGid: gid_t = gid_t.max
            guard Darwin.getpeereid(s, &peerUid, &peerGid) == 0, peerUid == 0 else {
                close(s)
                return -1
            }
        }
        return s
    }

    private func connectLocked(path: String, requireRootPeer: Bool) -> Bool {
        let wasOpen = (readSource != nil || fd >= 0)
        let hadPendingDrop = consumePendingDisconnect()
        disconnectLocked(clearPendingDisconnect: true)
        let s = connectToPath(path, requireRootPeer: requireRootPeer)
        guard s >= 0 else {
            if hadPendingDrop || wasOpen {
                let gen = connectGen
                session = HelperProtocolSession()
                session.state.phase = .disconnected
                let st = session.state
                markDisconnectPending()
                DispatchQueue.main.async { [weak self] in
                    guard let self = self, self.finishDisconnectDeliveryIfActive(gen) else { return }
                    self.onState?(st)
                    self.onDisconnect?()
                }
            }
            return false
        }

        var nosig: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))
        var rcvbuf: Int32 = 65536
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcvbuf, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(s, F_SETFL, O_NONBLOCK)
        fd = s
        let expectedGen = advanceGenerationLocked(clearPendingDisconnect: true)
        buffer.removeAll(keepingCapacity: true)
        session.resetForHandshake()

        let src = DispatchSource.makeReadSource(fileDescriptor: s, queue: queue)
        src.setEventHandler { [weak self] in
            guard let self = self, self.connectGen == expectedGen else { return }
            self.handleReadable()
        }
        src.setCancelHandler {
            close(s)
        }
        readSource = src
        src.resume()

        let st = session.state
        DispatchQueue.main.async { [weak self] in
            guard let self = self, self.isActiveGeneration(expectedGen) else { return }
            self.onState?(st)
        }

        // Drop stalled peers that accept a connection but never complete READY handshake
        queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
            guard let self = self, self.connectGen == expectedGen, self.session.state.phase != .ready else { return }
            self.handleDrop()
        }
        return true
    }

    private func writeAllLocked(_ text: String) -> Bool {
        guard fd >= 0 else { return false }
        let bytes = Array(text.utf8)
        var off = 0
        var eagainRetries = 0
        while off < bytes.count {
            let n = bytes.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.send(fd, base.advanced(by: off), bytes.count - off, 0)
            }
            if n > 0 {
                off += n
                eagainRetries = 0
            } else if n < 0 && errno == EINTR {
                continue
            } else if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && eagainRetries < 25 {
                eagainRetries += 1
                usleep(2000)
            } else {
                return false
            }
        }
        return true
    }

    func sendCommand(_ cmd: String) {
        queue.async { [weak self] in
            guard let self = self, self.fd >= 0 else { return }
            guard self.session.state.isControlsEnabled else { return }
            let line = cmd.hasSuffix("\n") ? cmd : (cmd + "\n")
            if !self.writeAllLocked(line) {
                self.handleDrop()
            }
        }
    }

    /// Periodic 2-second poll: evaluates monotonic business freshness (R11/R18) and sends PING when compatible.
    func sendPingAndCheckFreshness(now: Date = Date(), monoNow: TimeInterval? = nil) {
        queue.async { [weak self] in
            guard let self = self, self.fd >= 0, self.session.state.phase == .ready else { return }
            let gen = self.connectGen
            let effMono = monoNow ?? ProcessInfo.processInfo.systemUptime
            if let staleState = self.session.onPingTick(now: now, monoNow: effMono) {
                DispatchQueue.main.async { [weak self] in
                    guard let self = self, self.isActiveGeneration(gen) else { return }
                    self.onState?(staleState)
                }
            }
            if self.session.state.negotiationState != .incompatible {
                if !self.writeAllLocked("PING\n") {
                    self.handleDrop()
                }
            }
        }
    }

    /// System wake handler (§2.2): marks current state stale immediately and requests a fresh STATUS snapshot.
    func markWakeFromSleep() {
        queue.async { [weak self] in
            guard let self = self, self.fd >= 0, self.session.state.phase == .ready else { return }
            let gen = self.connectGen
            if let staleState = self.session.markWakeFromSleep(monoNow: ProcessInfo.processInfo.systemUptime) {
                DispatchQueue.main.async { [weak self] in
                    guard let self = self, self.isActiveGeneration(gen) else { return }
                    self.onState?(staleState)
                }
            }
            if self.session.state.negotiationState != .incompatible {
                if !self.writeAllLocked("STATUS\n") {
                    self.handleDrop()
                }
            }
        }
    }

    func disconnect() {
        queue.sync { disconnectLocked() }
    }

    private func disconnectLocked(clearPendingDisconnect: Bool = true) {
        _ = advanceGenerationLocked(clearPendingDisconnect: clearPendingDisconnect)
        if let src = readSource {
            readSource = nil
            fd = -1
            src.cancel()
        } else if fd >= 0 {
            close(fd)
            fd = -1
        }
        session.resetForDisconnect()
    }

    private func drainBufferLines(flushTrailing: Bool) {
        while let nl = buffer.firstIndex(of: 0x0A) {
            var lineData = buffer.subdata(in: 0..<nl)
            buffer.removeSubrange(0...nl)
            if lineData.last == 0x0D { lineData.removeLast() }
            if let line = String(data: lineData, encoding: .utf8), !line.isEmpty {
                dispatchParsed(line)
            } else {
                session.discardPendingSnapshot()
            }
        }
        if flushTrailing && !buffer.isEmpty {
            var lineData = buffer
            buffer.removeAll(keepingCapacity: true)
            if lineData.last == 0x0D { lineData.removeLast() }
            if let line = String(data: lineData, encoding: .utf8), !line.isEmpty {
                if line.hasPrefix("LOG\t") || line.hasPrefix("HIST\t") || line.hasPrefix("READY\t") || line.hasPrefix("STATE\t") {
                    dispatchParsed(line)
                } else {
                    session.discardPendingSnapshot()
                }
            } else {
                session.discardPendingSnapshot()
            }
        }
    }

    private func handleReadable() {
        guard fd >= 0 else { return }
        var tmp = [UInt8](repeating: 0, count: 4096)
        var dropped = false
        while true {
            let n = Darwin.recv(fd, &tmp, tmp.count, 0)
            if n > 0 {
                buffer.append(contentsOf: tmp[0..<n])
                if buffer.count > Self.maxBufferBytes {
                    drainBufferLines(flushTrailing: false)
                    if buffer.count > Self.maxBufferBytes {
                        buffer.removeAll(keepingCapacity: false)
                        session.discardPendingSnapshot()
                        dropped = true
                        break
                    }
                }
            } else if n == 0 {
                dropped = true
                break
            } else {
                if errno == EINTR { continue }
                if errno == EAGAIN || errno == EWOULDBLOCK { break }
                dropped = true
                break
            }
        }
        drainBufferLines(flushTrailing: dropped)
        if dropped {
            handleDrop()
        }
    }

    private func handleDrop() {
        guard readSource != nil || fd >= 0 else { return }
        let gen = connectGen
        let src = readSource
        readSource = nil
        fd = -1
        src?.cancel()
        session.resetForDisconnect()
        let st = session.state
        markDisconnectPending()
        DispatchQueue.main.async { [weak self] in
            guard let self = self, self.finishDisconnectDeliveryIfActive(gen) else { return }
            self.onState?(st)
            self.onDisconnect?()
        }
    }

    private func dispatchParsed(_ line: String) {
        let res = session.ingestLine(line, now: Date(), monoNow: ProcessInfo.processInfo.systemUptime)
        for cmd in res.outgoingCommands {
            if !writeAllLocked(cmd + "\n") {
                handleDrop()
                return
            }
        }
        guard let ev = res.event else { return }
        let gen = connectGen
        switch ev {
        case .state(let st):
            DispatchQueue.main.async { [weak self] in
                guard let self = self, self.isActiveGeneration(gen) else { return }
                self.onState?(st)
            }
        case .log(let msg, let isHist):
            DispatchQueue.main.async { [weak self] in
                guard let self = self, self.isActiveGeneration(gen) else { return }
                self.onLog?(msg, isHist)
            }
        }
    }

    /// R27 C42: Strict positive decimal parser for READY build= field (distinguishes missing vs malformed vs valid).
    static func parseBuildState(_ raw: String?) -> HelperBuildState {
        guard let raw = raw else { return .missing }
        guard !raw.isEmpty,
              raw.allSatisfy({ $0 >= "0" && $0 <= "9" }),
              let b = Int(raw), b > 0, String(b) == raw else {
            return .malformed(raw)
        }
        return .valid(b)
    }

    static func parseSIPStatusValue(_ raw: String) -> SIPDebugStatus {
        switch raw {
        case "1": return .allowed
        case "0": return .restricted
        default:  return .unknown
        }
    }

    /// Parses legacy v1 STATE key-value map into a fresh summary baseline (fixes §2.2 omitted rpatch sticky bug, R19 C12 core keys & C36 strict typing).
    static func applyLegacyStateKV(_ kv: [String: String], into state: inout HelperState, requireCoreKeys: Bool = true) -> Bool {
        if requireCoreKeys {
            for req in HelperProtocolSession.minimalLegacyStateKeys {
                if kv[req] == nil { return false }
            }
        }
        var next = state
        next.bnetRunning = false
        next.gameRunning = false
        next.hasForever = false
        next.hasRetail = false
        next.procCount = 0
        next.uncensorState = "idle"
        next.foreverState = ""
        next.retailState = ""
        next.fastGear = false
        next.retailPatchState = 0
        next.anyPermDenied = false

        func parseBit(_ v: String) -> Bool? {
            if v == "1" { return true }
            if v == "0" { return false }
            return nil
        }

        for (k, v) in kv {
            switch k {
            case "sip":
                guard v == "0" || v == "1" || v == "2" else { return false }
                next.sipStatus = HelperClient.parseSIPStatusValue(v)
            case "bnet":
                guard let b = parseBit(v) else { return false }
                next.bnetRunning = b
            case "game":
                guard let b = parseBit(v) else { return false }
                next.gameRunning = b
            case "forever":
                guard let b = parseBit(v) else { return false }
                next.hasForever = b
            case "retail":
                guard let b = parseBit(v) else { return false }
                next.hasRetail = b
            case "procs":
                guard let p = Int(v), p >= 0 else { return false }
                next.procCount = p
            case "uncensor":
                guard !v.isEmpty else { return false }
                next.uncensorState = v
            case "fstate":
                next.foreverState = v
            case "rstate":
                next.retailState = v
            case "enabled":
                guard let b = parseBit(v) else { return false }
                next.enabled = b
            case "gear":
                next.fastGear = (v == "fast")
            case "rpatch":
                guard let rp = Int(v), rp >= 0 else { return false }
                next.retailPatchState = rp
            case "perm":
                guard let b = parseBit(v) else { return false }
                next.anyPermDenied = b
            default:
                break // Unknown extension keys tolerated cleanly
            }
        }
        // R19 C36: Consistency between game flag and procCount
        if kv["game"] != nil && kv["procs"] != nil && next.gameRunning != (next.procCount > 0) {
            return false
        }
        state = next
        return true
    }

    /// Stateless single-line parser for READY / STATE / LOG / HIST (directly unit-testable; enforces dup-key rejection, core keys & fresh STATE reset).
    static func parseProtocolLine(_ line: String, into state: inout HelperState) -> HelperProtocolEvent? {
        guard line.utf8.count <= HelperProtocolSession.maxLineBytes else { return nil }
        let parts = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        guard let tag = parts.first else { return nil }

        if tag == "LOG" {
            return .log(parts.dropFirst().joined(separator: "\t"), false)
        }
        if tag == "HIST" {
            return .log(parts.dropFirst().joined(separator: "\t"), true)
        }
        guard let kv = HelperProtocolSession.parseKeyValueFields(parts.dropFirst()) else {
            return nil
        }
        if tag == "READY" {
            state.phase = .ready
            state.protocolIncompatible = false
            state.helperBuildState = HelperClient.parseBuildState(kv["build"])
            if let v = kv["sip"] { state.sipStatus = HelperClient.parseSIPStatusValue(v) }
            if let v = kv["daemon"] { state.daemonMode = (v == "1") }
            if let v = kv["ver"] { state.helperVersion = v }
            if let v = kv["enabled"] { state.enabled = (v == "1") }
            if let v = kv["proto"], let pv = Int(v) { state.serverAdvertisedProto = pv }
            if let v = kv["epoch"], let ev = UInt64(v) { state.serverEpoch = ev }
            if let v = kv["caps"] {
                state.serverAdvertisedInstV1 = v.split(separator: ",").contains("inst_v1")
            }
            return .state(state)
        }
        if tag == "STATE" {
            guard applyLegacyStateKV(kv, into: &state, requireCoreKeys: true) else { return nil }
            state.hasReceivedLegacyState = true
            state.hasCompletedInitialScan = true
            state.lastValidSnapshotAt = Date()
            state.isStateStale = false
            state.wakeGraceUntil = nil
            return .state(state)
        }
        return nil
    }
}
