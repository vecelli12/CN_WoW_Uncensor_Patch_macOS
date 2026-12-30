import Foundation

// MARK: - Shared App & Helper Constants
let kAppVersion           = "v3.0.4"
let kAppBuild             = 3106
let kExpectedHelperVer    = "3.0.4"
let kExpectedHelperBuild  = 3106
let kClientProtocolMajor  = 2
let kSockPath             = "/var/run/cnwow-patcher.sock"
// Note: helper's flock lockfile (/var/run/cnwow-patcher.pid) is intentionally NOT unlinked on exit or uninstall
// so concurrent starters always contend on the same inode (macOS clears /var/run on reboot).
let kLaunchDaemonLabel    = "com.cnwow.patcher.helper"
let kLaunchDaemonPlist    = "/Library/LaunchDaemons/com.cnwow.patcher.helper.plist"
let kPrivilegedHelperDir  = "/Library/PrivilegedHelperTools"
let kPrivilegedHelperPath = "/Library/PrivilegedHelperTools/com.cnwow.patcher.helper"
let kMaintLockDir         = "/var/run/cnwow-patcher-maint.lock"
let kHideDockKey          = "CNWoWHideDockIcon"
let kLaunchMinimizedKey   = "CNWoWLaunchMinimized"

// MARK: - SemVer Parsing & Comparison (R16: prevents reverse-downgrade prompts against newer daemons)
struct SemVer: Equatable, Comparable {
    enum PrereleaseToken: Equatable, Comparable {
        case numeric(Int)
        case text(String)

        static func < (lhs: PrereleaseToken, rhs: PrereleaseToken) -> Bool {
            switch (lhs, rhs) {
            case (.numeric(let a), .numeric(let b)): return a < b
            case (.numeric, .text):                  return true
            case (.text, .numeric):                  return false
            case (.text(let a), .text(let b)):       return a < b
            }
        }
    }

    let major: Int
    let minor: Int
    let patch: Int
    let prerelease: [PrereleaseToken]

    static func parse(_ raw: String) -> SemVer? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("v") || s.hasPrefix("V") {
            s.removeFirst()
        }
        guard !s.isEmpty else { return nil }
        if let plusIdx = s.firstIndex(of: "+") {
            s = String(s[..<plusIdx])
        }
        let corePart: String
        let prePart: String?
        if let dashIdx = s.firstIndex(of: "-") {
            corePart = String(s[..<dashIdx])
            let afterDash = String(s[s.index(after: dashIdx)...])
            guard !afterDash.isEmpty else { return nil }
            prePart = afterDash
        } else {
            corePart = s
            prePart = nil
        }

        let nums = corePart.split(separator: ".", omittingEmptySubsequences: false)
        guard nums.count == 2 || nums.count == 3 else { return nil }
        var parsedNums: [Int] = []
        for tok in nums {
            guard !tok.isEmpty, tok.allSatisfy({ $0 >= "0" && $0 <= "9" }), let val = Int(tok) else {
                return nil
            }
            parsedNums.append(val)
        }
        let maj = parsedNums[0]
        let min = parsedNums[1]
        let pat = (parsedNums.count == 3) ? parsedNums[2] : 0

        var preTokens: [PrereleaseToken] = []
        if let pre = prePart {
            let parts = pre.split(separator: ".", omittingEmptySubsequences: false)
            for p in parts {
                guard !p.isEmpty else { return nil }
                if p.allSatisfy({ $0 >= "0" && $0 <= "9" }), let iv = Int(p) {
                    preTokens.append(.numeric(iv))
                } else if p.allSatisfy({ ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "z") || ($0 >= "A" && $0 <= "Z") || $0 == "-" }) {
                    preTokens.append(.text(String(p)))
                } else {
                    return nil
                }
            }
        }
        return SemVer(major: maj, minor: min, patch: pat, prerelease: preTokens)
    }

    static func < (lhs: SemVer, rhs: SemVer) -> Bool {
        if lhs.major != rhs.major { return lhs.major < rhs.major }
        if lhs.minor != rhs.minor { return lhs.minor < rhs.minor }
        if lhs.patch != rhs.patch { return lhs.patch < rhs.patch }
        if lhs.prerelease.isEmpty && rhs.prerelease.isEmpty { return false }
        if lhs.prerelease.isEmpty { return false }
        if rhs.prerelease.isEmpty { return true }
        let count = min(lhs.prerelease.count, rhs.prerelease.count)
        for i in 0..<count {
            if lhs.prerelease[i] != rhs.prerelease[i] {
                return lhs.prerelease[i] < rhs.prerelease[i]
            }
        }
        return lhs.prerelease.count < rhs.prerelease.count
    }
}

enum DaemonVersionRelation: Equatable {
    case exact
    case older
    case newer
    case legacyOnDemand
    case unknown
}

/// Explicit 5-state protocol negotiation lifecycle (R17 / R19 C06 / §4).
enum ProtocolNegotiationState: Equatable {
    case unnegotiated
    case negotiatingV2
    case v1Settled
    case v2Ready
    case incompatible
}

// MARK: - Typed Connection, Instance & Display State
enum ConnectionPhase: Equatable {
    case disconnected
    case handshaking
    case ready
}

enum StatusTone: Equatable {
    case green
    case orange
    case red
    case gray
}

enum TrayMode: Equatable {
    case ready
    case active
    case paused
}

enum SIPDebugStatus: Equatable {
    case unknown
    case allowed
    case restricted
}

/// Anonymous per-instance state delivered atomically via Protocol v2 (SNAP_BEGIN/INST/SNAP_END).
/// Privacy invariant: contains zero raw PIDs, executable paths, memory addresses, or character names.
struct HelperInstanceState: Equatable {
    let id: UInt64
    let flavor: String          // "forever" | "retail" | unknown
    let state: String           // "active" | "locked" | "need_restart" | "calibrating" | "pinning" | ...
    let needRestart: Bool
    let restartReason: String   // "none" | "already_running" | "new_build_calibrated" | "unverified" | ...
    let persisted: Bool
    let firstEffect: String     // "na" | "unknown" | "verified" | "locked" | "failed"
    let retailPatch: Int?       // nil for "na" (Forever or non-applicable); 0..6 for Retail
    let retailCoverage: String  // "na" | "unknown" | "partial" | "complete" | "undecided" | "conflict"
    let retailStability: String // "na" | "unchecked" | "pending" | "confirmed" | "invalidated"
    let launchEpoch: Int64
    let confirmEpoch: Int64
    var extraCachePending: Bool = false  // Older helpers omit this optional flag.
}

enum HelperBuildState: Equatable {
    case missing
    case malformed(String)
    case valid(Int)
}

struct HelperState: Equatable {
    var phase: ConnectionPhase = .disconnected
    var daemonMode = false
    var helperVersion = ""
    var helperBuildState: HelperBuildState = .missing // R27 C42: distinguishes valid / missing / malformed build=
    var helperBuild: Int? {
        get {
            if case .valid(let b) = helperBuildState { return b }
            return nil
        }
        set {
            if let v = newValue, v > 0 {
                helperBuildState = .valid(v)
            } else {
                helperBuildState = .missing
            }
        }
    }
    var helperBuildDiagnosticLabel: String {
        switch helperBuildState {
        case .valid(let b):    return "build=\(b)"
        case .missing:         return "build=missing"
        case .malformed:       return "build=malformed"
        }
    }
    var sipStatus: SIPDebugStatus = .unknown
    var bnetRunning = false
    var gameRunning = false
    var hasForever = false
    var hasRetail = false
    var procCount = 0
    var uncensorState = "idle"
    var foreverState = ""
    var retailState = ""
    var enabled = true
    var fastGear = false
    var retailPatchState = 0   // 0=scanning, 1=confirmed_stable, 2=gave_up, 3=write_failed, 4=partial, 5=confirm_unverified, 6=written_verifying
    var anyPermDenied = false  // true if any running proc hit EPERM/EACCES even when another proc outranks it

    // Protocol v2 negotiation, atomic snapshot ordering & freshness metadata (R10/R11/R17-R21)
    var negotiationState: ProtocolNegotiationState = .unnegotiated
    var serverAdvertisedProto = 1
    var serverAdvertisedInstV1 = false
    var negotiatedProto = 1
    var hasInstanceSnapshots = false
    var hasReceivedLegacyState = false
    var hasCompletedInitialScan = true // Default true for synthetic states; set false on READY until first valid scan/STATE (R18 C22 / R26)
    var serverEpoch: UInt64 = 0
    var snapshotSeq: UInt64 = 0
    var lastFreshSnapshotSeq: UInt64 = 0 // R62: seq of the exact snapshot that last renewed lastValidSnapshotAt
    var workerTickSeq: UInt64 = 0
    var workerAgeMs: Int64 = -1
    var capTruncated = false
    var instances: [HelperInstanceState] = []
    var instanceOrdinals: [UInt64: Int] = [:] // R21: stable per-(epoch, flavor) display ordinal
    var lastPeerResponseAt: Date? = nil
    var lastValidSnapshotAt: Date? = nil
    var isStateStale = false
    // Wake grace suppresses the launch warning, never the stale indication.
    var wakeGraceUntil: TimeInterval? = nil
    var staleReason = ""
    var initialSyncTimedOut = false // R32: decoupled from wake/staleness so pre-first-frame wake can neither fake nor erase sync timeout
    var peerSnapshotCount: UInt64 = 0 // R38: incremented ONLY when peer commits a valid STATE or SNAP_END (never by local wake/ping tick)

    var protocolIncompatible: Bool {
        get { negotiationState == .incompatible }
        set {
            if newValue {
                negotiationState = .incompatible
            } else if negotiationState == .incompatible {
                negotiationState = .unnegotiated
            }
        }
    }

    var sipOK: Bool {
        get { sipStatus == .allowed }
        set { sipStatus = newValue ? .allowed : .restricted }
    }

    var isConnected: Bool { phase == .ready }

    /// Business state is verified ready for post-install handoff (R26 C29):
    /// v2 requires negotiated snapshots + completed first valid scan; v1 requires a validated legacy STATE.
    var isBusinessReadyForVerify: Bool {
        guard phase == .ready && !protocolIncompatible && !isStateStale else { return false }
        switch negotiationState {
        case .v2Ready:
            return hasInstanceSnapshots && hasCompletedInitialScan
        case .v1Settled:
            return hasReceivedLegacyState
        case .unnegotiated, .negotiatingV2, .incompatible:
            return false
        }
    }

    /// R42: True only when the helper has delivered an actual observed process-scan state for Battle.net
    /// (v2 requires a completed initial scan wseq > 0; v1 requires a received legacy STATE).
    /// Before that, bnet=0 in wseq=0 snapshots is merely the helper's uninitialized default.
    var hasObservedProcessScan: Bool {
        guard phase == .ready && !protocolIncompatible else { return false }
        switch negotiationState {
        case .v2Ready:
            return hasInstanceSnapshots && hasCompletedInitialScan
        case .v1Settled:
            return hasReceivedLegacyState
        case .unnegotiated, .negotiatingV2, .incompatible:
            return false
        }
    }

    var hasAuthoritativeHelperBattleNet: Bool {
        hasObservedProcessScan && !isStateStale
    }

    var isStaleAfterScan: Bool {
        hasObservedProcessScan && isStateStale
    }

    var shouldWarnBeforeBattleNet: Bool {
        isStaleAfterScan && wakeGraceUntil == nil
    }

    func effectiveBattleNetRunning(local: @autoclosure () -> Bool) -> Bool {
        hasAuthoritativeHelperBattleNet ? bnetRunning : local()
    }

    /// Controls (toggle / WAKE) are disabled while negotiating v2, incompatible, unknown version (§4),
    /// or before first actual business state (v2 initial scan / v1 first legacy STATE).
    var isControlsEnabled: Bool {
        guard phase == .ready else { return false }
        if negotiationState == .negotiatingV2 || negotiationState == .incompatible { return false }
        if daemonVersionRelation == .unknown { return false }
        if negotiationState == .v2Ready && !hasCompletedInitialScan { return false }
        if negotiationState == .v1Settled && !hasReceivedLegacyState { return false }
        return true
    }

    var daemonVersionRelation: DaemonVersionRelation {
        guard phase == .ready else { return .unknown }
        guard daemonMode else { return .legacyOnDemand }
        if helperVersion != kExpectedHelperVer {
            guard let actual = SemVer.parse(helperVersion),
                  let expected = SemVer.parse(kExpectedHelperVer) else {
                return .unknown
            }
            if actual < expected { return .older }
            if actual > expected { return .newer }
        }
        // R27 C42: Same semantic version MUST present a valid positive build number matching kExpectedHelperBuild.
        // Older/newer SemVer daemons are already classified above without requiring build=.
        switch helperBuildState {
        case .valid(let b):
            if b < kExpectedHelperBuild { return .older }
            if b > kExpectedHelperBuild { return .newer }
            return .exact
        case .missing:
            return .older
        case .malformed:
            return .unknown
        }
    }

    var isDaemonNewer: Bool {
        phase == .ready && daemonVersionRelation == .newer
    }

    var isDaemonVersionUnknown: Bool {
        phase == .ready && daemonVersionRelation == .unknown
    }

    /// Only confirmed older daemons or legacy on-demand helpers suggest updating (§4).
    var isDaemonOutdated: Bool {
        guard phase == .ready else { return false }
        switch daemonVersionRelation {
        case .legacyOnDemand, .older:
            return true
        case .exact, .newer, .unknown:
            return false
        }
    }

    var isLegacySummaryOnly: Bool {
        guard phase == .ready && !hasInstanceSnapshots && negotiationState != .incompatible && negotiationState != .negotiatingV2 else {
            return false
        }
        if negotiationState == .v1Settled { return true }
        return isDaemonOutdated || (serverAdvertisedProto < 2 && lastValidSnapshotAt != nil)
    }

    var hasPermDenied: Bool {
        guard phase == .ready && gameRunning else { return false }
        if anyPermDenied || uncensorState == "perm_denied" || foreverState == "perm_denied" || retailState == "perm_denied" {
            return true
        }
        return instances.contains(where: { $0.state == "perm_denied" })
    }
}

struct DisplayStatus: Equatable {
    let text: String
    let tone: StatusTone
    let trayMode: TrayMode
    let menuTitle: String
}

enum HintTone: Equatable {
    case orange
    case gold
    case muted
}

struct BottomHint: Equatable {
    let text: String
    let tone: HintTone
}

// MARK: - Pure UI Status Formatter (Fully Unit-Testable)
enum StatusFormatter {
    private static let knownStates: Set<String> = [
        "active", "locked", "partial", "perm_denied", "region_unknown",
        "pinning", "calibrating", "need_restart", "failed", "paused", "non_cn"
    ]

    static func formatClockTime(_ date: Date, timeZone: TimeZone = .current) -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = timeZone
        fmt.dateFormat = "HH:mm:ss"
        return fmt.string(from: date)
    }

    static func formatShortClockTime(epochSeconds: Int64, includeSeconds: Bool = false, timeZone: TimeZone = .current) -> String {
        guard epochSeconds > 0 else { return includeSeconds ? "--:--:--" : "--:--" }
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = timeZone
        fmt.dateFormat = includeSeconds ? "HH:mm:ss" : "HH:mm"
        return fmt.string(from: Date(timeIntervalSince1970: TimeInterval(epochSeconds)))
    }

    /// Evaluates Retail 12.0 patch status while enforcing R19 C09 & C25, R44 incomplete coverage,
    /// and R47 distinct pre-write conflict semantics.
    static func retailPatchDetailV2(
        _ code: Int?,
        coverage: String = "na",
        stability: String = "na"
    ) -> (label: String, isFinalConfirmed: Bool, isProblem: Bool, isUnknown: Bool) {
        guard let code = code else { return ("", true, false, false) }
        if code == 7 {
            return ("载入界面结果冲突，未能确认", false, true, false)
        }
        if (code == 1 || code == 6) && (coverage == "conflict" || coverage == "undecided" || stability == "invalidated") {
            return ("12.0 复核异常", false, true, false)
        }
        switch code {
        case 0: return ("12.0 扫描中", false, false, false)
        case 1:
            // R19 C25 + R58: Strict positive-evidence whitelist for Retail v2 code=1.
            // Final confirmation requires BOTH coverage=="complete" AND stability=="confirmed".
            // Partial/pending stay in-progress; any "na"/missing/unknown field surfaces insufficient evidence
            // while keeping the primary anti-censorship status intact.
            if coverage == "complete" && stability == "confirmed" {
                return ("12.0 已确认", true, false, false)
            }
            if (coverage == "complete" || coverage == "partial") &&
               (stability == "confirmed" || stability == "pending") {
                return ("12.0 复核中", false, false, false)
            }
            return ("载入界面证据不足", false, true, false)
        case 2: return ("12.0 未匹配", false, true, false)
        case 3: return ("12.0 写入失败", false, true, false)
        case 4: return ("12.0 部分生效", false, true, false)
        case 5:
            if coverage == "partial" || coverage == "undecided" {
                return ("载入界面复核不完整，暂时无法确认", false, true, false)
            }
            return ("12.0 末轮未复核", false, true, false)
        case 6: return ("12.0 复核中", false, false, false)
        default: return ("12.0 状态未知", false, true, true)
        }
    }

    static func restartDetailText(reason: String, persisted: Bool, extraCachePending: Bool = false) -> String {
        switch reason {
        case "new_build_calibrated":
            guard persisted else {
                return "已识别但暂未保存，请保持后台运行，完全退出游戏后重开"
            }
            if extraCachePending {
                return "基本信息已保存，扩展信息暂未保存。请完全退出游戏后重开"
            }
            return "版本已识别并保存，请完全退出游戏，再从战网启动"
        case "already_running":
            return "游戏早于后台启动，请完全退出后重开。首次识别可能还需再开一次"
        case "unverified":
            return "首次结果未验证，请完全退出游戏后重开"
        default:
            return "反和谐需在游戏启动前开启，请完全退出游戏后重开"
        }
    }

    /// R47 + R63: Unified per-instance timestamp formatter shared by menu lines, live cards, and disconnected historical cards.
    /// Strictly distinguishes verified anti-censorship (`active`) from unverified write-only (`locked`),
    /// and scopes loading-screen vs anti-censorship timestamps so disconnected cards never broaden confirmation scope.
    static func formatInstanceTimestamp(
        _ inst: HelperInstanceState,
        historical: Bool,
        compactCard: Bool = false,
        timeZone: TimeZone = .current
    ) -> String? {
        guard inst.confirmEpoch > 0 else { return nil }
        let tStr = formatClockTime(Date(timeIntervalSince1970: TimeInterval(inst.confirmEpoch)), timeZone: timeZone)
        let hasRetailExtra: Bool
        let retailFinal: Bool
        if inst.flavor == "retail", let rp = inst.retailPatch {
            hasRetailExtra = true
            retailFinal = retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability).isFinalConfirmed
        } else {
            hasRetailExtra = false
            retailFinal = false
        }

        switch inst.state {
        case "active":
            if hasRetailExtra && !retailFinal {
                if historical { return "上次反和谐核对于 \(tStr)" }
                return compactCard ? "反和谐核对于 \(tStr)" : "反和谐确认于 \(tStr)"
            }
            return historical ? "上次确认于 \(tStr)" : "确认于 \(tStr)"
        case "locked":
            // R63: Unverified write-only CVar MUST NEVER claim "反和谐确认于" or generic "确认于".
            // Only scope to loading-screen confirmation when Retail 12.0 itself is final-confirmed;
            // otherwise use neutral "记录于" because confirmEpoch is shared across multiple events.
            if hasRetailExtra && retailFinal {
                return historical ? "上次载入界面确认于 \(tStr)" : "载入界面确认于 \(tStr)"
            }
            return historical ? "上次记录于 \(tStr)" : "记录于 \(tStr)"
        default:
            return historical ? "上次记录于 \(tStr)" : nil
        }
    }

    /// Number only siblings in this snapshot. Never renumber the helper's surviving windows.
    struct InstanceRow {
        let instance: HelperInstanceState
        let ordinal: Int
        let showOrdinal: Bool
        let includeSeconds: Bool

        var visibleOrdinal: Int? { showOrdinal ? ordinal : nil }
    }

    static func instanceRows(_ st: HelperState) -> [InstanceRow] {
        var counts: [String: Int] = [:]
        var minutes: Set<Int64> = []
        var includeSeconds = false
        var reserved: [String: Set<Int>] = [:]
        for inst in st.instances {
            counts[inst.flavor, default: 0] += 1
            if inst.launchEpoch > 0 && !minutes.insert(inst.launchEpoch / 60).inserted {
                includeSeconds = true
            }
            if let n = st.instanceOrdinals[inst.id] {
                reserved[inst.flavor, default: []].insert(n)
            }
        }
        return st.instances.map { inst in
            let ordinal: Int
            if let stable = st.instanceOrdinals[inst.id] {
                ordinal = stable
            } else {
                // A partial mapping must not give a fallback row another window's number.
                var next = 1
                while reserved[inst.flavor, default: []].contains(next) { next += 1 }
                reserved[inst.flavor, default: []].insert(next)
                ordinal = next
            }
            return InstanceRow(instance: inst, ordinal: ordinal,
                               showOrdinal: counts[inst.flavor, default: 0] > 1,
                               includeSeconds: includeSeconds)
        }
    }

    static func instanceLabel(_ flavor: String, index: Int?, unknown: String = "未知客户端") -> String {
        let name: String
        switch flavor {
        case "forever": name = "无限服"
        case "retail":  name = "正式服"
        default:        name = unknown
        }
        return index.map { "\(name) #\($0)" } ?? name
    }

    /// Anonymous per-instance line for status bar menu / detail list (R10/R11/R21/§2.2).
    static func formatInstanceLine(
        _ inst: HelperInstanceState,
        index: Int?,
        includeSeconds: Bool = false,
        isStale: Bool = false,
        timeZone: TimeZone = .current
    ) -> String {
        let flavorLabel = instanceLabel(inst.flavor, index: index)
        let launchStr = formatShortClockTime(epochSeconds: inst.launchEpoch, includeSeconds: includeSeconds, timeZone: timeZone)
        let staleTag = isStale ? "[上次状态] " : ""
        let prefix = "\(staleTag)\(flavorLabel) (\(launchStr))"

        let stateText: String
        if !knownStates.contains(inst.state) {
            stateText = "状态未知"
        } else {
            switch inst.state {
            case "active":
                if inst.flavor == "retail", let rp = inst.retailPatch {
                    let rd = retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability)
                    stateText = "已验证 · \(rd.label)"
                } else {
                    stateText = "已验证"
                }
            case "locked":
                if inst.flavor == "retail", let rp = inst.retailPatch {
                    let rd = retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability)
                    stateText = "已锁定(未读回 CVar) · \(rd.label)"
                } else {
                    stateText = "已锁定(未读回 CVar)"
                }
            case "need_restart":
                stateText = "需重启 · \(restartDetailText(reason: inst.restartReason, persisted: inst.persisted, extraCachePending: inst.extraCachePending))"
            case "calibrating":
                stateText = "正在识别游戏版本…"
            case "pinning":
                stateText = "锁定中…"
            case "failed":
                stateText = "未命中"
            case "perm_denied":
                stateText = "磁盘权限受限"
            case "region_unknown":
                stateText = "区服未知（已跳过）"
            case "paused":
                stateText = "已暂停（原版）"
            case "non_cn":
                stateText = "外服已跳过"
            case "partial":
                stateText = "部分生效"
            default:
                stateText = "状态未知"
            }
        }

        if let tsLabel = formatInstanceTimestamp(inst, historical: false, compactCard: false, timeZone: timeZone) {
            return "\(prefix) · \(stateText) · \(tsLabel)"
        }
        return "\(prefix) · \(stateText)"
    }

    static func formatInstanceLines(
        _ st: HelperState, timeZone: TimeZone = .current, includeTruncationWarning: Bool = true
    ) -> [String] {
        guard st.phase == .ready && st.hasInstanceSnapshots && st.negotiationState != .negotiatingV2 else { return [] }
        var lines = instanceRows(st).map { row in
            formatInstanceLine(row.instance, index: row.visibleOrdinal, includeSeconds: row.includeSeconds,
                               isStale: st.isStateStale, timeZone: timeZone)
        }
        if includeTruncationWarning && st.capTruncated {
            lines.append("注意：已达追踪上限，部分运行窗口可能未完整列出")
        }
        return lines
    }

    private static func instanceBadgeV2(_ inst: HelperInstanceState) -> (label: String, isGreenFinal: Bool, isGreenProgress: Bool, isRed: Bool) {
        guard knownStates.contains(inst.state) else {
            return ("状态未知", false, false, false)
        }
        switch inst.state {
        case "active":
            if inst.flavor == "retail", let rp = inst.retailPatch {
                let rd = retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability)
                if rd.isUnknown { return ("状态未知", false, false, false) }
                if rd.isProblem { return (rd.label, false, false, rp == 3) }
                if rd.isFinalConfirmed { return ("已确认(12.0)", true, false, false) }
                return ("已生效(\(rd.label))", false, true, false)
            }
            return ("已验证", true, false, false)
        case "non_cn":
            return ("外服跳过", true, false, false)
        case "locked":         return ("已锁定(未验证)", false, false, false)
        case "need_restart":   return ("需重启", false, false, false)
        case "calibrating":    return ("识别中", false, false, false)
        case "pinning":        return ("锁定中", false, false, false)
        case "perm_denied":    return ("磁盘权限受限", false, false, false)
        case "region_unknown": return ("区服未知", false, false, false)
        case "paused":         return ("已暂停", false, false, false)
        case "partial":        return ("部分生效", false, false, false)
        case "failed":         return ("未命中", false, false, true)
        default:               return ("状态未知", false, false, false)
        }
    }

    static let retailMissNote = "不影响角色模型反和谐"

    private static func formatV2Instances(_ st: HelperState) -> DisplayStatus {
        let truncSuffix = st.capTruncated ? "（已达追踪上限）" : ""
        if st.instances.count == 1, let only = st.instances.first {
            let badge = instanceBadgeV2(only)
            if !knownStates.contains(only.state) {
                let text = "检测到未知运行状态\(truncSuffix)"
                return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
            }
            if only.state == "need_restart" {
                let text = "\(restartDetailText(reason: only.restartReason, persisted: only.persisted, extraCachePending: only.extraCachePending))\(truncSuffix)"
                return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
            }
            if only.state == "active" && only.flavor == "retail" {
                let rd = retailPatchDetailV2(only.retailPatch, coverage: only.retailCoverage, stability: only.retailStability)
                let text: String
                let tone: StatusTone
                let tray: TrayMode
                if rd.isUnknown {
                    text = "正式服载入界面状态未知\(truncSuffix)"
                    tone = .orange; tray = .ready
                } else if rd.isProblem && (only.retailPatch == 1 || only.retailPatch == 6) {
                    // R19 C09: conflict/undecided/invalidated overrides code 1/6
                    text = "已生效 · 正式服反和谐 + \(rd.label)\(truncSuffix)"
                    tone = .orange; tray = .ready
                } else if only.retailPatch == 1 && rd.isFinalConfirmed {
                    text = "已生效 · 正式服反和谐 + 12.0 载入界面已确认\(truncSuffix)"
                    tone = st.capTruncated ? .orange : .green
                    tray = st.capTruncated ? .ready : .active
                } else if only.retailPatch == 6 || (only.retailPatch == 1 && !rd.isFinalConfirmed) {
                    text = "已生效 · 正式服反和谐 + 12.0 载入界面复核中…\(truncSuffix)"
                    tone = st.capTruncated ? .orange : .green
                    tray = .ready
                } else if only.retailPatch == 5 {
                    let msg = (only.retailCoverage == "partial" || only.retailCoverage == "undecided")
                        ? "已生效 · 正式服反和谐 + 载入界面复核不完整，暂时无法确认\(truncSuffix)"
                        : "已生效 · 正式服反和谐 + 载入界面已写入（末轮复核未验证）\(truncSuffix)"
                    text = msg
                    tone = .orange; tray = .ready
                } else if only.retailPatch == 7 {
                    text = "已生效 · 正式服反和谐 + 载入界面结果冲突，未能确认\(truncSuffix)"
                    tone = .orange; tray = .ready
                } else if only.retailPatch == 3 {
                    text = "已生效 · 正式服反和谐 + 载入界面写入失败\(truncSuffix)"
                    tone = .orange; tray = .ready
                } else if only.retailPatch == 2 {
                    text = "12.0 载入界面未匹配，\(retailMissNote)\(truncSuffix)"
                    tone = .orange; tray = .ready
                } else if only.retailPatch == 4 {
                    text = "已生效 · 正式服反和谐 + 部分载入界面生效\(truncSuffix)"
                    tone = .orange; tray = .ready
                } else {
                    text = "已生效 · 正式服反和谐 + 载入界面扫描中…\(truncSuffix)"
                    tone = st.capTruncated ? .orange : .green
                    tray = .ready
                }
                let menuTitle = (tray == .active) ? "已生效 · 反和谐运行中" : "CN-WoW Patcher · \(text)"
                return DisplayStatus(text: text, tone: tone, trayMode: tray, menuTitle: menuTitle)
            }
            if only.state == "active" && only.flavor == "forever" {
                let text = "已生效 · 反和谐已验证 (overrideArchive = 0)\(truncSuffix)"
                let tone: StatusTone = st.capTruncated ? .orange : .green
                let tray: TrayMode = st.capTruncated ? .ready : .active
                let menuTitle = (tray == .active) ? "已生效 · 反和谐运行中" : "CN-WoW Patcher · \(text)"
                return DisplayStatus(text: text, tone: tone, trayMode: tray, menuTitle: menuTitle)
            }
            if badge.isRed {
                let text = "反和谐未命中，请重启游戏重试（查看日志）\(truncSuffix)"
                return DisplayStatus(text: text, tone: .red, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
            }
        }

        // Multi-instance (same-flavor or cross-flavor)
        var foreverInsts: [HelperInstanceState] = []
        var retailInsts: [HelperInstanceState] = []
        var otherInsts: [HelperInstanceState] = []
        for inst in st.instances {
            switch inst.flavor {
            case "forever": foreverInsts.append(inst)
            case "retail":  retailInsts.append(inst)
            default:        otherInsts.append(inst)
            }
        }

        func summarizeGroup(_ group: [HelperInstanceState], name: String, showCount: Bool) -> String {
            var order: [String] = []
            var counts: [String: Int] = [:]
            for inst in group {
                let lbl = instanceBadgeV2(inst).label
                if counts[lbl] == nil { order.append(lbl) }
                counts[lbl, default: 0] += 1
            }
            if group.count == 1, let onlyLbl = order.first {
                return "\(name)：\(onlyLbl)"
            }
            if order.count == 1, let onlyLbl = order.first {
                return showCount ? "\(name) \(group.count) 个窗口：全部\(onlyLbl)" : "\(name)：\(group.count) 个\(onlyLbl)"
            }
            let breakdown = order.map { "\($0 == "" ? "运行中" : "\(counts[$0] ?? 0) 个\($0)")" }.joined(separator: " / ")
            return showCount ? "\(name) \(group.count) 个窗口：\(breakdown)" : "\(name)：\(breakdown)"
        }

        let singleFlavorOnly = ((foreverInsts.isEmpty ? 0 : 1) + (retailInsts.isEmpty ? 0 : 1) + (otherInsts.isEmpty ? 0 : 1)) == 1
        var segs: [String] = []
        if !foreverInsts.isEmpty { segs.append(summarizeGroup(foreverInsts, name: "无限服", showCount: singleFlavorOnly)) }
        if !retailInsts.isEmpty  { segs.append(summarizeGroup(retailInsts, name: "正式服", showCount: singleFlavorOnly)) }
        if !otherInsts.isEmpty   { segs.append(summarizeGroup(otherInsts, name: "未知端", showCount: singleFlavorOnly)) }
        let text = segs.joined(separator: " · ") + truncSuffix

        var anyRed = false
        var allGreenFinal = !st.instances.isEmpty && !st.capTruncated
        var allGreenOrProgress = !st.instances.isEmpty && !st.capTruncated
        var allNonCN = !st.instances.isEmpty
        for inst in st.instances {
            let b = instanceBadgeV2(inst)
            if b.isRed { anyRed = true }
            if !b.isGreenFinal { allGreenFinal = false }
            if !(b.isGreenFinal || b.isGreenProgress) { allGreenOrProgress = false }
            if inst.state != "non_cn" { allNonCN = false }
        }
        let tone: StatusTone = anyRed ? .red : (allGreenOrProgress ? .green : .orange)
        // R35: When ALL running instances are skipped non-CN clients, keep green indicator in panel
        // but NEVER claim "已生效 · 反和谐运行中" in the menu bar tray!
        let tray: TrayMode = (allGreenFinal && !allNonCN) ? .active : .ready
        let menuTitle: String
        if allNonCN && !st.capTruncated {
            menuTitle = "CN-WoW Patcher · 外服已跳过，无需处理"
        } else if tray == .active {
            menuTitle = "已生效 · 反和谐运行中"
        } else {
            menuTitle = "CN-WoW Patcher · \(text)"
        }
        return DisplayStatus(text: text, tone: tone, trayMode: tray, menuTitle: menuTitle)
    }

    static func format(_ st: HelperState, timeZone: TimeZone = .current) -> DisplayStatus {
        if st.phase == .handshaking {
            let text = "正在与后台服务握手验证…"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · 握手中…")
        }
        if st.phase != .ready {
            let text = "后台服务未连接，请点击右下角「安装后台服务」"
            return DisplayStatus(text: text, tone: .orange, trayMode: .paused, menuTitle: "CN-WoW Patcher · \(text)")
        }
        if st.protocolIncompatible {
            let text = "后台协议版本不兼容（只读模式，请使用配套版本）"
            return DisplayStatus(text: text, tone: .orange, trayMode: .paused, menuTitle: "CN-WoW Patcher · \(text)")
        }
        // R17 / R31 / R32: Never publish legacy summary or green .active while negotiating v2 before first trusted snapshot.
        // Only claim sync timeout & recovery buttons when initialSyncTimedOut is actually true (not merely on wake!).
        if st.negotiationState == .negotiatingV2 {
            let text: String
            if st.initialSyncTimedOut {
                if st.isDaemonNewer || st.isDaemonVersionUnknown {
                    text = "后台同步超时，且版本需核对（已只读保护，请使用配套版本）"
                } else {
                    text = "后台同步超时，未收到首份有效状态（可在菜单栏重新连接，或使用界面右下角维修入口）"
                }
            } else if st.isStateStale && st.staleReason == "wake" {
                text = "系统唤醒，正在等待后台首份状态…"
            } else {
                text = "正在同步后台状态…"
            }
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        }
        if st.isStateStale {
            let text: String
            if let lastAt = st.lastValidSnapshotAt {
                text = "后台暂未更新（上次确认于 \(formatClockTime(lastAt, timeZone: timeZone))）"
            } else if st.staleReason == "initial_scan_pending" {
                text = "后台暂未完成首次扫描，正在等待最新状态…"
            } else {
                text = "后台暂未更新，正在等待最新状态…"
            }
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        }
        // R18 C22: Before first valid scan completes (wseq=0), never misreport unknown state as "等待游戏启动"
        if st.negotiationState == .v2Ready && !st.hasCompletedInitialScan {
            let text = "后台首次扫描中…"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        }
        switch st.sipStatus {
        case .restricted:
            let text = "SIP 调试限制未放行，无法读写游戏内存"
            return DisplayStatus(text: text, tone: .red, trayMode: .paused, menuTitle: "CN-WoW Patcher · \(text)")
        case .unknown:
            let text = "SIP 状态检测失败，无法确认调试限制是否放行"
            return DisplayStatus(text: text, tone: .orange, trayMode: .paused, menuTitle: "CN-WoW Patcher · \(text)")
        case .allowed:
            break
        }
        // R67: On legacy v1 (or v2->v1 fallback) before the first valid STATE frame arrives,
        // never prematurely report "等待游戏启动…" while game/window state is still unknown;
        // preserve the known paused fact from READY (enabled=0).
        if st.negotiationState == .v1Settled && !st.hasReceivedLegacyState {
            let text = st.enabled
                ? "已连接，正在等待后台状态…"
                : "反和谐已暂停（此后后台新识别的窗口将保持原版）"
            let tray: TrayMode = st.enabled ? .ready : .paused
            return DisplayStatus(text: text, tone: .orange, trayMode: tray, menuTitle: "CN-WoW Patcher · \(text)")
        }
        if !st.gameRunning {
            let text = st.enabled ? "等待游戏启动…" : "反和谐已暂停（此后后台新识别的窗口将保持原版）"
            let tone: StatusTone = st.enabled ? .gray : .orange
            let tray: TrayMode = st.enabled ? .ready : .paused
            return DisplayStatus(text: text, tone: tone, trayMode: tray, menuTitle: "CN-WoW Patcher · \(text)")
        }

        // Protocol v2 per-instance path (R10/R11/R12/R19 C25): always format directly from instances, never mix summary & detail
        if st.hasInstanceSnapshots && !st.instances.isEmpty {
            return formatV2Instances(st)
        }

        let retailSuffix: String
        let retailCompact: String
        switch st.retailPatchState {
        case 0:
            retailSuffix = "载入界面扫描中…"
            retailCompact = "界面扫描中"
        case 1:
            retailSuffix = "载入界面 → 12.0"
            retailCompact = "12.0"
        case 2:
            retailSuffix = "载入界面未匹配"
            retailCompact = "界面未匹配"
        case 3:
            retailSuffix = "载入界面写入失败"
            retailCompact = "界面写入失败"
        case 4:
            retailSuffix = "部分载入界面生效"
            retailCompact = "部分界面生效"
        case 5:
            retailSuffix = "载入界面已写入（末轮复核未验证）"
            retailCompact = "12.0未复核"
        case 6:
            retailSuffix = "载入界面 → 12.0"
            retailCompact = "12.0"
        case 7:
            retailSuffix = "载入界面结果冲突，未能确认"
            retailCompact = "界面结果冲突"
        default:
            retailSuffix = "载入界面未能确认"
            retailCompact = "界面未确认"
        }

        let fState = st.foreverState.isEmpty ? st.uncensorState : st.foreverState
        let rState = st.retailState.isEmpty ? st.uncensorState : st.retailState

        if st.hasForever && st.hasRetail && fState != rState {
            func shortBadge(_ s: String, isRetail: Bool) -> String {
                switch s {
                case "active":         return isRetail ? "已生效(\(retailCompact))" : "已验证"
                case "locked":         return "已锁定(未验证)"
                case "partial":        return "部分生效"
                case "perm_denied":    return "磁盘权限受限"
                case "region_unknown": return "区服未知"
                case "pinning":        return "锁定中…"
                case "calibrating":    return "识别中…"
                case "need_restart":   return "需重启"
                case "failed":         return "未命中"
                case "paused":         return "已暂停"
                case "non_cn":         return "外服跳过"
                default:               return "状态未知"
                }
            }
            let text = "无限服：\(shortBadge(fState, isRetail: false)) · 正式服：\(shortBadge(rState, isRetail: true))"
            let tone: StatusTone
            let tray: TrayMode
            if fState == "failed" || rState == "failed" || (rState == "active" && st.retailPatchState == 3) {
                tone = .red
                tray = .ready
            } else if (fState == "active" || fState == "non_cn") && (rState == "active" || rState == "non_cn") {
                let retailDone = (rState != "active" || st.retailPatchState == 1 || st.retailPatchState == 6)
                let retailProblem = (rState == "active" && st.retailPatchState != 0 && st.retailPatchState != 1 && st.retailPatchState != 6)
                tone = retailProblem ? .orange : .green
                tray = retailDone ? .active : .ready
            } else {
                tone = .orange
                tray = .ready
            }
            return DisplayStatus(text: text, tone: tone, trayMode: tray, menuTitle: "CN-WoW Patcher · \(text)")
        }

        let effState = st.hasForever ? fState : (st.hasRetail ? rState : st.uncensorState)
        switch effState {
        case "paused":
            let text = "游戏运行中（反和谐已暂停，保持原版）"
            return DisplayStatus(text: text, tone: .orange, trayMode: .paused, menuTitle: "CN-WoW Patcher · \(text)")
        case "calibrating":
            let text = "正在识别当前游戏版本，请稍候…"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "pinning":
            let text = "已捕获游戏启动 · 共享内存直写锁定中…"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "need_restart":
            let text = restartDetailText(reason: "none", persisted: false)
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "failed":
            let text = "反和谐未命中，请重启游戏重试（查看日志）"
            return DisplayStatus(text: text, tone: .red, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "perm_denied":
            let text = "外置盘/目录被系统拦截（需开启完全磁盘访问权限）"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "region_unknown":
            let text = "未检测到区服配置，已安全跳过（登录国服后重启生效）"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "partial":
            let text = "部分生效 · 同端存在暂停进程（请查看日志）"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        case "non_cn":
            let text = "非国服客户端（无需处理，已自动跳过）"
            return DisplayStatus(text: text, tone: .green, trayMode: .ready, menuTitle: "CN-WoW Patcher · 外服已跳过，无需处理")
        case "active", "locked":
            let isVerified = (effState == "active")
            let retailComplete = !st.hasRetail || st.retailPatchState == 1 || st.retailPatchState == 6
            let retailProblem = st.hasRetail && st.retailPatchState != 0 && st.retailPatchState != 1 && st.retailPatchState != 6
            let allVerified = isVerified && retailComplete
            let tone: StatusTone = (isVerified && !retailProblem) ? .green : .orange
            let tray: TrayMode = allVerified ? .active : .ready
            let text: String
            if isVerified {
                if st.hasRetail && st.hasForever {
                    text = "已生效 · 魔兽 Forever + 正式服 (\(retailSuffix))"
                } else if st.hasRetail {
                    text = "已生效 · 正式服反和谐 + \(retailSuffix)"
                } else {
                    text = "已生效 · 反和谐已验证 (overrideArchive = 0)"
                }
            } else {
                if st.hasRetail && st.hasForever {
                    text = "已锁定（未读回 CVar） · Forever + 正式服 (\(retailSuffix))"
                } else if st.hasRetail {
                    text = "已锁定（未读回 CVar） · 正式服 + \(retailSuffix)"
                } else {
                    text = "已锁定 · 默认值已写入（未读回 CVar 验证）"
                }
            }
            let menuTitle = allVerified ? "已生效 · 反和谐运行中" : "CN-WoW Patcher · \(text)"
            return DisplayStatus(text: text, tone: tone, trayMode: tray, menuTitle: menuTitle)
        default:
            let text = "检测到运行中游戏 (\(st.procCount) 个进程，状态未知)"
            return DisplayStatus(text: text, tone: .orange, trayMode: .ready, menuTitle: "CN-WoW Patcher · \(text)")
        }
    }

    /// R69: State-accurate accessibility description for the menu bar tray icon (decoupled from the 3 visual TrayMode styles).
    /// Only reports "等待游戏启动" once an authoritative, non-stale idle snapshot confirms no game is running.
    static func trayAccessibilityDescription(for st: HelperState, display: DisplayStatus? = nil) -> String {
        if st.phase == .handshaking {
            return "CN-WoW Patcher 正在连接后台"
        }
        if st.phase != .ready {
            return "CN-WoW Patcher 后台未连接"
        }
        if st.protocolIncompatible || st.isDaemonVersionUnknown {
            return "CN-WoW Patcher 后台版本需核对"
        }
        if st.negotiationState == .negotiatingV2 {
            return st.initialSyncTimedOut ? "CN-WoW Patcher 后台同步超时" : "CN-WoW Patcher 正在同步后台状态"
        }
        if st.isStateStale {
            return "CN-WoW Patcher 后台暂未更新"
        }
        if st.negotiationState == .v2Ready && !st.hasCompletedInitialScan {
            return "CN-WoW Patcher 后台首次扫描中"
        }
        switch st.sipStatus {
        case .restricted, .unknown:
            return "CN-WoW Patcher SIP 状态异常"
        case .allowed:
            break
        }
        if st.negotiationState == .v1Settled && !st.hasReceivedLegacyState {
            return st.enabled ? "CN-WoW Patcher 正在等待后台状态" : "CN-WoW Patcher 反和谐已暂停"
        }
        if !st.gameRunning {
            return st.enabled ? "CN-WoW Patcher 等待游戏启动" : "CN-WoW Patcher 反和谐已暂停"
        }
        let disp = display ?? format(st)
        switch disp.trayMode {
        case .active:
            return "CN-WoW Patcher 反和谐已生效"
        case .paused:
            return "CN-WoW Patcher 反和谐已暂停"
        case .ready:
            return "CN-WoW Patcher 状态待确认"
        }
    }

    static func daemonLabel(_ st: HelperState) -> String {
        if st.protocolIncompatible {
            return "后台协议不兼容"
        }
        if st.negotiationState == .negotiatingV2 {
            return "后台服务：同步中…"
        }
        if st.negotiationState == .v1Settled && !st.hasReceivedLegacyState {
            return "后台服务：同步中…"
        }
        if st.isDaemonNewer {
            return "后台版本较新 (\(st.helperVersion))"
        }
        if st.isDaemonVersionUnknown {
            let v = st.helperVersion.isEmpty ? "未知" : st.helperVersion
            return "后台版本未知 (\(v))"
        }
        if st.isStateStale {
            return "后台常驻 · 暂未更新"
        }
        if st.negotiationState == .v2Ready && !st.hasCompletedInitialScan {
            return "后台服务：等待首扫…"
        }
        if !st.enabled {
            return "后台常驻 · 已暂停"
        }
        if st.gameRunning {
            return "后台常驻 · 运行中"
        }
        return st.fastGear ? "后台常驻 · 待命" : "后台常驻 · 省电"
    }

    static func bottomHint(_ st: HelperState) -> BottomHint {
        if st.phase == .handshaking {
            // R59: Synchronize bottom hint when entering handshake (e.g., returning after System Settings approval)
            // so stale approval guidance never lingers while the approval shortcut is already hidden.
            return BottomHint(
                text: "正在等待后台服务响应，连接完成后将自动刷新",
                tone: .muted
            )
        }
        if st.protocolIncompatible {
            return BottomHint(
                text: "当前界面与后台协议主版本不兼容（只读），请升级至配套版本",
                tone: .orange
            )
        }
        if st.isDaemonVersionUnknown {
            // R43: Unknown / empty / malformed-build daemon is strict read-only; never suggest toggling a disabled switch.
            return BottomHint(
                text: "后台版本无法识别（已只读保护），请核对版本并使用配套应用",
                tone: .orange
            )
        }
        if st.negotiationState == .negotiatingV2 {
            if st.initialSyncTimedOut {
                if st.isDaemonNewer || st.isDaemonVersionUnknown {
                    return BottomHint(
                        text: "后台同步超时且版本需核对（已只读保护），请核对并使用配套版本",
                        tone: .orange
                    )
                }
                return BottomHint(
                    text: "首份状态同步已超时，可在菜单栏尝试重新连接，或使用界面右下角维修入口",
                    tone: .orange
                )
            }
            return BottomHint(
                text: "正在与后台协商协议并同步首份状态，请稍候…",
                tone: .muted
            )
        }
        if st.negotiationState == .v2Ready && !st.hasCompletedInitialScan {
            if st.workerTickSeq > 0 && st.isStateStale {
                // R70: Positive wseq proves the daemon has scanned before, but the first received frame is already stale
                // (wage_ms >= 6000 or invalid < 0) — report stale wait instead of "执行首次进程扫描".
                return BottomHint(
                    text: "后台暂未返回最新有效状态，正在等待连接或工作线程恢复…",
                    tone: .orange
                )
            }
            return BottomHint(
                text: "后台已完成连接，正在执行首次进程扫描，请稍候…",
                tone: .muted
            )
        }
        if st.negotiationState == .v1Settled && !st.hasReceivedLegacyState {
            // R43: Before first valid legacy STATE arrives, never contradict local Battle.net status or suggest toggling a disabled switch.
            return BottomHint(
                text: "后台已连接，正在等待首份业务状态，请稍候…",
                tone: .muted
            )
        }
        if st.isStateStale {
            if st.shouldWarnBeforeBattleNet {
                return BottomHint(text: "后台状态未更新，可在菜单栏点击「重新连接后台」", tone: .orange)
            }
            return BottomHint(
                text: "后台暂未返回最新有效状态，正在等待连接或工作线程恢复…",
                tone: .orange
            )
        }
        switch st.sipStatus {
        case .restricted:
            return BottomHint(text: "反和谐暂时无法生效，详情见上方「SIP 调试」", tone: .orange)
        case .unknown:
            return BottomHint(text: "暂时无法确认 SIP 状态，请稍后再试或查看日志", tone: .orange)
        case .allowed:
            break
        }
        if st.hasPermDenied {
            return BottomHint(
                text: "请勾选 \(kLaunchDaemonLabel) 放行外置盘，再重启游戏",
                tone: .orange
            )
        }
        if !st.enabled {
            if st.isControlsEnabled {
                return BottomHint(
                    text: "当前已暂停反和谐，开启右侧开关后仅处理后台此后新识别的游戏窗口",
                    tone: .muted
                )
            }
            return BottomHint(
                text: "当前后台处于暂停状态（开关暂不可操作，请以当前状态为准）",
                tone: .muted
            )
        }
        if st.isLegacySummaryOnly && st.gameRunning {
            return BottomHint(
                text: "当前连接旧版后台，仅有总体状态（更新后台服务后可查看逐窗口状态）",
                tone: .orange
            )
        }
        if st.hasInstanceSnapshots {
            var hasRetailMiss = false
            for row in st.instances where row.flavor == "retail" && row.state == "active" {
                guard let code = row.retailPatch else { continue }
                if code == 2 {
                    hasRetailMiss = true
                } else if retailPatchDetailV2(code, coverage: row.retailCoverage, stability: row.retailStability).isProblem {
                    return BottomHint(
                        text: "正式服载入界面尚未确认，请查看对应窗口的状态与日志",
                        tone: .orange
                    )
                }
            }
            // A restart in another window takes priority over optional feedback.
            if st.instances.contains(where: { $0.state == "need_restart" }) {
                return BottomHint(
                    text: "请完全退出标记为「需重启」的游戏窗口，再从战网打开",
                    tone: .orange
                )
            }
            if hasRetailMiss {
                return BottomHint(
                    text: "若载入界面持续未匹配，请点击「日志」→「复制脱敏诊断」后反馈",
                    tone: .orange
                )
            }
        }
        if st.bnetRunning {
            return BottomHint(
                text: "从战网正常进入游戏，首次识别或更新后请留意重开提示",
                tone: .gold
            )
        }
        if st.gameRunning {
            return BottomHint(
                text: "游戏运行中（战网未运行，点上方按钮可重新打开战网）",
                tone: .muted
            )
        }
        if st.fastGear {
            return BottomHint(
                text: "后台已待命，正在等待战网启动",
                tone: .gold
            )
        }
        return BottomHint(
            text: "战网未运行，后台已进入低功耗省电待机（点上方按钮可打开战网）",
            tone: .muted
        )
    }
}
