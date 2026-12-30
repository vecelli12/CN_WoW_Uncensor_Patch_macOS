import Foundation
#if canImport(AppKit)
import AppKit
#endif
#if canImport(ServiceManagement)
import ServiceManagement
#endif

/// M03: System-level registration/approval status queried via SMAppService.statusForLegacyPlist(at:).
enum LegacyDaemonRegistrationStatus: Equatable {
    case notFound
    case enabled
    case requiresApproval
    case notRegistered
    case unknown

    var diagnosticLabel: String {
        switch self {
        case .notFound:         return "not_found"
        case .enabled:          return "enabled"
        case .requiresApproval: return "requires_approval"
        case .notRegistered:    return "not_registered"
        case .unknown:          return "unknown"
        }
    }
}

/// M02: Decoupled launch-window policy — Dock visibility & launch-window visibility are 100% independent.
enum AppLaunchWindowPolicy {
    static func shouldShowMainWindowOnLaunch(hideDockIcon: Bool, launchMinimized: Bool) -> Bool {
        _ = hideDockIcon
        return !launchMinimized
    }
}

/// M05: Window frame clamping helper keeping top-edge anchoring while guaranteeing the entire window
/// stays strictly inside `visibleFrame` across height growth, Dock changes & monitor unplugs.
enum WindowGeometry {
    static func clampedFrame(
        currentFrame: NSRect,
        targetContentSize: NSSize,
        frameForContent: (NSRect) -> NSRect,
        visibleFrame: NSRect
    ) -> NSRect {
        let newRect = frameForContent(NSRect(origin: .zero, size: targetContentSize))
        let dh = newRect.height - currentFrame.height
        var frame = currentFrame
        frame.origin.y -= dh
        frame.size = newRect.size

        let maxX = max(visibleFrame.minX, visibleFrame.maxX - frame.width)
        let maxY = max(visibleFrame.minY, visibleFrame.maxY - frame.height)
        frame.origin.x = min(max(frame.origin.x, visibleFrame.minX), maxX)
        frame.origin.y = min(max(frame.origin.y, visibleFrame.minY), maxY)
        return frame
    }
}

/// M05: Stable monotonic log entry ID so 200-entry ring rotation never breaks SwiftUI ScrollViewReader tracking.
struct LogEntry: Identifiable, Equatable {
    let id: UInt64
    let text: String
}

/// M06: Smart reconnect backoff for persistently disconnected / uninstalled idle intervals.
/// Resets immediately on manual action, wake from sleep, install/uninstall completion, or connect success.
struct ReconnectBackoff: Equatable {
    static let scheduleSeconds: [TimeInterval] = [2, 4, 8, 15, 30]
    private(set) var consecutiveFailures: Int = 0
    private(set) var nextAttemptMono: TimeInterval = 0

    // A failed poll can observe system approval before the application returns
    // to the foreground. Keep that one retry independent of the UI label.
    private enum Approval { case idle, waiting, retryOnActivation }
    private var approval: Approval = .idle

    private mutating func resetDelay() {
        consecutiveFailures = 0
        nextAttemptMono = 0
    }

    mutating func observeRegistration(_ status: LegacyDaemonRegistrationStatus) {
        switch status {
        case .requiresApproval:
            approval = .waiting
        case .enabled where approval == .waiting:
            approval = .retryOnActivation
            resetDelay()
        case .notRegistered, .notFound:
            approval = .idle
        case .unknown:
            if approval == .retryOnActivation { approval = .idle }
        case .enabled:
            break
        }
    }

    mutating func takeApprovalRetry(status: LegacyDaemonRegistrationStatus) -> Bool {
        guard status == .enabled && approval == .retryOnActivation else { return false }
        reset()
        return true
    }

    mutating func connectionDropped(from previous: ConnectionPhase, monoNow: TimeInterval) {
        switch previous {
        case .ready: reset()
        case .handshaking: recordFailure(monoNow: monoNow)
        case .disconnected: break  // the failed poll already counted this attempt
        }
    }

    mutating func reset() {
        approval = .idle
        resetDelay()
    }

    func shouldAttempt(monoNow: TimeInterval) -> Bool {
        return monoNow >= nextAttemptMono
    }

    mutating func recordFailure(monoNow: TimeInterval) {
        let idx = min(consecutiveFailures, Self.scheduleSeconds.count - 1)
        nextAttemptMono = monoNow + Self.scheduleSeconds[idx]
        consecutiveFailures = min(consecutiveFailures + 1, Self.scheduleSeconds.count)
    }

    var currentDelaySeconds: TimeInterval {
        guard consecutiveFailures > 0 else { return Self.scheduleSeconds[0] }
        let idx = min(consecutiveFailures - 1, Self.scheduleSeconds.count - 1)
        return Self.scheduleSeconds[idx]
    }
}

enum DaemonTrayMenuRole: Equatable {
    case toggleEnable
    case reconnectDaemon
    case maintenancePrimary
    case maintenanceUninstall
    case alwaysEnabled
}

enum DaemonInstallOutcome: Equatable {
    case deployedPendingHandshake(warning: String?)
    case rolledBack(message: String)
    case incompleteRecovery(message: String)
    case failedBeforeCommit(message: String)
}

enum DaemonUninstallOutcome: Equatable {
    case uninstalledClean
    case uninstalledCleanupFailed(warning: String)
    case failed(message: String)
}

struct DaemonUninstallCompletionPlan: Equatable {
    let outcome: DaemonUninstallOutcome
    let shouldDisconnectAndClearState: Bool
    let logs: [String]
}

struct DaemonInstallCompletionPlan: Equatable {
    let outcome: DaemonInstallOutcome
    let logs: [String]
    let shouldVerifyHandshake: Bool
    let verifyGen: UInt64
    let shouldReconnectOnly: Bool
}

struct DaemonReadyPlan: Equatable {
    let logs: [String]
    let shouldOpenBattleNet: Bool
}

enum DaemonPrimaryAction: Equatable {
    case busy
    case install
    case update
    case reinstall
    case uninstall
    case newerDaemon
}

struct DaemonControlsState: Equatable {
    let primaryAction: DaemonPrimaryAction
    let buttonTitle: String
    let buttonEnabled: Bool
    let menuDaemonTitle: String
    let menuDaemonEnabled: Bool
    let menuUninstallHidden: Bool
    let menuUninstallEnabled: Bool
}

struct DaemonDisconnectedIndicatorsState: Equatable {
    let sipText: String
    let sipTone: StatusTone
    let needsSIPProbe: Bool
    let statusText: String
    let statusTone: StatusTone
    let helperText: String
    let menuInfoTitle: String
}

/// Unified connected-state presentation model shared directly between AppDelegate and unit tests
/// (eliminates duplicate tray-icon commits and guarantees R68/R69/R70 test sensitivity).
struct ConnectedDisplayModel: Equatable {
    let helperText: String
    let helperTone: StatusTone
    let statusText: String
    let statusTone: StatusTone
    let statusPulse: Bool
    let hintText: String
    let hintTone: HintTone
    let menuTitle: String
    let trayMode: TrayMode
    let trayAccessibilityDescription: String
}

struct ToggleRequestPlan: Equatable {
    let commands: [String]
    let bannerText: String?
    let pendingSeq: UInt64
}

struct ToggleStateApplyPlan: Equatable {
    let bannerText: String?
    let scheduleAutoDismissSeq: UInt64?
    let outgoingCommands: [String]
    let schedulePendingTimeoutSeq: UInt64?

    init(
        bannerText: String?,
        scheduleAutoDismissSeq: UInt64?,
        outgoingCommands: [String] = [],
        schedulePendingTimeoutSeq: UInt64? = nil
    ) {
        self.bannerText = bannerText
        self.scheduleAutoDismissSeq = scheduleAutoDismissSeq
        self.outgoingCommands = outgoingCommands
        self.schedulePendingTimeoutSeq = schedulePendingTimeoutSeq
    }
}

/// R38: Confirmation-driven, single-in-flight coalescing state machine for the master enable/pause switch.
/// - Never optimistically mutates UI toggle/menu checkmarks (UI always renders daemon-confirmed `state.enabled`).
/// - Keeps at most ONE toggle transition in flight on the wire (`inFlightTarget`) while tracking the user's latest
///   intent (`desiredTarget`): rapid reverse clicks (menu or panel) invert `desiredTarget` cleanly and wait for
///   `inFlightTarget` to land before sending the follow-up command, preventing pre-request PING/stale snapshots from
///   prematurely confirming a reversed target.
/// - Clears/replaces stale feedback immediately on disconnect, epoch switch, opposite daemon state, game exit, or timeout.
struct ToggleFeedbackSession: Equatable {
    enum Phase: Equatable {
        case idle
        case pending(
            inFlightTarget: Bool,
            desiredTarget: Bool,
            requestEpoch: UInt64,
            requestSnapshotSeq: UInt64,
            requestPeerCount: UInt64,
            initialEnabled: Bool,
            seq: UInt64
        )
        case confirmed(value: Bool, confirmEpoch: UInt64, seq: UInt64)
        case timedOut(
            seq: UInt64,
            lastEpoch: UInt64,
            lastSnapshotSeq: UInt64,
            lastPeerCount: UInt64,
            unsentReverseTarget: Bool?
        )
        case lateMismatch(expectedTarget: Bool, confirmEpoch: UInt64)
    }

    private(set) var phase: Phase = .idle
    private(set) var bannerText: String? = nil
    private var seqCounter: UInt64 = 0

    /// Compact inline label shown beside the Toggle while awaiting daemon confirmation (0pt layout shift).
    var pendingShortLabel: String? {
        guard case .pending(_, let desiredTarget, _, _, _, _, _) = phase else { return nil }
        return desiredTarget ? "开启中…" : "暂停中…"
    }

    func isPending(seq expectedSeq: UInt64) -> Bool {
        guard case .pending(_, _, _, _, _, _, let seq) = phase else { return false }
        return seq == expectedSeq
    }

    /// Shared next-target computation for BOTH tray menu clicks and panel Toggle clicks:
    /// while a toggle is pending, flips `desiredTarget` (e.g., 关 → 开 → 关); otherwise flips daemon-confirmed state.
    func nextToggleTarget(confirmedEnabled: Bool) -> Bool {
        switch phase {
        case .pending(_, let desiredTarget, _, _, _, _, _):
            return !desiredTarget
        case .idle, .confirmed, .timedOut, .lateMismatch:
            return !confirmedEnabled
        }
    }

    /// Initiates or updates a toggle request without optimistically mutating UI toggle/menu checkmarks.
    /// When idle, sends `ENABLED\t<0|1>` + `STATUS` (so already-at-target values still get an authoritative reply).
    /// When a transition on the same epoch is already in flight, coalesces `desiredTarget` without sending a concurrent
    /// competing command onto the wire until `inFlightTarget` is acknowledged.
    mutating func beginToggle(target: Bool, currentState: HelperState) -> ToggleRequestPlan? {
        guard currentState.isControlsEnabled else { return nil }
        seqCounter &+= 1
        let seq = seqCounter
        let msg = target
            ? "正在开启反和谐，等待后台确认…"
            : "正在暂停反和谐，等待后台确认…"
        bannerText = msg

        if case .pending(let inFlight, _, let reqEpoch, let reqSeq, let reqPeerCount, let initEnabled, _) = phase,
           reqEpoch == currentState.serverEpoch {
            phase = .pending(
                inFlightTarget: inFlight,
                desiredTarget: target,
                requestEpoch: reqEpoch,
                requestSnapshotSeq: reqSeq,
                requestPeerCount: reqPeerCount,
                initialEnabled: initEnabled,
                seq: seq
            )
            return ToggleRequestPlan(
                commands: [],
                bannerText: msg,
                pendingSeq: seq
            )
        }

        phase = .pending(
            inFlightTarget: target,
            desiredTarget: target,
            requestEpoch: currentState.serverEpoch,
            requestSnapshotSeq: currentState.snapshotSeq,
            requestPeerCount: currentState.peerSnapshotCount,
            initialEnabled: currentState.enabled,
            seq: seq
        )
        return ToggleRequestPlan(
            commands: ["ENABLED\t\(target ? 1 : 0)", "STATUS"],
            bannerText: msg,
            pendingSeq: seq
        )
    }

    /// Reconciles pending/confirmed/timed-out feedback against every incoming `HelperState`.
    mutating func applyAuthoritativeState(_ st: HelperState) -> ToggleStateApplyPlan {
        guard st.phase == .ready else {
            phase = .idle
            bannerText = nil
            return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
        }
        switch phase {
        case .idle:
            return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)

        case .pending(let inFlight, let desired, let reqEpoch, let reqSeq, let reqPeerCount, let initEnabled, let seq):
            if !st.isControlsEnabled || st.serverEpoch != reqEpoch {
                phase = .idle
                bannerText = nil
                return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
            }
            let hasPeerUpdate =
                (st.peerSnapshotCount > reqPeerCount) ||
                (st.snapshotSeq > reqSeq) ||
                (st.enabled != initEnabled)
            guard hasPeerUpdate && st.staleReason != "resync" else {
                return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: nil)
            }
            if st.enabled == inFlight {
                if desired == inFlight {
                    if st.gameRunning {
                        phase = .confirmed(value: inFlight, confirmEpoch: st.serverEpoch, seq: seq)
                        bannerText = inFlight
                            ? "已开启：将作用于后台此后新识别的游戏窗口（已接管窗口保持现状）"
                            : "已暂停：仅影响后台此后新识别的游戏窗口（已接管窗口保持现状）"
                        return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: seq)
                    } else {
                        phase = .idle
                        bannerText = nil
                        return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
                    }
                } else {
                    // First in-flight transition landed; now dispatch the coalesced reverse intent cleanly!
                    seqCounter &+= 1
                    let nextSeq = seqCounter
                    let msg = desired
                        ? "正在开启反和谐，等待后台确认…"
                        : "正在暂停反和谐，等待后台确认…"
                    bannerText = msg
                    phase = .pending(
                        inFlightTarget: desired,
                        desiredTarget: desired,
                        requestEpoch: st.serverEpoch,
                        requestSnapshotSeq: st.snapshotSeq,
                        requestPeerCount: st.peerSnapshotCount,
                        initialEnabled: st.enabled,
                        seq: nextSeq
                    )
                    return ToggleStateApplyPlan(
                        bannerText: msg,
                        scheduleAutoDismissSeq: nil,
                        outgoingCommands: ["ENABLED\t\(desired ? 1 : 0)", "STATUS"],
                        schedulePendingTimeoutSeq: nextSeq
                    )
                }
            }
            // Pre-request PING / intermediate snapshot with old enabled != inFlight: keep waiting!
            return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: nil)

        case .confirmed(let confirmedVal, let confEpoch, _):
            if !st.isControlsEnabled || st.serverEpoch != confEpoch || st.enabled != confirmedVal || !st.gameRunning {
                phase = .idle
                bannerText = nil
                return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
            }
            return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: nil)

        case .timedOut(_, let lastEpoch, let lastSeq, let lastPeerCount, let unsentReverse):
            if !st.isControlsEnabled || st.serverEpoch != lastEpoch {
                phase = .idle
                bannerText = nil
                return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
            }
            let hasNewPeerState = (st.snapshotSeq > lastSeq) || (st.peerSnapshotCount > lastPeerCount)
            if hasNewPeerState {
                // R38 timeout-with-queued-reverse: if the late reply contradicts the cancelled reverse intent,
                // keep an explicit retry hint visible until the user acts or daemon reaches expectedTarget!
                if let expectedTarget = unsentReverse, st.enabled != expectedTarget {
                    phase = .lateMismatch(expectedTarget: expectedTarget, confirmEpoch: st.serverEpoch)
                    bannerText = expectedTarget
                        ? "收到延迟回复：当前已暂停，请重新开启反和谐以恢复预期状态"
                        : "收到延迟回复：当前已开启，请重新暂停反和谐以恢复预期状态"
                    return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: nil)
                }
                phase = .idle
                bannerText = nil
                return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
            }
            return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: nil)

        case .lateMismatch(let expectedTarget, let confEpoch):
            if !st.isControlsEnabled || st.serverEpoch != confEpoch || st.enabled == expectedTarget {
                phase = .idle
                bannerText = nil
                return ToggleStateApplyPlan(bannerText: nil, scheduleAutoDismissSeq: nil)
            }
            return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: nil)
        }
    }

    @discardableResult
    mutating func handleDisconnect() -> String? {
        phase = .idle
        bannerText = nil
        return nil
    }

    /// Fires after pending timeout (e.g. 3.0s) if the daemon still has not confirmed `expectedSeq`.
    mutating func handlePendingTimeout(expectedSeq: UInt64, currentState: HelperState) -> ToggleStateApplyPlan? {
        guard case .pending(let inFlight, let desired, _, _, _, _, let seq) = phase, seq == expectedSeq else { return nil }
        let unsentReverse: Bool? = (desired != inFlight) ? desired : nil
        phase = .timedOut(
            seq: seq,
            lastEpoch: currentState.serverEpoch,
            lastSnapshotSeq: currentState.snapshotSeq,
            lastPeerCount: currentState.peerSnapshotCount,
            unsentReverseTarget: unsentReverse
        )
        if unsentReverse != nil {
            bannerText = "后台回复超时，最后一次切换尚未发送，状态更新后请核对开关"
        } else {
            bannerText = "后台暂未确认本次开关变更，请以当前开关状态为准"
        }
        return ToggleStateApplyPlan(bannerText: bannerText, scheduleAutoDismissSeq: seq)
    }

    /// Fires after auto-dismiss delay only if still displaying that exact `expectedSeq`.
    @discardableResult
    mutating func handleAutoDismiss(expectedSeq: UInt64) -> Bool {
        switch phase {
        case .confirmed(_, _, let seq) where seq == expectedSeq,
             .timedOut(let seq, _, _, _, _) where seq == expectedSeq:
            phase = .idle
            bannerText = nil
            return true
        default:
            return false
        }
    }
}

/// Reference-type UI host protocol ensuring DaemonLifecycleSession mutations always finish
/// (releasing Swift exclusivity access on the class stored property) before any log or UI rendering reads back state.
protocol DaemonMaintenanceHost: AnyObject {
    var daemonSession: DaemonLifecycleSession { get set }
    var isHelperSocketOpen: Bool { get }
    func isDaemonInstalled() -> Bool
    func appendMaintenanceLog(_ message: String)
    func applyDaemonControls(_ controls: DaemonControlsState)
    func renderDisconnectedLocalIndicators()
}

extension DaemonMaintenanceHost {
    func refreshDaemonUI() {
        let installed = isDaemonInstalled()
        let controls = daemonSession.controlsState(installed: installed)
        applyDaemonControls(controls)
        guard !isHelperSocketOpen else { return }
        renderDisconnectedLocalIndicators()
    }

    @discardableResult
    func handleScheduledVerifyTimeout(expectedGen: UInt64) -> Bool {
        let msg = daemonSession.handleVerifyTimeout(expectedGen: expectedGen)
        guard let warning = msg else { return false }
        appendMaintenanceLog(warning)
        refreshDaemonUI()
        return true
    }

    func isTrayMenuRoleEnabled(_ role: DaemonTrayMenuRole) -> Bool {
        switch role {
        case .toggleEnable:
            return daemonSession.latestState.isControlsEnabled
        case .reconnectDaemon:
            return daemonSession.canExecuteTrayReconnect
        case .maintenancePrimary:
            return daemonSession.controlsState(installed: isDaemonInstalled()).menuDaemonEnabled
        case .maintenanceUninstall:
            let ctl = daemonSession.controlsState(installed: isDaemonInstalled())
            return !ctl.menuUninstallHidden && ctl.menuUninstallEnabled
        case .alwaysEnabled:
            return true
        }
    }

    #if canImport(AppKit)
    func validateTrayMenuItem(
        _ menuItem: NSMenuItem,
        enableItem: NSMenuItem?,
        daemonItem: NSMenuItem?,
        uninstallItem: NSMenuItem?,
        reconnectItem: NSMenuItem? = nil
    ) -> Bool {
        if let enableItem = enableItem, menuItem === enableItem {
            return isTrayMenuRoleEnabled(.toggleEnable)
        }
        if let reconnectItem = reconnectItem, menuItem === reconnectItem {
            let canReconnect = isTrayMenuRoleEnabled(.reconnectDaemon)
            menuItem.isHidden = !canReconnect
            return canReconnect
        }
        if let daemonItem = daemonItem, menuItem === daemonItem {
            let ctl = daemonSession.controlsState(installed: isDaemonInstalled())
            menuItem.title = ctl.menuDaemonTitle
            return ctl.menuDaemonEnabled
        }
        if let uninstallItem = uninstallItem, menuItem === uninstallItem {
            let ctl = daemonSession.controlsState(installed: isDaemonInstalled())
            menuItem.isHidden = ctl.menuUninstallHidden
            return !ctl.menuUninstallHidden && ctl.menuUninstallEnabled
        }
        return isTrayMenuRoleEnabled(.alwaysEnabled)
    }
    #endif
}

struct DaemonLifecycleSession {
    var latestState = HelperState()
    var daemonOpInProgress = false
    var pendingDaemonVerify = false
    private var requestedBattleNetForInstall = false
    private var armedBattleNetVerifyGen: UInt64? = nil
    var pendingOpenBattleNet: Bool {
        requestedBattleNetForInstall || armedBattleNetVerifyGen != nil
    }
    private(set) var installTxId: UInt64 = 0 // R40: monotonic transaction ID binding manual Battle.net launch callbacks to a single install transaction
    var daemonVerifyGen: UInt64 = 0
    var daemonHandshakeTimedOut = false // Session-level memory of prior verify timeout (used for disconnected notices)
    private(set) var currentConnectionVerifyTimedOut = false // R39: connection-scoped so prior verify timeout NEVER poisons a brand-new connection at t=0s
    var lastSeenHelperVersion: String = "" // Process-lifetime memory preserved across disconnect so users see what version just disconnected
    var lastSeenHelperBuildState: HelperBuildState = .missing // R39: distinguishes same-SemVer newer builds (e.g. 3005 vs 3006) after disconnect
    var lastSeenVersionRelation: DaemonVersionRelation = .unknown
    private(set) var hasSeenReadyDaemon = false // Distinguishes initial never-connected state from a seen daemon with empty/unknown version
    // M01/M05: Retain last confirmed business snapshot across unexpected disconnects so users see timestamped prior windows
    private(set) var lastKnownConnectedState: HelperState? = nil
    private(set) var lastKnownSnapshotAt: Date? = nil
    /// R64: Most recent daemon-confirmed `enabled` state (independent of whether `wseq` advanced for window history).
    /// Updated only on protocol-compatible authoritative daemon snapshots/STATE; never mutated by unacknowledged local clicks.
    private(set) var lastConfirmedEnabled: Bool? = nil

    /// Formatted last-seen helper identity including build number when known or malformed for same SemVer (R39).
    var formattedLastSeenVersion: String {
        let base = lastSeenHelperVersion.isEmpty ? "未知" : lastSeenHelperVersion
        switch lastSeenHelperBuildState {
        case .valid(let b):
            return "\(base) (build \(b))"
        case .malformed:
            return lastSeenHelperVersion == kExpectedHelperVer ? "\(base) (build 非法)" : base
        case .missing:
            return base
        }
    }

    /// Unified busy predicate shared by UI controls, install entry, uninstall entry, and tray reconnect.
    var isMaintenanceBusy: Bool {
        daemonOpInProgress || pendingDaemonVerify
    }

    /// True while connected and negotiating v2 before timeout (maintenance actions locked until first snapshot or timeout).
    /// Note: `.handshaking` (pre-READY) does NOT lock explicit manual `beginInstall` (required by R4 Case 7p-open & R6 #3),
    /// while `battleNetLaunchRecoveryPlan` and `canExecuteDisconnectedReconnect` still guard `.handshaking` cleanly (R54).
    var isNegotiationSyncBusy: Bool {
        latestState.isConnected &&
        latestState.negotiationState == .negotiatingV2 &&
        !isNegotiationSyncTimedOut
    }

    /// R41: Single source of truth for connected read-only / non-replaceable protection.
    /// Strictly includes ALL live `.incompatible` connections (regardless of SemVer/build) so UI "只读"
    /// and action gates never contradict; compatible older daemons remain upgradeable, and disconnect unlocks repair.
    var isProtectedNonReplaceableConnected: Bool {
        latestState.isConnected &&
        (latestState.isDaemonNewer ||
         latestState.isDaemonVersionUnknown ||
         latestState.protocolIncompatible)
    }

    /// Single source of truth authorizing install / update / reinstall entry.
    var canStartInstall: Bool {
        !isMaintenanceBusy && !isNegotiationSyncBusy && !isProtectedNonReplaceableConnected
    }

    /// Single source of truth authorizing uninstall entry (R41 hardening: unified with UI & menu gates).
    var canStartUninstall: Bool {
        !isMaintenanceBusy && !isNegotiationSyncBusy && !isProtectedNonReplaceableConnected
    }

    mutating func beginInstall(openBattleNetOnReady: Bool) -> Bool {
        guard canStartInstall else { return false }
        daemonOpInProgress = true
        pendingDaemonVerify = false
        requestedBattleNetForInstall = openBattleNetOnReady
        armedBattleNetVerifyGen = nil
        installTxId &+= 1
        daemonVerifyGen &+= 1
        daemonHandshakeTimedOut = false
        currentConnectionVerifyTimedOut = false
        return true
    }

    /// R34 & R40: Once the user manually opens Battle.net successfully during an install/verify transaction,
    /// consume the pending automatic launch intent ONLY if the callback still belongs to the SAME `installTxId`.
    /// Stale callbacks from an earlier transaction (capturedTxId != installTxId) or failed launches (succeeded == false)
    /// NEVER consume the active transaction's automatic launch intent.
    @discardableResult
    mutating func recordManualBattleNetLaunch(succeeded: Bool, capturedTxId: UInt64) -> Bool {
        guard succeeded, capturedTxId > 0, capturedTxId == installTxId else { return false }
        let hadPending = pendingOpenBattleNet
        requestedBattleNetForInstall = false
        armedBattleNetVerifyGen = nil
        return hadPending
    }

    mutating func applyInstallCompletion(ok: Bool, stderr: String) -> DaemonInstallCompletionPlan {
        daemonOpInProgress = false
        let outcome = DaemonManager.classifyInstallResult(ok: ok, stderr: stderr)
        switch outcome {
        case .deployedPendingHandshake(let warning):
            daemonVerifyGen &+= 1
            let expectedGen = daemonVerifyGen
            pendingDaemonVerify = true
            armedBattleNetVerifyGen = requestedBattleNetForInstall ? expectedGen : nil
            requestedBattleNetForInstall = false
            lastSeenHelperVersion = ""
            lastSeenHelperBuildState = .missing
            lastSeenVersionRelation = .unknown
            hasSeenReadyDaemon = false
            lastKnownConnectedState = nil
            lastKnownSnapshotAt = nil
            lastConfirmedEnabled = nil
            var logs: [String] = []
            if let w = warning, !w.isEmpty {
                logs.append("[警告] \(w)")
            }
            logs.append("[系统] 后台文件已部署至 \(kPrivilegedHelperPath)，正在等待 v\(kExpectedHelperVer) 握手校验…")
            return DaemonInstallCompletionPlan(
                outcome: outcome,
                logs: logs,
                shouldVerifyHandshake: true,
                verifyGen: expectedGen,
                shouldReconnectOnly: false
            )
        case .rolledBack(let msg):
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
            var logs: [String] = []
            if !msg.isEmpty {
                logs.append("[错误] 安装或更新后台服务失败（已回滚）: \(msg)")
            }
            return DaemonInstallCompletionPlan(
                outcome: outcome,
                logs: logs,
                shouldVerifyHandshake: false,
                verifyGen: daemonVerifyGen,
                shouldReconnectOnly: msg.contains("已自动回滚并恢复旧版服务") || msg.contains("旧版服务已恢复注册")
            )
        case .incompleteRecovery(let msg):
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
            latestState = HelperState()
            let detail = msg.isEmpty ? "请点击「重装后台服务」或卸载后重装" : msg
            return DaemonInstallCompletionPlan(
                outcome: outcome,
                logs: ["[错误] 后台服务恢复不完整: \(detail)"],
                shouldVerifyHandshake: false,
                verifyGen: daemonVerifyGen,
                shouldReconnectOnly: false
            )
        case .failedBeforeCommit(let msg):
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
            var logs: [String] = []
            if !msg.isEmpty {
                logs.append("[错误] 安装或更新后台服务失败: \(msg)")
            }
            return DaemonInstallCompletionPlan(
                outcome: outcome,
                logs: logs,
                shouldVerifyHandshake: false,
                verifyGen: daemonVerifyGen,
                shouldReconnectOnly: true
            )
        }
    }

    mutating func handleVerifyTimeout(expectedGen: UInt64) -> String? {
        guard pendingDaemonVerify, daemonVerifyGen == expectedGen else { return nil }
        pendingDaemonVerify = false
        requestedBattleNetForInstall = false
        armedBattleNetVerifyGen = nil
        daemonHandshakeTimedOut = true
        currentConnectionVerifyTimedOut = (latestState.isConnected || latestState.phase == .handshaking)
        // R33, R33-P3 & R72: State strictly the confirmed stage and defer recovery actions to the live panel
        // so timeout logs never contradict requiresApproval ("无需重装"), missing files, or stale positive-wseq first frames.
        if isFirstPositiveSnapshotStale {
            return "[警告] 后台服务已连接并完成握手，但 5 秒内未取得最新有效状态，请按控制面板当前提示操作"
        }
        if isInitialScanPendingAfterConnect {
            return "[警告] 后台服务已连接并完成握手，但 5 秒内尚未完成首次扫描（可继续等待扫描完成，或在菜单栏点击「重新连接后台」）"
        }
        if latestState.isConnected && latestState.negotiationState == .negotiatingV2 {
            if isProtectedNonReplaceableConnected {
                return "[警告] 后台服务已连接但 5 秒内未返回首份状态，且版本需核对（已只读保护，可在菜单栏重新连接或使用配套版本）"
            }
            return "[警告] 后台服务已连接但 5 秒内未返回首份状态，请按控制面板当前提示操作"
        }
        return "[警告] 后台服务在 5 秒内未返回握手，请按控制面板当前提示操作"
    }

    mutating func applyReadyState(_ st: HelperState) -> DaemonReadyPlan {
        latestState = st
        guard st.phase == .ready else {
            return DaemonReadyPlan(logs: [], shouldOpenBattleNet: false)
        }
        hasSeenReadyDaemon = true
        lastSeenHelperVersion = st.helperVersion
        lastSeenHelperBuildState = st.helperBuildState
        lastSeenVersionRelation = st.daemonVersionRelation
        // R62 (Option 1): Retain disconnected history strictly from a single fresh, valid frame so
        // window content and timestamp always share the exact same provenance (never overwrite with
        // stale or repeated-wseq frames, and never fabricate Date() when no valid frame existed).
        let isSameFrameFreshV2 = (st.negotiationState == .v2Ready &&
                                  st.hasInstanceSnapshots &&
                                  st.hasCompletedInitialScan &&
                                  !st.isStateStale &&
                                  st.lastValidSnapshotAt != nil &&
                                  st.lastFreshSnapshotSeq == st.snapshotSeq)
        let isSameFrameFreshV1 = (st.negotiationState == .v1Settled &&
                                  st.hasReceivedLegacyState &&
                                  !st.isStateStale &&
                                  st.lastValidSnapshotAt != nil)
        if st.isBusinessReadyForVerify && (isSameFrameFreshV2 || isSameFrameFreshV1) {
            lastKnownConnectedState = st
            lastKnownSnapshotAt = st.lastValidSnapshotAt
        }
        // R64: Track daemon-confirmed toggle value independently from wseq-gated window history because
        // ENABLED broadcasts arrive immediately with the same wseq before the next watcher scan completes.
        if !st.protocolIncompatible && !st.isDaemonVersionUnknown &&
           ((st.negotiationState == .v2Ready && st.hasInstanceSnapshots) ||
            (st.negotiationState == .v1Settled && st.hasReceivedLegacyState)) {
            lastConfirmedEnabled = st.enabled
        }
        var logs: [String] = []
        var openBnet = false
        if pendingDaemonVerify {
            // R26 C29: Protocol incompatibility terminates verification immediately without launching Battle.net.
            if st.protocolIncompatible {
                pendingDaemonVerify = false
                daemonVerifyGen &+= 1
                armedBattleNetVerifyGen = nil
                requestedBattleNetForInstall = false
                daemonHandshakeTimedOut = false
                currentConnectionVerifyTimedOut = false
                logs.append("[警告] 后台服务协议不兼容，握手校验未通过（已取消自动打开战网）")
                return DaemonReadyPlan(logs: logs, shouldOpenBattleNet: false)
            }
            // R26/R27: Version or build mismatch fails immediately without waiting for snapshots.
            if !st.daemonMode || st.daemonVersionRelation != .exact {
                pendingDaemonVerify = false
                daemonVerifyGen &+= 1
                armedBattleNetVerifyGen = nil
                requestedBattleNetForInstall = false
                daemonHandshakeTimedOut = false
                currentConnectionVerifyTimedOut = false
                let buildSuffix: String
                switch st.helperBuildState {
                case .valid(let b): buildSuffix = " (build \(b))"
                case .missing:      buildSuffix = " (build 缺失)"
                case .malformed:    buildSuffix = " (build 非法)"
                }
                let actual = st.daemonMode
                    ? (st.helperVersion.isEmpty ? "未知版本" : "\(st.helperVersion)\(buildSuffix)")
                    : "旧按需模式"
                logs.append("[警告] 后台服务版本校验未通过（期望 \(kExpectedHelperVer) build \(kExpectedHelperBuild)，实际 \(actual)），请重试更新")
                return DaemonReadyPlan(logs: logs, shouldOpenBattleNet: false)
            }
            // R26 C29: Bare READY / negotiatingV2 / pre-first-scan MUST wait for first trusted business state!
            guard st.isBusinessReadyForVerify else {
                return DaemonReadyPlan(logs: [], shouldOpenBattleNet: false)
            }
            let verifiedGen = daemonVerifyGen
            pendingDaemonVerify = false
            daemonVerifyGen &+= 1
            daemonHandshakeTimedOut = false
            currentConnectionVerifyTimedOut = false
            let wantOpen = (armedBattleNetVerifyGen == verifiedGen)
            armedBattleNetVerifyGen = nil
            requestedBattleNetForInstall = false
            let buildInfo = st.helperBuild.map { " (build \($0))" } ?? ""
            logs.append("[系统] 后台服务 v\(st.helperVersion)\(buildInfo) 握手校验通过并正常运行")
            if wantOpen && st.sipOK {
                openBnet = true
            }
        } else if st.isBusinessReadyForVerify || st.protocolIncompatible {
            daemonHandshakeTimedOut = false
            currentConnectionVerifyTimedOut = false
        }
        return DaemonReadyPlan(logs: logs, shouldOpenBattleNet: openBnet)
    }

    mutating func beginUninstall() -> Bool {
        guard canStartUninstall else { return false }
        daemonOpInProgress = true
        pendingDaemonVerify = false
        requestedBattleNetForInstall = false
        armedBattleNetVerifyGen = nil
        installTxId &+= 1
        daemonVerifyGen &+= 1
        daemonHandshakeTimedOut = false
        currentConnectionVerifyTimedOut = false
        return true
    }

    mutating func finishUninstall(ok: Bool) {
        _ = applyUninstallCompletion(ok: ok, stderr: "")
    }

    mutating func applyUninstallCompletion(ok: Bool, stderr: String) -> DaemonUninstallCompletionPlan {
        daemonOpInProgress = false
        let outcome = DaemonManager.classifyUninstallResult(ok: ok, stderr: stderr)
        switch outcome {
        case .uninstalledClean:
            pendingDaemonVerify = false
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
            daemonVerifyGen &+= 1
            currentConnectionVerifyTimedOut = false
            lastSeenHelperVersion = ""
            lastSeenHelperBuildState = .missing
            lastSeenVersionRelation = .unknown
            hasSeenReadyDaemon = false
            lastKnownConnectedState = nil
            lastKnownSnapshotAt = nil
            lastConfirmedEnabled = nil
            latestState = HelperState()
            return DaemonUninstallCompletionPlan(
                outcome: outcome,
                shouldDisconnectAndClearState: true,
                logs: ["[系统] 已卸载后台服务与特权助手文件（已按设计保留锁文件与版本缓存）"]
            )
        case .uninstalledCleanupFailed(let warning):
            pendingDaemonVerify = false
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
            daemonVerifyGen &+= 1
            currentConnectionVerifyTimedOut = false
            lastSeenHelperVersion = ""
            lastSeenHelperBuildState = .missing
            lastSeenVersionRelation = .unknown
            hasSeenReadyDaemon = false
            lastKnownConnectedState = nil
            lastKnownSnapshotAt = nil
            lastConfirmedEnabled = nil
            latestState = HelperState()
            return DaemonUninstallCompletionPlan(
                outcome: outcome,
                shouldDisconnectAndClearState: true,
                logs: [
                    "[系统] 已卸载后台服务与特权助手文件（已按设计保留锁文件与版本缓存）",
                    "[警告] \(warning)"
                ]
            )
        case .failed(let msg):
            let logs = msg.isEmpty ? [] : ["[错误] 卸载失败: \(msg)"]
            return DaemonUninstallCompletionPlan(
                outcome: outcome,
                shouldDisconnectAndClearState: false,
                logs: logs
            )
        }
    }

    mutating func handleDisconnect() {
        // R25 C28: Reset per-connection negotiation & snapshot flags so maintenance controls never stay stuck in .busy.
        // R26 C43 semantics: A single install/update transaction stays armed across transient launchd handover disconnects
        // strictly within the 5-second pendingDaemonVerify window (guarded by daemonVerifyGen + hard 5s timeout).
        // R39: Clear currentConnectionVerifyTimedOut on disconnect so a prior verify timeout NEVER poisons a new connection at t=0s.
        latestState.phase = .disconnected
        latestState.wakeGraceUntil = nil
        latestState.negotiationState = .unnegotiated
        latestState.negotiatedProto = 1
        latestState.hasInstanceSnapshots = false
        latestState.hasReceivedLegacyState = false
        latestState.hasCompletedInitialScan = false
        latestState.initialSyncTimedOut = false
        currentConnectionVerifyTimedOut = false
        if !daemonOpInProgress && !pendingDaemonVerify {
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
        }
    }

    mutating func handleReconnectAttemptFailed() {
        latestState.phase = .disconnected
        latestState.wakeGraceUntil = nil
        latestState.negotiationState = .unnegotiated
        latestState.negotiatedProto = 1
        latestState.hasInstanceSnapshots = false
        latestState.hasReceivedLegacyState = false
        latestState.hasCompletedInitialScan = false
        latestState.initialSyncTimedOut = false
        currentConnectionVerifyTimedOut = false
        if !daemonOpInProgress && !pendingDaemonVerify {
            requestedBattleNetForInstall = false
            armedBattleNetVerifyGen = nil
        }
    }

    /// R31 (C41), R32 & R39: True when connected & negotiating v2, and THIS live connection's verify/sync actually timed out.
    /// Reads `currentConnectionVerifyTimedOut` (cleared on disconnect) + `latestState.initialSyncTimedOut` (independent of wake).
    var isNegotiationSyncTimedOut: Bool {
        latestState.isConnected &&
        latestState.negotiationState == .negotiatingV2 &&
        (currentConnectionVerifyTimedOut || latestState.initialSyncTimedOut)
    }

    /// R33: Connected and negotiated v2, with a full snapshot received (e.g. wseq=0), waiting for first watcher scan.
    var isInitialScanPendingAfterConnect: Bool {
        latestState.isConnected &&
        latestState.negotiationState == .v2Ready &&
        !latestState.hasCompletedInitialScan
    }

    /// R33 & R39: True when THIS live connection is waiting on initial scan and has either timed out verify or turned stale.
    var isInitialScanPendingTimedOutOrStale: Bool {
        isInitialScanPendingAfterConnect &&
        (currentConnectionVerifyTimedOut || latestState.isStateStale)
    }

    /// R70: True when connected v2 received a positive-wseq snapshot that is already stale before any fresh scan completed.
    /// Keeps reconnect permission active while distinguishing stale data ("后台暂未更新") from true wseq=0 initial scan.
    var isFirstPositiveSnapshotStale: Bool {
        isInitialScanPendingAfterConnect && latestState.workerTickSeq > 0 && latestState.isStateStale
    }

    /// Single source of truth for exposing & authorizing zero-password "重新连接后台" (R32, R33 & R33-P3 busy).
    var canExecuteTrayReconnect: Bool {
        !isMaintenanceBusy && (isNegotiationSyncTimedOut || isInitialScanPendingTimedOutOrStale || latestState.isStaleAfterScan)
    }

    /// Unified predicate for exposing zero-password "重新连接后台" in the tray menu (alias of `canExecuteTrayReconnect`).
    var shouldOfferTrayReconnect: Bool {
        canExecuteTrayReconnect
    }

    /// M01/M03/R54: Zero-password reconnect available whenever daemon is installed on disk, not busy, and currently disconnected.
    func canExecuteDisconnectedReconnect(installed: Bool) -> Bool {
        !isMaintenanceBusy && latestState.phase == .disconnected && installed
    }

    /// Share the same gate for a stalled connection, initial sync and an installed, disconnected service.
    func canExecuteManualReconnect(installed: Bool) -> Bool {
        canExecuteTrayReconnect || canExecuteDisconnectedReconnect(installed: installed)
    }

    /// R71: State-accurate warning log when manual reconnect fails, referencing only controls visible on the panel.
    static func reconnectFailureWarningLog(
        installed: Bool,
        registrationStatus: LegacyDaemonRegistrationStatus
    ) -> String {
        if !installed {
            return "[警告] 重新连接后台服务失败（未检测到已安装的后台服务文件，请按控制面板提示点击「安装后台服务」）"
        }
        switch registrationStatus {
        case .requiresApproval:
            return "[警告] 重新连接后台服务失败（系统尚未批准后台运行，请按控制面板提示在系统设置中允许运行，无需重装）"
        case .enabled:
            return "[警告] 重新连接后台服务失败，可稍后重试或按控制面板提示处理"
        case .notRegistered, .notFound, .unknown:
            return "[警告] 重新连接后台服务失败，请按控制面板当前提示核对状态或处理"
        }
    }

    /// R33-P3, R33 edge & R70: Accurate status guidance during initial-scan-pending or stale positive-wseq first frame,
    /// listing ONLY actions enabled right now.
    func initialScanPendingStatusText(controls: DaemonControlsState) -> String {
        if isMaintenanceBusy || controls.primaryAction == .busy {
            return isFirstPositiveSnapshotStale
                ? "后台暂未更新，正在等待最新状态与握手校验，请稍候…"
                : "后台服务已连接，正在等待首次扫描与握手校验，请稍候…"
        }
        let canUninstallNow = (controls.primaryAction == .uninstall && controls.buttonEnabled) ||
                              (!controls.menuUninstallHidden && controls.menuUninstallEnabled)
        if isFirstPositiveSnapshotStale {
            if !canUninstallNow || controls.primaryAction == .newerDaemon || isProtectedNonReplaceableConnected {
                return "后台暂未更新，正在等待最新状态（可继续等待或在菜单栏点击「重新连接后台」）"
            }
            return "后台暂未更新，正在等待最新状态（可继续等待或在菜单栏点击「重新连接后台」/卸载）"
        }
        if !canUninstallNow || controls.primaryAction == .newerDaemon || isProtectedNonReplaceableConnected {
            return "后台服务已连接，正在等待首次扫描（可继续等待或在菜单栏点击「重新连接后台」）"
        }
        return "后台服务已连接，正在等待首次扫描（可继续等待或在菜单栏点击「重新连接后台」/卸载）"
    }

    /// R61: Status guidance when deploy/uninstall/verify maintenance is active while the socket is still open.
    /// Preserves the sync-timeout fact while stopping any recommendation of disabled/hidden actions.
    func connectedMaintenanceStatusText() -> String? {
        if daemonOpInProgress {
            return isNegotiationSyncTimedOut
                ? "上次同步超时，后台服务正在执行部署或卸载维护，请稍候完成后再操作"
                : "后台服务正在执行部署或卸载维护，请稍候完成后再操作"
        }
        if pendingDaemonVerify {
            return isNegotiationSyncTimedOut
                ? "上次同步超时，后台服务已部署，正在等待连接与握手校验，请稍候"
                : "后台服务已部署，正在等待连接与握手校验，请稍候"
        }
        return nil
    }

    /// R61 / R66: Single-source-of-truth status guidance when v2 negotiation sync times out,
    /// matching the actual visible & enabled primary button (`controls.buttonTitle`) and maintenance state.
    func syncTimedOutStatusText(controls: DaemonControlsState) -> String {
        if let maint = connectedMaintenanceStatusText() {
            return maint
        }
        if controls.primaryAction == .newerDaemon || isProtectedNonReplaceableConnected {
            return "后台同步超时，且版本需核对（已只读保护，请使用配套版本）"
        }
        switch controls.primaryAction {
        case .install, .update, .reinstall:
            return "后台同步超时，未收到首份有效状态（可在菜单栏重连或点击右下角「\(controls.buttonTitle)」）"
        default:
            return "后台同步超时，未收到首份有效状态（可在菜单栏「重新连接后台」或稍候重试）"
        }
    }

    /// R61 / R66: Bottom hint synchronized with sync-timeout recovery button or ongoing maintenance.
    func syncTimedOutBottomHint(controls: DaemonControlsState) -> BottomHint {
        if isMaintenanceBusy {
            return BottomHint(text: "后台服务正在部署与校验，请稍候片刻…", tone: .muted)
        }
        if controls.primaryAction == .newerDaemon || isProtectedNonReplaceableConnected {
            return BottomHint(text: "后台同步超时且版本需核对（已只读保护），请核对并使用配套版本", tone: .orange)
        }
        switch controls.primaryAction {
        case .install, .update, .reinstall:
            return BottomHint(text: "首份状态同步已超时，可在菜单栏「重新连接后台」或点击右下角「\(controls.buttonTitle)」", tone: .orange)
        default:
            return BottomHint(text: "首份状态同步已超时，可在菜单栏尝试重新连接或稍候重试", tone: .orange)
        }
    }

    /// R61 / R66 / R68 / R69 / R70: Single-source-of-truth connected presentation resolver.
    /// Always builds the complete base live display first, then layers at most one active override
    /// (maintenance / sync timeout / initial-scan or stale-first-frame wait) so exiting maintenance
    /// never leaves stale text and AppDelegate commits panel/menu/tray icon exactly once per refresh.
    func resolveConnectedDisplay(
        controls ctl: DaemonControlsState,
        timeZone: TimeZone = .current
    ) -> ConnectedDisplayModel {
        let st = latestState
        let baseWarn = !st.isConnected || st.isDaemonOutdated || st.isDaemonNewer || st.isDaemonVersionUnknown ||
                       st.protocolIncompatible || st.isStateStale || st.negotiationState == .negotiatingV2 ||
                       (st.negotiationState == .v2Ready && !st.hasCompletedInitialScan) ||
                       (st.negotiationState == .v1Settled && !st.hasReceivedLegacyState)
        var helperText: String
        if !st.isConnected {
            helperText = "后台服务：未连接"
        } else if st.protocolIncompatible {
            helperText = "后台协议不兼容（只读）"
        } else if st.negotiationState == .negotiatingV2 {
            helperText = isNegotiationSyncTimedOut ? "后台服务：同步超时" : "后台服务：同步中…"
        } else if st.isDaemonNewer {
            helperText = "后台版本较新 (\(st.helperVersion))"
        } else if st.isDaemonVersionUnknown {
            let v = st.helperVersion.isEmpty ? "未知" : st.helperVersion
            helperText = "后台版本未知 (\(v))"
        } else if st.isDaemonOutdated {
            let v = st.helperVersion.isEmpty ? "旧版" : st.helperVersion
            helperText = st.daemonMode ? "后台服务待更新 (\(v))" : "检测到旧按需服务，请安装常驻"
        } else {
            helperText = StatusFormatter.daemonLabel(st)
        }
        var helperTone: StatusTone = baseWarn ? .orange : .green

        let baseDisp = StatusFormatter.format(st, timeZone: timeZone)
        let baseHint = StatusFormatter.bottomHint(st)
        var statusText = baseDisp.text
        var statusTone = baseDisp.tone
        var statusPulse = st.negotiationState == .negotiatingV2 ||
                          (st.negotiationState == .v1Settled && !st.hasReceivedLegacyState && st.enabled) ||
                          st.isStateStale ||
                          st.uncensorState == "pinning" ||
                          st.uncensorState == "calibrating" ||
                          st.instances.contains(where: { $0.state == "pinning" || $0.state == "calibrating" || $0.retailPatch == 6 })
        var hintText = baseHint.text
        var hintTone = baseHint.tone
        var menuTitle = baseDisp.menuTitle
        var trayMode = baseDisp.trayMode
        var trayDesc = StatusFormatter.trayAccessibilityDescription(for: st, display: baseDisp)

        if let maintText = connectedMaintenanceStatusText() {
            helperText = daemonOpInProgress ? "后台服务：维护中…" : "后台校验中…"
            helperTone = .orange
            statusText = maintText
            statusTone = .orange
            statusPulse = true
            hintText = "后台服务正在部署与校验，请稍候片刻…"
            hintTone = .muted
            menuTitle = "CN-WoW Patcher · \(maintText)"
            trayMode = .ready
            trayDesc = daemonOpInProgress ? "CN-WoW Patcher 后台维护中" : "CN-WoW Patcher 后台校验中"
        } else if isNegotiationSyncTimedOut {
            let syncText = syncTimedOutStatusText(controls: ctl)
            let syncHint = syncTimedOutBottomHint(controls: ctl)
            helperText = "后台服务：同步超时"
            helperTone = .orange
            statusText = syncText
            statusTone = .orange
            statusPulse = false
            hintText = syncHint.text
            hintTone = syncHint.tone
            menuTitle = "CN-WoW Patcher · \(syncText)"
            trayMode = .ready
            trayDesc = "CN-WoW Patcher 后台同步超时"
        } else if isInitialScanPendingTimedOutOrStale {
            let initText = initialScanPendingStatusText(controls: ctl)
            if isFirstPositiveSnapshotStale {
                // R70: Positive-wseq stale first frame reports "后台暂未更新" across helper, title, hint, menu & icon.
                helperText = "后台常驻 · 暂未更新"
                trayDesc = "CN-WoW Patcher 后台暂未更新"
            } else {
                helperText = "后台服务：等待首扫…"
                trayDesc = "CN-WoW Patcher 后台首次扫描中"
            }
            helperTone = .orange
            statusText = initText
            statusTone = .orange
            statusPulse = true
            menuTitle = "CN-WoW Patcher · \(initText)"
            trayMode = .ready
        }

        return ConnectedDisplayModel(
            helperText: helperText,
            helperTone: helperTone,
            statusText: statusText,
            statusTone: statusTone,
            statusPulse: statusPulse,
            hintText: hintText,
            hintTone: hintTone,
            menuTitle: menuTitle,
            trayMode: trayMode,
            trayAccessibilityDescription: trayDesc
        )
    }

    /// Offline bottom hint derived strictly from current state & available action (fixes R36/R43 adjacent static install hint).
    func disconnectedHint(
        controls: DaemonControlsState,
        cachedLocalSIP: SIPDebugStatus?,
        registrationStatus: LegacyDaemonRegistrationStatus = .unknown,
        bnetRunning: Bool
    ) -> BottomHint {
        if isMaintenanceBusy || controls.primaryAction == .busy {
            return BottomHint(text: "后台服务正在部署与校验，请稍候片刻…", tone: .muted)
        }
        if cachedLocalSIP == .restricted {
            return BottomHint(text: "请先按说明在恢复模式放行系统调试权限，完成后即可安装后台服务", tone: .orange)
        }
        if controls.primaryAction == .reinstall && registrationStatus == .requiresApproval {
            return BottomHint(text: "在系统设置允许后台运行后返回本界面即可自动连接，无需重装", tone: .orange)
        }
        switch controls.primaryAction {
        case .reinstall:
            return BottomHint(text: "已检测到后台服务，可先在菜单栏「重新连接后台」，或点击右下角「重装后台服务」", tone: .muted)
        case .install, .update:
            return BottomHint(
                text: bnetRunning
                    ? "完成后台服务安装后，从战网启动游戏，首次识别后请按提示重开"
                    : "完成后台服务安装后，点击「打开战网」，首次识别后请按提示重开游戏",
                tone: bnetRunning ? .gold : .muted
            )
        case .newerDaemon:
            return BottomHint(text: "后台版本需核对，请在日志或发布页核对版本信息后再操作", tone: .orange)
        case .busy, .uninstall:
            return BottomHint(text: "后台服务暂未连接，可稍候或在菜单栏点击「重新连接后台」", tone: .muted)
        }
    }

    func controlsState(installed: Bool) -> DaemonControlsState {
        if isMaintenanceBusy {
            let btnTitle = daemonOpInProgress ? "处理中…" : "握手校验中…"
            let menuTitle = daemonOpInProgress ? "后台服务维护进行中…" : "后台服务握手校验中…"
            return DaemonControlsState(
                primaryAction: .busy,
                buttonTitle: btnTitle,
                buttonEnabled: false,
                menuDaemonTitle: menuTitle,
                menuDaemonEnabled: false,
                menuUninstallHidden: true,
                menuUninstallEnabled: false
            )
        }
        // R25 C28 & R31 C41: Only mark busy while live AND negotiating v2 BEFORE sync/verify timeout.
        // Once sync_timeout or verify timeout hits, fall through to version protections & user recovery (reinstall/uninstall).
        if isNegotiationSyncBusy {
            return DaemonControlsState(
                primaryAction: .busy,
                buttonTitle: "状态同步中…",
                buttonEnabled: false,
                menuDaemonTitle: "后台状态同步中…",
                menuDaemonEnabled: false,
                menuUninstallHidden: true,
                menuUninstallEnabled: false
            )
        }
        if latestState.protocolIncompatible {
            // R41: ALL live protocol-incompatible connections enter strict read-only protection (matches UI "只读" & action gates).
            return DaemonControlsState(
                primaryAction: .newerDaemon,
                buttonTitle: "协议不兼容",
                buttonEnabled: false,
                menuDaemonTitle: "后台协议不兼容（只读），请使用配套版本",
                menuDaemonEnabled: false,
                menuUninstallHidden: true,
                menuUninstallEnabled: false
            )
        }
        if latestState.isDaemonNewer {
            return DaemonControlsState(
                primaryAction: .newerDaemon,
                buttonTitle: "后台版本较新",
                buttonEnabled: false,
                menuDaemonTitle: "后台版本较新 (\(latestState.helperVersion))，请使用配套新版维护",
                menuDaemonEnabled: false,
                menuUninstallHidden: true,
                menuUninstallEnabled: false
            )
        }
        if latestState.isDaemonVersionUnknown {
            // §4: Unparseable helper version enters strict read-only protection (update, uninstall & controls all disabled).
            let v = latestState.helperVersion.isEmpty ? "未知" : latestState.helperVersion
            return DaemonControlsState(
                primaryAction: .newerDaemon,
                buttonTitle: "请核对版本",
                buttonEnabled: false,
                menuDaemonTitle: "后台版本无法识别 (\(v))，已只读保护（请核对版本）",
                menuDaemonEnabled: false,
                menuUninstallHidden: true,
                menuUninstallEnabled: false
            )
        }
        if latestState.isDaemonOutdated {
            if installed {
                return DaemonControlsState(
                    primaryAction: .update,
                    buttonTitle: "更新后台服务",
                    buttonEnabled: true,
                    menuDaemonTitle: "更新后台服务到 v\(kExpectedHelperVer)",
                    menuDaemonEnabled: true,
                    menuUninstallHidden: false,
                    menuUninstallEnabled: true
                )
            } else {
                return DaemonControlsState(
                    primaryAction: .install,
                    buttonTitle: "安装后台服务",
                    buttonEnabled: true,
                    menuDaemonTitle: "安装后台服务（一次授权，后续免密）",
                    menuDaemonEnabled: true,
                    menuUninstallHidden: true,
                    menuUninstallEnabled: true
                )
            }
        }
        if installed && (!latestState.isConnected || isNegotiationSyncTimedOut) {
            return DaemonControlsState(
                primaryAction: .reinstall,
                buttonTitle: "重装后台服务",
                buttonEnabled: true,
                menuDaemonTitle: "重装后台服务 (v\(kExpectedHelperVer))",
                menuDaemonEnabled: true,
                menuUninstallHidden: false,
                menuUninstallEnabled: true
            )
        }
        if !installed && isNegotiationSyncTimedOut {
            return DaemonControlsState(
                primaryAction: .install,
                buttonTitle: "安装后台服务",
                buttonEnabled: true,
                menuDaemonTitle: "安装后台服务（一次授权，后续免密）",
                menuDaemonEnabled: true,
                menuUninstallHidden: true,
                menuUninstallEnabled: true
            )
        }
        if installed {
            return DaemonControlsState(
                primaryAction: .uninstall,
                buttonTitle: "卸载后台服务",
                buttonEnabled: true,
                menuDaemonTitle: "卸载后台服务",
                menuDaemonEnabled: true,
                menuUninstallHidden: true,
                menuUninstallEnabled: true
            )
        }
        return DaemonControlsState(
            primaryAction: .install,
            buttonTitle: "安装后台服务",
            buttonEnabled: true,
            menuDaemonTitle: "安装后台服务（一次授权，后续免密）",
            menuDaemonEnabled: true,
            menuUninstallHidden: true,
            menuUninstallEnabled: true
        )
    }

    func disconnectedIndicatorsState(
        cachedLocalSIP: SIPDebugStatus?,
        installed: Bool,
        registrationStatus: LegacyDaemonRegistrationStatus = .unknown
    ) -> DaemonDisconnectedIndicatorsState {
        let sipText: String
        let sipTone: StatusTone
        let needsSIPProbe: Bool
        let statusText: String
        var statusTone: StatusTone = .orange

        if let sipStatus = cachedLocalSIP {
            needsSIPProbe = false
            switch sipStatus {
            case .allowed:
                sipText = "SIP 调试：已放行"
                sipTone = .green
                if daemonOpInProgress {
                    statusText = "正在维护后台服务，请稍候…"
                } else if pendingDaemonVerify {
                    statusText = "正在连接并校验后台服务，请稍候…"
                } else if installed && registrationStatus == .requiresApproval {
                    statusText = "后台服务等待系统批准，请在系统设置中允许运行"
                } else if installed && hasSeenReadyDaemon && lastSeenVersionRelation == .newer && !lastSeenHelperVersion.isEmpty {
                    let tmoNote = daemonHandshakeTimedOut ? "；上次安装校验超时" : ""
                    statusText = "后台服务已断开（上次识别为较新版 \(formattedLastSeenVersion)\(tmoNote)），若确认替换可点击「重装后台服务」"
                } else if installed && hasSeenReadyDaemon && lastSeenVersionRelation == .unknown {
                    let tmoNote = daemonHandshakeTimedOut ? "；上次安装校验超时" : ""
                    statusText = "后台服务已断开（上次识别为未知版本 \(formattedLastSeenVersion)\(tmoNote)），请核对后决定是否重装或卸载"
                } else if daemonHandshakeTimedOut && installed {
                    statusText = "后台服务已注册但未就绪，可先在菜单栏重连，或点击右下角「重装后台服务」"
                } else if installed {
                    statusText = "检测到未连接的后台服务，可在菜单栏重连，或点击右下角「重装后台服务」"
                } else {
                    statusText = "请点击右下角「安装后台服务」（仅需输入一次密码）"
                }
            case .restricted:
                sipText = "SIP 调试：未放行"
                sipTone = .red
                statusText = "请先在恢复模式执行 csrutil enable --without debug"
                statusTone = .red
            case .unknown:
                sipText = "SIP 状态：检测失败"
                sipTone = .orange
                if daemonOpInProgress {
                    statusText = "正在维护后台服务，请稍候…"
                } else if pendingDaemonVerify {
                    statusText = "正在连接并校验后台服务，请稍候…"
                } else {
                    statusText = "SIP 状态检测失败，无法确认调试限制（可先安装后台服务复检）"
                }
            }
        } else {
            needsSIPProbe = true
            sipText = "SIP：检测中…"
            sipTone = .gray
            if daemonOpInProgress {
                statusText = "正在维护后台服务，请稍候…"
            } else if pendingDaemonVerify {
                statusText = "正在连接并校验后台服务，请稍候…"
            } else {
                statusText = "正在检测系统环境…"
            }
        }

        let helperText: String
        let menuInfoTitle: String
        if daemonOpInProgress {
            helperText = "后台服务：维护中…"
            menuInfoTitle = "CN-WoW Patcher · 维护中…"
        } else if pendingDaemonVerify {
            helperText = "后台校验中…"
            menuInfoTitle = "CN-WoW Patcher · 等待握手…"
        } else if installed && registrationStatus == .requiresApproval {
            helperText = "后台服务：等待系统批准"
            menuInfoTitle = "CN-WoW Patcher · 等待系统登录项批准"
        } else {
            helperText = "后台服务：未连接"
            menuInfoTitle = "CN-WoW Patcher · 未连接"
        }

        return DaemonDisconnectedIndicatorsState(
            sipText: sipText,
            sipTone: sipTone,
            needsSIPProbe: needsSIPProbe,
            statusText: statusText,
            statusTone: statusTone,
            helperText: helperText,
            menuInfoTitle: menuInfoTitle
        )
    }

    /// R54: Unified single-source-of-truth recovery decision when clicking「打开战网 / 切换到战网」.
    /// Routes handshaking, macOS Login Items approval, and approved-disconnected states to their
    /// non-destructive next step instead of defaulting to reinstall.
    func battleNetLaunchRecoveryPlan(
        installed: Bool,
        isSocketOpen: Bool,
        registrationStatus: LegacyDaemonRegistrationStatus
    ) -> BattleNetLaunchRecoveryPlan {
        if isMaintenanceBusy {
            return BattleNetLaunchRecoveryPlan(
                kind: .waitDeploying,
                alertTitle: "后台服务正在部署中",
                alertBody: "后台服务维护与首扫校验尚未完成，请等待片刻亮绿灯后再进游戏；也可以先手动打开战网。",
                primaryButtonTitle: "好，稍候再开",
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: false
            )
        }
        if (((latestState.phase == .handshaking || (!latestState.isConnected && isSocketOpen)) &&
             !currentConnectionVerifyTimedOut) || isNegotiationSyncBusy) {
            return BattleNetLaunchRecoveryPlan(
                kind: .waitHandshaking,
                alertTitle: "正在连接后台服务",
                alertBody: "后台连接已建立，正在完成握手校验。建议等待连接完成后再进游戏，也可以先打开战网进行更新。",
                primaryButtonTitle: "等待连接",
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: false
            )
        }
        if !latestState.isConnected && installed && registrationStatus == .requiresApproval {
            return BattleNetLaunchRecoveryPlan(
                kind: .openLoginItemsApproval,
                alertTitle: "后台服务正在等待系统批准",
                alertBody: "请在系统设置中允许后台运行，返回后会自动连接，无需重装。也可以先打开战网进行更新。",
                primaryButtonTitle: "打开登录项设置",
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: true
            )
        }
        if !latestState.isConnected && installed && registrationStatus == .enabled {
            return BattleNetLaunchRecoveryPlan(
                kind: .reconnectApprovedDaemon,
                alertTitle: "后台服务已获批准，当前未连接",
                alertBody: "可先尝试重新连接，连接成功后再打开战网。若多次失败，可在菜单栏手动重装。",
                primaryButtonTitle: "重新连接后台",
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: true
            )
        }
        if latestState.isConnected && isInitialScanPendingAfterConnect {
            if isFirstPositiveSnapshotStale {
                return BattleNetLaunchRecoveryPlan(
                    kind: .waitInitialScan,
                    alertTitle: "后台服务暂未返回最新状态",
                    alertBody: "后台服务已连接，但暂未返回最新有效状态。建议稍候片刻后再进游戏，或先手动打开战网；如持续等待可在菜单栏点击「重新连接后台」。",
                    primaryButtonTitle: "好，稍候再开",
                    secondaryButtonTitle: "仍打开战网",
                    hasCancelButton: false
                )
            }
            return BattleNetLaunchRecoveryPlan(
                kind: .waitInitialScan,
                alertTitle: "后台服务正在完成首次扫描",
                alertBody: "后台服务已连接，但尚未完成首次进程扫描。建议稍候片刻后再进游戏，或先手动打开战网；如持续等待可在菜单栏点击「重新连接后台」。",
                primaryButtonTitle: "好，稍候再开",
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: false
            )
        }
        if latestState.shouldWarnBeforeBattleNet {
            return BattleNetLaunchRecoveryPlan(
                kind: .reconnectStaleDaemon,
                alertTitle: "后台状态暂未更新",
                alertBody: "目前无法确认反和谐是否生效。建议先重新连接后台，也可以先打开战网更新游戏。",
                primaryButtonTitle: "重新连接后台",
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: true
            )
        }
        let ctl = controlsState(installed: installed)
        if latestState.isConnected && isNegotiationSyncTimedOut && ctl.primaryAction != .newerDaemon {
            let actionTitle = ctl.buttonTitle
            return BattleNetLaunchRecoveryPlan(
                kind: .syncTimedOutRepair(installed: installed),
                alertTitle: "后台服务同步超时",
                alertBody: "当前已连接后台但尚未收到首份有效状态，直接进入游戏可能无法及时生效。建议点击「\(actionTitle)」或在菜单栏尝试重新连接，也可以先打开战网。",
                primaryButtonTitle: actionTitle,
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: true
            )
        }
        if !latestState.isConnected {
            let actionTitle = installed ? "重装后台服务" : "安装后台服务"
            return BattleNetLaunchRecoveryPlan(
                kind: .installOrReinstallDaemon(installed: installed),
                alertTitle: "后台服务尚未运行",
                alertBody: "当前后台反和谐服务未运行，直接进入游戏将不会生效。建议先点击「\(actionTitle)」（仅需输入一次密码，后续开机自动待命），也可以先打开战网更新客户端。",
                primaryButtonTitle: actionTitle,
                secondaryButtonTitle: "仍打开战网",
                hasCancelButton: true
            )
        }
        return BattleNetLaunchRecoveryPlan(
            kind: .proceedDirect,
            alertTitle: "",
            alertBody: "",
            primaryButtonTitle: "",
            secondaryButtonTitle: nil,
            hasCancelButton: false
        )
    }
}

/// R54: Unified recovery decision enum shared by Battle.net CTA alert and post-modal re-validation.
enum BattleNetLaunchRecoveryKind: Equatable {
    case proceedDirect
    case waitDeploying
    case waitHandshaking
    case openLoginItemsApproval
    case reconnectApprovedDaemon
    case reconnectStaleDaemon
    case waitInitialScan
    case syncTimedOutRepair(installed: Bool)
    case installOrReinstallDaemon(installed: Bool)
}

struct BattleNetLaunchRecoveryPlan: Equatable {
    let kind: BattleNetLaunchRecoveryKind
    let alertTitle: String
    let alertBody: String
    let primaryButtonTitle: String
    let secondaryButtonTitle: String?
    let hasCancelButton: Bool
}

enum DaemonManager {
    /// M03: Query macOS ServiceManagement status for our existing legacy LaunchDaemon plist
    /// to distinguish enabled, requiresApproval (Login Items), notRegistered, and notFound.
    static func queryLegacyDaemonRegistrationStatus(plistPath: String = kLaunchDaemonPlist) -> LegacyDaemonRegistrationStatus {
        #if canImport(ServiceManagement)
        let url = URL(fileURLWithPath: plistPath)
        switch SMAppService.statusForLegacyPlist(at: url) {
        case .enabled:          return .enabled
        case .requiresApproval: return .requiresApproval
        case .notRegistered:    return .notRegistered
        case .notFound:         return .notFound
        @unknown default:       return .unknown
        }
        #else
        return .unknown
        #endif
    }

    static func openLoginItemsSettings() {
        #if canImport(ServiceManagement)
        SMAppService.openSystemSettingsLoginItems()
        #endif
    }

    static func shellSingleQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Parse local `csrutil status` exit code & stdout/stderr into tri-state SIPDebugStatus.
    /// Command failure or unrecognized output yields `.unknown` instead of falsely claiming `.restricted`.
    static func parseLocalSIPStatus(exitCode: Int32, output: String) -> SIPDebugStatus {
        guard exitCode == 0 else { return .unknown }
        if output.contains("Debugging Restrictions: disabled") {
            return .allowed
        }
        if output.contains("Debugging Restrictions: enabled") {
            return .restricted
        }
        if output.contains("status: disabled") {
            return .allowed
        }
        if output.contains("status: enabled") {
            return .restricted
        }
        return .unknown
    }

    private static func pathExistsIncludingBrokenSymlink(_ path: String) -> Bool {
        var st = stat()
        return lstat(path, &st) == 0
    }

    /// True if ANY owned LaunchDaemon runtime or transaction artifact exists on disk
    /// (plist, privileged helper, socket, .new, .bak, or .bak.tx.*), so partial uninstalls
    /// keep retry-uninstall / reinstall accessible until cleanup completes.
    /// Intentionally ignores /var/run/cnwow-patcher.pid and offsets.tsv.
    static func hasInstalledDaemonArtifacts(
        dstPlist: String = kLaunchDaemonPlist,
        dstBin: String = kPrivilegedHelperPath,
        sockPath: String = kSockPath
    ) -> Bool {
        let fixedPaths = [
            dstPlist, dstBin, sockPath,
            dstPlist + ".new", dstPlist + ".bak",
            dstBin + ".new", dstBin + ".bak"
        ]
        for p in fixedPaths {
            if pathExistsIncludingBrokenSymlink(p) {
                return true
            }
        }
        for base in [dstPlist, dstBin] {
            let url = URL(fileURLWithPath: base)
            let dirPath = url.deletingLastPathComponent().path
            let txPrefix = url.lastPathComponent + ".bak.tx."
            if let entries = try? FileManager.default.contentsOfDirectory(atPath: dirPath) {
                for name in entries where name.hasPrefix(txPrefix) {
                    if pathExistsIncludingBrokenSymlink((dirPath as NSString).appendingPathComponent(name)) {
                        return true
                    }
                }
            }
        }
        return false
    }

    static var isLaunchDaemonInstalled: Bool {
        hasInstalledDaemonArtifacts()
    }

    static func classifyUninstallResult(ok: Bool, stderr: String) -> DaemonUninstallOutcome {
        let trimmed = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if ok {
            return .uninstalledClean
        }
        if trimmed.contains("后台服务文件已卸载") {
            return .uninstalledCleanupFailed(warning: trimmed)
        }
        return .failed(message: trimmed)
    }

    static func classifyInstallResult(ok: Bool, stderr: String) -> DaemonInstallOutcome {
        let trimmed = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if ok {
            return .deployedPendingHandshake(warning: trimmed.isEmpty ? nil : trimmed)
        }
        if trimmed.contains("新版后台服务已部署") {
            return .deployedPendingHandshake(warning: trimmed)
        }
        if trimmed.contains("未能完整还原")
            || trimmed.contains("未能自动拉起旧服务")
            || trimmed.contains("未能自动恢复")
            || trimmed.contains("未能清理") {
            return .incompleteRecovery(message: trimmed)
        }
        if trimmed.contains("已自动回滚并恢复旧版服务")
            || trimmed.contains("旧版服务已恢复注册")
            || trimmed.contains("已自动回滚并还原原有后台文件")
            || trimmed.contains("已自动回滚并还原原有残余后台文件")
            || trimmed.contains("已清理未完成的安装文件") {
            return .rolledBack(message: trimmed)
        }
        return .failedBeforeCommit(message: trimmed)
    }

    /// Diagnose an unacquired maintenance lock directory, distinguishing an active owner PID from
    /// a determinably stale leftover lock (never auto-breaking or touching the helper PID lockfile).
    private static func makeMaintLockBusySnippet(qLock: String, qLockOwner: String) -> String {
        return """
        owner_pid=""; \
        if [ -f \(qLockOwner) ]; then owner_pid="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
        if [ -z "$owner_pid" ]; then \
            sleep 0.1; \
            if [ -f \(qLockOwner) ]; then owner_pid="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
        fi; \
        case "$owner_pid" in \
            ''|*[!0-9]*) owner_is_num=0 ;; \
            *) owner_is_num=1 ;; \
        esac; \
        if [ "$owner_is_num" -eq 1 ]; then \
            if kill -0 "$owner_pid" 2>/dev/null || ps -p "$owner_pid" >/dev/null 2>&1; then \
                echo "另一项后台服务维护操作正在进行中，请稍后重试" >&2; \
            else \
                printf '检测到上次维护异常中断遗留的过期维护锁（原进程 PID %s 已不存在），请手动清理维护锁目录后重试：%s\\n' "$owner_pid" \(qLock) >&2; \
            fi; \
        else \
            printf '检测到异常或遗留的维护锁目录（缺少有效所有者记录），请确认无维护操作在运行后手动清理维护锁目录并重试：%s\\n' \(qLock) >&2; \
        fi; \
        exit 1
        """
    }

    static func makeStopHelpersSnippet(label: String = kLaunchDaemonLabel) -> String {
        let qLabel = shellSingleQuote("system/\(label)")
        return """
        launchctl bootout \(qLabel) 2>/dev/null || true; \
        i=0; \
        while [ $i -lt 30 ]; do \
            if ! launchctl print \(qLabel) >/dev/null 2>&1 \
                && ! pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 \
                && ! pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then break; fi; \
            if [ $i -eq 4 ]; then \
                launchctl bootout \(qLabel) 2>/dev/null || true; \
                pkill -u 0 -x com.cnwow.patcher.helper 2>/dev/null || true; \
                pkill -u 0 -x cnwow-helper 2>/dev/null || true; \
            elif [ $i -eq 12 ]; then \
                launchctl bootout \(qLabel) 2>/dev/null || true; \
                pkill -9 -u 0 -x com.cnwow.patcher.helper 2>/dev/null || true; \
                pkill -9 -u 0 -x cnwow-helper 2>/dev/null || true; \
            fi; \
            sleep 0.1; \
            i=$((i + 1)); \
        done; \
        if launchctl print \(qLabel) >/dev/null 2>&1 \
            || pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 \
            || pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then \
            echo "旧后台服务未能停止，已中止操作" >&2; exit 1; \
        fi
        """
    }

    /// Strict set -e uninstall script with atomic maintenance lock; guards lock acquisition against INT/TERM,
    /// stops service, verifies removal, verifies own lock release without false-failing on handoff,
    /// and NEVER unlinks /var/run/cnwow-patcher.pid.
    static func makeUninstallScript(
        dstBin: String = kPrivilegedHelperPath,
        dstPlist: String = kLaunchDaemonPlist,
        sockPath: String = kSockPath,
        label: String = kLaunchDaemonLabel,
        maintLock: String = kMaintLockDir
    ) -> String {
        let stop         = makeStopHelpersSnippet(label: label)
        let qDstBin      = shellSingleQuote(dstBin)
        let qStagedBin   = shellSingleQuote(dstBin + ".new")
        let qBakBin      = shellSingleQuote(dstBin + ".bak")
        let qPlist       = shellSingleQuote(dstPlist)
        let qStagedPlist = shellSingleQuote(dstPlist + ".new")
        let qBakPlist    = shellSingleQuote(dstPlist + ".bak")
        let qSock        = shellSingleQuote(sockPath)
        let qLock        = shellSingleQuote(maintLock)
        let qLockOwner   = shellSingleQuote(maintLock + "/owner")
        let lockBusy     = makeMaintLockBusySnippet(qLock: qLock, qLockOwner: qLockOwner)
        return """
        set -e; \
        lock_held=0; \
        wrote_owner=0; \
        acquiring_lock=1; \
        pending_sig_rc=0; \
        uninstalled=0; \
        cleanup_exit() { \
            exit_rc=$?; \
            set +e; \
            trap '' INT TERM; \
            lock_err=0; \
            if [ "$lock_held" -eq 1 ]; then \
                pre_owner=""; \
                if [ -f \(qLockOwner) ]; then pre_owner="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
                if [ "$wrote_owner" -eq 1 ] && [ -n "$pre_owner" ] && [ "$pre_owner" != "$$" ]; then \
                    :; \
                elif ! rm -rf \(qLock); then \
                    if [ -e \(qLock) ] || [ -L \(qLock) ]; then \
                        cur_owner=""; \
                        if [ -f \(qLockOwner) ]; then cur_owner="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
                        if [ -z "$cur_owner" ] || [ "$cur_owner" = "$$" ]; then lock_err=1; fi; \
                    fi; \
                elif [ -e \(qLock) ] || [ -L \(qLock) ]; then \
                    cur_owner=""; \
                    if [ -f \(qLockOwner) ]; then cur_owner="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
                    if [ "$wrote_owner" -eq 1 ] && [ "$cur_owner" = "$$" ]; then lock_err=1; fi; \
                fi; \
            fi; \
            if [ "$lock_err" -ne 0 ]; then \
                if [ "$uninstalled" -eq 1 ]; then \
                    printf '%s%s\\n' "后台服务文件已卸载，但释放维护锁失败，请手动清理维护锁目录后重试维护：" \(qLock) >&2; \
                else \
                    printf '%s%s\\n' "释放维护锁失败，请手动清理维护锁目录后重试维护：" \(qLock) >&2; \
                fi; \
                if [ "$exit_rc" -eq 0 ]; then exit 1; fi; \
            fi; \
            exit "$exit_rc"; \
        }; \
        on_signal() { \
            sig_rc=$1; \
            prev_rc=${2:-0}; \
            if [ "$acquiring_lock" -eq 1 ]; then \
                pending_sig_rc=$sig_rc; \
                return "$prev_rc"; \
            fi; \
            trap '' INT TERM; \
            exit "$sig_rc"; \
        }; \
        trap cleanup_exit EXIT; \
        trap 'on_signal 130 $?' INT; \
        trap 'on_signal 143 $?' TERM; \
        set +e; \
        if [ "$pending_sig_rc" -eq 0 ] && (trap '' INT TERM; exec mkdir \(qLock) 2>/dev/null); then \
            lock_held=1; \
            if printf '%s\\n' "$$" > \(qLockOwner) 2>/dev/null; then wrote_owner=1; fi; \
        fi; \
        acquiring_lock=0; \
        set -e; \
        if [ "$pending_sig_rc" -ne 0 ]; then \
            exit "$pending_sig_rc"; \
        fi; \
        if [ "$lock_held" -eq 0 ]; then \
            \(lockBusy); \
        fi; \
        \(stop); \
        rm -f \(qPlist) \(qDstBin) \(qSock) \(qStagedPlist) \(qBakPlist) \(qStagedBin) \(qBakBin) 2>/dev/null || true; \
        for tx_f in \(qBakPlist).tx.* \(qBakBin).tx.*; do \
            if [ -e "$tx_f" ] || [ -L "$tx_f" ]; then rm -f "$tx_f" 2>/dev/null || true; fi; \
        done; \
        rem_err=0; \
        if [ -e \(qPlist) ] || [ -L \(qPlist) ] || [ -e \(qDstBin) ] || [ -L \(qDstBin) ] || [ -e \(qSock) ] || [ -L \(qSock) ] \
            || [ -e \(qStagedPlist) ] || [ -L \(qStagedPlist) ] || [ -e \(qBakPlist) ] || [ -L \(qBakPlist) ] \
            || [ -e \(qStagedBin) ] || [ -L \(qStagedBin) ] || [ -e \(qBakBin) ] || [ -L \(qBakBin) ]; then \
            rem_err=1; \
        fi; \
        for tx_f in \(qBakPlist).tx.* \(qBakBin).tx.*; do \
            if [ -e "$tx_f" ] || [ -L "$tx_f" ]; then rem_err=1; fi; \
        done; \
        if [ "$rem_err" -ne 0 ]; then \
            echo "部分后台服务文件未能删除，卸载未完成" >&2; exit 1; \
        fi; \
        uninstalled=1
        """
    }

    /// Transactional install/upgrade script:
    ///   0. Register EXIT/INT/TERM handlers before acquiring atomic root maintenance lock with PID owner stamp.
    ///   1. Preserve any prior .bak recovery copy from an earlier incomplete rollback; use per-tx backup paths if needed.
    ///   2. Copy helper into root-owned dir & verify embedded SHA-256 + codesign (no blind re-signing);
    ///      write fixed LaunchDaemon plist directly into root-owned /Library/LaunchDaemons (no /tmp plist!).
    ///   3. Backup existing binary + plist when upgrading, stop old service, swap files, and launchctl bootstrap.
    ///   4. On failure/signal before commit: idempotently roll back without deleting prior .bak; on exit cleanup,
    ///      verify own lock release without false-failing on legitimate handoff; NEVER unlink PID lockfile.
    static func makeInstallScript(
        srcBin: String,
        expectedSHA256: String = kExpectedHelperSHA256,
        plistXML: String = DaemonManager.makeLaunchDaemonPlistXML(),
        dstDir: String = kPrivilegedHelperDir,
        dstBin: String = kPrivilegedHelperPath,
        dstPlist: String = kLaunchDaemonPlist,
        label: String = kLaunchDaemonLabel,
        maintLock: String = kMaintLockDir
    ) -> String {
        let qSrcBin      = shellSingleQuote(srcBin)
        let qSha         = shellSingleQuote(expectedSHA256)
        let qPlistB64    = shellSingleQuote(Data(plistXML.utf8).base64EncodedString())
        let qLabel       = shellSingleQuote("system/\(label)")
        let qDstDir      = shellSingleQuote(dstDir)
        let qDstBin      = shellSingleQuote(dstBin)
        let qStagedBin   = shellSingleQuote(dstBin + ".new")
        let qBakBin      = shellSingleQuote(dstBin + ".bak")
        let qPlist       = shellSingleQuote(dstPlist)
        let qStagedPlist = shellSingleQuote(dstPlist + ".new")
        let qBakPlist    = shellSingleQuote(dstPlist + ".bak")
        let qLock        = shellSingleQuote(maintLock)
        let qLockOwner   = shellSingleQuote(maintLock + "/owner")
        let lockBusy     = makeMaintLockBusySnippet(qLock: qLock, qLockOwner: qLockOwner)
        return """
        set -e; \
        lock_held=0; \
        wrote_owner=0; \
        acquiring_lock=1; \
        pending_sig_rc=0; \
        in_critical=0; \
        in_recover_old=0; \
        in_bootstrap=0; \
        committed=0; \
        rolling_back=0; \
        had_old_bin=0; \
        had_old_plist=0; \
        had_old_svc=0; \
        prev_bak_bin=0; \
        prev_bak_plist=0; \
        own_bak_bin=0; \
        own_bak_plist=0; \
        cur_bak_bin=\(qBakBin); \
        cur_bak_plist=\(qBakPlist); \
        cleanup_staged() { rm -f \(qStagedBin) \(qStagedPlist) || true; }; \
        cleanup_exit() { \
            exit_rc=$?; \
            set +e; \
            trap '' INT TERM; \
            clean_err=0; \
            lock_err=0; \
            if [ "$lock_held" -eq 1 ]; then \
                if ! rm -f \(qStagedBin) \(qStagedPlist); then clean_err=1; fi; \
                if [ "$committed" -eq 1 ]; then \
                    if ! rm -f \(qBakBin) \(qBakPlist); then clean_err=1; fi; \
                    for tx_bak in \(qBakBin).tx.* \(qBakPlist).tx.*; do \
                        if [ -e "$tx_bak" ] || [ -L "$tx_bak" ]; then \
                            if ! rm -f "$tx_bak"; then clean_err=1; fi; \
                        fi; \
                    done; \
                elif [ "$rolling_back" -eq 0 ]; then \
                    if [ "$own_bak_bin" -eq 1 ] && ! rm -f "$cur_bak_bin"; then clean_err=1; fi; \
                    if [ "$own_bak_plist" -eq 1 ] && ! rm -f "$cur_bak_plist"; then clean_err=1; fi; \
                fi; \
                pre_owner=""; \
                if [ -f \(qLockOwner) ]; then pre_owner="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
                if [ "$wrote_owner" -eq 1 ] && [ -n "$pre_owner" ] && [ "$pre_owner" != "$$" ]; then \
                    :; \
                elif ! rm -rf \(qLock); then \
                    if [ -e \(qLock) ] || [ -L \(qLock) ]; then \
                        cur_owner=""; \
                        if [ -f \(qLockOwner) ]; then cur_owner="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
                        if [ -z "$cur_owner" ] || [ "$cur_owner" = "$$" ]; then lock_err=1; fi; \
                    fi; \
                elif [ -e \(qLock) ] || [ -L \(qLock) ]; then \
                    cur_owner=""; \
                    if [ -f \(qLockOwner) ]; then cur_owner="$(cat \(qLockOwner) 2>/dev/null || true)"; fi; \
                    if [ "$wrote_owner" -eq 1 ] && [ "$cur_owner" = "$$" ]; then lock_err=1; fi; \
                fi; \
            fi; \
            if [ "$clean_err" -ne 0 ] && [ "$lock_err" -ne 0 ]; then \
                if [ "$committed" -eq 1 ]; then \
                    printf '%s%s\\n' "新版后台服务已部署，但清理临时或备份文件及释放维护锁失败，请手动清理维护锁目录后重试维护：" \(qLock) >&2; \
                else \
                    printf '%s%s\\n' "清理临时或备份文件及释放维护锁失败，请手动清理维护锁目录后重试维护：" \(qLock) >&2; \
                fi; \
            elif [ "$lock_err" -ne 0 ]; then \
                if [ "$committed" -eq 1 ]; then \
                    printf '%s%s\\n' "新版后台服务已部署，但释放维护锁失败，请手动清理维护锁目录后重试维护：" \(qLock) >&2; \
                else \
                    printf '%s%s\\n' "释放维护锁失败，请手动清理维护锁目录后重试维护：" \(qLock) >&2; \
                fi; \
            elif [ "$clean_err" -ne 0 ]; then \
                if [ "$committed" -eq 1 ]; then \
                    echo "新版后台服务已部署，但清理临时或备份文件失败（维护锁已释放）" >&2; \
                else \
                    echo "清理临时或备份文件失败（维护锁已释放）" >&2; \
                fi; \
            fi; \
            if [ "$exit_rc" -eq 0 ] && { [ "$clean_err" -ne 0 ] || [ "$lock_err" -ne 0 ]; }; then exit 1; fi; \
            exit "$exit_rc"; \
        }; \
        rollback_and_fail() { \
            rb_rc=${1:-1}; \
            rb_prefix=${2:-"新版后台启动失败，"}; \
            set +e; \
            trap '' INT TERM; \
            if [ "$rolling_back" -eq 1 ]; then exit "$rb_rc"; fi; \
            rolling_back=1; \
            in_critical=0; \
            in_bootstrap=0; \
            rm -f \(qStagedBin) \(qStagedPlist); \
            if [ "$had_old_bin" -eq 1 ] && [ "$had_old_plist" -eq 1 ]; then \
                if [ -f "$cur_bak_bin" ] && [ -f "$cur_bak_plist" ] && mv -f "$cur_bak_bin" \(qDstBin) 2>/dev/null && mv -f "$cur_bak_plist" \(qPlist) 2>/dev/null; then \
                    if [ "$had_old_svc" -eq 1 ]; then \
                        if launchctl print \(qLabel) >/dev/null 2>&1; then \
                            echo "${rb_prefix}已自动回滚并恢复旧版服务" >&2; \
                        elif pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 || pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then \
                            echo "${rb_prefix}已还原旧版文件，但旧后台进程仍在退出中故未能自动恢复服务注册，请点击「重装后台服务」或卸载后重装" >&2; \
                        elif launchctl bootstrap system \(qPlist) >/dev/null 2>&1 && launchctl print \(qLabel) >/dev/null 2>&1; then \
                            echo "${rb_prefix}已自动回滚并恢复旧版服务" >&2; \
                        else \
                            echo "${rb_prefix}已还原旧版文件但未能自动拉起旧服务" >&2; \
                        fi; \
                    else \
                        echo "${rb_prefix}已自动回滚并还原原有后台文件（原服务在操作前未运行）" >&2; \
                    fi; \
                else \
                    echo "${rb_prefix}且旧版文件未能完整还原，请点击「重装后台服务」或卸载后重装" >&2; \
                fi; \
            elif [ "$had_old_bin" -eq 1 ] || [ "$had_old_plist" -eq 1 ]; then \
                rb_ok=1; \
                if [ "$had_old_bin" -eq 1 ]; then mv -f "$cur_bak_bin" \(qDstBin) 2>/dev/null || rb_ok=0; else rm -f \(qDstBin) 2>/dev/null || rb_ok=0; fi; \
                if [ "$had_old_plist" -eq 1 ]; then mv -f "$cur_bak_plist" \(qPlist) 2>/dev/null || rb_ok=0; else rm -f \(qPlist) 2>/dev/null || rb_ok=0; fi; \
                if [ "$rb_ok" -eq 1 ]; then \
                    echo "${rb_prefix}已自动回滚并还原原有残余后台文件（原服务在操作前不完整）" >&2; \
                else \
                    echo "${rb_prefix}且原有残余后台文件未能完整还原，请点击「重装后台服务」或卸载后重装" >&2; \
                fi; \
            else \
                rm -f \(qDstBin) \(qPlist) 2>/dev/null || true; \
                if [ -e \(qDstBin) ] || [ -e \(qPlist) ]; then \
                    echo "${rb_prefix}且部分安装文件未能清理，请手动检查或点击卸载" >&2; \
                else \
                    echo "${rb_prefix}已清理未完成的安装文件" >&2; \
                fi; \
            fi; \
            exit "$rb_rc"; \
        }; \
        on_signal() { \
            sig_rc=$1; \
            prev_rc=${2:-0}; \
            if [ "$acquiring_lock" -eq 1 ]; then \
                pending_sig_rc=$sig_rc; \
                return "$prev_rc"; \
            fi; \
            trap '' INT TERM; \
            if [ "$committed" -eq 1 ]; then \
                echo "新版后台服务已部署，收尾阶段收到中断信号，请等待版本握手校验" >&2; \
                exit "$sig_rc"; \
            fi; \
            if [ "$in_bootstrap" -eq 1 ] && launchctl print \(qLabel) >/dev/null 2>&1; then \
                committed=1; \
                in_critical=0; \
                in_bootstrap=0; \
                echo "新版后台服务已部署，收尾阶段收到中断信号，请等待版本握手校验" >&2; \
                exit "$sig_rc"; \
            fi; \
            if [ "$in_recover_old" -eq 1 ]; then \
                in_recover_old=0; \
                in_critical=0; \
                if launchctl print \(qLabel) >/dev/null 2>&1; then \
                    echo "旧后台服务停止超时，恢复过程中收到中断信号，但旧版服务已恢复注册" >&2; \
                else \
                    echo "旧后台服务停止超时，恢复旧版服务注册过程中被中断而未能自动恢复，请点击「重装后台服务」或卸载后重装" >&2; \
                fi; \
                exit "$sig_rc"; \
            fi; \
            if [ "$in_critical" -eq 1 ]; then \
                rollback_and_fail "$sig_rc" "安装/更新过程被中断，"; \
            fi; \
            exit "$sig_rc"; \
        }; \
        trap cleanup_exit EXIT; \
        trap 'on_signal 130 $?' INT; \
        trap 'on_signal 143 $?' TERM; \
        set +e; \
        if [ "$pending_sig_rc" -eq 0 ] && (trap '' INT TERM; exec mkdir \(qLock) 2>/dev/null); then \
            lock_held=1; \
            if printf '%s\\n' "$$" > \(qLockOwner) 2>/dev/null; then wrote_owner=1; fi; \
        fi; \
        acquiring_lock=0; \
        set -e; \
        if [ "$pending_sig_rc" -ne 0 ]; then \
            exit "$pending_sig_rc"; \
        fi; \
        if [ "$lock_held" -eq 0 ]; then \
            \(lockBusy); \
        fi; \
        if [ -e \(qBakBin) ] || [ -L \(qBakBin) ]; then prev_bak_bin=1; fi; \
        if [ -e \(qBakPlist) ] || [ -L \(qBakPlist) ]; then prev_bak_plist=1; fi; \
        if [ "$prev_bak_bin" -eq 1 ]; then cur_bak_bin=\(qBakBin).tx.$$; else cur_bak_bin=\(qBakBin); fi; \
        if [ "$prev_bak_plist" -eq 1 ]; then cur_bak_plist=\(qBakPlist).tx.$$; else cur_bak_plist=\(qBakPlist); fi; \
        mkdir -p \(qDstDir); \
        rm -f \(qStagedBin) \(qStagedPlist); \
        if ! (cp \(qSrcBin) \(qStagedBin) && chown root:wheel \(qStagedBin) && chmod 755 \(qStagedBin)); then \
            cleanup_staged; \
            echo "复制新版后台组件失败（请先将 CN-WoW Patcher.app 拖入「应用程序」文件夹，勿在下载/桌面目录直接运行；原服务未受影响）" >&2; \
            exit 1; \
        fi; \
        if [ -z \(qSha) ] || [ "$(shasum -a 256 \(qStagedBin) | awk '{print $1}')" != \(qSha) ]; then \
            cleanup_staged; \
            echo "后台组件 SHA-256 校验不匹配（若曾执行过带 --deep 的 codesign 放行命令，请重新解压覆盖 .app 后仅运行不带 --deep 的放行命令；原服务未受影响）" >&2; \
            exit 1; \
        fi; \
        if ! codesign --verify --strict \(qStagedBin) >/dev/null 2>&1; then \
            cleanup_staged; \
            echo "后台组件代码签名校验失败，请重新下载官方安装包（原服务未受影响）" >&2; \
            exit 1; \
        fi; \
        if ! (printf '%s' \(qPlistB64) | base64 -d > \(qStagedPlist) && chown root:wheel \(qStagedPlist) && chmod 644 \(qStagedPlist) && plutil -lint \(qStagedPlist) >/dev/null 2>&1); then \
            cleanup_staged; \
            echo "后台服务配置生成校验失败，已中止（原服务未受影响）" >&2; \
            exit 1; \
        fi; \
        if [ -f \(qDstBin) ]; then \
            own_bak_bin=1; \
            if ! cp -p \(qDstBin) "$cur_bak_bin"; then \
                echo "备份旧版后台组件失败，已中止（原服务未受影响）" >&2; \
                exit 1; \
            fi; \
            had_old_bin=1; \
        fi; \
        if [ -f \(qPlist) ]; then \
            own_bak_plist=1; \
            if ! cp -p \(qPlist) "$cur_bak_plist"; then \
                echo "备份旧版后台配置失败，已中止（原服务未受影响）" >&2; \
                exit 1; \
            fi; \
            had_old_plist=1; \
        fi; \
        try_stop_helpers() { \
            launchctl bootout \(qLabel) 2>/dev/null || true; \
            i=0; \
            while [ $i -lt 30 ]; do \
                if ! launchctl print \(qLabel) >/dev/null 2>&1 \
                    && ! pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 \
                    && ! pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then return 0; fi; \
                if [ $i -eq 4 ]; then \
                    launchctl bootout \(qLabel) 2>/dev/null || true; \
                    pkill -u 0 -x com.cnwow.patcher.helper 2>/dev/null || true; \
                    pkill -u 0 -x cnwow-helper 2>/dev/null || true; \
                elif [ $i -eq 12 ]; then \
                    launchctl bootout \(qLabel) 2>/dev/null || true; \
                    pkill -9 -u 0 -x com.cnwow.patcher.helper 2>/dev/null || true; \
                    pkill -9 -u 0 -x cnwow-helper 2>/dev/null || true; \
                fi; \
                sleep 0.1; \
                i=$((i + 1)); \
            done; \
            if launchctl print \(qLabel) >/dev/null 2>&1 \
                || pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 \
                || pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then \
                return 1; \
            fi; \
            return 0; \
        }; \
        if launchctl print \(qLabel) >/dev/null 2>&1; then had_old_svc=1; fi; \
        in_critical=1; \
        if ! try_stop_helpers; then \
            svc_still_reg=0; \
            proc_still_alive=0; \
            if launchctl print \(qLabel) >/dev/null 2>&1; then svc_still_reg=1; fi; \
            if pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 \
                || pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then proc_still_alive=1; fi; \
            if [ "$had_old_svc" -eq 1 ] && [ "$svc_still_reg" -eq 0 ] && [ "$proc_still_alive" -eq 1 ]; then \
                sleep 0.2; \
                proc_still_alive=0; \
                if pgrep -u 0 -x com.cnwow.patcher.helper >/dev/null 2>&1 \
                    || pgrep -u 0 -x cnwow-helper >/dev/null 2>&1; then proc_still_alive=1; fi; \
            fi; \
            if [ "$had_old_svc" -eq 1 ] && [ "$svc_still_reg" -eq 0 ]; then \
                in_recover_old=1; \
                in_critical=0; \
                if [ "$proc_still_alive" -eq 0 ] && [ "$had_old_bin" -eq 1 ] && [ "$had_old_plist" -eq 1 ]; then \
                    if launchctl bootstrap system \(qPlist) >/dev/null 2>&1 \
                        && launchctl print \(qLabel) >/dev/null 2>&1; then \
                        trap '' INT TERM; \
                        in_recover_old=0; \
                        echo "旧后台服务停止超时，已自动回滚并恢复旧版服务" >&2; \
                    else \
                        trap '' INT TERM; \
                        in_recover_old=0; \
                        echo "旧后台服务停止超时，且原服务注册已注销后未能自动恢复，请点击「重装后台服务」或卸载后重装" >&2; \
                    fi; \
                else \
                    trap '' INT TERM; \
                    in_recover_old=0; \
                    echo "旧后台服务进程未能停止，且原服务注册已注销而未能自动恢复，请待旧进程退出后点击「重装后台服务」或卸载后重装" >&2; \
                fi; \
            elif [ "$svc_still_reg" -eq 1 ]; then \
                trap '' INT TERM; \
                in_critical=0; \
                echo "旧后台服务未能停止，已中止操作（原服务注册未丢失）" >&2; \
            else \
                trap '' INT TERM; \
                in_critical=0; \
                echo "旧后台服务进程未能停止，已中止操作" >&2; \
            fi; \
            exit 1; \
        fi; \
        if ! mv -f \(qStagedBin) \(qDstBin); then \
            rollback_and_fail 1; \
        fi; \
        if ! mv -f \(qStagedPlist) \(qPlist); then \
            rollback_and_fail 1; \
        fi; \
        in_bootstrap=1; \
        if ! launchctl bootstrap system \(qPlist); then \
            in_bootstrap=0; \
            rollback_and_fail 1; \
        fi; \
        committed=1; \
        in_bootstrap=0; \
        in_critical=0
        """
    }

    static func makeLaunchDaemonPlistXML() -> String {
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>Label</key>
            <string>\(kLaunchDaemonLabel)</string>
            <key>ProgramArguments</key>
            <array>
                <string>\(kPrivilegedHelperPath)</string>
                <string>--daemon</string>
            </array>
            <key>RunAtLoad</key>
            <true/>
            <key>KeepAlive</key>
            <true/>
            <key>ProcessType</key>
            <string>Interactive</string>
            <key>AssociatedBundleIdentifiers</key>
            <array>
                <string>com.cnwow.patcher.mac</string>
            </array>
        </dict>
        </plist>
        """
    }

    static func runAdminScript(_ shellCmd: String, completion: @escaping (Bool, String) -> Void) {
        let escaped = shellCmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", script]
            let errPipe = Pipe()
            p.standardError = errPipe
            do {
                try p.run()
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                let err = String(data: errData, encoding: .utf8)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                DispatchQueue.main.async { completion(p.terminationStatus == 0, err) }
            } catch {
                DispatchQueue.main.async { completion(false, error.localizedDescription) }
            }
        }
    }
}
