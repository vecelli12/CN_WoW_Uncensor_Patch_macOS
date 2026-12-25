import Cocoa
import QuartzCore
import SwiftUI

// MARK: - View Model Bridging AppDelegate State to Scheme C SwiftUI Views
struct InstanceCardItem: Identifiable, Equatable {
    let id: UInt64
    let ordinal: Int
    let flavor: String
    let flavorLabel: String
    let launchTime: String
    let stateBadge: String
    let stateTone: StatusTone
    let extraBadge: String?
    let extraTone: StatusTone
    let detail: String
    let isStale: Bool
}

extension Notification.Name {
    static let cnwowFocusLogSearch = Notification.Name("CNWoWFocusLogSearch")
}

final class PatcherViewModel: ObservableObject {
    @Published var state = HelperState()
    @Published var controls = DaemonControlsState(
        primaryAction: .install,
        buttonTitle: "安装后台服务",
        buttonEnabled: true,
        menuDaemonTitle: "安装后台服务（一次授权，后续免密）",
        menuDaemonEnabled: true,
        menuUninstallHidden: true,
        menuUninstallEnabled: true
    )
    @Published var isSocketOpen = false
    @Published var registrationStatus: LegacyDaemonRegistrationStatus = .unknown
    @Published var sipText = "SIP：检测中…"
    @Published var sipTone: StatusTone = .gray
    @Published var helperText = "后台服务：未连接"
    @Published var helperTone: StatusTone = .orange
    @Published var bnetRunning = false
    @Published var statusText = "等待后台服务启动…"
    @Published var statusTone: StatusTone = .orange
    @Published var statusPulse = false
    @Published var hintText = "完成后台服务安装后，点击「打开战网」，首次识别后请按提示重开游戏"
    @Published var hintTone: HintTone = .muted
    @Published var showPermActions = false
    @Published var externalWoWVolumes: [String] = []
    @Published var instanceCards: [InstanceCardItem] = []
    @Published var lastKnownCards: [InstanceCardItem] = []
    @Published var lastKnownUpdatedTime: String? = nil
    @Published var lastKnownCapTruncated = false
    @Published var lastKnownToggleEnabled: Bool? = nil
    @Published var showSIPGuide = false
    @Published var togglePendingLabel: String? = nil
    @Published var toggleFeedback: String? = nil
    @Published var copiedCmd: String? = nil
    @Published var logQuery = ""
    @Published var copiedDiag = false
    @Published var logEntries: [LogEntry] = []
    @Published var logLines: [String] = []
    @Published var titlebarHeight: CGFloat = 32
    @Published var maxWindowHeight: CGFloat = 680 // R29 C32: updated dynamically from screen visibleFrame

    // Action closures wired by AppDelegate
    var onToggleEnable: ((Bool) -> Void)?
    var onToggleFlip: (() -> Void)? // R38: shares single-source nextToggleTarget intent with tray menu
    var onOpenBattleNet: (() -> Void)?
    var onToggleDaemon: (() -> Void)?
    var onOpenLoginItems: (() -> Void)?
    var onOpenReleasesPage: (() -> Void)?
    var onOpenLogWindow: (() -> Void)?
    var onOpenFullDiskAccess: (() -> Void)?
    var onRevealHelperInFinder: (() -> Void)?
    var onCopyDiagnostics: (() -> String)?
    var onClearLogs: (() -> Void)?
    var onLayoutSizeChanged: (() -> Void)?

    /// R54: Show the Login Items shortcut (and hide redundant bottom-right Reinstall) when waiting for approval.
    var showsApprovalShortcut: Bool {
        !isSocketOpen && registrationStatus == .requiresApproval &&
            controls.primaryAction == .reinstall
    }

    var canToggleEnable: Bool {
        state.isControlsEnabled
    }

    /// M04: Honest VoiceOver toggle value distinguishing live enabled/paused vs disconnected cold/historical state.
    var toggleAccessibilityValue: String {
        if state.isConnected {
            return state.enabled ? "已启用" : "已暂停"
        }
        if let prev = lastKnownToggleEnabled {
            return prev ? "未连接（上次已启用）" : "未连接（上次已暂停）"
        }
        return "尚未连接"
    }

    /// R65: Strictly bind the tracking-cap warning to the exact snapshot being rendered
    /// (live snapshot when connected; lastKnownConnectedState when disconnected — never mix stale capTruncated with historical cards).
    var displayedCapTruncatedWarning: String? {
        if isSocketOpen || !instanceCards.isEmpty {
            guard state.capTruncated && state.negotiationState != .negotiatingV2 else { return nil }
            return "注意：已达追踪上限，部分运行窗口可能未完整列出"
        }
        guard !lastKnownCards.isEmpty && lastKnownCapTruncated else { return nil }
        return "注意：上次记录已达追踪上限，部分运行窗口可能未完整列出"
    }

    /// Single production commit point for connected display presentation (shared by AppDelegate and binding regression tests).
    func applyConnectedDisplay(_ ui: ConnectedDisplayModel) {
        helperText = ui.helperText
        helperTone = ui.helperTone
        statusText = ui.statusText
        statusTone = ui.statusTone
        statusPulse = ui.statusPulse
        hintText = ui.hintText
        hintTone = ui.hintTone
    }

    /// M07: Compute log window target origin only when opening for the first time / hidden or unreachable off-screen.
    /// Returns `nil` when the log window is already visible with enough usable overlap on any display so placement is preserved,
    /// while rescuing 1..48pt barely-peeking edge slivers (and on ⌘F, also rescuing placements whose top-left search bar lies off-screen).
    static func resolvedLogWindowOrigin(
        currentOrigin: CGPoint,
        logSize: CGSize,
        isVisible: Bool,
        mainFrame: CGRect,
        hostVisibleFrame: CGRect?,
        allVisibleFrames: [CGRect],
        requireSearchBarVisible: Bool = false
    ) -> CGPoint? {
        if isVisible {
            let currentRect = CGRect(origin: currentOrigin, size: logSize)
            let minUsableW = min(200.0, logSize.width * 0.4)
            let minUsableH = min(120.0, logSize.height * 0.3)
            let searchBarRect = CGRect(
                x: currentOrigin.x + 12.0,
                y: currentOrigin.y + max(0.0, logSize.height - 80.0),
                width: min(340.0, logSize.width * 0.55),
                height: min(48.0, logSize.height)
            )
            let minSearchW = min(120.0, searchBarRect.width * 0.5)
            let minSearchH = min(24.0, searchBarRect.height * 0.5)
            let isUsablyReachable = allVisibleFrames.contains { vis in
                let inter = vis.intersection(currentRect)
                guard !inter.isNull && inter.width >= minUsableW && inter.height >= minUsableH else {
                    return false
                }
                if requireSearchBarVisible {
                    let sInter = vis.intersection(searchBarRect)
                    return !sInter.isNull && sInter.width >= minSearchW && sInter.height >= minSearchH
                }
                return true
            }
            if isUsablyReachable {
                return nil
            }
        }
        var pt = mainFrame.origin
        pt.x += mainFrame.width + 12
        if let vis = hostVisibleFrame {
            if pt.x + logSize.width > vis.maxX {
                pt.x = mainFrame.minX - logSize.width - 12
            }
            let maxX = max(vis.minX, vis.maxX - logSize.width)
            let maxY = max(vis.minY, vis.maxY - logSize.height)
            pt.x = min(max(pt.x, vis.minX), maxX)
            pt.y = min(max(pt.y, vis.minY), maxY)
        }
        return pt
    }

    static func buildInstanceCards(from st: HelperState, timeZone: TimeZone = .current) -> [InstanceCardItem] {
        guard st.phase == .ready && st.hasInstanceSnapshots && st.negotiationState != .negotiatingV2 else {
            return []
        }
        return makeCards(from: st, forceHistorical: false, timeZone: timeZone)
    }

    static func buildHistoricalCards(from st: HelperState, timeZone: TimeZone = .current) -> [InstanceCardItem] {
        guard st.hasInstanceSnapshots && !st.instances.isEmpty else {
            return []
        }
        return makeCards(from: st, forceHistorical: true, timeZone: timeZone)
    }

    private static func makeCards(from st: HelperState, forceHistorical: Bool, timeZone: TimeZone) -> [InstanceCardItem] {
        // A stale snapshot can retain useful warnings, but no badge should imply live success.
        func cardTone(_ tone: StatusTone) -> StatusTone {
            st.isStateStale && tone == .green ? .gray : tone
        }

        var cards: [InstanceCardItem] = []
        for row in StatusFormatter.instanceRows(st) {
            let inst = row.instance
            let ord = row.ordinal
            let flavorLabel = StatusFormatter.instanceLabel(inst.flavor, index: row.visibleOrdinal, unknown: "未知端")
            let launchStr = StatusFormatter.formatShortClockTime(
                epochSeconds: inst.launchEpoch,
                includeSeconds: row.includeSeconds,
                timeZone: timeZone
            )

            if forceHistorical {
                let badge: String
                switch inst.state {
                case "active":         badge = "上次已验证"
                case "locked":         badge = "上次已锁定"
                case "paused":         badge = "上次已暂停"
                case "non_cn":         badge = "外服跳过"
                case "need_restart":   badge = "上次需重启"
                case "failed":         badge = "上次未命中"
                case "perm_denied":    badge = "上次权限受限"
                case "region_unknown": badge = "区服未知"
                default:               badge = "上次记录"
                }
                var detailParts: [String] = []
                if let tsText = StatusFormatter.formatInstanceTimestamp(inst, historical: true, compactCard: true, timeZone: timeZone) {
                    detailParts.append(tsText)
                }
                if inst.flavor == "retail", let rp = inst.retailPatch {
                    let rd = StatusFormatter.retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability)
                    if !rd.label.isEmpty { detailParts.append(rd.label) }
                }
                cards.append(InstanceCardItem(
                    id: inst.id,
                    ordinal: ord,
                    flavor: inst.flavor,
                    flavorLabel: flavorLabel,
                    launchTime: launchStr,
                    stateBadge: badge,
                    stateTone: .gray,
                    extraBadge: nil,
                    extraTone: .gray,
                    detail: detailParts.isEmpty ? "断连前的已知状态（待重新连接后刷新）" : detailParts.joined(separator: " · "),
                    isStale: true
                ))
                continue
            }

            let badge: String
            let tone: StatusTone
            var detailParts: [String] = []
            var extraBadge: String? = nil
            var extraTone: StatusTone = .green

            switch inst.state {
            case "active":
                badge = st.isStateStale ? "上次已验证" : "反和谐已验证"
                tone = .green
                if inst.flavor == "retail", let rp = inst.retailPatch {
                    let rd = StatusFormatter.retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability)
                    extraBadge = rd.label
                    // With multiple windows the headline is a summary, so scope this note to its row.
                    if rp == 2 && st.instances.count > 1 && !st.isStateStale {
                        detailParts.append(StatusFormatter.retailMissNote)
                    }
                    if rd.isProblem || rd.isUnknown {
                        extraTone = (rp == 3) ? .red : .orange
                    } else if rd.isFinalConfirmed {
                        extraTone = .green
                    } else {
                        extraTone = .gray // blue progress badge rendered specially
                    }
                }
                if let tsText = StatusFormatter.formatInstanceTimestamp(inst, historical: st.isStateStale, compactCard: true, timeZone: timeZone) {
                    detailParts.append(tsText)
                } else if !st.isStateStale {
                    detailParts.append("overrideArchive = 0")
                }
            case "locked":
                badge = "已锁定(未读回)"
                tone = .orange
                detailParts.append("默认值已写入，未读回 CVar 验证")
                if inst.flavor == "retail", let rp = inst.retailPatch {
                    let rd = StatusFormatter.retailPatchDetailV2(rp, coverage: inst.retailCoverage, stability: inst.retailStability)
                    extraBadge = rd.label
                    if rd.isProblem || rd.isUnknown {
                        extraTone = (rp == 3) ? .red : .orange
                    } else if rd.isFinalConfirmed {
                        extraTone = .green
                        if let tsText = StatusFormatter.formatInstanceTimestamp(inst, historical: st.isStateStale, compactCard: true, timeZone: timeZone) {
                            detailParts.append(tsText)
                        }
                    } else {
                        extraTone = .gray
                    }
                }
            case "need_restart":
                badge = "需重启"
                tone = .orange
                detailParts.append(StatusFormatter.restartDetailText(reason: inst.restartReason, persisted: inst.persisted, extraCachePending: inst.extraCachePending))
                if inst.restartReason == "new_build_calibrated" {
                    extraBadge = !inst.persisted ? "未保存" : (inst.extraCachePending ? "部分保存" : "已保存")
                    extraTone = inst.persisted && !inst.extraCachePending ? .green : .orange
                }
            case "calibrating":
                badge = "识别中"
                tone = .orange
                detailParts.append("正在识别当前游戏版本，请稍候…")
            case "pinning":
                badge = "锁定中"
                tone = .orange
                detailParts.append("共享内存直写锁定中…")
            case "failed":
                badge = "未命中"
                tone = .red
                detailParts.append("本次未能验证生效，请查看日志后重启游戏")
            case "perm_denied":
                badge = "权限受限"
                tone = .orange
                detailParts.append("读取 Config.wtf 被 macOS 拦截（外置盘/受保护目录）")
            case "region_unknown":
                badge = "区服未知"
                tone = .orange
                detailParts.append("未检测到区服配置，已安全跳过")
            case "paused":
                badge = "已暂停"
                tone = .orange
                detailParts.append("后台识别时反和谐处于暂停，保持原版")
            case "non_cn":
                badge = "外服跳过"
                tone = .green
                detailParts.append("非国服客户端，无需处理")
            case "partial":
                badge = "部分生效"
                tone = .orange
                detailParts.append("同端存在暂停进程")
            default:
                badge = "状态未知"
                tone = .orange
                detailParts.append("收到未识别的运行状态枚举")
            }

            cards.append(InstanceCardItem(
                id: inst.id,
                ordinal: ord,
                flavor: inst.flavor,
                flavorLabel: flavorLabel,
                launchTime: launchStr,
                stateBadge: badge,
                stateTone: cardTone(tone),
                extraBadge: extraBadge,
                extraTone: cardTone(extraTone),
                detail: detailParts.joined(separator: " · "),
                isStale: st.isStateStale
            ))
        }
        return cards
    }
}

// MARK: - Color Helpers Matching Scheme A Deep Tinted Obsidian Palette
private extension Color {
    static let cGreen  = Color(red: 0x38/255.0, green: 0xCF/255.0, blue: 0x82/255.0)
    static let cOrange = Color(red: 0xF0/255.0, green: 0x9C/255.0, blue: 0x42/255.0)
    static let cRed    = Color(red: 0xE6/255.0, green: 0x5A/255.0, blue: 0x5A/255.0)
    static let cGray   = Color(red: 0x78/255.0, green: 0x80/255.0, blue: 0x90/255.0)
    static let cBlue   = Color(red: 0x45/255.0, green: 0xAB/255.0, blue: 0xFF/255.0)
    static let cGold   = Color(red: 0xF5/255.0, green: 0xCA/255.0, blue: 0x52/255.0)

    static func tone(_ t: StatusTone) -> Color {
        switch t {
        case .green:  return .cGreen
        case .orange: return .cOrange
        case .red:    return .cRed
        case .gray:   return .cGray
        }
    }

    static func hint(_ t: HintTone) -> Color {
        switch t {
        case .orange: return Color(red: 0xF6/255.0, green: 0xB2/255.0, blue: 0x6B/255.0)
        case .gold:   return .cGold
        case .muted:  return Color.white.opacity(0.62)
        }
    }
}

// MARK: - Scheme A Deep Tinted Obsidian Backdrop Overlay (Zero-Bitmap GPU CALayer + Top Specular Sheen)
final class ObsidianGlassTintView: NSView {
    private let sheenLayer = CAGradientLayer()

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.backgroundColor = NSColor(srgbRed: 0x0E/255.0, green: 0x11/255.0, blue: 0x17/255.0, alpha: 0.80).cgColor
        sheenLayer.colors = [
            NSColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.055).cgColor,
            NSColor(srgbRed: 1, green: 1, blue: 1, alpha: 0.0).cgColor
        ]
        sheenLayer.startPoint = CGPoint(x: 0.5, y: 1.0)
        sheenLayer.endPoint = CGPoint(x: 0.5, y: 0.0)
        layer?.addSublayer(sheenLayer)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override var isOpaque: Bool { false }
    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override func layout() {
        super.layout()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        let sheenH = min(56.0, bounds.height)
        sheenLayer.frame = CGRect(x: 0, y: max(0, bounds.height - sheenH), width: bounds.width, height: sheenH)
        CATransaction.commit()
    }
}

// MARK: - Pulsing Status Dot (Zero-Macro CoreAnimation Layer for Standalone CLT Compatibility)
private final class PulseDotNSView: NSView {
    private let haloLayer = CAShapeLayer()
    private let coreLayer = CAShapeLayer()
    private var currentPulse = false
    private var currentNSColor: NSColor = .systemGray

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer?.masksToBounds = false
        haloLayer.isHidden = true
        layer?.addSublayer(haloLayer)
        layer?.addSublayer(coreLayer)
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) not supported") }

    override func layout() {
        super.layout()
        let cx = bounds.midX
        let cy = bounds.midY
        let coreR: CGFloat = 4.5
        let haloR: CGFloat = 4.8
        haloLayer.frame = CGRect(x: cx - haloR, y: cy - haloR, width: haloR * 2, height: haloR * 2)
        haloLayer.path = CGPath(ellipseIn: haloLayer.bounds, transform: nil)
        coreLayer.frame = CGRect(x: cx - coreR, y: cy - coreR, width: coreR * 2, height: coreR * 2)
        coreLayer.path = CGPath(ellipseIn: coreLayer.bounds, transform: nil)
    }

    func configure(color: NSColor, pulse: Bool) {
        currentNSColor = color
        coreLayer.fillColor = color.cgColor
        haloLayer.fillColor = color.withAlphaComponent(0.45).cgColor
        if pulse != currentPulse {
            currentPulse = pulse
            haloLayer.removeAnimation(forKey: "pulse")
            if pulse {
                haloLayer.isHidden = false
                let scale = CABasicAnimation(keyPath: "transform.scale")
                scale.fromValue = 1.0
                scale.toValue = 2.0
                let opacity = CABasicAnimation(keyPath: "opacity")
                opacity.fromValue = 0.72
                opacity.toValue = 0.0
                let group = CAAnimationGroup()
                group.animations = [scale, opacity]
                group.duration = 1.6
                group.repeatCount = .infinity
                group.timingFunction = CAMediaTimingFunction(name: .easeOut)
                group.isRemovedOnCompletion = false
                haloLayer.add(group, forKey: "pulse")
            } else {
                haloLayer.isHidden = true
            }
        }
    }
}

private struct PulsingDotView: NSViewRepresentable {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let tone: StatusTone
    let pulse: Bool

    private static func nsColor(for tone: StatusTone) -> NSColor {
        switch tone {
        case .green:  return NSColor(red: 0x38/255.0, green: 0xCF/255.0, blue: 0x82/255.0, alpha: 1.0)
        case .orange: return NSColor(red: 0xF0/255.0, green: 0x9C/255.0, blue: 0x42/255.0, alpha: 1.0)
        case .red:    return NSColor(red: 0xE6/255.0, green: 0x5A/255.0, blue: 0x5A/255.0, alpha: 1.0)
        case .gray:   return NSColor(red: 0x78/255.0, green: 0x80/255.0, blue: 0x90/255.0, alpha: 1.0)
        }
    }

    func makeNSView(context: Context) -> PulseDotNSView {
        let v = PulseDotNSView(frame: NSRect(x: 0, y: 0, width: 14, height: 14))
        v.configure(color: Self.nsColor(for: tone), pulse: pulse && !reduceMotion)
        return v
    }

    func updateNSView(_ nsView: PulseDotNSView, context: Context) {
        nsView.configure(color: Self.nsColor(for: tone), pulse: pulse && !reduceMotion)
    }
}

// MARK: - Scheme C Compact Control Center Main View (444pt Native macOS 14 Vibrancy, R29 Scroll-Safe)
struct ControlCenterView: View {
    @ObservedObject var model: PatcherViewModel

    private var needsMiddleScroll: Bool {
        // R29 C32: Always enable middle ScrollView when height budget is tight (< 580pt) or tall content is active,
        // while keeping 0-2 instances on standard displays (maxWindowHeight >= 580pt) compact without scrollbars.
        let visibleCardsCount = !model.instanceCards.isEmpty
            ? model.instanceCards.count
            : (!model.isSocketOpen ? model.lastKnownCards.count : 0)
        if model.maxWindowHeight < 580 { return true }
        if visibleCardsCount >= 3 { return true }
        if model.showSIPGuide { return true }
        if visibleCardsCount >= 1 && (model.showPermActions || !model.externalWoWVolumes.isEmpty) { return true }
        return false
    }

    @ViewBuilder
    private var middleContent: some View {
        VStack(alignment: .leading, spacing: 12) {
            // 1. Master Control Hero Card (Status + Master Switch + Dynamic Per-Instance Cards)
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .center, spacing: 8) {
                    PulsingDotView(tone: model.statusTone, pulse: model.statusPulse)
                        .frame(width: 14, height: 14)
                    Text("反和谐守护状态")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(.white.opacity(0.68))
                    Spacer()
                    HStack(spacing: 6) {
                        Text(model.togglePendingLabel ?? (model.state.enabled ? "反和谐" : "已暂停"))
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(model.togglePendingLabel != nil ? .cGold : (model.state.enabled ? .cGreen : .cOrange))
                        Toggle("", isOn: Binding(
                            get: { model.state.enabled },
                            set: { newVal in
                                if let onFlip = model.onToggleFlip {
                                    onFlip()
                                } else {
                                    model.onToggleEnable?(newVal)
                                }
                            }
                        ))
                        .toggleStyle(.switch)
                        .controlSize(.small)
                        .labelsHidden()
                        .disabled(!model.canToggleEnable)
                        .accessibilityLabel("反和谐总开关")
                        .accessibilityValue(model.toggleAccessibilityValue)
                        .help("一键暂停或启用反和谐（仅影响后台此后新识别的游戏窗口，已接管窗口保持现状，无需卸载后台服务）")
                    }
                }

                Text(model.statusText)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(.white.opacity(0.97))
                    .fixedSize(horizontal: false, vertical: true)

                // Dynamic Per-Instance Cards (Protocol v2)
                if !model.instanceCards.isEmpty {
                    Divider().background(Color.white.opacity(0.10))
                    VStack(spacing: 6) {
                        ForEach(model.instanceCards) { card in
                            instanceCardRow(card)
                        }
                    }
                } else if !model.isSocketOpen && !model.lastKnownCards.isEmpty {
                    Divider().background(Color.white.opacity(0.10))
                    VStack(alignment: .leading, spacing: 6) {
                        if let ts = model.lastKnownUpdatedTime {
                            Text("断连前的窗口记录（\(ts)）")
                                .font(.system(size: 10.5))
                                .foregroundColor(.white.opacity(0.54))
                        }
                        ForEach(model.lastKnownCards) { card in
                            instanceCardRow(card)
                        }
                    }
                } else if model.state.isLegacySummaryOnly && model.state.gameRunning {
                    HStack(spacing: 6) {
                        Image(systemName: "info.circle.fill")
                            .font(.system(size: 11))
                            .foregroundColor(.cOrange)
                        Text("当前连接旧版后台，仅有总体状态（更新后台后可查看逐窗口明细）")
                            .font(.system(size: 11))
                            .foregroundColor(Color(red: 0xF6/255.0, green: 0xB2/255.0, blue: 0x6B/255.0))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.cOrange.opacity(0.12))
                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.cOrange.opacity(0.28), lineWidth: 1))
                    .cornerRadius(8)
                }

                if let capWarn = model.displayedCapTruncatedWarning {
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 11))
                            .foregroundColor(.cOrange)
                        Text(capWarn)
                            .font(.system(size: 11))
                            .foregroundColor(Color(red: 0xF6/255.0, green: 0xB2/255.0, blue: 0x6B/255.0))
                    }
                }
            }
            .padding(14)
            .background(Color.white.opacity(0.068))
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(statusBorderColor.opacity(model.statusTone == .gray ? 0.16 : 0.36), lineWidth: 1)
            )
            .cornerRadius(12)
            .shadow(color: Color.black.opacity(0.22), radius: 4, x: 0, y: 1.5)

            // 2. Quick Telemetry Strip (All 4 Core Environment Facts Preserved)
            VStack(spacing: 8) {
                HStack(spacing: 8) {
                    Button(action: {
                        model.showSIPGuide.toggle()
                        model.onLayoutSizeChanged?()
                    }) {
                        HStack(spacing: 6) {
                            Circle().fill(Color.tone(model.sipTone)).frame(width: 7.5, height: 7.5)
                            Text(model.sipText)
                                .font(.system(size: 12, weight: .medium))
                                .foregroundColor(.white.opacity(0.90))
                                .lineLimit(1)
                            if model.sipTone != .green {
                                Image(systemName: model.showSIPGuide ? "chevron.up" : "chevron.down")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundColor(.white.opacity(0.60))
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    .help("点击展开或收起 Apple Silicon SIP 恢复模式引导")

                    Spacer(minLength: 8)

                    HStack(spacing: 6) {
                        Circle().fill(Color.tone(model.helperTone)).frame(width: 7.5, height: 7.5)
                        Text(model.helperText)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(.white.opacity(0.90))
                            .lineLimit(1)
                    }
                }

                Divider().background(Color.white.opacity(0.10))

                HStack(spacing: 8) {
                    HStack(spacing: 6) {
                        Circle().fill(model.bnetRunning ? Color.cGreen : Color.cGray).frame(width: 7.5, height: 7.5)
                        Text(model.bnetRunning ? "战网：运行中" : "战网：未运行")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(.white.opacity(0.90))
                    }
                    Spacer()
                    Text("支持：国服正式服 / 无限服")
                        .font(.system(size: 11.5))
                        .foregroundColor(.white.opacity(0.58))
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(Color.white.opacity(0.048))
            .overlay(RoundedRectangle(cornerRadius: 11).stroke(Color.white.opacity(0.10), lineWidth: 1))
            .cornerRadius(11)

            // 3. Collapsible Apple Silicon 4-Step SIP Guide (Zero-Friction Onboarding)
            if model.showSIPGuide {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Label("SIP 调试放行引导（Apple Silicon）", systemImage: "shield.lefthalf.filled")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(.white.opacity(0.92))
                        Spacer()
                        Button("收起") {
                            model.showSIPGuide = false
                            model.onLayoutSizeChanged?()
                        }
                        .buttonStyle(.plain)
                        .font(.system(size: 11))
                        .foregroundColor(.white.opacity(0.55))
                    }

                    VStack(alignment: .leading, spacing: 4) {
                        ForEach(SIPGuide.appleSiliconSteps, id: \.self) { step in
                            Text(step)
                                .font(.system(size: 11.5))
                                .foregroundColor(.white.opacity(0.78))
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    Text(SIPGuide.securityNote)
                        .font(.system(size: 11))
                        .foregroundColor(.white.opacity(0.52))
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 8) {
                        copyCmdButton(title: "复制放行命令", cmd: SIPGuide.enableDebugCommand, primary: true)
                        copyCmdButton(title: "复制还原命令", cmd: SIPGuide.restoreDefaultCommand, primary: false)
                    }
                }
                .padding(12)
                .background(Color.cRed.opacity(0.08))
                .overlay(RoundedRectangle(cornerRadius: 11).stroke(Color.cRed.opacity(0.28), lineWidth: 1))
                .cornerRadius(11)
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Integrated Titlebar Header — vertically centered on the exact macOS traffic-light centerline
            HStack(spacing: 6) {
                Spacer()
                Text("CN-WoW Patcher")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(.white.opacity(0.93))
                Text(kAppVersion)
                    .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                    .foregroundColor(.white.opacity(0.72))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(Color.white.opacity(0.09))
                    .overlay(Capsule().stroke(Color.white.opacity(0.08), lineWidth: 0.75))
                    .clipShape(Capsule())
                Spacer()
            }
            .frame(height: model.titlebarHeight)
            .fixedSize(horizontal: false, vertical: true)
            .layoutPriority(1)

            VStack(alignment: .leading, spacing: 12) {
                // Scroll-safe middle section (compact without scrollbars for 0-2 instances on regular screens;
            // layout-driven ScrollView for low heights / tall states so bottom controls are NEVER clipped, R29 C32)
            if needsMiddleScroll {
                ScrollView(.vertical, showsIndicators: true) {
                    middleContent
                        .padding(.trailing, 4)
                }
                .frame(minHeight: 60)
                .layoutPriority(0)
            } else {
                middleContent
                    .fixedSize(horizontal: false, vertical: true)
                    .layoutPriority(0)
            }

            // 4. Primary Action Row (Battle.net CTA + Log Button — ALWAYS visible)
            HStack(spacing: 8) {
                Button(action: { model.onOpenBattleNet?() }) {
                    HStack(spacing: 6) {
                        Image(systemName: model.bnetRunning ? "arrow.up.forward.app.fill" : "play.fill")
                            .font(.system(size: 12.5, weight: .semibold))
                        Text(model.bnetRunning ? "切换到战网" : "打开战网")
                            .font(.system(size: 14, weight: .semibold))
                    }
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
                    .background(
                        LinearGradient(
                            colors: [Color(red: 0x06/255.0, green: 0x5D/255.0, blue: 0xB6/255.0),
                                     Color(red: 0x00/255.0, green: 0x49/255.0, blue: 0x98/255.0)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.white.opacity(0.24), lineWidth: 0.75))
                    .cornerRadius(10)
                    .shadow(color: Color(red: 0x00/255.0, green: 0x49/255.0, blue: 0x98/255.0).opacity(0.34), radius: 5, x: 0, y: 2)
                }
                .buttonStyle(.plain)

                Button(action: { model.onOpenLogWindow?() }) {
                    HStack(spacing: 5) {
                        Image(systemName: "doc.text")
                            .font(.system(size: 12))
                        Text("日志")
                            .font(.system(size: 12.5, weight: .medium))
                    }
                    .foregroundColor(.white.opacity(0.90))
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color.white.opacity(0.09))
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.white.opacity(0.13), lineWidth: 1))
                    .cornerRadius(10)
                }
                .buttonStyle(.plain)
            }
            .fixedSize(horizontal: false, vertical: true)
            .layoutPriority(1)

            // 5. Dynamic Bottom Hint (also hosts zero-bounce toggle feedback in the same 1-line slot) + External-Drive / TCC Action Buttons
            VStack(alignment: .leading, spacing: 6) {
                Text(model.toggleFeedback ?? model.hintText)
                    .font(.system(size: 11.5, weight: model.toggleFeedback != nil ? .medium : .regular))
                    .foregroundColor(model.toggleFeedback != nil ? .cGold.opacity(0.95) : .hint(model.hintTone))
                    .fixedSize(horizontal: false, vertical: true)

                if model.showsApprovalShortcut {
                    Button(action: { model.onOpenLoginItems?() }) {
                        Label("打开系统登录项设置", systemImage: "gearshape")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundColor(Color(red: 0xF6/255.0, green: 0xB2/255.0, blue: 0x6B/255.0))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(Color.cOrange.opacity(0.16))
                            .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.cOrange.opacity(0.35), lineWidth: 1))
                            .cornerRadius(6)
                    }
                    .buttonStyle(.plain)
                }

                if model.showPermActions || !model.externalWoWVolumes.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        if !model.showPermActions && !model.externalWoWVolumes.isEmpty {
                            Text("检测到外置盘常见目录游戏，如遇权限拦截可按需放行：")
                                .font(.system(size: 11))
                                .foregroundColor(.white.opacity(0.55))
                        }
                        HStack(spacing: 8) {
                            Button(action: { model.onOpenFullDiskAccess?() }) {
                                Label("打开权限设置", systemImage: "lock.open.display")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundColor(Color(red: 0xF6/255.0, green: 0xB2/255.0, blue: 0x6B/255.0))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.cOrange.opacity(0.16))
                                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.cOrange.opacity(0.35), lineWidth: 1))
                                    .cornerRadius(6)
                            }
                            .buttonStyle(.plain)

                            Button(action: { model.onRevealHelperInFinder?() }) {
                                Label("在 Finder 定位后台", systemImage: "folder")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundColor(.white.opacity(0.84))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(Color.white.opacity(0.08))
                                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.white.opacity(0.14), lineWidth: 1))
                                    .cornerRadius(6)
                            }
                            .buttonStyle(.plain)
                            .help("在 Finder 中高亮后台程序，可直接拖入「完全磁盘访问权限」列表")
                        }
                    }
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .layoutPriority(1)

            // 6. Compact Footer (Trust Anchor + Releases Page + Daemon Maintenance Button — ALWAYS visible)
            VStack(spacing: 10) {
                Divider().background(Color.white.opacity(0.10))
                HStack(alignment: .center, spacing: 6) {
                    Text("纯内存生效 · 不改暴雪文件 · 开机静默待命")
                        .font(.system(size: 10.5))
                        .foregroundColor(.white.opacity(0.55))
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                    Spacer(minLength: 4)
                    Button(action: { model.onOpenReleasesPage?() }) {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.up.right.square")
                                .font(.system(size: 10.5))
                            Text("打开发布页")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .foregroundColor(.white.opacity(0.90))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(Color.white.opacity(0.09))
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.white.opacity(0.13), lineWidth: 1))
                        .cornerRadius(7)
                    }
                    .buttonStyle(.plain)
                    .help("在浏览器中打开 GitHub Releases 发布页查看版本更新")

                    if !model.showsApprovalShortcut {
                        Button(action: { model.onToggleDaemon?() }) {
                            Text(model.controls.buttonTitle)
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundColor(model.controls.buttonEnabled ? .white.opacity(0.90) : .white.opacity(0.42))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 5)
                                .background(Color.white.opacity(model.controls.buttonEnabled ? 0.09 : 0.04))
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.white.opacity(0.13), lineWidth: 1))
                                .cornerRadius(7)
                        }
                        .buttonStyle(.plain)
                        .disabled(!model.controls.buttonEnabled)
                    }
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .layoutPriority(1)
            }
            .padding(.horizontal, 16)
            .padding(.top, 6)
            .padding(.bottom, 14)
        }
        .frame(width: 444)
        .frame(maxHeight: model.maxWindowHeight)
        .preferredColorScheme(.dark)
    }

    private var statusBorderColor: Color {
        switch model.statusTone {
        case .green:  return .cGreen
        case .orange: return .cOrange
        case .red:    return .cRed
        case .gray:   return .white
        }
    }

    private func instanceCardRow(_ card: InstanceCardItem) -> some View {
        let isRetail = (card.flavor == "retail")
        let flavorBg = isRetail ? Color.cBlue.opacity(0.18) : Color.cOrange.opacity(0.18)
        let flavorFg = isRetail ? Color(red: 0x88/255.0, green: 0xCC/255.0, blue: 0xFF/255.0)
                                : Color(red: 0xF7/255.0, green: 0xCE/255.0, blue: 0x7A/255.0)
        return VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                if card.isStale {
                    Text("上次状态")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundColor(.cOrange)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1.5)
                        .background(Color.cOrange.opacity(0.16))
                        .cornerRadius(4)
                }
                Text(card.flavorLabel)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(flavorFg)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(flavorBg)
                    .cornerRadius(5)
                Text("\(card.launchTime) 启动")
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundColor(.white.opacity(0.54))
                Spacer(minLength: 4)
                pillBadge(card.stateBadge, color: .tone(card.stateTone))
            }
            if let extra = card.extraBadge {
                let eColor: Color = (card.extraTone == .gray && !card.isStale) ? .cBlue : .tone(card.extraTone)
                HStack(alignment: .center, spacing: 6) {
                    pillBadge(extra, color: eColor)
                    if !card.detail.isEmpty {
                        Text(card.detail)
                            .font(.system(size: 11))
                            .foregroundColor(.white.opacity(0.74))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else if !card.detail.isEmpty {
                Text(card.detail)
                    .font(.system(size: 11))
                    .foregroundColor(.white.opacity(0.74))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.black.opacity(0.30))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.white.opacity(0.09), lineWidth: 1))
        .cornerRadius(8)
    }

    private func pillBadge(_ title: String, color: Color) -> some View {
        Text(title)
            .font(.system(size: 10.5, weight: .medium))
            .foregroundColor(color)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(color.opacity(0.16))
            .overlay(Capsule().stroke(color.opacity(0.34), lineWidth: 0.75))
            .clipShape(Capsule())
    }

    private func copyCmdButton(title: String, cmd: String, primary: Bool) -> some View {
        let isCopied = (model.copiedCmd == cmd)
        return Button(action: {
            let vm = model
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(cmd, forType: .string)
            vm.copiedCmd = cmd
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) { [weak vm] in
                if vm?.copiedCmd == cmd { vm?.copiedCmd = nil }
            }
        }) {
            Label(isCopied ? "已复制" : title, systemImage: isCopied ? "checkmark" : "doc.on.doc")
                .font(.system(size: 11, weight: .medium))
                .foregroundColor(primary ? .white : .white.opacity(0.82))
                .padding(.horizontal, 9)
                .padding(.vertical, 5)
                .background(primary ? Color.cBlue.opacity(0.32) : Color.white.opacity(0.08))
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(primary ? Color.cBlue.opacity(0.50) : Color.white.opacity(0.14), lineWidth: 1))
                .cornerRadius(7)
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Color-Coded Searchable Log & Anonymized Diagnostics Window View
struct LogWindowView: View {
    @ObservedObject var model: PatcherViewModel
    @FocusState private var searchFocused: Bool

    private var sourceEntries: [LogEntry] {
        if !model.logEntries.isEmpty { return model.logEntries }
        return model.logLines.enumerated().map { LogEntry(id: UInt64($0.offset + 1), text: $0.element) }
    }

    private var filteredEntries: [LogEntry] {
        let q = model.logQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return sourceEntries }
        return sourceEntries.filter { $0.text.localizedCaseInsensitiveContains(q) }
    }

    static func colorForLine(_ line: String) -> Color {
        if line.contains("[错误]") || line.contains("失败") || line.contains("拒绝") {
            return Color(red: 0xF8/255.0, green: 0x8B/255.0, blue: 0x8B/255.0)
        }
        if line.contains("[警告]") || line.contains("权限") || line.contains("需重启") ||
            line.contains("未落盘") || line.contains("未保存") || line.contains("部分保存") {
            return Color(red: 0xF6/255.0, green: 0xB2/255.0, blue: 0x6B/255.0)
        }
        if line.contains("已验证") || line.contains("已生效") || line.contains("握手校验通过") || line.contains("锁定成功") {
            return Color(red: 0x58/255.0, green: 0xDF/255.0, blue: 0x98/255.0)
        }
        if line.contains("[战网]") {
            return Color(red: 0xFF/255.0, green: 0xD7/255.0, blue: 0x00/255.0)
        }
        if line.contains("[系统]") || line.contains("[界面]") || line.contains("[更新]") {
            return Color(red: 0x7C/255.0, green: 0xC4/255.0, blue: 0xFF/255.0)
        }
        return Color.white.opacity(0.86)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11.5))
                        .foregroundColor(.white.opacity(0.5))
                    TextField("筛选日志关键字…", text: $model.logQuery)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12))
                        .foregroundColor(.white)
                        .focused($searchFocused)
                        .onExitCommand {
                            if !model.logQuery.isEmpty { model.logQuery = "" }
                        }
                    if !model.logQuery.isEmpty {
                        Button(action: { model.logQuery = "" }) {
                            Image(systemName: "xmark.circle.fill")
                                .accessibilityLabel("清除日志筛选")
                                .font(.system(size: 11))
                                .foregroundColor(.white.opacity(0.5))
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(Color.white.opacity(0.07))
                .cornerRadius(7)

                Button(action: {
                    let vm = model
                    if let report = vm.onCopyDiagnostics?() {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(report, forType: .string)
                        vm.copiedDiag = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak vm] in
                            vm?.copiedDiag = false
                        }
                    }
                }) {
                    Label(model.copiedDiag ? "已复制脱敏报告" : "复制脱敏诊断", systemImage: model.copiedDiag ? "checkmark" : "doc.on.clipboard")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(model.copiedDiag ? .cGreen : .white.opacity(0.9))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(model.copiedDiag ? Color.cGreen.opacity(0.16) : Color.cBlue.opacity(0.24))
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(model.copiedDiag ? Color.cGreen.opacity(0.4) : Color.cBlue.opacity(0.45), lineWidth: 1))
                        .cornerRadius(7)
                }
                .buttonStyle(.plain)
                .help("自动移除用户名、外置盘名、PID 与绝对内存地址后复制到剪贴板")

                Button(action: { model.onClearLogs?() }) {
                    Text("清空")
                        .font(.system(size: 11.5))
                        .foregroundColor(.white.opacity(0.75))
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(Color.white.opacity(0.07))
                        .cornerRadius(7)
                }
                .buttonStyle(.plain)
            }
            .padding(10)
            .background(Color(red: 0x17/255.0, green: 0x1A/255.0, blue: 0x22/255.0))

            Divider().background(Color.white.opacity(0.10))

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 3) {
                        ForEach(filteredEntries) { entry in
                            Text(entry.text)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundColor(Self.colorForLine(entry.text))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                                .id(entry.id)
                        }
                    }
                    .padding(12)
                }
                .background(Color(red: 0x10/255.0, green: 0x12/255.0, blue: 0x18/255.0))
                .onChange(of: sourceEntries.last?.id) {
                    if model.logQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, let lastID = filteredEntries.last?.id {
                        proxy.scrollTo(lastID, anchor: .bottom)
                    }
                }
            }
        }
        .frame(minWidth: 560, minHeight: 340)
        .preferredColorScheme(.dark)
        .onReceive(NotificationCenter.default.publisher(for: .cnwowFocusLogSearch)) { _ in
            searchFocused = true
        }
    }
}
