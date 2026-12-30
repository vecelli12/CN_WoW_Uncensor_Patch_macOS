import Foundation

// MARK: - Official Release Links (Zero Outbound Network / Zero URLSession)
enum ReleaseLinks {
    static let releasesPageURL = "https://github.com/vecelli12/CN_WoW_Uncensor_Patch_macOS/releases"
}

// MARK: - Apple Silicon SIP Recovery Guide (Pure Data)
enum SIPGuide {
    static let enableDebugCommand = "csrutil enable --without debug"
    static let restoreDefaultCommand = "csrutil enable"
    static let securityNote = "仅放行调试限制以便后台读写游戏内存，系统文件保护、内核扩展与其余 SIP 防护保持完整开启。"
    static let appleSiliconSteps: [String] = [
        "1. 将 Mac 完全关机，然后长按电源键不放，直到屏幕出现「正在载入启动选项」",
        "2. 点选「选项」进入恢复模式，在顶部菜单栏打开「实用工具 → 终端」",
        "3. 输入并执行：csrutil enable --without debug（如需日后还原，执行 csrutil enable）",
        "4. 重启进入 macOS 后打开本软件，确认「SIP 调试：已放行」即可"
    ]
}

// MARK: - Anonymized Diagnostics Builder (Privacy-First, R28 C31/C35 Hardened)
enum DiagnosticsBuilder {
    /// Redacts user home paths (including spaces/apostrophes/Unicode), external volume names,
    /// all case/delimiter PID formats, and absolute 64-bit virtual addresses while preserving
    /// safe build UUID prefixes, small RVAs, error codes, and timestamps.
    static func sanitizeLogLine(_ line: String) -> String {
        var s = line
        let rules: [(String, String)] = [
            // 1. Slash-delimited path segments first (handles spaces, apostrophes, commas, quotes, Unicode inside folder/volume names)
            (#"/Users/[^/\r\n]+(?=/)"#, "/Users/<user>"),
            (#"/Volumes/[^/\r\n]+(?=/)"#, "/Volumes/<volume>"),
            // 2. R28 C44 fail-closed standalone /Users/<name> or /Volumes/<name> (no trailing slash):
            //    redacts strictly to EOL so commas/parens/equals inside arbitrary volume names can NEVER leak fragments.
            (#"/Users/[^/\r\n]+"#, "/Users/<user>"),
            (#"/Volumes/[^/\r\n]+"#, "/Volumes/<volume>"),
            // 3. Case-insensitive PID with space, '=', or ':' separator (e.g. PID 123, pid=123, PID=123, pid 123, pid:123)
            (#"(?i)\bpid\s*[=:]?\s*\d+"#, "PID=<redacted>"),
            // 3b. R73 backward-compat for legacy Chinese inner-PID error templates & task_for_pid(<pid>)
            //     (strictly scoped to known process-ID contexts so ordinary counts, timestamps, versions & kr codes stay intact)
            (#"(运行中进程|获取到进程)\s*\d+"#, "$1 <redacted>"),
            (#"(?i)\btask_for_pid\(\s*\d+\s*\)"#, "task_for_pid(<redacted>)"),
            // 4. 9+ hex digits (runtime virtual address like 0x104C40000 or 0x600001234000) -> 0x<addr>
            (#"0[xX][0-9a-fA-F]{9,}"#, "0x<addr>")
        ]
        for (pattern, replacement) in rules {
            if let regex = try? NSRegularExpression(pattern: pattern, options: []) {
                let range = NSRange(s.startIndex..<s.endIndex, in: s)
                s = regex.stringByReplacingMatches(in: s, options: [], range: range, withTemplate: replacement)
            }
        }
        return s
    }

    static func buildReport(
        state: HelperState,
        cachedLocalSIP: SIPDebugStatus?,
        daemonInstalled: Bool,
        macOSVersion: String,
        externalWoWDetected: Bool,
        recentLogs: [String],
        localBattleNetRunning: Bool? = nil,
        lastSeenHelperVersion: String = "",
        lastSeenHelperBuildState: HelperBuildState? = nil,
        lastSeenVersionRelation: DaemonVersionRelation? = nil,
        registrationStatus: LegacyDaemonRegistrationStatus = .unknown,
        isMaintenanceOperating: Bool = false,
        isMaintenanceVerifying: Bool = false,
        isNegotiationSyncTimedOut: Bool = false,
        repairActionTitle: String? = nil,
        lastConfirmedWorkerSeq: UInt64? = nil,
        lastConfirmedAt: Date? = nil,
        now: Date = Date(),
        timeZone: TimeZone = .current
    ) -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = timeZone
        fmt.dateFormat = "yyyy-MM-dd HH:mm:ss Z"
        let ts = fmt.string(from: now)

        let effSIP: SIPDebugStatus = state.isConnected ? state.sipStatus : (cachedLocalSIP ?? .unknown)
        let sipDesc: String
        switch effSIP {
        case .allowed:    sipDesc = "allowed"
        case .restricted: sipDesc = "restricted"
        case .unknown:    sipDesc = "unknown"
        }

        let phaseDesc: String
        switch state.phase {
        case .disconnected: phaseDesc = "disconnected"
        case .handshaking:  phaseDesc = "handshaking"
        case .ready:        phaseDesc = "ready"
        }

        let negDesc: String
        switch state.negotiationState {
        case .unnegotiated:  negDesc = "unnegotiated"
        case .negotiatingV2: negDesc = "negotiating_v2"
        case .v1Settled:     negDesc = "v1_settled"
        case .v2Ready:       negDesc = "v2_ready"
        case .incompatible:  negDesc = "incompatible"
        }

        let localBnetStr: String
        if let localBnet = localBattleNetRunning {
            localBnetStr = localBnet ? "running" : "stopped"
        } else {
            localBnetStr = "unknown"
        }

        // R36 & R36-P3: Strictly separate live business snapshot truth, READY-only pre-snapshot facts, and disconnected local/historical facts.
        let awaitingFirstBusinessSnapshot: Bool
        if state.isConnected {
            switch state.negotiationState {
            case .negotiatingV2, .incompatible, .unnegotiated:
                awaitingFirstBusinessSnapshot = true
            case .v2Ready:
                awaitingFirstBusinessSnapshot = !state.hasInstanceSnapshots
            case .v1Settled:
                awaitingFirstBusinessSnapshot = !state.hasReceivedLegacyState
            }
        } else {
            awaitingFirstBusinessSnapshot = false
        }

        let helperVerLine: String
        let statusFactsLine: String
        let freshnessLine: String
        let summaryText: String
        let effectiveSyncTimedOut = state.initialSyncTimedOut || isNegotiationSyncTimedOut
        if state.isConnected && !awaitingFirstBusinessSnapshot {
            let buildSuffix = " \(state.helperBuildDiagnosticLabel)"
            helperVerLine = "Helper Version: \(state.helperVersion.isEmpty ? "none" : state.helperVersion)\(buildSuffix) (relation=\(state.daemonVersionRelation))"
            // R42: Before v2 initial scan completes (wseq=0), bnet=0 is the helper's uninitialized default; report local detection explicitly.
            let bnetFact: String
            if state.hasAuthoritativeHelperBattleNet {
                bnetFact = "Battle.net (helper): \(state.bnetRunning ? "running" : "stopped")"
            } else if state.isStaleAfterScan {
                bnetFact = "Battle.net (local, helper stale): \(localBnetStr)"
            } else {
                bnetFact = "Battle.net (local, awaiting initial scan): \(localBnetStr)"
            }
            statusFactsLine = "SIP Debug: \(sipDesc) (helper) | Enabled: \(state.enabled ? "on" : "off") | \(bnetFact)"
            let syncTag = effectiveSyncTimedOut ? " | initial_sync_timed_out=yes" : ""
            freshnessLine = "Freshness: stale=\(state.isStateStale ? "yes" : "no")\(state.staleReason.isEmpty ? "" : " (\(state.staleReason))")\(syncTag) | wseq=\(state.workerTickSeq) | wage_ms=\(state.workerAgeMs)"
            if isMaintenanceOperating {
                // R61 connected maintenance guard: never point to disabled/hidden controls while deploy/uninstall runs.
                summaryText = "后台服务正在执行部署或卸载维护，请稍候完成后再操作"
            } else if isMaintenanceVerifying {
                summaryText = "后台服务已部署，正在等待连接与握手校验，请稍候"
            } else {
                summaryText = StatusFormatter.format(state, timeZone: timeZone).text
            }
        } else if state.isConnected {
            let buildSuffix = " \(state.helperBuildDiagnosticLabel)"
            helperVerLine = "Helper Version: \(state.helperVersion.isEmpty ? "none" : state.helperVersion)\(buildSuffix) (relation=\(state.daemonVersionRelation))"
            statusFactsLine = "SIP Debug: \(sipDesc) (helper_ready) | Enabled: \(state.enabled ? "on" : "off") (ready) | Battle.net (local, awaiting first snapshot): \(localBnetStr)"
            let reasonTag: String
            if effectiveSyncTimedOut {
                reasonTag = " (sync_timeout)"
            } else if !state.staleReason.isEmpty {
                reasonTag = " (\(state.staleReason))"
            } else if state.negotiationState == .incompatible {
                reasonTag = " (incompatible)"
            } else {
                reasonTag = ""
            }
            freshnessLine = "Freshness: awaiting_first_snapshot\(reasonTag) | initial_sync_timed_out=\(effectiveSyncTimedOut ? "yes" : "no") | wseq=none"
            if isMaintenanceOperating {
                // R61 connected maintenance guard: preserve sync-timeout fact while suppressing disabled/hidden actions.
                summaryText = effectiveSyncTimedOut
                    ? "上次同步超时，后台服务正在执行部署或卸载维护，请稍候完成后再操作"
                    : "后台服务正在执行部署或卸载维护，请稍候完成后再操作"
            } else if isMaintenanceVerifying {
                summaryText = effectiveSyncTimedOut
                    ? "上次同步超时，后台服务已部署，正在等待连接与握手校验，请稍候"
                    : "后台服务已部署，正在等待连接与握手校验，请稍候"
            } else if state.negotiationState == .negotiatingV2 && effectiveSyncTimedOut {
                // R66: Match the exact visible primary repair button name and respect read-only protection + local 5s verify timeout.
                if state.protocolIncompatible || state.isDaemonNewer || state.isDaemonVersionUnknown {
                    summaryText = "后台同步超时，且版本需核对（已只读保护，请使用配套版本）"
                } else {
                    let actionName: String
                    if let explicit = repairActionTitle, !explicit.isEmpty {
                        actionName = explicit
                    } else if !daemonInstalled {
                        actionName = "安装后台服务"
                    } else if state.isDaemonOutdated {
                        actionName = "更新后台服务"
                    } else {
                        actionName = "重装后台服务"
                    }
                    summaryText = "后台同步超时，未收到首份有效状态（可在菜单栏重连或点击右下角「\(actionName)」）"
                }
            } else {
                summaryText = StatusFormatter.format(state, timeZone: timeZone).text
            }
        } else {
            let lastSeenTag: String
            let hasExplicitLastSeen = !lastSeenHelperVersion.isEmpty ||
                lastSeenVersionRelation != nil ||
                (lastSeenHelperBuildState != nil && lastSeenHelperBuildState != .missing)
            if hasExplicitLastSeen {
                let verStr = lastSeenHelperVersion.isEmpty ? "unknown_empty" : lastSeenHelperVersion
                let buildStr: String
                switch lastSeenHelperBuildState {
                case .valid(let b):  buildStr = " build=\(b)"
                case .malformed:     buildStr = " build=malformed"
                case .missing, nil:  buildStr = ""
                }
                let relStr = lastSeenVersionRelation.map { " (\($0))" } ?? ""
                lastSeenTag = " | last_seen=\(verStr)\(buildStr)\(relStr)"
            } else if !state.helperVersion.isEmpty {
                lastSeenTag = " | last_seen=\(state.helperVersion)"
            } else {
                lastSeenTag = ""
            }
            helperVerLine = "Helper Version: none (\(phaseDesc))\(lastSeenTag)"
            statusFactsLine = "SIP Debug: \(sipDesc) (local_cache) | Enabled: unknown (\(phaseDesc)) | Battle.net (local): \(localBnetStr)"
            let effectiveConfirmedAt = lastConfirmedAt ?? state.lastValidSnapshotAt
            let lastConfirmedStr = effectiveConfirmedAt.map { fmt.string(from: $0) } ?? "none"
            let confirmedWseqStr = lastConfirmedWorkerSeq.map(String.init) ?? (effectiveConfirmedAt != nil ? String(state.workerTickSeq) : "none")
            freshnessLine = "Freshness: \(phaseDesc) (not live) | last_confirmed=\(lastConfirmedStr) | last_confirmed_wseq=\(confirmedWseqStr) | last_received_wseq=\(state.workerTickSeq)"
            if isMaintenanceOperating {
                // R61 maintenance guard: while deploying/uninstalling, controls are disabled/hidden -> advise waiting.
                summaryText = "后台服务正在执行部署或卸载维护，请稍候完成后再操作"
            } else if isMaintenanceVerifying {
                // R61 maintenance guard: deployed and waiting for handshake verification -> do NOT suggest disabled Reinstall/Reconnect.
                summaryText = "后台服务已部署，正在等待连接与握手校验，请稍候"
            } else if state.phase == .handshaking {
                summaryText = StatusFormatter.format(state, timeZone: timeZone).text
            } else if !daemonInstalled {
                summaryText = "后台服务未连接（未安装），请点击右下角「安装后台服务」"
            } else {
                // R61: Match disconnected recovery guidance to System Registration status so exported
                // diagnostics never contradict the panel or suggest a hidden Reinstall button.
                switch registrationStatus {
                case .requiresApproval:
                    summaryText = "后台服务等待系统批准，请在「系统设置 → 登录项与扩展」允许后台运行，返回后将自动连接（无需重装）"
                case .enabled:
                    summaryText = "后台服务未连接（系统已允许运行），可先在菜单栏「重新连接后台」，仍失败时查看日志或重装"
                case .notRegistered, .notFound:
                    summaryText = "后台服务未连接（已安装文件但系统未注册/未找到），请核对安装状态，必要时点击「重装后台服务」或在菜单栏卸载"
                case .unknown:
                    summaryText = "后台服务未连接（已安装），可点击「重装后台服务」或在菜单栏卸载"
                }
            }
        }

        var lines: [String] = [
            "=== CN-WoW Patcher for macOS · 脱敏诊断报告 ===",
            "Generated: \(ts)",
            "App Version: \(kAppVersion) (expected helper \(kExpectedHelperVer) build \(kExpectedHelperBuild)) | app_build=\(kAppBuild)",
            "macOS: \(macOSVersion)",
            "LaunchDaemon Installed: \(daemonInstalled ? "yes" : "no") | System Registration: \(registrationStatus.diagnosticLabel)",
            "External Volume WoW Precheck (standard paths): \(externalWoWDetected ? "detected" : "none")",
            "Connection: phase=\(phaseDesc) | negotiation=\(negDesc) | proto=\(state.negotiatedProto) | daemon_mode=\(state.daemonMode ? 1 : 0)",
            helperVerLine,
            statusFactsLine,
            freshnessLine,
            "Summary: \(summaryText)"
        ]

        // R28 C35: Report exact state.instances.count separately from capTruncated (never inflate count to 17)
        if state.phase == .ready && state.hasInstanceSnapshots && state.negotiationState != .negotiatingV2 && !state.instances.isEmpty {
            let truncTag = state.capTruncated ? ", truncated" : ""
            lines.append("Instances (\(state.instances.count)\(truncTag)):")
            for line in StatusFormatter.formatInstanceLines(state, timeZone: timeZone, includeTruncationWarning: false) {
                lines.append("  - \(sanitizeLogLine(line))")
            }
            if state.capTruncated {
                lines.append("Instances Truncated: yes (tracking cap reached; additional windows may exist)")
            }
        } else if state.isLegacySummaryOnly && state.gameRunning {
            lines.append("Instances: legacy_summary_only (procs=\(state.procCount))")
        }

        let tail = recentLogs.suffix(40)
        lines.append("Recent Logs (\(tail.count), sanitized; export_cap=40, gui_cap=200, daemon_cap=50):")
        if tail.isEmpty {
            lines.append("  (none)")
        } else {
            for logLine in tail {
                lines.append("  \(sanitizeLogLine(logLine))")
            }
        }
        return lines.joined(separator: "\n")
    }
}

// MARK: - External Drive Precheck (Standard-Path Read-Only Hint; Refreshed on Mount/Unmount)
final class ExternalDrivePrecheck {
    // Both refresh requests and their completions run on the main queue. A late
    // result must never restore hints for a disk that has already disappeared.
    typealias Completion = ([String]) -> Void
    private var generation: UInt64 = 0

    func refresh(start: (@escaping Completion) -> Void = scan, update: @escaping Completion) {
        assert(Thread.isMainThread)
        generation &+= 1
        let ticket = generation
        start { [weak self] volumes in
            assert(Thread.isMainThread)
            guard let self = self, self.generation == ticket else { return }
            update(volumes)
        }
    }

    private static func scan(_ finish: @escaping Completion) {
        DispatchQueue.global(qos: .utility).async {
            let volumes = detectExternalWoWVolumes()
            DispatchQueue.main.async { finish(volumes) }
        }
    }

    /// Only standard directories on the volume itself qualify. In particular,
    /// many DMGs contain "Applications -> /Applications" on the startup disk.
    /// Note: Custom arbitrary subdirectories are not exhaustively walked to avoid slow I/O on large external disks.
    static func detectExternalWoWVolumes(
        volumesRoot: String = "/Volumes",
        fileManager: FileManager = .default
    ) -> [String] {
        guard let entries = try? fileManager.contentsOfDirectory(atPath: volumesRoot) else {
            return []
        }
        var found: [String] = []
        let subpaths = [
            "World of Warcraft/_retail_",
            "World of Warcraft/_forever_",
            "Applications/World of Warcraft/_retail_",
            "Applications/World of Warcraft/_forever_",
            "Games/World of Warcraft/_retail_",
            "Games/World of Warcraft/_forever_"
        ]
        for entry in entries.sorted() {
            if entry.hasPrefix(".") { continue }
            let volPath = (volumesRoot as NSString).appendingPathComponent(entry)
            guard let attrs = try? fileManager.attributesOfItem(atPath: volPath),
                  attrs[.type] as? FileAttributeType == .typeDirectory,
                  let device = attrs[.systemNumber] as? NSNumber else { continue }
            let root = URL(fileURLWithPath: volPath, isDirectory: true).resolvingSymlinksInPath()
            for sub in subpaths {
                let path = root.appendingPathComponent(sub, isDirectory: true).resolvingSymlinksInPath().path
                guard path.hasPrefix(root.path + "/"),
                      let info = try? fileManager.attributesOfItem(atPath: path),
                      info[.type] as? FileAttributeType == .typeDirectory,
                      info[.systemNumber] as? NSNumber == device else { continue }
                found.append(entry)
                break
            }
        }
        return found
    }
}
