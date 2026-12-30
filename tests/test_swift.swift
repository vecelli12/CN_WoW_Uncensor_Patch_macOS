import Cocoa
import Foundation
import SwiftUI

// Test-only placeholder (production build generates build/HelperDigest.swift from real cnwow-helper)
let kExpectedHelperSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"

func check(_ cond: @autoclosure () -> Bool, _ msg: String, file: String = #file, line: Int = #line) {
    if !cond() {
        fputs("FAIL (\(file):\(line)): \(msg)\n", stderr)
        exit(1)
    }
}

// A future helper must remain newer when the app moves to the next release.
private let futureHelperVersion: String = {
    guard let current = SemVer.parse(kExpectedHelperVer) else { fatalError("Invalid helper version") }
    return "\(current.major).\(current.minor + 1).0"
}()

func testReadyAndUpgradeDetection() {
    var st = HelperState()
    // 1. Current READY parses cleanly (with build identity & Protocol v2 advertisement)
    let ev = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=998877\tcaps=inst_v1",
        into: &st
    )
    check(ev != nil, "READY should parse")
    check(st.phase == .ready, "phase must become .ready")
    check(st.sipOK && st.daemonMode && st.helperVersion == kExpectedHelperVer &&
          !st.isDaemonOutdated && !st.isDaemonNewer && st.daemonVersionRelation == .exact &&
          st.serverAdvertisedProto == 2 && st.serverEpoch == 998877 && st.serverAdvertisedInstV1,
          "current v\(kExpectedHelperVer) metadata")

    // 1b. R16 SemVer ordering & forward compatibility: newer helper MUST NOT trigger reverse downgrade!
    check(SemVer.parse("2.4.7")! < SemVer.parse("3.0.0-alpha.1")!, "2.4.7 < 3.0.0-alpha.1")
    check(SemVer.parse("3.0.0-alpha.1")! == SemVer.parse("3.0-alpha.1")!, "3.0-alpha.1 == 3.0.0-alpha.1")
    check(SemVer.parse("3.0.0-alpha.2")! < SemVer.parse("3.0.0-alpha.10")!, "numeric prerelease ordering")
    check(SemVer.parse("3.0.0-alpha.1")! < SemVer.parse("3.0.0")!, "prerelease < release")
    check(SemVer.parse("3.0.0")! < SemVer.parse("3.1.0")!, "3.0.0 < 3.1.0")
    check(SemVer.parse("bad-ver") == nil && SemVer.parse("") == nil, "invalid SemVer returns nil")

    // Keep future versions ahead of the app when its own patch number changes.
    let current = SemVer.parse(kExpectedHelperVer)!
    let nextPatch = "\(current.major).\(current.minor).\(current.patch + 1)"
    for newerVer in [nextPatch + "-rc.1", nextPatch, "\(current.major).\(current.minor + 1).0", "\(current.major + 1).0.0"] {
        var stNewer = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1234\tsip=1\tdaemon=1\tver=\(newerVer)\tenabled=1", into: &stNewer)
        check(stNewer.daemonVersionRelation == .newer && stNewer.isDaemonNewer && !stNewer.isDaemonOutdated,
              "R16 newer daemon \(newerVer) MUST NOT be marked outdated")
        var sessNewer = DaemonLifecycleSession()
        _ = sessNewer.applyReadyState(stNewer)
        let ctlNewer = sessNewer.controlsState(installed: true)
        check(ctlNewer.primaryAction == .newerDaemon && !ctlNewer.buttonEnabled &&
              !ctlNewer.menuDaemonTitle.contains("更新后台服务"),
              "R16 newer daemon \(newerVer) MUST NOT suggest reverse downgrade: \(ctlNewer.menuDaemonTitle)")
    }

    // 2. Connecting to an older v2.4.7, v2.4.6, ..., v2.0.0 daemon must mark isDaemonOutdated=true for 1-click upgrade
    var stPrev247 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1",
        into: &stPrev247
    )
    check(stPrev247.phase == .ready && stPrev247.helperVersion == "2.4.7" && stPrev247.isDaemonOutdated && stPrev247.daemonVersionRelation == .older, "old v2.4.7 daemon detected as outdated")
    var stPrev246 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.6\tenabled=1",
        into: &stPrev246
    )
    check(stPrev246.phase == .ready && stPrev246.helperVersion == "2.4.6" && stPrev246.isDaemonOutdated, "old v2.4.6 daemon detected as outdated")
    var stPrev245 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.5\tenabled=1",
        into: &stPrev245
    )
    check(stPrev245.phase == .ready && stPrev245.helperVersion == "2.4.5" && stPrev245.isDaemonOutdated, "old v2.4.5 daemon detected as outdated")
    var stPrev244 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.4\tenabled=1",
        into: &stPrev244
    )
    check(stPrev244.phase == .ready && stPrev244.helperVersion == "2.4.4" && stPrev244.isDaemonOutdated, "old v2.4.4 daemon detected as outdated")
    var stPrev243 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.3\tenabled=1",
        into: &stPrev243
    )
    check(stPrev243.phase == .ready && stPrev243.helperVersion == "2.4.3" && stPrev243.isDaemonOutdated, "old v2.4.3 daemon detected as outdated")
    var stPrev242 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.2\tenabled=1",
        into: &stPrev242
    )
    check(stPrev242.phase == .ready && stPrev242.helperVersion == "2.4.2" && stPrev242.isDaemonOutdated, "old v2.4.2 daemon detected as outdated")
    var stPrev241 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.4.1\tenabled=1",
        into: &stPrev241
    )
    check(stPrev241.phase == .ready && stPrev241.helperVersion == "2.4.1" && stPrev241.isDaemonOutdated, "old v2.4.1 daemon detected as outdated")
    var stPrev232 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.3.2\tenabled=1",
        into: &stPrev232
    )
    check(stPrev232.phase == .ready && stPrev232.helperVersion == "2.3.2" && stPrev232.isDaemonOutdated, "old v2.3.2 daemon detected as outdated")
    var stPrev231 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.3.1\tenabled=1",
        into: &stPrev231
    )
    check(stPrev231.phase == .ready && stPrev231.helperVersion == "2.3.1" && stPrev231.isDaemonOutdated, "old v2.3.1 daemon detected as outdated")

    var stPrev230 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.3.0\tenabled=1",
        into: &stPrev230
    )
    check(stPrev230.phase == .ready && stPrev230.helperVersion == "2.3.0" && stPrev230.isDaemonOutdated, "old v2.3.0 daemon detected as outdated")

    var stPrev225 = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.2.5\tenabled=1",
        into: &stPrev225
    )
    check(stPrev225.phase == .ready && stPrev225.helperVersion == "2.2.5" && stPrev225.isDaemonOutdated, "old v2.2.5 daemon detected as outdated")

    var stPrev = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.1.3\tenabled=1",
        into: &stPrev
    )
    check(stPrev.phase == .ready && stPrev.helperVersion == "2.1.3" && stPrev.isDaemonOutdated, "old v2.1.3 daemon detected as outdated")

    var stOld = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=1\tver=2.0.0\tenabled=1\tprefs=1\tchaos=1\tfixed=7",
        into: &stOld
    )
    check(stOld.phase == .ready && stOld.helperVersion == "2.0.0" && stOld.isDaemonOutdated, "old v2.0.0 daemon detected as outdated")

    // 3. Legacy on-demand helper (daemon=0) from prior versions must ALSO prompt installing permanent daemon
    var stLegacyOnDemand = HelperState()
    _ = HelperClient.parseProtocolLine(
        "READY\tpid=1234\tsip=1\tdaemon=0\tver=2.2.5\tenabled=1",
        into: &stLegacyOnDemand
    )
    check(stLegacyOnDemand.phase == .ready && !stLegacyOnDemand.daemonMode && stLegacyOnDemand.isDaemonOutdated, "legacy on-demand helper flagged for daemon install")

    print("  [OK] READY key-value parsing & backward-compatible outdated daemon detection")
}

func testStatusFormatterMatrix() {
    let warning = LogWindowView.colorForLine("[警告]")
    for text in ["未落盘", "缓存未保存", "扩展信息暂未保存", "部分保存"] {
        check(LogWindowView.colorForLine(text) == warning, "Storage warning color: \(text)")
    }
    check(LogWindowView.colorForLine("已保存") != warning, "A clean save is not a warning")
    check(LogWindowView.colorForLine("写入失败，暂未保存") == LogWindowView.colorForLine("[错误]"),
          "Failure has priority over the storage warning")
    print("  [OK] R2 log coloring: old and new wording, success and error priority")

    // Handshaking
    var st = HelperState()
    st.phase = .handshaking
    let dHandshake = StatusFormatter.format(st)
    check(dHandshake.tone == .orange && dHandshake.text.contains("握手"), "handshaking tone/text")

    // Disconnected (single-mode LaunchDaemon guidance only, zero on-demand prompt)
    st.phase = .disconnected
    let dDisc = StatusFormatter.format(st)
    check(dDisc.tone == .orange && dDisc.trayMode == .paused && dDisc.text.contains("安装后台服务") && !dDisc.text.contains("授权启动"), "disconnected tone/tray/text")

    // SIP blocked (confirmed restricted)
    st.phase = .ready
    st.sipOK = false
    let dSip = StatusFormatter.format(st)
    check(dSip.tone == .red && dSip.trayMode == .paused && dSip.text.contains("未放行"), "SIP blocked red")

    // R6 P3 #16: SIP unknown (detection failed) -> orange detection-failed text, NEVER red confirmed-restricted
    var stSipUnk = HelperState()
    _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=-1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1", into: &stSipUnk)
    check(stSipUnk.sipStatus == .unknown && !stSipUnk.sipOK, "IPC READY sip=-1 -> .unknown")
    _ = HelperClient.parseProtocolLine("STATE\tsip=-1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", into: &stSipUnk)
    check(stSipUnk.sipStatus == .unknown, "IPC STATE sip=-1 -> .unknown")
    let dSipUnk = StatusFormatter.format(stSipUnk)
    check(dSipUnk.tone == .orange && dSipUnk.trayMode == .paused && dSipUnk.text.contains("检测失败") && !dSipUnk.text.contains("未放行"),
          "SIP unknown orange detection-failed: \(dSipUnk.text)")

    // Local csrutil status parser: exit!=0 or unrecognized output -> .unknown (NOT .restricted)
    check(DaemonManager.parseLocalSIPStatus(exitCode: 0, output: "System Integrity Protection status: disabled.\n") == .allowed, "csrutil disabled -> .allowed")
    check(DaemonManager.parseLocalSIPStatus(exitCode: 0, output: "System Integrity Protection status: unknown (Custom Configuration).\nConfiguration:\n\tDebugging Restrictions: disabled\n") == .allowed, "csrutil custom debug disabled -> .allowed")
    check(DaemonManager.parseLocalSIPStatus(exitCode: 0, output: "System Integrity Protection status: enabled.\n") == .restricted, "csrutil enabled -> .restricted")
    check(DaemonManager.parseLocalSIPStatus(exitCode: 0, output: "Configuration:\n\tDebugging Restrictions: enabled\n") == .restricted, "csrutil custom debug enabled -> .restricted")
    check(DaemonManager.parseLocalSIPStatus(exitCode: 1, output: "System Integrity Protection status: enabled.\n") == .unknown, "csrutil non-zero exit -> .unknown")
    check(DaemonManager.parseLocalSIPStatus(exitCode: 0, output: "") == .unknown, "csrutil empty output -> .unknown")
    check(DaemonManager.parseLocalSIPStatus(exitCode: 0, output: "unexpected localized text\n") == .unknown, "csrutil unrecognized output -> .unknown")

    // Disconnected indicators distinguish .unknown (orange detection failed, no Recovery Mode claim) vs .restricted (red Recovery Mode)
    let tmpSess = DaemonLifecycleSession()
    let indUnk = tmpSess.disconnectedIndicatorsState(cachedLocalSIP: .unknown, installed: false)
    check(indUnk.sipTone == .orange && indUnk.sipText.contains("检测失败") &&
          indUnk.statusTone == .orange && indUnk.statusText.contains("检测失败") && !indUnk.statusText.contains("恢复模式"),
          "disconnected unknown SIP must not claim Recovery Mode: \(indUnk.statusText)")
    let indRest = tmpSess.disconnectedIndicatorsState(cachedLocalSIP: .restricted, installed: false)
    check(indRest.sipTone == .red && indRest.sipText.contains("未放行") &&
          indRest.statusTone == .red && indRest.statusText.contains("恢复模式"),
          "disconnected restricted SIP shows red Recovery Mode guidance")

    // Idle standby
    st.sipOK = true
    st.gameRunning = false
    let dIdle = StatusFormatter.format(st)
    check(dIdle.tone == .gray && dIdle.trayMode == .ready, "idle standby")

    // Single Forever verified
    st.gameRunning = true
    st.hasForever = true
    st.hasRetail = false
    st.uncensorState = "active"
    st.foreverState = "active"
    let dFAct = StatusFormatter.format(st)
    check(dFAct.tone == .green && dFAct.trayMode == .active && dFAct.text.contains("已验证"), "forever active")
    check(dFAct.menuTitle == "已生效 · 反和谐运行中", "forever active menu title")

    // Single Forever locked (unread CVar) -> MUST NOT be green or claim "已验证"
    st.uncensorState = "locked"
    st.foreverState = "locked"
    let dFLock = StatusFormatter.format(st)
    check(dFLock.tone == .orange && dFLock.trayMode == .ready, "forever locked orange/ready")
    check(!dFLock.text.contains("反和谐已验证"), "locked must not claim verified")
    check(dFLock.menuTitle != "已生效 · 反和谐运行中", "locked menu must not claim active")

    // Single Forever region_unknown -> fail-closed orange
    st.uncensorState = "region_unknown"
    st.foreverState = "region_unknown"
    let dFUnk = StatusFormatter.format(st)
    check(dFUnk.tone == .orange && dFUnk.text.contains("区服"), "region_unknown text")

    // Same-flavor partial
    st.uncensorState = "partial"
    st.foreverState = "partial"
    let dFPart = StatusFormatter.format(st)
    check(dFPart.tone == .orange && dFPart.text.contains("部分生效"), "partial text")

    // v1 cannot supply a reason. Do not tell an already enabled user to turn it on.
    var legacy = HelperState()
    _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", into: &legacy)
    _ = HelperClient.parseProtocolLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", into: &legacy)
    let fallback = StatusFormatter.format(legacy)
    check(legacy.enabled && fallback.tone == .orange && fallback.text.contains("游戏启动前开启") &&
          fallback.text.contains("退出游戏") && !fallback.text.contains("请先开启"), "Legacy restart prompt: \(fallback.text)")

    print("  [OK] R2 legacy restart fallback while enabled")

    // Dual-box: Forever active + Retail need_restart -> exact split, NOT green!
    st.hasForever = true
    st.hasRetail = true
    st.uncensorState = "need_restart"
    st.foreverState = "active"
    st.retailState = "need_restart"
    let dMix1 = StatusFormatter.format(st)
    check(dMix1.tone == .orange && dMix1.trayMode == .ready, "dual mix need_restart orange")
    check(dMix1.text == "无限服：已验证 · 正式服：需重启", "got: \(dMix1.text)")

    // Dual-box: Forever active + Retail non_cn -> green exact split
    st.uncensorState = "active"
    st.retailState = "non_cn"
    let dMix2 = StatusFormatter.format(st)
    check(dMix2.tone == .green && dMix2.trayMode == .active, "dual mix active+non_cn green")
    check(dMix2.text == "无限服：已验证 · 正式服：外服跳过", "got: \(dMix2.text)")

    // Dual-box: Forever active + Retail perm_denied -> orange exact split + hasPermDenied=true
    st.uncensorState = "perm_denied"
    st.retailState = "perm_denied"
    let dMixPerm = StatusFormatter.format(st)
    check(st.hasPermDenied && dMixPerm.tone == .orange && dMixPerm.text == "无限服：已验证 · 正式服：磁盘权限受限", "got: \(dMixPerm.text)")

    // Single Forever perm_denied -> orange explicit Full Disk Access hint
    var stPerm = st
    stPerm.hasForever = true
    stPerm.hasRetail = false
    stPerm.foreverState = "perm_denied"
    stPerm.retailState = "idle"
    let dPerm = StatusFormatter.format(stPerm)
    check(stPerm.hasPermDenied && dPerm.tone == .orange && dPerm.text.contains("完全磁盘访问权限"), "single perm_denied: \(dPerm.text)")

    // Dual-box: Forever active + Retail region_unknown -> orange exact split
    st.uncensorState = "region_unknown"
    st.retailState = "region_unknown"
    let dMix3 = StatusFormatter.format(st)
    check(!st.hasPermDenied && dMix3.tone == .orange && dMix3.text == "无限服：已验证 · 正式服：区服未知", "got: \(dMix3.text)")

    // Dual-box: Forever active + Retail failed -> red exact split
    st.uncensorState = "failed"
    st.retailState = "failed"
    let dMix4 = StatusFormatter.format(st)
    check(dMix4.tone == .red && dMix4.text == "无限服：已验证 · 正式服：未命中", "got: \(dMix4.text)")

    // Single Retail verified: verify all 5 retailPatchState values on BOTH main window & menu bar (#13)
    st.hasForever = false
    st.hasRetail = true
    st.uncensorState = "active"
    st.retailState = "active"

    st.retailPatchState = 0 // scanning -> tray .ready (not full green), menuTitle shows scanning
    let dRScan = StatusFormatter.format(st)
    check(dRScan.tone == .green && dRScan.trayMode == .ready && dRScan.menuTitle.contains("扫描中"), "retail scanning menu: \(dRScan.menuTitle)")

    st.retailPatchState = 2 // gave_up -> orange, tray .ready, menuTitle shows 未匹配
    let dRMiss = StatusFormatter.format(st)
    check(dRMiss.tone == .orange && dRMiss.trayMode == .ready && dRMiss.menuTitle.contains("未匹配"), "retail gave_up menu: \(dRMiss.menuTitle)")

    st.retailPatchState = 3 // write_failed -> orange, tray .ready, menuTitle shows 写入失败
    let dRWf = StatusFormatter.format(st)
    check(dRWf.tone == .orange && dRWf.trayMode == .ready && dRWf.text.contains("写入失败") && dRWf.menuTitle.contains("写入失败"), "retail write_failed")

    st.retailPatchState = 4 // partial -> orange, tray .ready, menuTitle shows 部分
    let dRPart = StatusFormatter.format(st)
    check(dRPart.tone == .orange && dRPart.trayMode == .ready && dRPart.menuTitle.contains("部分"), "retail partial menu: \(dRPart.menuTitle)")

    st.retailPatchState = 1 // 12.0 complete -> green + .active + active menuTitle
    let dROk = StatusFormatter.format(st)
    check(dROk.tone == .green && dROk.trayMode == .active && dROk.text.contains("12.0") && dROk.menuTitle == "已生效 · 反和谐运行中", "retail 12.0 green")

    // R6 P2 #7: rpatch=5 (CONFIRM_UNVERIFIED) parsed over IPC preserves early write observation while surfacing unverified confirm
    var stUnv = HelperState()
    _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1", into: &stUnv)
    _ = HelperClient.parseProtocolLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=5\tperm=0", into: &stUnv)
    check(stUnv.retailPatchState == 5, "IPC rpatch=5 parsed into retailPatchState")
    let dRUnv = StatusFormatter.format(stUnv)
    check(dRUnv.tone == .orange && dRUnv.trayMode == .ready, "rpatch=5 must be orange/.ready, not green/.active")
    check(dRUnv.text.contains("载入界面已写入（末轮复核未验证）"), "rpatch=5 preserves early write + unverified text: \(dRUnv.text)")
    check(dRUnv.menuTitle.contains("末轮复核未验证") && dRUnv.menuTitle != "已生效 · 反和谐运行中", "rpatch=5 menuTitle must never claim all active: \(dRUnv.menuTitle)")

    // Mixed dual-box (Forever non_cn + Retail active rpatch=5) -> also orange/.ready with 12.0未复核 badge
    var stMixUnv = stUnv
    stMixUnv.hasForever = true
    stMixUnv.foreverState = "non_cn"
    let dMixUnv = StatusFormatter.format(stMixUnv)
    check(dMixUnv.tone == .orange && dMixUnv.trayMode == .ready && dMixUnv.text.contains("12.0未复核"), "mixed dual-box rpatch=5: \(dMixUnv.text)")

    // rpatch=6 (written while background monitoring continues) shows 12.0 immediately without confusing "复核中";
    // any subsequent failure/unverified still transitions to rpatch=3/5 alerts above.
    var stVer = HelperState()
    _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1", into: &stVer)
    _ = HelperClient.parseProtocolLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=6\tperm=0", into: &stVer)
    check(stVer.retailPatchState == 6, "IPC rpatch=6 parsed into retailPatchState")
    let dRVer = StatusFormatter.format(stVer)
    check(dRVer.tone == .green && dRVer.trayMode == .active, "rpatch=6 displays green active 12.0 immediately")
    check(dRVer.text.contains("载入界面 → 12.0") && !dRVer.text.contains("复核中") && dRVer.menuTitle == "已生效 · 反和谐运行中",
          "rpatch=6 text/menu: \(dRVer.text) | \(dRVer.menuTitle)")
    var stMixVer = stVer
    stMixVer.hasForever = true
    stMixVer.foreverState = "non_cn"
    let dMixVer = StatusFormatter.format(stMixVer)
    check(dMixVer.trayMode == .active && dMixVer.text.contains("已生效(12.0)") && !dMixVer.text.contains("复核中"),
          "mixed dual-box rpatch=6: \(dMixVer.text)")

    // Top-right daemon lifecycle label & bottom hint consistency (Finding 05 full truth table)
    var stLbl = HelperState()
    stLbl.sipStatus = .allowed
    stLbl.phase = .ready; stLbl.daemonMode = true; stLbl.helperVersion = kExpectedHelperVer; stLbl.helperBuild = kExpectedHelperBuild; stLbl.enabled = true
    check(StatusFormatter.daemonLabel(stLbl) == "后台常驻 · 省电", "idle daemon label")
    let hIdle = StatusFormatter.bottomHint(stLbl)
    check(hIdle.tone == .muted && hIdle.text.contains("低功耗省电待机"), "idle bottom hint: \(hIdle.text)")

    // Finding 05: early WAKE burst before Battle.net appears (fastGear=true, bnetRunning=false, gameRunning=false)
    stLbl.fastGear = true
    check(StatusFormatter.daemonLabel(stLbl) == "后台常驻 · 待命", "early-wake daemon label")
    let hWake = StatusFormatter.bottomHint(stLbl)
    check(hWake.tone == .gold && hWake.text == "后台已待命，正在等待战网启动" && !hWake.text.contains("省电"),
          "early-wake bottom hint must align with 待命: \(hWake.text)")

    // Battle.net running (with or without game)
    stLbl.bnetRunning = true
    let hBnet = StatusFormatter.bottomHint(stLbl)
    check(hBnet.tone == .gold && hBnet.text.contains("从战网正常进入游戏") && hBnet.text.contains("首次识别"), "bnet running bottom hint: \(hBnet.text)")

    // Game running with Battle.net open
    stLbl.gameRunning = true
    check(StatusFormatter.daemonLabel(stLbl) == "后台常驻 · 运行中", "in-game daemon label (bnet open)")
    let hGameBnet = StatusFormatter.bottomHint(stLbl)
    check(hGameBnet.tone == .gold && hGameBnet.text.contains("从战网正常进入游戏"), "in-game + bnet hint")

    // Game running after Battle.net exits (both fastGear=true during wake window and fastGear=false after)
    stLbl.bnetRunning = false
    check(StatusFormatter.daemonLabel(stLbl) == "后台常驻 · 运行中", "in-game daemon label (bnet closed, wake)")
    let hGameNoBnetWake = StatusFormatter.bottomHint(stLbl)
    check(hGameNoBnetWake.tone == .muted && hGameNoBnetWake.text.contains("游戏运行中") && !hGameNoBnetWake.text.contains("省电待机"),
          "in-game without bnet (wake) must not claim standby: \(hGameNoBnetWake.text)")
    stLbl.fastGear = false
    check(StatusFormatter.daemonLabel(stLbl) == "后台常驻 · 运行中", "in-game daemon label (bnet closed)")
    let hGameNoBnet = StatusFormatter.bottomHint(stLbl)
    check(hGameNoBnet.tone == .muted && hGameNoBnet.text.contains("游戏运行中") && !hGameNoBnet.text.contains("省电待机"),
          "in-game without bnet must not claim standby: \(hGameNoBnet.text)")

    // Paused overrides bnet/game/fastGear
    stLbl.enabled = false; stLbl.bnetRunning = true; stLbl.fastGear = true
    check(StatusFormatter.daemonLabel(stLbl) == "后台常驻 · 已暂停", "paused daemon label")
    let hPaused = StatusFormatter.bottomHint(stLbl)
    check(hPaused.tone == .muted && hPaused.text.contains("已暂停反和谐"), "paused hint overrides bnet/fastGear")

    // External-drive permission guidance retains highest priority even when paused / wake / bnet
    stLbl.anyPermDenied = true
    let hPerm = StatusFormatter.bottomHint(stLbl)
    check(hPerm.tone == .orange && hPerm.text.contains(kLaunchDaemonLabel), "perm_denied hint has highest priority")

    // Same-flavor dual-box: need_restart outranks perm_denied in uncensor/rstate, but perm=1 keeps hasPermDenied=true (#12)
    var stPermFlag = HelperState()
    _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1", into: &stPermFlag)
    _ = HelperClient.parseProtocolLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=2\tuncensor=need_restart\tfstate=idle\trstate=need_restart\tenabled=1\tgear=fast\trpatch=0\tperm=1", into: &stPermFlag)
    check(stPermFlag.anyPermDenied && stPermFlag.hasPermDenied, "perm=1 preserves hasPermDenied even under need_restart")

    print("  [OK] 21 StatusFormatter single-box, dual-box & menu-bar state assertions passed")
}

func testBattleNetLauncher() {
    let validExecs: Set<String> = [
        "/Volumes/SSD/Apps/Battle.net.app/Contents/MacOS/Battle.net",
        "/Applications/Battle.net.app/Contents/MacOS/Battle.net",
        "/Users/tester/Applications/Battle.net.app/Contents/MacOS/Battle.net",
    ]
    let isExec: (String) -> Bool = { validExecs.contains($0) }

    // 1. Bundle name & executable checks
    check(BattleNetLauncher.isValidBundle(atPath: "/Applications/Battle.net.app", isExecutable: isExec), "valid default Battle.net.app")
    check(!BattleNetLauncher.isValidBundle(atPath: "/Applications/World of Warcraft.app", isExecutable: isExec), "reject non-Battle.net bundle")
    check(!BattleNetLauncher.isValidBundle(atPath: "/Applications/Missing/Battle.net.app", isExecutable: isExec), "reject missing executable")

    // 2. Running instance takes highest priority over /Applications default
    let pickedRunning = BattleNetLauncher.selectBundlePath(
        runningBundlePath: "/Volumes/SSD/Apps/Battle.net.app",
        launchServicesPaths: ["/Applications/Battle.net.app"],
        fallbackPaths: ["/Users/tester/Applications/Battle.net.app"],
        isExecutable: isExec
    )
    check(pickedRunning == "/Volumes/SSD/Apps/Battle.net.app", "running bundle takes top priority")

    // 3. When running bundle is nil/invalid, falls back to /Applications default
    let pickedDefault = BattleNetLauncher.selectBundlePath(
        runningBundlePath: "/Applications/Missing/Battle.net.app",
        launchServicesPaths: ["/Users/tester/Applications/Battle.net.app"],
        fallbackPaths: [],
        isExecutable: isExec
    )
    check(pickedDefault == "/Applications/Battle.net.app", "default /Applications path preferred when not running")

    // 4. When default is absent, falls back to LaunchServices / custom user folder
    let customExec: (String) -> Bool = { $0 == "/Users/tester/Applications/Battle.net.app/Contents/MacOS/Battle.net" }
    let pickedFallback = BattleNetLauncher.selectBundlePath(
        runningBundlePath: nil,
        launchServicesPaths: ["/Applications/Missing/Battle.net.app"],
        fallbackPaths: ["/Users/tester/Applications/Battle.net.app"],
        isExecutable: customExec
    )
    check(pickedFallback == "/Users/tester/Applications/Battle.net.app", "custom fallback path selected when default missing")

    // 5. Returns nil when no valid Battle.net.app exists
    let pickedNone = BattleNetLauncher.selectBundlePath(
        runningBundlePath: nil,
        launchServicesPaths: ["/Applications/Wrong.app"],
        fallbackPaths: ["/Applications/Missing/Battle.net.app"],
        isExecutable: { _ in false }
    )
    check(pickedNone == nil, "returns nil when Battle.net is not installed")

    // Use only a disposable fixture. No LaunchServices lookups or app launches.
    let fm = FileManager.default
    let folder = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    let personal = "/Users/tester/Applications/Battle.net.app"
    check(BattleNetLauncher.fallbackPaths(home: "/Users/tester", applications: folder) == [personal],
          "unavailable application directory must keep the personal fallback")
    do {
        try fm.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: folder) }
        for name in ["Zed", "A Games", ".hidden", "Other.app", "战网#1", "Zed/Nested"] {
            try fm.createDirectory(at: folder.appendingPathComponent(name), withIntermediateDirectories: true)
        }
        let expected = [personal] + ["A Games", "Zed", "战网#1"].map { folder.path + "/" + $0 + "/Battle.net.app" }
        check(BattleNetLauncher.fallbackPaths(home: "/Users/tester", applications: folder) == expected,
              "one-level search, stable priority, hidden files, UTF-8, spaces and bundle exclusions")
    } catch {
        check(false, "failed to create directory fixture \(error)")
    }

    print("  [OK] BattleNetLauncher bundle validation & priority resolution")
}

func sha256Hex(of path: String) -> String {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/shasum")
    p.arguments = ["-a", "256", path]
    let out = Pipe()
    p.standardOutput = out
    try! p.run()
    p.waitUntilExit()
    let str = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    return String(str.split(separator: " ").first ?? "")
}

let posixTestShells: [(name: String, path: String, args: [String])] = [
    ("sh", "/bin/sh", []),
    ("bash-posix", "/bin/bash", ["--posix"])
]

func runShellWithMockPath(
    _ script: String,
    mockBinDir: String,
    shellPath: String = "/bin/sh",
    shellPrefixArgs: [String] = []
) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: shellPath)
    p.arguments = shellPrefixArgs + ["-c", script]
    var env = ProcessInfo.processInfo.environment
    env["PATH"] = "\(mockBinDir):/usr/bin:/bin:/usr/sbin:/sbin"
    p.environment = env
    let errPipe = Pipe()
    p.standardError = errPipe
    p.standardOutput = Pipe()
    try! p.run()
    p.waitUntilExit()
    let err = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    return (p.terminationStatus, err)
}

func testTransactionalUpgradeAndRollback() {
    let fm = FileManager.default
    let root = (NSTemporaryDirectory() as NSString).appendingPathComponent("cnwow-upgr-test-\(getpid())")
    try? fm.removeItem(atPath: root)
    let mockBin = root + "/mockbin"
    let dstDir  = root + "/dst"
    let dstBin  = dstDir + "/com.cnwow.patcher.helper"
    let dstPlist = root + "/com.cnwow.patcher.helper.plist"
    let srcBin  = root + "/new-helper"
    let maintLock = root + "/maint.lock"
    let stateFile = root + "/service.state"
    let bootoutLog = root + "/bootout.log"
    let failNewFlag = root + "/fail_new_bootstrap"
    let failRbBinFlag = root + "/fail_rb_bin"
    let failRbPlistFlag = root + "/fail_rb_plist"

    try! fm.createDirectory(atPath: mockBin, withIntermediateDirectories: true)
    try! fm.createDirectory(atPath: dstDir, withIntermediateDirectories: true)

    func writeExec(_ name: String, _ body: String) {
        let path = mockBin + "/" + name
        try! body.write(toFile: path, atomically: true, encoding: .utf8)
        chmod(path, 0o755)
    }

    // Mock privileged/system tools (keep real shasum, base64, awk, cp!)
    writeExec("chown", "#!/bin/sh\nexit 0\n")
    writeExec("codesign", "#!/bin/sh\nexit 0\n")
    writeExec("pgrep", "#!/bin/sh\nexit 1\n")
    writeExec("pkill", "#!/bin/sh\nexit 0\n")
    writeExec("plutil", "#!/bin/sh\ngrep -q '<plist' \"$2\"\n")
    writeExec("mv", """
    #!/bin/sh
    if [ -f "\(failRbBinFlag)" ] && [ "$2" = "\(dstBin).bak" ]; then
      exit 1
    fi
    if [ -f "\(failRbPlistFlag)" ] && [ "$2" = "\(dstPlist).bak" ]; then
      exit 1
    fi
    exec /bin/mv "$@"
    """)
    writeExec("launchctl", """
    #!/bin/sh
    sub="$1"
    case "$sub" in
      bootout)
        echo "bootout" >> "\(bootoutLog)"
        rm -f "\(stateFile)"
        exit 0
        ;;
      print)
        [ -f "\(stateFile)" ]
        exit $?
        ;;
      bootstrap)
        plist="$3"
        if [ -f "\(failNewFlag)" ] && grep -q "NEW_PLIST" "$plist"; then
          exit 1
        fi
        cat "$plist" > "\(stateFile)"
        exit 0
        ;;
    esac
    exit 0
    """)

    let oldPlistContent = "<plist>OLD_PLIST</plist>\n"
    let newPlistContent = "<plist>NEW_PLIST</plist>\n"
    try! "NEW_BIN".write(toFile: srcBin, atomically: true, encoding: .utf8)
    let validSHA = sha256Hex(of: srcBin)
    check(validSHA.count == 64, "computed real sha256")

    // Case 1: Missing srcBin (cp failure) BEFORE bootout -> old service NEVER stopped!
    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: bootoutLog)
    try? fm.removeItem(atPath: srcBin)

    let sGood = DaemonManager.makeInstallScript(
        srcBin: srcBin, expectedSHA256: validSHA, plistXML: newPlistContent,
        dstDir: dstDir, dstBin: dstBin, dstPlist: dstPlist, maintLock: maintLock
    )
    let (rc1, err1) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rc1 != 0, "Case 1 cp failure must exit non-zero")
    check(!fm.fileExists(atPath: bootoutLog), "Case 1 MUST NOT stop old service on staging failure")
    check((try? String(contentsOfFile: dstBin)) == "OLD_BIN", "Case 1 old bin preserved")
    check((try? String(contentsOfFile: stateFile)) == oldPlistContent, "Case 1 old service still running")
    check(!fm.fileExists(atPath: maintLock), "Case 1 maintLock released via trap")
    check(err1.contains("原服务未受影响") && err1.contains("应用程序"), "Case 1 clear stderr: \(err1)")

    // Case 2: Tampered helper binary (SHA-256 mismatch) -> aborts BEFORE bootout with --deep guidance!
    try! "TAMPERED_BIN".write(toFile: srcBin, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: bootoutLog)
    let (rcTamper, errTamper) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rcTamper != 0, "Case 2 tampered helper must exit non-zero")
    check(errTamper.contains("SHA-256") && errTamper.contains("--deep") && errTamper.contains("原服务未受影响"), "Case 2 clear SHA-256 stderr: \(errTamper)")
    check(!fm.fileExists(atPath: bootoutLog), "Case 2 MUST NOT stop old service when SHA-256 mismatches")
    check(!fm.fileExists(atPath: dstBin + ".new"), "Case 2 staged tampered .new cleaned")
    check((try? String(contentsOfFile: dstBin)) == "OLD_BIN", "Case 2 old bin untouched")

    // Case 3: Empty expectedSHA256 -> fails closed BEFORE bootout!
    try! "NEW_BIN".write(toFile: srcBin, atomically: true, encoding: .utf8)
    let sEmptySha = DaemonManager.makeInstallScript(
        srcBin: srcBin, expectedSHA256: "", plistXML: newPlistContent,
        dstDir: dstDir, dstBin: dstBin, dstPlist: dstPlist, maintLock: maintLock
    )
    let (rcEmptySha, _) = runShellWithMockPath(sEmptySha, mockBinDir: mockBin)
    check(rcEmptySha != 0 && !fm.fileExists(atPath: bootoutLog), "Case 3 empty digest must fail closed")

    // Case 4: Invalid plist XML (plutil -lint failure) BEFORE bootout -> old service NEVER stopped!
    let sBadPlist = DaemonManager.makeInstallScript(
        srcBin: srcBin, expectedSHA256: validSHA, plistXML: "CORRUPT_NOT_PLIST",
        dstDir: dstDir, dstBin: dstBin, dstPlist: dstPlist, maintLock: maintLock
    )
    try? fm.removeItem(atPath: bootoutLog)
    let (rc2, _) = runShellWithMockPath(sBadPlist, mockBinDir: mockBin)
    check(rc2 != 0, "Case 4 plutil failure must exit non-zero")
    check(!fm.fileExists(atPath: bootoutLog), "Case 4 MUST NOT stop old service on invalid plist")
    check(!fm.fileExists(atPath: dstBin + ".new") && !fm.fileExists(atPath: dstPlist + ".new"), "Case 4 staged .new cleaned")

    // Case 5: Concurrent maintenance lock already held by live PID -> immediate clean rejection!
    try! fm.createDirectory(atPath: maintLock, withIntermediateDirectories: true)
    try! "\(getpid())\n".write(toFile: maintLock + "/owner", atomically: true, encoding: .utf8)
    let (rcBusy, errBusy) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rcBusy != 0 && errBusy.contains("正在进行中"), "Case 5 concurrent lock rejected cleanly: \(errBusy)")
    check(!fm.fileExists(atPath: bootoutLog), "Case 5 busy lock must not touch old service")
    // Case 5b (R6 P3 #11): Stale maintenance lock with dead PID -> explicit stale-lock guidance with path, never auto-deleted
    do {
        let dp = Process()
        dp.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try! dp.run()
        dp.waitUntilExit()
        let deadPid = dp.processIdentifier
        try! "\(deadPid)\n".write(toFile: maintLock + "/owner", atomically: true, encoding: .utf8)
        let (rcStale, errStale) = runShellWithMockPath(sGood, mockBinDir: mockBin)
        check(rcStale != 0 && errStale.contains("过期维护锁") && errStale.contains("\(deadPid)") && errStale.contains(maintLock),
              "Case 5b stale lock reports dead PID & lock path: \(errStale)")
        check(fm.fileExists(atPath: maintLock), "Case 5b stale lock must not be auto-deleted")
    }
    // Case 5c (R6 P3 #11): Lock directory without valid owner stamp -> explicit anomalous/leftover lock hint
    try? fm.removeItem(atPath: maintLock + "/owner")
    let (rcEmptyOwner, errEmptyOwner) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rcEmptyOwner != 0 && errEmptyOwner.contains("缺少有效所有者记录") && errEmptyOwner.contains(maintLock),
          "Case 5c missing owner lock reports explicit guidance: \(errEmptyOwner)")
    check(fm.fileExists(atPath: maintLock), "Case 5c empty-owner lock must not be auto-deleted")
    try! fm.removeItem(atPath: maintLock)

    // Case 6: launchctl bootstrap fails on NEW -> MUST auto-rollback old binary, old plist & restart old service!
    try! "1".write(toFile: failNewFlag, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: bootoutLog)
    let (rc3, err3) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rc3 != 0, "Case 6 bootstrap failure must exit non-zero")
    check((try? String(contentsOfFile: dstBin)) == "OLD_BIN", "Case 6 old binary restored on rollback")
    check((try? String(contentsOfFile: dstPlist)) == oldPlistContent, "Case 6 old plist restored on rollback")
    check((try? String(contentsOfFile: stateFile)) == oldPlistContent, "Case 6 old service restarted after rollback")
    check(!fm.fileExists(atPath: dstBin + ".bak") && !fm.fileExists(atPath: dstBin + ".new"), "Case 6 temp files cleaned")
    check(!fm.fileExists(atPath: maintLock), "Case 6 maintLock released")
    check(err3.contains("已自动回滚并恢复旧版服务"), "Case 6 rollback message: \(err3)")

    // Case 6b: Partial rollback — bootstrap fails AND restoring old binary fails -> MUST NOT bootstrap hybrid or claim full recovery!
    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
    try! "1".write(toFile: failRbBinFlag, atomically: true, encoding: .utf8)
    let (rc6b, err6b) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    try? fm.removeItem(atPath: failRbBinFlag)
    check(rc6b != 0, "Case 6b partial rollback (bin fail) must exit non-zero")
    check(!fm.fileExists(atPath: stateFile), "Case 6b MUST NOT bootstrap mismatched NEW bin + OLD plist")
    check((try? String(contentsOfFile: dstPlist)) == newPlistContent, "Case 6b stopped before overwriting plist on bin restore failure")
    check(err6b.contains("未能完整还原") && !err6b.contains("已自动回滚并恢复旧版服务") && !err6b.contains("已还原旧版文件"),
          "Case 6b honest partial-rollback error: \(err6b)")
    check(!fm.fileExists(atPath: maintLock), "Case 6b maintLock released")
    try? fm.removeItem(atPath: dstBin + ".bak")
    try? fm.removeItem(atPath: dstPlist + ".bak")

    // Case 6c: Partial rollback — bootstrap fails, bin restores OK, restoring old plist fails -> MUST NOT bootstrap hybrid!
    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
    try! "1".write(toFile: failRbPlistFlag, atomically: true, encoding: .utf8)
    let (rc6c, err6c) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    try? fm.removeItem(atPath: failRbPlistFlag)
    check(rc6c != 0, "Case 6c partial rollback (plist fail) must exit non-zero")
    try? fm.removeItem(atPath: dstBin + ".bak")
    try? fm.removeItem(atPath: dstPlist + ".bak")
    check(!fm.fileExists(atPath: stateFile), "Case 6c MUST NOT bootstrap mismatched OLD bin + NEW plist")
    check(err6c.contains("未能完整还原") && !err6c.contains("已自动回滚并恢复旧版服务"),
          "Case 6c honest partial-rollback error: \(err6c)")
    check(!fm.fileExists(atPath: maintLock), "Case 6c maintLock released")

    // Case 7a: Only old binary exists (no old plist) + bootstrap failure -> MUST preserve old binary (#03)
    try! "ONLY_OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: dstPlist)
    try? fm.removeItem(atPath: stateFile)
    let (rc7a, err7a) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rc7a != 0, "Case 7a partial-old-bin bootstrap fail must exit non-zero")
    check((try? String(contentsOfFile: dstBin)) == "ONLY_OLD_BIN", "Case 7a MUST preserve surviving old binary")
    check(!fm.fileExists(atPath: dstPlist), "Case 7a newly staged plist removed")
    check(!fm.fileExists(atPath: maintLock) && err7a.contains("已自动回滚并还原原有残余后台文件"), "Case 7a lock cleaned & clear msg: \(err7a)")
    do {
        var sess7a = DaemonLifecycleSession()
        _ = sess7a.beginInstall(openBattleNetOnReady: false)
        let p7a = sess7a.applyInstallCompletion(ok: false, stderr: err7a)
        if case .rolledBack = p7a.outcome { } else {
            check(false, "Case 7a clean restore of partial old files MUST classify as .rolledBack, got \(p7a.outcome)")
        }
        check(!p7a.shouldReconnectOnly, "Case 7a pre-incomplete state does not reconnect")
    }

    // Case 7a-fail: Only old binary exists, bootstrap fails AND restoring old binary fails -> honest error!
    try! "ONLY_OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: dstPlist)
    try! "1".write(toFile: failRbBinFlag, atomically: true, encoding: .utf8)
    let (rc7af, err7af) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    try? fm.removeItem(atPath: failRbBinFlag)
    check(rc7af != 0, "Case 7a-fail must exit non-zero")
    check(!fm.fileExists(atPath: dstPlist), "Case 7a-fail newly staged plist still cleaned")
    check(!fm.fileExists(atPath: maintLock) && err7af.contains("未能完整还原") && !err7af.contains("已还原原有残余后台文件"),
          "Case 7a-fail honest error: \(err7af)")
    check((try? String(contentsOfFile: dstBin + ".bak")) == "ONLY_OLD_BIN",
          "Case 7a-fail preserves last recoverable .bak copy")
    try? fm.removeItem(atPath: dstBin + ".bak")

    // Case 7b: Only old plist exists (no old binary) + bootstrap failure -> MUST preserve old plist (#03)
    try? fm.removeItem(atPath: dstBin)
    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
    let (rc7b, err7b) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rc7b != 0, "Case 7b partial-old-plist bootstrap fail must exit non-zero")
    check((try? String(contentsOfFile: dstPlist)) == oldPlistContent, "Case 7b MUST preserve surviving old plist")
    check(!fm.fileExists(atPath: dstBin), "Case 7b newly staged bin removed")
    check(!fm.fileExists(atPath: maintLock) && err7b.contains("残余后台文件"), "Case 7b lock cleaned & clear msg: \(err7b)")

    // Case 7c: Fresh install (no old files) bootstrap failure -> cleans up half-installed files
    try? fm.removeItem(atPath: dstBin)
    try? fm.removeItem(atPath: dstPlist)
    try? fm.removeItem(atPath: stateFile)
    let (rc4, _) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rc4 != 0, "Case 7c fresh bootstrap failure must exit non-zero")
    check(!fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: dstPlist), "Case 7c half-installed files cleaned")
    check(!fm.fileExists(atPath: maintLock), "Case 7c maintLock released")

    // Case 7d: SIGTERM during install MUST abort immediately without replacing files AND clean lock/staged (#02)
    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: failNewFlag)
    let slowMockBin = "\(root)/slow_mock_bin"
    try! fm.copyItem(atPath: mockBin, toPath: slowMockBin)
    let slowMarker = "\(root)/in_codesign"
    let slowRelease = "\(root)/codesign_release"
    try? fm.removeItem(atPath: slowMarker)
    try? fm.removeItem(atPath: slowRelease)
    try! """
    #!/bin/sh
    touch "\(slowMarker)"
    w=0
    while [ ! -f "\(slowRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
    exit 0
    """.write(toFile: "\(slowMockBin)/codesign", atomically: true, encoding: .utf8)
    try! fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: "\(slowMockBin)/codesign")
    let termProc = Process()
    termProc.executableURL = URL(fileURLWithPath: "/bin/sh")
    termProc.arguments = ["-c", sGood]
    var tenv = ProcessInfo.processInfo.environment
    tenv["PATH"] = "\(slowMockBin):/usr/bin:/bin:/usr/sbin:/sbin"
    termProc.environment = tenv
    try! termProc.run()
    let termWaitEnd = Date().addingTimeInterval(5.0)
    while !fm.fileExists(atPath: slowMarker) && Date() < termWaitEnd { usleep(10_000) }
    check(fm.fileExists(atPath: slowMarker), "Case 7d reached codesign stage")
    kill(termProc.processIdentifier, SIGTERM)
    try! "1".write(toFile: slowRelease, atomically: true, encoding: .utf8)
    termProc.waitUntilExit()
    check(termProc.terminationStatus != 0, "Case 7d SIGTERM must exit non-zero (got \(termProc.terminationStatus))")
    check((try? String(contentsOfFile: dstBin)) == "OLD_BIN", "Case 7d SIGTERM must NOT overwrite old binary")
    check(!fm.fileExists(atPath: maintLock), "Case 7d maintLock cleaned on SIGTERM")
    check(!fm.fileExists(atPath: dstBin + ".new") && !fm.fileExists(atPath: dstPlist + ".new"), "Case 7d staged .new cleaned on SIGTERM")

    // Case 7e..7l: Deterministic barrier SIGTERM/SIGINT rollback, commit boundary, double-signal,
    // partial rollback + direct retries preserving prior .bak, cleanup failure lock release & caller outcome checks
    do {
        let critMockBin = "\(root)/crit_mock_bin"
        try! fm.copyItem(atPath: mockBin, toPath: critMockBin)
        let phaseMarker     = "\(root)/phase_ready"
        let phaseRelease    = "\(root)/phase_release"
        let rbMarker        = "\(root)/rb_ready"
        let rbRelease       = "\(root)/rb_release"
        let trapModeFile    = "\(root)/trap_mode"
        let bootstrapLog    = "\(root)/bootstrap.log"
        let failRmNewFlag   = "\(root)/fail_rm_new"
        let failRmBakFlag   = "\(root)/fail_rm_bak"
        let failRmLockFlag  = "\(root)/fail_rm_lock"
        let failOldFlag     = "\(root)/fail_old_bootstrap"

        writeExec("../crit_mock_bin/mv", """
        #!/bin/sh
        mode=""
        [ -f "\(trapModeFile)" ] && mode="$(cat "\(trapModeFile)")"
        if [ -f "\(failRbBinFlag)" ]; then
          case "$2" in "\(dstBin).bak"|"\(dstBin).bak.tx."*) exit 1 ;; esac
        fi
        if [ -f "\(failRbPlistFlag)" ]; then
          case "$2" in "\(dstPlist).bak"|"\(dstPlist).bak.tx."*) exit 1 ;; esac
        fi
        if [ "$mode" = "before_first_mv" ] && [ "$2" = "\(dstBin).new" ]; then
          touch "\(phaseMarker)"
          w=0
          while [ ! -f "\(phaseRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
          exit 1
        fi
        if [ "$mode" = "after_first_mv" ] && [ "$2" = "\(dstBin).new" ]; then
          /bin/mv "$@"
          touch "\(phaseMarker)"
          w=0
          while [ ! -f "\(phaseRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
          exit 0
        fi
        if [ "$mode" = "double_sig_rb" ] && [ "$2" = "\(dstBin).new" ]; then
          /bin/mv "$@"
          touch "\(phaseMarker)"
          w=0
          while [ ! -f "\(phaseRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
          exit 0
        fi
        if [ "$mode" = "double_sig_rb" ] && [ "$2" = "\(dstBin).bak" ]; then
          touch "\(rbMarker)"
          w=0
          while [ ! -f "\(rbRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
          exec /bin/mv "$@"
        fi
        exec /bin/mv "$@"
        """)

        writeExec("../crit_mock_bin/launchctl", """
        #!/bin/sh
        sub="$1"
        mode=""
        [ -f "\(trapModeFile)" ] && mode="$(cat "\(trapModeFile)")"
        case "$sub" in
          bootout)
            echo "bootout" >> "\(bootoutLog)"
            rm -f "\(stateFile)"
            exit 0
            ;;
          print)
            [ -f "\(stateFile)" ]
            exit $?
            ;;
          bootstrap)
            plist="$3"
            echo "bootstrap:$plist" >> "\(bootstrapLog)"
            if [ -f "\(failNewFlag)" ] && grep -q "NEW_PLIST" "$plist"; then
              exit 1
            fi
            if [ -f "\(failOldFlag)" ] && grep -q "OLD_PLIST" "$plist"; then
              exit 1
            fi
            cat "$plist" > "\(stateFile)"
            if [ "$mode" = "after_bootstrap_commit" ] && grep -q "NEW_PLIST" "$plist"; then
              touch "\(phaseMarker)"
              w=0
              while [ ! -f "\(phaseRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
            fi
            exit 0
            ;;
        esac
        exit 0
        """)

        writeExec("../crit_mock_bin/rm", """
        #!/bin/sh
        mode=""
        [ -f "\(trapModeFile)" ] && mode="$(cat "\(trapModeFile)")"
        if [ "$mode" = "in_cleanup_exit" ]; then
          for a in "$@"; do
            case "$a" in *.bak)
              touch "\(phaseMarker)"
              w=0
              while [ ! -f "\(phaseRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
              exec /bin/rm "$@"
              ;;
            esac
          done
        fi
        if [ -f "\(failRmNewFlag)" ]; then
          for a in "$@"; do
            case "$a" in *.new) echo "mock rm failed on $a" >&2; exit 1 ;; esac
          done
        fi
        if [ -f "\(failRmBakFlag)" ]; then
          for a in "$@"; do
            case "$a" in *.bak|*.bak.tx.*) echo "mock rm failed on $a" >&2; exit 1 ;; esac
          done
        fi
        if [ -f "\(failRmLockFlag)" ]; then
          for a in "$@"; do
            if [ "$a" = "\(maintLock)" ]; then echo "mock rm failed on lock $a" >&2; exit 1; fi
          done
        fi
        exec /bin/rm "$@"
        """)

        func runInterruptedInstall(mode: String, sig: Int32, secondSigDuringRb: Int32? = nil, script: String = sGood) -> (Int32, String) {
            try? fm.removeItem(atPath: phaseMarker)
            try? fm.removeItem(atPath: phaseRelease)
            try? fm.removeItem(atPath: rbMarker)
            try? fm.removeItem(atPath: rbRelease)
            try? fm.removeItem(atPath: bootstrapLog)
            try! mode.write(toFile: trapModeFile, atomically: true, encoding: .utf8)

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/sh")
            proc.arguments = ["-c", script]
            var env = ProcessInfo.processInfo.environment
            env["PATH"] = "\(critMockBin):/usr/bin:/bin:/usr/sbin:/sbin"
            proc.environment = env
            let errPipe = Pipe()
            proc.standardError = errPipe
            proc.standardOutput = Pipe()
            try! proc.run()

            let dl = Date().addingTimeInterval(5.0)
            while !fm.fileExists(atPath: phaseMarker) && Date() < dl { usleep(5_000) }
            check(fm.fileExists(atPath: phaseMarker), "reached deterministic critical marker for \(mode)")
            kill(proc.processIdentifier, sig)
            try! "1".write(toFile: phaseRelease, atomically: true, encoding: .utf8)

            if let sig2 = secondSigDuringRb {
                let dl2 = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: rbMarker) && Date() < dl2 { usleep(5_000) }
                check(fm.fileExists(atPath: rbMarker), "reached deterministic rollback marker for \(mode)")
                kill(proc.processIdentifier, sig2)
                try! "1".write(toFile: rbRelease, atomically: true, encoding: .utf8)
            }

            let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            try? fm.removeItem(atPath: trapModeFile)
            let errStr = String(data: errData, encoding: .utf8) ?? ""
            return (proc.terminationStatus, errStr)
        }

        // Case 7e: After stop, BEFORE 1st mv — both SIGTERM & SIGINT must roll back cleanly & allow retry
        for (sigName, sigNum, expRc) in [("SIGTERM", SIGTERM, Int32(143)), ("SIGINT", SIGINT, Int32(130))] {
            try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
            try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
            try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
            let (rc, err) = runInterruptedInstall(mode: "before_first_mv", sig: sigNum)
            check(rc == expRc, "Case 7e(\(sigName)) expected rc=\(expRc), got \(rc), err=\(err)")
            check((try? String(contentsOfFile: dstBin)) == "OLD_BIN", "Case 7e(\(sigName)) old bin intact")
            check((try? String(contentsOfFile: dstPlist)) == oldPlistContent, "Case 7e(\(sigName)) old plist intact")
            check((try? String(contentsOfFile: stateFile)) == oldPlistContent, "Case 7e(\(sigName)) old service restarted")
            check(!fm.fileExists(atPath: dstBin + ".bak") && !fm.fileExists(atPath: dstPlist + ".bak"), "Case 7e(\(sigName)) backups cleaned")
            check(!fm.fileExists(atPath: dstBin + ".new") && !fm.fileExists(atPath: dstPlist + ".new"), "Case 7e(\(sigName)) staged cleaned")
            check(!fm.fileExists(atPath: maintLock), "Case 7e(\(sigName)) maintLock released")
            check(err.contains("被中断") && err.contains("已自动回滚并恢复旧版服务"), "Case 7e(\(sigName)) clear msg: \(err)")
        }

        // Case 7f: After 1st mv (ONLY dstBin replaced with NEW_BIN, plist still OLD) — both SIGTERM & SIGINT roll back
        for (sigName, sigNum, expRc) in [("SIGTERM", SIGTERM, Int32(143)), ("SIGINT", SIGINT, Int32(130))] {
            try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
            try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
            try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
            let (rc, err) = runInterruptedInstall(mode: "after_first_mv", sig: sigNum)
            check(rc == expRc, "Case 7f(\(sigName)) expected rc=\(expRc), got \(rc), err=\(err)")
            check((try? String(contentsOfFile: dstBin)) == "OLD_BIN", "Case 7f(\(sigName)) rolled back NEW_BIN -> OLD_BIN")
            check((try? String(contentsOfFile: dstPlist)) == oldPlistContent, "Case 7f(\(sigName)) old plist intact")
            check((try? String(contentsOfFile: stateFile)) == oldPlistContent, "Case 7f(\(sigName)) old service restarted")
            check(!fm.fileExists(atPath: dstBin + ".bak") && !fm.fileExists(atPath: maintLock), "Case 7f(\(sigName)) cleaned")
            check(err.contains("被中断") && err.contains("已自动回滚并恢复旧版服务"), "Case 7f(\(sigName)) clear msg: \(err)")
        }
        // Retry immediately after critical interruption must succeed cleanly!
        let (rcRetry, errRetry) = runShellWithMockPath(sGood, mockBinDir: mockBin)
        check(rcRetry == 0 && (try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
              (try? String(contentsOfFile: stateFile)) == newPlistContent,
              "Case 7f post-interrupt retry succeeds (rc=\(rcRetry), err=\(errRetry))")

        // Case 7g: Old files existed, but old service was NOT running before transaction -> restore files without starting service
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try? fm.removeItem(atPath: stateFile)
        let (rc7g, err7g) = runInterruptedInstall(mode: "after_first_mv", sig: SIGTERM)
        check(rc7g == 143, "Case 7g rc=143")
        check((try? String(contentsOfFile: dstBin)) == "OLD_BIN" && (try? String(contentsOfFile: dstPlist)) == oldPlistContent,
              "Case 7g files restored")
        check(!fm.fileExists(atPath: stateFile), "Case 7g MUST NOT start service that was not running initially")
        check(err7g.contains("已自动回滚并还原原有后台文件") && err7g.contains("原服务在操作前未运行") && !fm.fileExists(atPath: maintLock),
              "Case 7g msg & lock: \(err7g)")
        do {
            var sess7g = DaemonLifecycleSession()
            _ = sess7g.beginInstall(openBattleNetOnReady: true)
            let p7g = sess7g.applyInstallCompletion(ok: false, stderr: err7g)
            if case .rolledBack(let m) = p7g.outcome {
                check(m.contains("原服务在操作前未运行"), "Case 7g caller preserves pre-stopped message")
            } else {
                check(false, "Case 7g clean restore of pre-stopped state MUST classify as .rolledBack (NOT incompleteRecovery), got \(p7g.outcome)")
            }
            check(!p7g.shouldVerifyHandshake && !p7g.shouldReconnectOnly && !sess7g.pendingOpenBattleNet,
                  "Case 7g caller cancels Battle.net and does not report incomplete recovery")
            check(p7g.logs.contains(where: { $0.contains("已回滚") && !$0.contains("恢复不完整") }),
                  "Case 7g caller log text clearly states rolledBack, not incompleteRecovery: \(p7g.logs)")
        }

        // Case 7h: Fresh install (no old files) interrupted after 1st mv -> cleans newly placed helper & lock
        try? fm.removeItem(atPath: dstBin)
        try? fm.removeItem(atPath: dstPlist)
        try? fm.removeItem(atPath: stateFile)
        let (rc7h, err7h) = runInterruptedInstall(mode: "after_first_mv", sig: SIGTERM)
        check(rc7h == 143 && !fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: dstPlist) && !fm.fileExists(atPath: stateFile),
              "Case 7h fresh install rollback cleaned all files (err=\(err7h))")
        check(!fm.fileExists(atPath: maintLock) && err7h.contains("已清理未完成的安装文件"), "Case 7h lock & msg: \(err7h)")

        // Case 7i: Commit boundary — SIGTERM during bootstrap AFTER bootstrap already committed NEW service -> MUST NOT roll back!
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
        let (rc7i, err7i) = runInterruptedInstall(mode: "after_bootstrap_commit", sig: SIGTERM)
        check(rc7i == 143, "Case 7i exits with signal rc=143")
        check((try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
              (try? String(contentsOfFile: dstPlist)) == newPlistContent &&
              (try? String(contentsOfFile: stateFile)) == newPlistContent,
              "Case 7i commit boundary MUST preserve committed NEW service (err=\(err7i))")
        let bLines7i = ((try? String(contentsOfFile: bootstrapLog)) ?? "").split(separator: "\n")
        check(bLines7i.count == 1, "Case 7i MUST NOT bootstrap a second time (count=\(bLines7i.count))")
        check(!fm.fileExists(atPath: dstBin + ".bak") && !fm.fileExists(atPath: dstPlist + ".bak") && !fm.fileExists(atPath: maintLock),
              "Case 7i cleans .bak and lock after committed exit")
        check(err7i.contains("新版后台服务已部署"), "Case 7i emits deployed-pending-handshake marker (err=\(err7i))")

        // Caller verification for Case 7i (committed + SIGTERM): MUST stay in verify-handshake & keep Battle.net request!
        do {
            var sess = DaemonLifecycleSession()
            check(sess.beginInstall(openBattleNetOnReady: true), "Case 7i caller beginInstall")
            // Even when osascript reports ok=false with signal exit 143, stderr carries committed marker
            let plan = sess.applyInstallCompletion(ok: (rc7i == 0), stderr: err7i)
            if case .deployedPendingHandshake(let warn) = plan.outcome {
                check(warn != nil && warn!.contains("新版后台服务已部署"), "Case 7i caller preserves warning")
            } else {
                check(false, "Case 7i caller must classify as deployedPendingHandshake, got \(plan.outcome)")
            }
            check(plan.shouldVerifyHandshake && sess.pendingDaemonVerify, "Case 7i caller enters handshake verification")
            check(sess.pendingOpenBattleNet, "Case 7i caller MUST NOT cancel pending Battle.net launch")

            // Matching version READY + verified v2 state verifies handshake & proceeds to open Battle.net (R26)
            var readyMatch = HelperState()
            readyMatch.phase = .ready
            readyMatch.daemonMode = true
            readyMatch.helperVersion = kExpectedHelperVer
            readyMatch.helperBuild = kExpectedHelperBuild
            readyMatch.sipOK = true
            readyMatch.negotiationState = .v2Ready
            readyMatch.hasInstanceSnapshots = true
            readyMatch.hasCompletedInitialScan = true
            let rpOk = sess.applyReadyState(readyMatch)
            check(!sess.pendingDaemonVerify && !sess.pendingOpenBattleNet, "Case 7i caller clears pending flags on READY")
            check(rpOk.shouldOpenBattleNet, "Case 7i caller opens Battle.net after version handshake succeeds")
            check(rpOk.logs.contains(where: { $0.contains("握手校验通过") }), "Case 7i caller logs version verified")

            // Mismatched version READY must log mismatch & NOT open Battle.net
            var sessBadVer = DaemonLifecycleSession()
            _ = sessBadVer.beginInstall(openBattleNetOnReady: true)
            _ = sessBadVer.applyInstallCompletion(ok: false, stderr: err7i)
            var readyOld = readyMatch
            readyOld.helperVersion = "2.3.0"
            let rpOld = sessBadVer.applyReadyState(readyOld)
            check(!rpOld.shouldOpenBattleNet, "Case 7i caller MUST NOT open Battle.net on version mismatch")
            check(rpOld.logs.contains(where: { $0.contains("版本校验未通过") }), "Case 7i caller logs version mismatch")

            // Timeout on deployedPendingHandshake marks daemonHandshakeTimedOut & clears Battle.net
            var sessTo = DaemonLifecycleSession()
            _ = sessTo.beginInstall(openBattleNetOnReady: true)
            let pTo = sessTo.applyInstallCompletion(ok: false, stderr: err7i)
            let toMsg = sessTo.handleVerifyTimeout(expectedGen: pTo.verifyGen)
            check(toMsg != nil && sessTo.daemonHandshakeTimedOut && !sessTo.pendingOpenBattleNet,
                  "Case 7i caller timeout clears pending Battle.net and flags timeout")
        }

        // Case 7j: Double signal (SIGTERM + SIGINT during rollback) -> idempotent single rollback
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
        let (rc7j, err7j) = runInterruptedInstall(mode: "double_sig_rb", sig: SIGTERM, secondSigDuringRb: SIGINT)
        check(rc7j == 143, "Case 7j rc=143")
        check((try? String(contentsOfFile: dstBin)) == "OLD_BIN" &&
              (try? String(contentsOfFile: dstPlist)) == oldPlistContent &&
              (try? String(contentsOfFile: stateFile)) == oldPlistContent,
              "Case 7j double signal still completes single clean rollback (err=\(err7j))")
        let bLines7j = ((try? String(contentsOfFile: bootstrapLog)) ?? "").split(separator: "\n")
        check(bLines7j.count == 1, "Case 7j double signal must bootstrap old service exactly once (count=\(bLines7j.count))")
        check(!fm.fileExists(atPath: maintLock), "Case 7j maintLock released")
        do {
            var sessRb = DaemonLifecycleSession()
            _ = sessRb.beginInstall(openBattleNetOnReady: true)
            let planRb = sessRb.applyInstallCompletion(ok: false, stderr: err7j)
            if case .rolledBack = planRb.outcome { } else {
                check(false, "Case 7j caller must classify as rolledBack, got \(planRb.outcome)")
            }
            check(!planRb.shouldVerifyHandshake && planRb.shouldReconnectOnly && !sessRb.pendingOpenBattleNet,
                  "Case 7j caller cancels Battle.net and schedules reconnect-only")
        }

        // Case 7k: Partial rollback failure during critical SIGTERM -> preserves last recoverable .bak, NO hybrid bootstrap
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
        try! "1".write(toFile: failRbBinFlag, atomically: true, encoding: .utf8)
        let (rc7k, err7k) = runInterruptedInstall(mode: "after_first_mv", sig: SIGTERM)
        try? fm.removeItem(atPath: failRbBinFlag)
        check(rc7k == 143 && !fm.fileExists(atPath: stateFile), "Case 7k must not bootstrap hybrid service")
        check(fm.fileExists(atPath: dstBin + ".bak") && (try? String(contentsOfFile: dstBin + ".bak")) == "OLD_BIN",
              "Case 7k MUST preserve last recoverable .bak backup on partial rollback failure")
        check(fm.fileExists(atPath: dstPlist + ".bak") && (try? String(contentsOfFile: dstPlist + ".bak")) == oldPlistContent,
              "Case 7k MUST preserve last recoverable plist .bak backup")
        check(!fm.fileExists(atPath: maintLock) && err7k.contains("未能完整还原"), "Case 7k lock released & honest error: \(err7k)")
        do {
            var sessInc = DaemonLifecycleSession()
            _ = sessInc.beginInstall(openBattleNetOnReady: true)
            let planInc = sessInc.applyInstallCompletion(ok: false, stderr: err7k)
            if case .incompleteRecovery = planInc.outcome { } else {
                check(false, "Case 7k caller must classify as incompleteRecovery, got \(planInc.outcome)")
            }
            check(!planInc.shouldVerifyHandshake && !sessInc.pendingOpenBattleNet,
                  "Case 7k caller marks incomplete recovery and cancels Battle.net")
        }

        // Case 7k-1..7k-3: Direct consecutive retries FROM Case 7k's UNTOUCHED terminal state (no artificial rebuild!)
        // 7k-1a: Retry with missing srcBin (preflight failure) MUST preserve prior OLD_BIN & OLD_PLIST .bak!
        let sMissingSrc = DaemonManager.makeInstallScript(
            srcBin: "\(root)/missing_helper", expectedSHA256: validSHA, plistXML: newPlistContent,
            dstDir: dstDir, dstBin: dstBin, dstPlist: dstPlist, maintLock: maintLock
        )
        let sBadShaLocal = DaemonManager.makeInstallScript(
            srcBin: srcBin, expectedSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
            plistXML: newPlistContent, dstDir: dstDir, dstBin: dstBin, dstPlist: dstPlist, maintLock: maintLock
        )
        let (rc7k1a, _) = runShellWithMockPath(sMissingSrc, mockBinDir: critMockBin)
        check(rc7k1a != 0, "Case 7k-1a missing srcBin fails")
        check((try? String(contentsOfFile: dstBin + ".bak")) == "OLD_BIN" &&
              (try? String(contentsOfFile: dstPlist + ".bak")) == oldPlistContent,
              "Case 7k-1a preflight missing-src retry MUST preserve prior .bak recovery copies")
        check(!fm.fileExists(atPath: maintLock), "Case 7k-1a lock released")

        // 7k-1b: Retry with bad SHA-256 (preflight failure) MUST preserve prior .bak!
        let (rc7k1b, _) = runShellWithMockPath(sBadShaLocal, mockBinDir: critMockBin)
        check(rc7k1b != 0, "Case 7k-1b bad SHA fails")
        check((try? String(contentsOfFile: dstBin + ".bak")) == "OLD_BIN" &&
              (try? String(contentsOfFile: dstPlist + ".bak")) == oldPlistContent,
              "Case 7k-1b preflight bad-SHA retry MUST preserve prior .bak recovery copies")
        check(!fm.fileExists(atPath: maintLock), "Case 7k-1b lock released")

        // 7k-2a: Retry passes preflight, then bootstrap FAILS -> MUST preserve prior .bak AND leave no .bak.tx.* orphans!
        try! "1".write(toFile: failNewFlag, atomically: true, encoding: .utf8)
        let (rc7k2a, err7k2a) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        try? fm.removeItem(atPath: failNewFlag)
        check(rc7k2a != 0, "Case 7k-2a bootstrap failure exits non-zero (err=\(err7k2a))")
        check((try? String(contentsOfFile: dstBin + ".bak")) == "OLD_BIN" &&
              (try? String(contentsOfFile: dstPlist + ".bak")) == oldPlistContent,
              "Case 7k-2a post-preflight bootstrap failure MUST preserve prior .bak recovery copies")
        let txOrphans2a = ((try? fm.contentsOfDirectory(atPath: dstDir)) ?? []).filter { $0.contains(".bak.tx.") }
        check(txOrphans2a.isEmpty && !fm.fileExists(atPath: maintLock),
              "Case 7k-2a cleans per-tx backup and lock (orphans=\(txOrphans2a))")

        // 7k-2b: Retry passes preflight, then receives critical SIGTERM -> MUST still preserve prior .bak!
        let (rc7k2b, _) = runInterruptedInstall(mode: "after_first_mv", sig: SIGTERM)
        check(rc7k2b == 143, "Case 7k-2b critical SIGTERM exits 143")
        check((try? String(contentsOfFile: dstBin + ".bak")) == "OLD_BIN" &&
              (try? String(contentsOfFile: dstPlist + ".bak")) == oldPlistContent,
              "Case 7k-2b critical SIGTERM retry MUST still preserve prior .bak recovery copies")
        check(!fm.fileExists(atPath: maintLock), "Case 7k-2b lock released")

        // 7k-2c: Second CONSECUTIVE incomplete rollback -> leaves .bak.tx.<PID1> while STILL preserving original OLD_BIN .bak!
        try! "1".write(toFile: failRbBinFlag, atomically: true, encoding: .utf8)
        let (rc7k2c, err7k2c) = runInterruptedInstall(mode: "after_first_mv", sig: SIGTERM)
        try? fm.removeItem(atPath: failRbBinFlag)
        check(rc7k2c == 143 && err7k2c.contains("未能完整还原"), "Case 7k-2c second incomplete rollback exits 143 (err=\(err7k2c))")
        check((try? String(contentsOfFile: dstBin + ".bak")) == "OLD_BIN" &&
              (try? String(contentsOfFile: dstPlist + ".bak")) == oldPlistContent,
              "Case 7k-2c MUST still preserve original last-recoverable .bak after 2nd incomplete rollback")
        let txAfterSecondFail = ((try? fm.contentsOfDirectory(atPath: dstDir)) ?? []).filter { $0.contains(".bak.tx.") }
        check(!txAfterSecondFail.isEmpty, "Case 7k-2c created per-tx backup from 2nd incomplete rollback")
        check(!fm.fileExists(atPath: maintLock), "Case 7k-2c lock released")

        // 7k-3: Final recovery retry SUCCEEDS -> NEW_BIN & NEW_PLIST active, prior .bak AND ALL stale .bak.tx.* swept!
        let (rc7k3, err7k3) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        check(rc7k3 == 0, "Case 7k-3 final recovery retry succeeds (rc=\(rc7k3), err=\(err7k3))")
        check((try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
              (try? String(contentsOfFile: dstPlist)) == newPlistContent &&
              (try? String(contentsOfFile: stateFile)) == newPlistContent,
              "Case 7k-3 final recovery installs & activates NEW service")
        let remainingBakBin = ((try? fm.contentsOfDirectory(atPath: dstDir)) ?? []).filter { $0.contains(".bak") }
        let plistParent = (dstPlist as NSString).deletingLastPathComponent
        let remainingBakPlist = ((try? fm.contentsOfDirectory(atPath: plistParent)) ?? []).filter { $0.contains(".bak") }
        check(remainingBakBin.isEmpty && remainingBakPlist.isEmpty && !fm.fileExists(atPath: maintLock),
              "Case 7k-3 sweeps ALL prior .bak and stale .bak.tx.* after commit (bin=\(remainingBakBin), plist=\(remainingBakPlist))")

        // Case 7l: Cleanup rm failure MUST report visible error, STILL release own maintLock, never touch other's lock, & allow retry!
        // 7l-1: Pre-commit cleanup failure (bad SHA + mock rm fails on *.new)
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
        try! "1".write(toFile: failRmNewFlag, atomically: true, encoding: .utf8)
        let (rc7l1, err7l1) = runShellWithMockPath(sBadShaLocal, mockBinDir: critMockBin)
        try? fm.removeItem(atPath: failRmNewFlag)
        check(rc7l1 != 0, "Case 7l-1 exits non-zero on cleanup failure")
        check(err7l1.contains("清理临时或备份文件失败") || err7l1.contains("mock rm failed"),
              "Case 7l-1 cleanup error is visible (err=\(err7l1))")
        check(!fm.fileExists(atPath: maintLock), "Case 7l-1 MUST release own maintLock despite cleanup failure")
        try? fm.removeItem(atPath: dstBin + ".new")

        // 7l-2: Post-commit cleanup failure (install succeeds + mock rm fails on *.bak)
        try! "1".write(toFile: failRmBakFlag, atomically: true, encoding: .utf8)
        let (rc7l2, err7l2) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        try? fm.removeItem(atPath: failRmBakFlag)
        check(rc7l2 != 0, "Case 7l-2 post-commit cleanup failure exits non-zero")
        check(err7l2.contains("新版后台服务已部署") && err7l2.contains("清理临时或备份文件失败"),
              "Case 7l-2 reports both deployed status and cleanup failure (err=\(err7l2))")
        check(!fm.fileExists(atPath: maintLock), "Case 7l-2 MUST release own maintLock despite .bak cleanup failure")
        check((try? String(contentsOfFile: dstBin)) == "NEW_BIN" && (try? String(contentsOfFile: stateFile)) == newPlistContent,
              "Case 7l-2 committed service stays active")
        do {
            var sess7l2 = DaemonLifecycleSession()
            _ = sess7l2.beginInstall(openBattleNetOnReady: true)
            let p7l2 = sess7l2.applyInstallCompletion(ok: false, stderr: err7l2)
            if case .deployedPendingHandshake(let w) = p7l2.outcome {
                check(w != nil && w!.contains("清理临时或备份文件失败"), "Case 7l-2 caller keeps cleanup warning")
            } else {
                check(false, "Case 7l-2 caller must classify as deployedPendingHandshake, got \(p7l2.outcome)")
            }
            check(p7l2.shouldVerifyHandshake && sess7l2.pendingOpenBattleNet,
                  "Case 7l-2 caller still proceeds to version handshake & preserves Battle.net")
        }

        // 7l-3: Another live operation's lock MUST NOT be touched even when cleanup rm mock is failing
        try! fm.createDirectory(atPath: maintLock, withIntermediateDirectories: true)
        let otherOwner7l = maintLock + "/owner"
        let liveOwner7l = "\(getpid())"
        try! "\(liveOwner7l)\n".write(toFile: otherOwner7l, atomically: true, encoding: .utf8)
        try! "1".write(toFile: failRmBakFlag, atomically: true, encoding: .utf8)
        let (rc7l3, err7l3) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        try? fm.removeItem(atPath: failRmBakFlag)
        check(rc7l3 != 0 && err7l3.contains("正在进行中"), "Case 7l-3 rejects when another op holds lock: \(err7l3)")
        check((try? String(contentsOfFile: otherOwner7l))?.trimmingCharacters(in: .whitespacesAndNewlines) == liveOwner7l,
              "Case 7l-3 MUST NOT remove another operation's lock")
        try! fm.removeItem(atPath: maintLock)

        // 7l-4: Next maintenance run enters cleanly and cleans leftover .bak from 7l-2!
        let (rc7l4, err7l4) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        check(rc7l4 == 0 && !fm.fileExists(atPath: maintLock) && !fm.fileExists(atPath: dstBin + ".bak"),
              "Case 7l-4 subsequent maintenance enters cleanly & cleans leftover .bak (rc=\(rc7l4), err=\(err7l4))")

        // Case 7n: First SIGTERM and SIGINT delivered INSIDE cleanup_exit (after commit) MUST preserve deployed service,
        // release maintLock, and allow immediate next maintenance!
        for (sigName, sigNum) in [("SIGTERM", SIGTERM), ("SIGINT", SIGINT)] {
            try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
            try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
            try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
            let (rc7n, err7n) = runInterruptedInstall(mode: "in_cleanup_exit", sig: sigNum)
            check((try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
                  (try? String(contentsOfFile: dstPlist)) == newPlistContent &&
                  (try? String(contentsOfFile: stateFile)) == newPlistContent,
                  "Case 7n(\(sigName)) preserves deployed service (rc=\(rc7n), err=\(err7n))")
            check(!fm.fileExists(atPath: maintLock), "Case 7n(\(sigName)) MUST release maintLock even when signal hits inside cleanup_exit")
            let (rcNext, errNext) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
            check(rcNext == 0 && !fm.fileExists(atPath: maintLock),
                  "Case 7n(\(sigName)) immediate next maintenance enters cleanly (rc=\(rcNext), err=\(errNext))")
        }

        // Case 7o: Install maintLock removal failure MUST exit non-zero, NEVER claim "维护锁已释放",
        // report deployed + lock-cleanup guidance, and classify as deployedPendingHandshake(warning:)
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
        try! "1".write(toFile: failRmLockFlag, atomically: true, encoding: .utf8)
        let (rc7o, err7o) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        try? fm.removeItem(atPath: failRmLockFlag)
        check(rc7o != 0, "Case 7o install lock-rm failure MUST exit non-zero (got \(rc7o))")
        check(fm.fileExists(atPath: maintLock), "Case 7o lock genuinely remained on disk")
        check(err7o.contains("新版后台服务已部署") && err7o.contains("释放维护锁失败") && !err7o.contains("维护锁已释放"),
              "Case 7o honest deployed + lock-cleanup error without false release claim (err=\(err7o))")
        do {
            var sess7o = DaemonLifecycleSession()
            _ = sess7o.beginInstall(openBattleNetOnReady: true)
            let p7o = sess7o.applyInstallCompletion(ok: false, stderr: err7o)
            if case .deployedPendingHandshake(let w) = p7o.outcome {
                check(w != nil && w!.contains("释放维护锁失败"), "Case 7o caller surfaces lock-release warning")
            } else {
                check(false, "Case 7o caller must classify as deployedPendingHandshake, got \(p7o.outcome)")
            }
        }
        try? fm.removeItem(atPath: maintLock)

        // Case 7m (negative test): Old service WAS running, files restored OK, but restarting old service FAILS -> .incompleteRecovery!
        try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
        try! "1".write(toFile: failNewFlag, atomically: true, encoding: .utf8)
        try! "1".write(toFile: failOldFlag, atomically: true, encoding: .utf8)
        let (rc7m, err7m) = runShellWithMockPath(sGood, mockBinDir: critMockBin)
        try? fm.removeItem(atPath: failNewFlag)
        try? fm.removeItem(atPath: failOldFlag)
        check(rc7m != 0 && (try? String(contentsOfFile: dstBin)) == "OLD_BIN" && !fm.fileExists(atPath: stateFile),
              "Case 7m files restored but old service failed to restart (err=\(err7m))")
        check(err7m.contains("已还原旧版文件但未能自动拉起旧服务") && !fm.fileExists(atPath: maintLock),
              "Case 7m explicit restart-failed message & lock released: \(err7m)")
        do {
            var sess7m = DaemonLifecycleSession()
            _ = sess7m.beginInstall(openBattleNetOnReady: true)
            let p7m = sess7m.applyInstallCompletion(ok: false, stderr: err7m)
            if case .incompleteRecovery(let m) = p7m.outcome {
                check(m.contains("未能自动拉起旧服务"), "Case 7m caller preserves restart-failed detail")
            } else {
                check(false, "Case 7m failed restart of previously running service MUST classify as .incompleteRecovery, got \(p7m.outcome)")
            }
            check(!p7m.shouldVerifyHandshake && !sess7m.pendingOpenBattleNet, "Case 7m cancels Battle.net")
        }

        // Case 7p: Verify-window repeated-click protection (after deploy, before READY):
        // main button & menu MUST share busy state, reject duplicate install/uninstall, preserve pendingOpenBattleNet,
        // and re-enable cleanly after READY (match or mismatch) or timeout!
        do {
            var sess7p = DaemonLifecycleSession()
            var startedOps = 0
            if sess7p.beginInstall(openBattleNetOnReady: true) { startedOps += 1 }
            let plan7p = sess7p.applyInstallCompletion(ok: true, stderr: "")
            check(startedOps == 1 && plan7p.shouldVerifyHandshake && sess7p.pendingDaemonVerify && sess7p.pendingOpenBattleNet,
                  "Case 7p entered verify window with pending Battle.net")
            check(sess7p.isMaintenanceBusy, "Case 7p isMaintenanceBusy is true during verify window")

            let ctlBusy = sess7p.controlsState(installed: true)
            check(ctlBusy.primaryAction == .busy && !ctlBusy.buttonEnabled && ctlBusy.buttonTitle == "握手校验中…" &&
                  !ctlBusy.menuDaemonEnabled && ctlBusy.menuDaemonTitle == "后台服务握手校验中…" &&
                  ctlBusy.menuUninstallHidden && !ctlBusy.menuUninstallEnabled,
                  "Case 7p main button & menu unified as disabled .busy during verify window")

            // Repeated clicks on main button & menu (install or uninstall) MUST all be rejected!
            for _ in 0..<3 {
                if sess7p.beginInstall(openBattleNetOnReady: false) { startedOps += 1 }
                if sess7p.beginUninstall() { startedOps += 1 }
            }
            check(startedOps == 1, "Case 7p repeated clicks during verify window MUST start only 1 maintenance (got \(startedOps))")
            check(sess7p.pendingDaemonVerify && sess7p.pendingOpenBattleNet && sess7p.daemonVerifyGen == plan7p.verifyGen,
                  "Case 7p rejected clicks MUST NOT clobber pendingDaemonVerify or pendingOpenBattleNet")

            // Path A: Matching READY + first trusted state completes verify, triggers Battle.net & unlocks controls to .uninstall (R26)
            var readyOk = HelperState(); readyOk.phase = .ready; readyOk.daemonMode = true
            readyOk.helperVersion = kExpectedHelperVer; readyOk.helperBuild = kExpectedHelperBuild; readyOk.sipOK = true
            readyOk.negotiationState = .v2Ready; readyOk.hasInstanceSnapshots = true; readyOk.hasCompletedInitialScan = true
            let rpA = sess7p.applyReadyState(readyOk)
            check(!sess7p.isMaintenanceBusy && rpA.shouldOpenBattleNet, "Case 7p Path A READY unlocks & opens Battle.net")
            let ctlA = sess7p.controlsState(installed: true)
            check(ctlA.primaryAction == .uninstall && ctlA.buttonEnabled && ctlA.menuDaemonEnabled,
                  "Case 7p Path A controls restored to enabled .uninstall")

            // Path B: Version-mismatch READY unlocks controls to .update & does NOT open Battle.net
            var sess7pB = DaemonLifecycleSession()
            _ = sess7pB.beginInstall(openBattleNetOnReady: true)
            _ = sess7pB.applyInstallCompletion(ok: true, stderr: "")
            check(sess7pB.controlsState(installed: true).primaryAction == .busy, "Case 7p Path B busy before READY")
            var readyOld = readyOk; readyOld.helperVersion = "2.3.0"
            let rpB = sess7pB.applyReadyState(readyOld)
            check(!sess7pB.isMaintenanceBusy && !rpB.shouldOpenBattleNet, "Case 7p Path B mismatch unlocks without Battle.net")
            check(sess7pB.controlsState(installed: true).primaryAction == .update && sess7pB.controlsState(installed: true).buttonEnabled,
                  "Case 7p Path B controls restored to enabled .update")

            // Path C: Handshake timeout unlocks controls to .reinstall & clears pendingOpenBattleNet
            var sess7pC = DaemonLifecycleSession()
            _ = sess7pC.beginInstall(openBattleNetOnReady: true)
            let pC = sess7pC.applyInstallCompletion(ok: true, stderr: "")
            check(sess7pC.controlsState(installed: true).primaryAction == .busy, "Case 7p Path C busy before timeout")
            let toMsgC = sess7pC.handleVerifyTimeout(expectedGen: pC.verifyGen)
            check(toMsgC != nil && !sess7pC.isMaintenanceBusy && !sess7pC.pendingOpenBattleNet,
                  "Case 7p Path C timeout unlocks & clears Battle.net")
            check(sess7pC.controlsState(installed: true).primaryAction == .reinstall && sess7pC.controlsState(installed: true).buttonEnabled,
                  "Case 7p Path C controls restored to enabled .reinstall")
        }

        // Case 7q (R4 P2 #1): Legitimate install lock handoff (A deletes own lock, B immediately acquires same-named lock)
        // across /bin/sh & /bin/bash --posix MUST succeed cleanly without manual-cleanup warning, while silent no-op rm still fails!
        do {
            let handoffMockBin = root + "/handoff_mock_bin"
            try! fm.copyItem(atPath: mockBin, toPath: handoffMockBin)
            let handoffModeFile = root + "/handoff_mode"
            try! """
            #!/bin/sh
            for a in "$@"; do
              if [ "$a" = "\(maintLock)" ]; then
                hmode=""
                [ -f "\(handoffModeFile)" ] && hmode="$(cat "\(handoffModeFile)")"
                case "$hmode" in
                  stamped_b)
                    /bin/rm "$@" || exit $?
                    /bin/mkdir "\(maintLock)" && printf '%s\\n' "NEXT_OP_B" > "\(maintLock)/owner"
                    exit 0
                    ;;
                  unstamped_b)
                    /bin/rm "$@" || exit $?
                    /bin/mkdir "\(maintLock)"
                    exit 0
                    ;;
                  silent_noop_own)
                    exit 0
                    ;;
                esac
              fi
            done
            exec /bin/rm "$@"
            """.write(toFile: handoffMockBin + "/rm", atomically: true, encoding: .utf8)
            chmod(handoffMockBin + "/rm", 0o755)

            for sh in posixTestShells {
                // 7q-1: Process B acquired maintLock and already stamped NEXT_OP_B
                try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                try! "stamped_b".write(toFile: handoffModeFile, atomically: true, encoding: .utf8)
                let (rc7q1, err7q1) = runShellWithMockPath(sGood, mockBinDir: handoffMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc7q1 == 0 && err7q1.isEmpty,
                      "Case 7q-1(\(sh.name)) legitimate stamped lock handoff MUST exit 0 without warning (rc=\(rc7q1), err=\(err7q1))")
                check(fm.fileExists(atPath: maintLock) &&
                      ((try? String(contentsOfFile: maintLock + "/owner"))?.trimmingCharacters(in: .whitespacesAndNewlines) == "NEXT_OP_B"),
                      "Case 7q-1(\(sh.name)) Process B's lock and owner MUST remain intact")
                try? fm.removeItem(atPath: maintLock)

                // 7q-2: Process B created maintLock via mkdir and has not written owner yet
                try! "unstamped_b".write(toFile: handoffModeFile, atomically: true, encoding: .utf8)
                let (rc7q2, err7q2) = runShellWithMockPath(sGood, mockBinDir: handoffMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc7q2 == 0 && err7q2.isEmpty,
                      "Case 7q-2(\(sh.name)) legitimate unstamped lock handoff MUST exit 0 without warning (rc=\(rc7q2), err=\(err7q2))")
                check(fm.fileExists(atPath: maintLock), "Case 7q-2(\(sh.name)) Process B's newly created lock directory survives")
                try? fm.removeItem(atPath: maintLock)

                // 7q-3: Two real consecutive operations back-to-back (A releases while waiter B spins to acquire immediately & run sGood)
                try? fm.removeItem(atPath: handoffModeFile)
                let aHoldMarker = root + "/a_in_cleanup"
                let bReadyMarker = root + "/b_spinning"
                try? fm.removeItem(atPath: aHoldMarker)
                try? fm.removeItem(atPath: bReadyMarker)
                let realHandoffBin = root + "/real_handoff_bin_\(sh.name)"
                try? fm.removeItem(atPath: realHandoffBin)
                try! fm.copyItem(atPath: mockBin, toPath: realHandoffBin)
                try! """
                #!/bin/sh
                for a in "$@"; do
                  if [ "$a" = "\(maintLock)" ] && [ ! -f "\(aHoldMarker)" ]; then
                    touch "\(aHoldMarker)"
                    w=0
                    while [ ! -f "\(bReadyMarker)" ] && [ $w -lt 300 ]; do /bin/sleep 0.005; w=$((w + 1)); done
                    exec /bin/rm "$@"
                  fi
                done
                exec /bin/rm "$@"
                """.write(toFile: realHandoffBin + "/rm", atomically: true, encoding: .utf8)
                chmod(realHandoffBin + "/rm", 0o755)

                let procA = Process()
                procA.executableURL = URL(fileURLWithPath: sh.path)
                procA.arguments = sh.args + ["-c", sGood]
                var envA = ProcessInfo.processInfo.environment
                envA["PATH"] = "\(realHandoffBin):/usr/bin:/bin:/usr/sbin:/sbin"
                procA.environment = envA
                let errPipeA = Pipe()
                procA.standardError = errPipeA
                procA.standardOutput = Pipe()
                try! procA.run()

                let dlA = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: aHoldMarker) && Date() < dlA { usleep(2_000) }
                check(fm.fileExists(atPath: aHoldMarker), "Case 7q-3(\(sh.name)) A reached lock-release handoff point")

                // Launch consecutive real install B that retries as soon as A releases the lock
                let procB = Process()
                procB.executableURL = URL(fileURLWithPath: sh.path)
                let bSpinThenInstall = """
                touch '\(bReadyMarker)'; \
                tries=0; \
                while [ $tries -lt 500 ]; do \
                    if [ ! -e '\(maintLock)' ]; then break; fi; \
                    /bin/sleep 0.002; \
                    tries=$((tries + 1)); \
                done; \
                \(sGood)
                """
                procB.arguments = sh.args + ["-c", bSpinThenInstall]
                var envB = ProcessInfo.processInfo.environment
                envB["PATH"] = "\(mockBin):/usr/bin:/bin:/usr/sbin:/sbin"
                procB.environment = envB
                let errPipeB = Pipe()
                procB.standardError = errPipeB
                procB.standardOutput = Pipe()
                try! procB.run()

                let errA = String(data: errPipeA.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                let errB = String(data: errPipeB.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                procA.waitUntilExit()
                procB.waitUntilExit()
                check(procA.terminationStatus == 0 && errA.isEmpty,
                      "Case 7q-3(\(sh.name)) consecutive Op A exited 0 cleanly (rc=\(procA.terminationStatus), err=\(errA))")
                check(procB.terminationStatus == 0 && errB.isEmpty && !fm.fileExists(atPath: maintLock),
                      "Case 7q-3(\(sh.name)) consecutive Op B exited 0 cleanly (rc=\(procB.terminationStatus), err=\(errB))")

                // 7q-4: Genuine silent-noop rm failure (own lock with own PID still on disk) MUST still warn & exit non-zero
                try! "silent_noop_own".write(toFile: handoffModeFile, atomically: true, encoding: .utf8)
                let (rc7q4, err7q4) = runShellWithMockPath(sGood, mockBinDir: handoffMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc7q4 != 0 && err7q4.contains("释放维护锁失败"),
                      "Case 7q-4(\(sh.name)) own unremoved lock MUST still fail & warn (rc=\(rc7q4), err=\(err7q4))")
                try? fm.removeItem(atPath: maintLock)
            }
            try? fm.removeItem(atPath: handoffModeFile)
        }

        // Case 7r (R4 P2 #2): Interrupt arriving right after mkdir created maintLock (before mkdir hands control back to script)
        // across /bin/sh & /bin/bash --posix and SIGTERM/SIGINT:
        //   Path 1 (acquired own lock): exits non-zero, cleans own lock, immediate retry succeeds!
        //   Path 2 (another operation holds lock): exits non-zero, NEVER deletes other owner's lock!
        do {
            let acqMockBin = root + "/acq_mock_bin"
            try! fm.copyItem(atPath: mockBin, toPath: acqMockBin)
            let acqMarker  = root + "/acq_mkdir_done"
            let acqRelease = root + "/acq_mkdir_release"
            try! """
            #!/bin/sh
            /bin/mkdir "$@"
            rc=$?
            for a in "$@"; do
              if [ "$a" = "\(maintLock)" ]; then
                touch "\(acqMarker)"
                w=0
                while [ ! -f "\(acqRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
              fi
            done
            exit $rc
            """.write(toFile: acqMockBin + "/mkdir", atomically: true, encoding: .utf8)
            chmod(acqMockBin + "/mkdir", 0o755)

            for sh in posixTestShells {
                for (sigName, sigNum, expRc) in [("SIGTERM", SIGTERM, Int32(143)), ("SIGINT", SIGINT, Int32(130))] {
                    // Path 1: Own lock acquired on disk while mkdir has not returned yet
                    try? fm.removeItem(atPath: maintLock)
                    try? fm.removeItem(atPath: acqMarker)
                    try? fm.removeItem(atPath: acqRelease)
                    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)

                    let p1 = Process()
                    p1.executableURL = URL(fileURLWithPath: sh.path)
                    p1.arguments = sh.args + ["-c", sGood]
                    var env1 = ProcessInfo.processInfo.environment
                    env1["PATH"] = "\(acqMockBin):/usr/bin:/bin:/usr/sbin:/sbin"
                    p1.environment = env1
                    let err1Pipe = Pipe()
                    p1.standardError = err1Pipe
                    p1.standardOutput = Pipe()
                    try! p1.run()

                    let dl1 = Date().addingTimeInterval(5.0)
                    while !fm.fileExists(atPath: acqMarker) && Date() < dl1 { usleep(2_000) }
                    check(fm.fileExists(atPath: acqMarker) && fm.fileExists(atPath: maintLock),
                          "Case 7r-1(\(sh.name),\(sigName)) maintLock physically exists while mkdir holds control")
                    kill(p1.processIdentifier, sigNum)
                    usleep(15_000)
                    try! "1".write(toFile: acqRelease, atomically: true, encoding: .utf8)
                    _ = err1Pipe.fileHandleForReading.readDataToEndOfFile()
                    p1.waitUntilExit()

                    check(p1.terminationStatus == expRc,
                          "Case 7r-1(\(sh.name),\(sigName)) exits \(expRc) (got \(p1.terminationStatus))")
                    check(!fm.fileExists(atPath: maintLock),
                          "Case 7r-1(\(sh.name),\(sigName)) MUST clean newly acquired maintLock on early interrupt")
                    check((try? String(contentsOfFile: dstBin)) == "OLD_BIN" &&
                          (try? String(contentsOfFile: stateFile)) == oldPlistContent,
                          "Case 7r-1(\(sh.name),\(sigName)) pre-existing service untouched")
                    let (rcRetry1, errRetry1) = runShellWithMockPath(sGood, mockBinDir: mockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                    check(rcRetry1 == 0 && !fm.fileExists(atPath: maintLock),
                          "Case 7r-1(\(sh.name),\(sigName)) immediate retry succeeds (rc=\(rcRetry1), err=\(errRetry1))")

                    // Path 2: Another operation already holds maintLock when interrupt arrives during mkdir
                    try? fm.removeItem(atPath: acqMarker)
                    try? fm.removeItem(atPath: acqRelease)
                    try! fm.createDirectory(atPath: maintLock, withIntermediateDirectories: true)
                    try! "OTHER_ACTIVE_OP".write(toFile: maintLock + "/owner", atomically: true, encoding: .utf8)

                    let p2 = Process()
                    p2.executableURL = URL(fileURLWithPath: sh.path)
                    p2.arguments = sh.args + ["-c", sGood]
                    p2.environment = env1
                    let err2Pipe = Pipe()
                    p2.standardError = err2Pipe
                    p2.standardOutput = Pipe()
                    try! p2.run()

                    let dl2 = Date().addingTimeInterval(5.0)
                    while !fm.fileExists(atPath: acqMarker) && Date() < dl2 { usleep(2_000) }
                    check(fm.fileExists(atPath: acqMarker), "Case 7r-2(\(sh.name),\(sigName)) reached mkdir barrier while busy")
                    kill(p2.processIdentifier, sigNum)
                    usleep(15_000)
                    try! "1".write(toFile: acqRelease, atomically: true, encoding: .utf8)
                    _ = err2Pipe.fileHandleForReading.readDataToEndOfFile()
                    p2.waitUntilExit()

                    check(p2.terminationStatus == expRc,
                          "Case 7r-2(\(sh.name),\(sigName)) exits \(expRc) (got \(p2.terminationStatus))")
                    check(fm.fileExists(atPath: maintLock) &&
                          (try? String(contentsOfFile: maintLock + "/owner")) == "OTHER_ACTIVE_OP",
                          "Case 7r-2(\(sh.name),\(sigName)) MUST NEVER delete another operation's maintLock")
                    try! fm.removeItem(atPath: maintLock)
                }
            }
        }

        // Case 7s (R5 P2): Interrupt right after A acquires maintLock, followed IMMEDIATELY by real Op B acquiring maintLock
        // BEFORE B writes owner (and before A finishes cleanup_exit post-check), across /bin/sh & /bin/bash --posix and INT/TERM:
        //   - A MUST exit 130/143 with ZERO manual-cleanup prompt;
        //   - B's lock MUST remain valid and real Op B MUST continue to full completion (rc=0)!
        //   - Genuine own-lock cleanup failure during early interrupt MUST still warn!
        do {
            let sBinA = root + "/r5_inst_a_bin"
            let sBinB = root + "/r5_inst_b_bin"
            try! fm.copyItem(atPath: mockBin, toPath: sBinA)
            try! fm.copyItem(atPath: mockBin, toPath: sBinB)

            let aMkDone   = root + "/r5_a_mk_done"
            let aMkRel    = root + "/r5_a_mk_rel"
            let aDeleted  = root + "/r5_a_rm_done"
            let bCreated  = root + "/r5_b_mk_created_no_owner"
            let bMkRel    = root + "/r5_b_mk_rel"
            let aRmMode   = root + "/r5_a_rm_mode"

            // Op A's mkdir: pauses so test delivers INT/TERM before mkdir returns control to A
            try! """
            #!/bin/sh
            /bin/mkdir "$@"
            rc=$?
            for a in "$@"; do
              if [ "$a" = "\(maintLock)" ]; then
                mode=""
                [ -f "\(aRmMode)" ] && mode="$(cat "\(aRmMode)")"
                if [ "$mode" = "block_owner_write" ] && [ "$rc" -eq 0 ]; then
                  /bin/chmod 555 "\(maintLock)"
                fi
                touch "\(aMkDone)"
                w=0
                while [ ! -f "\(aMkRel)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
              fi
            done
            exit $rc
            """.write(toFile: sBinA + "/mkdir", atomically: true, encoding: .utf8)
            chmod(sBinA + "/mkdir", 0o755)

            // Op A's rm: deletes A's lock, notifies waiting Op B to create maintLock (without owner yet!), then returns 0 to A
            try! """
            #!/bin/sh
            for a in "$@"; do
              if [ "$a" = "\(maintLock)" ]; then
                mode=""
                [ -f "\(aRmMode)" ] && mode="$(cat "\(aRmMode)")"
                case "$mode" in
                  handoff_to_b)
                    /bin/rm "$@" || exit $?
                    touch "\(aDeleted)"
                    w=0
                    while [ ! -f "\(bCreated)" ] && [ $w -lt 500 ]; do /bin/sleep 0.005; w=$((w + 1)); done
                    exit 0
                    ;;
                  block_owner_write)
                    /bin/chmod 755 "\(maintLock)" 2>/dev/null || true
                    /bin/rm "$@" || exit $?
                    /bin/mkdir "\(maintLock)"
                    exit 0
                    ;;
                  own_lock_noop)
                    exit 0
                    ;;
                esac
              fi
            done
            exec /bin/rm "$@"
            """.write(toFile: sBinA + "/rm", atomically: true, encoding: .utf8)
            chmod(sBinA + "/rm", 0o755)

            // Op B's mkdir: right after creating maintLock (before B writes B's owner!), signals A and pauses until A exits!
            try! """
            #!/bin/sh
            /bin/mkdir "$@"
            rc=$?
            for a in "$@"; do
              if [ "$a" = "\(maintLock)" ] && [ "$rc" -eq 0 ]; then
                touch "\(bCreated)"
                w=0
                while [ ! -f "\(bMkRel)" ] && [ $w -lt 500 ]; do /bin/sleep 0.005; w=$((w + 1)); done
              fi
            done
            exit $rc
            """.write(toFile: sBinB + "/mkdir", atomically: true, encoding: .utf8)
            chmod(sBinB + "/mkdir", 0o755)

            for sh in posixTestShells {
                for (sigName, sigNum, expRc) in [("SIGINT", SIGINT, Int32(130)), ("SIGTERM", SIGTERM, Int32(143))] {
                    // 7s-1: Real 2-process early-interrupt -> empty-owner handoff -> real Op B completes install!
                    for f in [maintLock, aMkDone, aMkRel, aDeleted, bCreated, bMkRel] { try? fm.removeItem(atPath: f) }
                    try! "handoff_to_b".write(toFile: aRmMode, atomically: true, encoding: .utf8)
                    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)

                    let pA = Process()
                    pA.executableURL = URL(fileURLWithPath: sh.path)
                    pA.arguments = sh.args + ["-c", sGood]
                    var envA = ProcessInfo.processInfo.environment
                    envA["PATH"] = "\(sBinA):/usr/bin:/bin:/usr/sbin:/sbin"
                    pA.environment = envA
                    let errAPipe = Pipe()
                    pA.standardError = errAPipe
                    pA.standardOutput = Pipe()
                    try! pA.run()

                    // Wait for Op A to create maintLock inside mkdir, then launch waiter Op B
                    let dlMkA = Date().addingTimeInterval(5.0)
                    while !fm.fileExists(atPath: aMkDone) && Date() < dlMkA { usleep(2_000) }
                    check(fm.fileExists(atPath: aMkDone) && fm.fileExists(atPath: maintLock),
                          "Case 7s-1(\(sh.name),\(sigName)) A created maintLock")

                    let pB = Process()
                    pB.executableURL = URL(fileURLWithPath: sh.path)
                    let bWaitAndRun = """
                    w=0; \
                    while [ ! -f '\(aDeleted)' ] && [ $w -lt 600 ]; do /bin/sleep 0.005; w=$((w + 1)); done; \
                    \(sGood)
                    """
                    pB.arguments = sh.args + ["-c", bWaitAndRun]
                    var envB = ProcessInfo.processInfo.environment
                    envB["PATH"] = "\(sBinB):/usr/bin:/bin:/usr/sbin:/sbin"
                    pB.environment = envB
                    let errBPipe = Pipe()
                    pB.standardError = errBPipe
                    pB.standardOutput = Pipe()
                    try! pB.run()

                    // Interrupt Op A during mkdir and let A release lock -> B immediately mkdirs maintLock (with NO owner yet!)
                    kill(pA.processIdentifier, sigNum)
                    usleep(15_000)
                    try! "1".write(toFile: aMkRel, atomically: true, encoding: .utf8)

                    let errAStr = String(data: errAPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    pA.waitUntilExit()

                    // While B is STILL paused before writing owner, verify A exited 130/143 cleanly & B's lock is intact!
                    check(pA.terminationStatus == expRc,
                          "Case 7s-1(\(sh.name),\(sigName)) Op A exits \(expRc) (got \(pA.terminationStatus))")
                    check(!errAStr.contains("手动清理") && !errAStr.contains("释放维护锁失败") && errAStr.isEmpty,
                          "Case 7s-1(\(sh.name),\(sigName)) Op A MUST NOT advise deleting B's active lock (err=\(errAStr))")
                    check(fm.fileExists(atPath: maintLock) && !fm.fileExists(atPath: maintLock + "/owner"),
                          "Case 7s-1(\(sh.name),\(sigName)) Op B holds newly created empty-owner maintLock when A exits")

                    // Release Op B so B writes its owner and completes real install cleanly
                    try! "1".write(toFile: bMkRel, atomically: true, encoding: .utf8)
                    let errBStr = String(data: errBPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    pB.waitUntilExit()
                    check(pB.terminationStatus == 0 && errBStr.isEmpty,
                          "Case 7s-1(\(sh.name),\(sigName)) real Op B completed install cleanly (rc=\(pB.terminationStatus), err=\(errBStr))")
                    check((try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
                          (try? String(contentsOfFile: stateFile)) == newPlistContent &&
                          !fm.fileExists(atPath: maintLock),
                          "Case 7s-1(\(sh.name),\(sigName)) Op B deployed NEW_BIN and cleaned its own lock")

                    // 7s-2: Even if wrote_owner==0 (owner write blocked) + early interrupt + empty reappearing dir, NO manual-delete prompt!
                    for f in [maintLock, aMkDone, aMkRel] { try? fm.removeItem(atPath: f) }
                    try! "block_owner_write".write(toFile: aRmMode, atomically: true, encoding: .utf8)
                    let pA2 = Process()
                    pA2.executableURL = URL(fileURLWithPath: sh.path)
                    pA2.arguments = sh.args + ["-c", sGood]
                    pA2.environment = envA
                    let errA2Pipe = Pipe()
                    pA2.standardError = errA2Pipe
                    pA2.standardOutput = Pipe()
                    try! pA2.run()
                    let dlA2 = Date().addingTimeInterval(5.0)
                    while !fm.fileExists(atPath: aMkDone) && Date() < dlA2 { usleep(2_000) }
                    kill(pA2.processIdentifier, sigNum)
                    usleep(15_000)
                    try! "1".write(toFile: aMkRel, atomically: true, encoding: .utf8)
                    let errA2Str = String(data: errA2Pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    pA2.waitUntilExit()
                    check(pA2.terminationStatus == expRc && !errA2Str.contains("手动清理") && !errA2Str.contains("释放维护锁失败"),
                          "Case 7s-2(\(sh.name),\(sigName)) empty marker alone NEVER prompts manual lock deletion (rc=\(pA2.terminationStatus), err=\(errA2Str))")
                    try? fm.removeItem(atPath: maintLock)

                    // 7s-3: Genuine failure to remove A's own lock on early interrupt MUST still report lock-cleanup failure!
                    for f in [aMkDone, aMkRel] { try? fm.removeItem(atPath: f) }
                    try! "own_lock_noop".write(toFile: aRmMode, atomically: true, encoding: .utf8)
                    let pA3 = Process()
                    pA3.executableURL = URL(fileURLWithPath: sh.path)
                    pA3.arguments = sh.args + ["-c", sGood]
                    pA3.environment = envA
                    let errA3Pipe = Pipe()
                    pA3.standardError = errA3Pipe
                    pA3.standardOutput = Pipe()
                    try! pA3.run()
                    let dlA3 = Date().addingTimeInterval(5.0)
                    while !fm.fileExists(atPath: aMkDone) && Date() < dlA3 { usleep(2_000) }
                    kill(pA3.processIdentifier, sigNum)
                    usleep(15_000)
                    try! "1".write(toFile: aMkRel, atomically: true, encoding: .utf8)
                    let errA3Str = String(data: errA3Pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    pA3.waitUntilExit()
                    check(pA3.terminationStatus == expRc && errA3Str.contains("释放维护锁失败"),
                          "Case 7s-3(\(sh.name),\(sigName)) genuine unremoved own lock on early interrupt MUST still warn (err=\(errA3Str))")
                    try? fm.removeItem(atPath: maintLock)
                }
            }
            try? fm.removeItem(atPath: aRmMode)
        }

        // Case 7t (R6 P2 #3): Stop-timeout matrix independently controlling launchd registration state & live process state
        // across /bin/sh & /bin/bash --posix:
        //   7t-1: had_old_svc=1, bootout unregistered (svc_still_reg=0), process still alive (proc_still_alive=1)
        //         -> safe condition NOT met, does NOT bootstrap over live process, reports .incompleteRecovery,
        //            exposes actionable "重装后台服务" & "卸载后台服务", and recovers cleanly once process exits!
        //   7t-2: had_old_svc=1, bootout unregistered (svc_still_reg=0), process cleared at boundary (proc_still_alive=0), re-bootstrap OK
        //         -> restores original launchd registration & reports .rolledBack (shouldReconnectOnly=true)!
        //   7t-3: had_old_svc=1, svc_still_reg=0, proc_still_alive=0, re-bootstrap FAILS -> reports .incompleteRecovery!
        //   7t-4: had_old_svc=1, bootout did NOT unregister (svc_still_reg=1) -> 0 bootstrap calls, reports .failedBeforeCommit!
        //   7t-5: had_old_svc=0, proc_still_alive=1 -> 0 bootstrap calls, reports .failedBeforeCommit!
        do {
            let stopMockBin = root + "/stop_matrix_mockbin"
            try? fm.removeItem(atPath: stopMockBin)
            try! fm.copyItem(atPath: mockBin, toPath: stopMockBin)
            let stopRegMode = root + "/stop_reg_mode"
            let stopProcMode = root + "/stop_proc_mode"
            let stopPgrepCount = root + "/stop_pgrep_count"
            let stopBootstrapLog = root + "/stop_bootstrap.log"
            let stopFailRebootstrap = root + "/stop_fail_rebootstrap"
            let stopSigMode = root + "/stop_sig_mode"

            try! "#!/bin/sh\nexit 0\n".write(toFile: stopMockBin + "/sleep", atomically: true, encoding: .utf8)
            chmod(stopMockBin + "/sleep", 0o755)

            try! """
            #!/bin/sh
            pmode="dead"
            [ -f "\(stopProcMode)" ] && pmode="$(cat "\(stopProcMode)")"
            case "$pmode" in
              alive_forever)
                for a in "$@"; do
                  if [ "$a" = "com.cnwow.patcher.helper" ]; then exit 0; fi
                done
                exit 1
                ;;
              clears_at_grace)
                for a in "$@"; do
                  if [ "$a" = "com.cnwow.patcher.helper" ]; then
                    n=0
                    [ -f "\(stopPgrepCount)" ] && n="$(cat "\(stopPgrepCount)")"
                    n=$((n + 1))
                    printf '%s\\n' "$n" > "\(stopPgrepCount)"
                    if [ "$n" -le 32 ]; then exit 0; fi
                    exit 1
                  fi
                done
                exit 1
                ;;
            esac
            exit 1
            """.write(toFile: stopMockBin + "/pgrep", atomically: true, encoding: .utf8)
            chmod(stopMockBin + "/pgrep", 0o755)

            try! """
            #!/bin/sh
            rmode="bootout_unregisters"
            [ -f "\(stopRegMode)" ] && rmode="$(cat "\(stopRegMode)")"
            case "$1" in
              bootout)
                if [ "$rmode" != "bootout_keeps_reg" ]; then
                  rm -f "\(stateFile)"
                fi
                exit 0
                ;;
              print)
                [ -f "\(stateFile)" ]
                exit $?
                ;;
              bootstrap)
                plist="$3"
                echo "bootstrap:$plist" >> "\(stopBootstrapLog)"
                if [ -f "\(stopSigMode)" ]; then
                  sm="$(cat "\(stopSigMode)")"
                  case "$sm" in
                    INT_FAIL)  kill -INT "$PPID" 2>/dev/null || true; exit 1 ;;
                    TERM_FAIL) kill -TERM "$PPID" 2>/dev/null || true; exit 1 ;;
                    INT_OK)    cat "$plist" > "\(stateFile)"; kill -INT "$PPID" 2>/dev/null || true; exit 0 ;;
                    TERM_OK)   cat "$plist" > "\(stateFile)"; kill -TERM "$PPID" 2>/dev/null || true; exit 0 ;;
                  esac
                fi
                if [ -f "\(stopFailRebootstrap)" ]; then exit 1; fi
                cat "$plist" > "\(stateFile)"
                exit 0
                ;;
            esac
            exit 0
            """.write(toFile: stopMockBin + "/launchctl", atomically: true, encoding: .utf8)
            chmod(stopMockBin + "/launchctl", 0o755)

            try! "NEW_BIN".write(toFile: srcBin, atomically: true, encoding: .utf8)

            for sh in posixTestShells {
                // 7t-1: svc unregistered + old process still alive -> .incompleteRecovery + actionable recovery
                try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                try! "bootout_unregisters".write(toFile: stopRegMode, atomically: true, encoding: .utf8)
                try! "alive_forever".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                try? fm.removeItem(atPath: stopBootstrapLog)
                try? fm.removeItem(atPath: stopFailRebootstrap)

                let (rc1, err1) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc1 == 1, "Case 7t-1(\(sh.name)) expected exit 1, got \(rc1)")
                check((try? String(contentsOfFile: dstBin)) == "OLD_BIN" && (try? String(contentsOfFile: dstPlist)) == oldPlistContent,
                      "Case 7t-1(\(sh.name)) old files untouched")
                check(!fm.fileExists(atPath: stateFile) && !fm.fileExists(atPath: stopBootstrapLog),
                      "Case 7t-1(\(sh.name)) MUST NOT bootstrap while old helper process is still alive")
                check(!fm.fileExists(atPath: dstBin + ".bak") && !fm.fileExists(atPath: dstBin + ".new") && !fm.fileExists(atPath: maintLock),
                      "Case 7t-1(\(sh.name)) temp backups & lock cleaned")
                check(err1.contains("原服务注册已注销") && err1.contains("未能自动恢复"),
                      "Case 7t-1(\(sh.name)) explicit lost-registration incomplete recovery error: \(err1)")

                var sess1 = DaemonLifecycleSession()
                var prevReady = HelperState(); prevReady.phase = .ready; prevReady.daemonMode = true; prevReady.helperVersion = "2.3.0"
                _ = sess1.applyReadyState(prevReady)
                check(sess1.beginInstall(openBattleNetOnReady: true), "Case 7t-1(\(sh.name)) beginInstall")
                let plan1 = sess1.applyInstallCompletion(ok: false, stderr: err1)
                if case .incompleteRecovery = plan1.outcome { } else {
                    check(false, "Case 7t-1(\(sh.name)) MUST classify as .incompleteRecovery, got \(plan1.outcome)")
                }
                check(!plan1.shouldVerifyHandshake && !plan1.shouldReconnectOnly && !sess1.pendingOpenBattleNet,
                      "Case 7t-1(\(sh.name)) does not reconnect or verify after lost registration")
                check(sess1.latestState.phase == .disconnected, "Case 7t-1(\(sh.name)) drops stale ready state")
                let ctl1 = sess1.controlsState(installed: fm.fileExists(atPath: dstPlist))
                check(ctl1.primaryAction == .reinstall && ctl1.buttonEnabled && ctl1.menuDaemonEnabled &&
                      !ctl1.menuUninstallHidden && ctl1.menuUninstallEnabled,
                      "Case 7t-1(\(sh.name)) exposes enabled Reinstall + Uninstall recovery paths: \(ctl1)")

                // Once old process exits, clicking Reinstall from 7t-1's exact disk state recovers to NEW_BIN/NEW_PLIST!
                try! "dead".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                let (rc1Rec, err1Rec) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc1Rec == 0 && (try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
                      (try? String(contentsOfFile: stateFile)) == newPlistContent,
                      "Case 7t-1(\(sh.name)) recovery reinstall after old process exits succeeds (rc=\(rc1Rec), err=\(err1Rec))")

                // 7t-2: svc unregistered + process exits at grace boundary -> safe condition met -> restores OLD registration (.rolledBack)!
                try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                try! "clears_at_grace".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                try? fm.removeItem(atPath: stopPgrepCount)
                try? fm.removeItem(atPath: stopBootstrapLog)

                let (rc2, err2) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc2 == 1, "Case 7t-2(\(sh.name)) expected exit 1, got \(rc2)")
                check((try? String(contentsOfFile: dstBin)) == "OLD_BIN" && (try? String(contentsOfFile: dstPlist)) == oldPlistContent,
                      "Case 7t-2(\(sh.name)) old files preserved")
                check((try? String(contentsOfFile: stateFile)) == oldPlistContent,
                      "Case 7t-2(\(sh.name)) safe condition met -> MUST restore original launchd registration!")
                check(err2.contains("已自动回滚并恢复旧版服务") && !fm.fileExists(atPath: maintLock),
                      "Case 7t-2(\(sh.name)) rolledBack message & lock cleaned: \(err2)")
                var sess2 = DaemonLifecycleSession()
                _ = sess2.beginInstall(openBattleNetOnReady: false)
                let plan2 = sess2.applyInstallCompletion(ok: false, stderr: err2)
                if case .rolledBack = plan2.outcome { } else {
                    check(false, "Case 7t-2(\(sh.name)) MUST classify as .rolledBack, got \(plan2.outcome)")
                }
                check(plan2.shouldReconnectOnly, "Case 7t-2(\(sh.name)) reconnects to restored old service")

                // 7t-3: svc unregistered + process cleared + re-bootstrap FAILS -> .incompleteRecovery!
                try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                try? fm.removeItem(atPath: stopPgrepCount)
                try? fm.removeItem(atPath: stopBootstrapLog)
                try! "1".write(toFile: stopFailRebootstrap, atomically: true, encoding: .utf8)

                let (rc3, err3) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                try? fm.removeItem(atPath: stopFailRebootstrap)
                check(rc3 == 1 && !fm.fileExists(atPath: stateFile) && err3.contains("未能自动恢复"),
                      "Case 7t-3(\(sh.name)) failed re-bootstrap reports incomplete recovery: \(err3)")
                if case .incompleteRecovery = DaemonManager.classifyInstallResult(ok: false, stderr: err3) { } else {
                    check(false, "Case 7t-3(\(sh.name)) MUST classify as .incompleteRecovery")
                }

                // 7t-4: bootout failed to unregister (svc_still_reg=1) -> registration NOT lost -> .failedBeforeCommit!
                try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                try! "bootout_keeps_reg".write(toFile: stopRegMode, atomically: true, encoding: .utf8)
                try! "alive_forever".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                try? fm.removeItem(atPath: stopBootstrapLog)

                let (rc4, err4) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc4 == 1 && (try? String(contentsOfFile: stateFile)) == oldPlistContent && !fm.fileExists(atPath: stopBootstrapLog),
                      "Case 7t-4(\(sh.name)) registration remained intact without calling bootstrap")
                check(err4.contains("原服务注册未丢失"), "Case 7t-4(\(sh.name)) honest intact-registration error: \(err4)")
                if case .failedBeforeCommit = DaemonManager.classifyInstallResult(ok: false, stderr: err4) { } else {
                    check(false, "Case 7t-4(\(sh.name)) intact registration MUST classify as .failedBeforeCommit")
                }

                // 7t-5: had_old_svc=0 (unregistered before install) + stray alive process -> never registers, .failedBeforeCommit!
                try? fm.removeItem(atPath: stateFile)
                try! "bootout_unregisters".write(toFile: stopRegMode, atomically: true, encoding: .utf8)
                try! "alive_forever".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                try? fm.removeItem(atPath: stopBootstrapLog)

                let (rc5s, err5s) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rc5s == 1 && !fm.fileExists(atPath: stateFile) && !fm.fileExists(atPath: stopBootstrapLog),
                      "Case 7t-5(\(sh.name)) had_old_svc=0 MUST NOT register service")
                if case .failedBeforeCommit = DaemonManager.classifyInstallResult(ok: false, stderr: err5s) { } else {
                    check(false, "Case 7t-5(\(sh.name)) MUST classify as .failedBeforeCommit, got \(err5s)")
                }

                // 7t-6 (R6 P2 #2): INT & TERM during stop-timeout recovery bootstrap BEFORE registration -> NEVER silent!
                // Must exit 130/143 with explicit .incompleteRecovery message, clean lock, and allow immediate retry!
                for (sigMode, expRc) in [("INT_FAIL", Int32(130)), ("TERM_FAIL", Int32(143))] {
                    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                    try! "bootout_unregisters".write(toFile: stopRegMode, atomically: true, encoding: .utf8)
                    try! "clears_at_grace".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                    try! sigMode.write(toFile: stopSigMode, atomically: true, encoding: .utf8)
                    try? fm.removeItem(atPath: stopPgrepCount)
                    try? fm.removeItem(atPath: stopBootstrapLog)
                    try? fm.removeItem(atPath: stopFailRebootstrap)

                    let (rc6, err6) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                    try? fm.removeItem(atPath: stopSigMode)
                    check(rc6 == expRc, "Case 7t-6(\(sh.name),\(sigMode)) expected rc=\(expRc), got \(rc6)")
                    check(!fm.fileExists(atPath: stateFile) && !fm.fileExists(atPath: maintLock),
                          "Case 7t-6(\(sh.name),\(sigMode)) unregistered & lock cleaned")
                    check((try? String(contentsOfFile: dstBin)) == "OLD_BIN" && (try? String(contentsOfFile: dstPlist)) == oldPlistContent,
                          "Case 7t-6(\(sh.name),\(sigMode)) old files intact")
                    check(err6.contains("未能自动恢复") && err6.contains("中断"),
                          "Case 7t-6(\(sh.name),\(sigMode)) MUST NOT exit silently: '\(err6)'")
                    var sess6 = DaemonLifecycleSession()
                    _ = sess6.beginInstall(openBattleNetOnReady: true)
                    let plan6 = sess6.applyInstallCompletion(ok: false, stderr: err6)
                    if case .incompleteRecovery = plan6.outcome { } else {
                        check(false, "Case 7t-6(\(sh.name),\(sigMode)) MUST classify as .incompleteRecovery, got \(plan6.outcome)")
                    }
                    check(!plan6.shouldReconnectOnly && !sess6.pendingOpenBattleNet,
                          "Case 7t-6(\(sh.name),\(sigMode)) clears state & cancels Battle.net auto-open")
                    // Immediate retry from exact post-interruption disk state recovers cleanly to NEW_BIN/NEW_PLIST
                    try! "dead".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                    let (rc6r, err6r) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                    check(rc6r == 0 && (try? String(contentsOfFile: dstBin)) == "NEW_BIN" &&
                          (try? String(contentsOfFile: stateFile)) == newPlistContent,
                          "Case 7t-6(\(sh.name),\(sigMode)) subsequent retry succeeds (rc=\(rc6r), err=\(err6r))")
                }

                // 7t-7 (R6 P2 #2): INT & TERM during stop-timeout recovery bootstrap AFTER registration succeeded -> .rolledBack!
                for (sigMode, expRc) in [("INT_OK", Int32(130)), ("TERM_OK", Int32(143))] {
                    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
                    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
                    try! "bootout_unregisters".write(toFile: stopRegMode, atomically: true, encoding: .utf8)
                    try! "clears_at_grace".write(toFile: stopProcMode, atomically: true, encoding: .utf8)
                    try! sigMode.write(toFile: stopSigMode, atomically: true, encoding: .utf8)
                    try? fm.removeItem(atPath: stopPgrepCount)
                    try? fm.removeItem(atPath: stopBootstrapLog)

                    let (rc7, err7) = runShellWithMockPath(sGood, mockBinDir: stopMockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                    try? fm.removeItem(atPath: stopSigMode)
                    check(rc7 == expRc, "Case 7t-7(\(sh.name),\(sigMode)) expected rc=\(expRc), got \(rc7)")
                    check((try? String(contentsOfFile: stateFile)) == oldPlistContent && !fm.fileExists(atPath: maintLock),
                          "Case 7t-7(\(sh.name),\(sigMode)) old service restored & lock cleaned")
                    check(err7.contains("旧版服务已恢复注册"),
                          "Case 7t-7(\(sh.name),\(sigMode)) explicit restored message: '\(err7)'")
                    var sess7 = DaemonLifecycleSession()
                    _ = sess7.beginInstall(openBattleNetOnReady: false)
                    let plan7 = sess7.applyInstallCompletion(ok: false, stderr: err7)
                    if case .rolledBack = plan7.outcome { } else {
                        check(false, "Case 7t-7(\(sh.name),\(sigMode)) MUST classify as .rolledBack, got \(plan7.outcome)")
                    }
                    check(plan7.shouldReconnectOnly, "Case 7t-7(\(sh.name),\(sigMode)) reconnects to restored old service")
                }
            }
            for f in [stopRegMode, stopProcMode, stopPgrepCount, stopBootstrapLog, stopFailRebootstrap, stopSigMode] {
                try? fm.removeItem(atPath: f)
            }
        }
    }

    // Case 8: Happy-path upgrade -> new binary & plist active, backups & lock cleaned, ZERO /tmp plist used
    try! "OLD_BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: dstPlist, atomically: true, encoding: .utf8)
    try! oldPlistContent.write(toFile: stateFile, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: failNewFlag)
    let (rc5, err5) = runShellWithMockPath(sGood, mockBinDir: mockBin)
    check(rc5 == 0, "Case 8 happy upgrade must exit 0 (err: \(err5))")
    check((try? String(contentsOfFile: dstBin)) == "NEW_BIN", "Case 8 new binary installed")
    check((try? String(contentsOfFile: dstPlist)) == newPlistContent, "Case 8 new plist installed directly")
    check((try? String(contentsOfFile: stateFile)) == newPlistContent, "Case 8 new service active")
    check(!fm.fileExists(atPath: dstBin + ".bak") && !fm.fileExists(atPath: dstPlist + ".bak") && !fm.fileExists(atPath: maintLock),
          "Case 8 staging, backup & lock cleaned")

    try? fm.removeItem(atPath: root)
    print("  [OK] DaemonManager transactional upgrade (SHA-256 gate, no /tmp plist, maint lock, rollback, critical INT/TERM, fresh cleanup, happy path)")
}

func testRealUninstallScriptExecution() {
    let fm = FileManager.default
    let root = (NSTemporaryDirectory() as NSString).appendingPathComponent("cnwow-uninst-test-\(getpid())")
    try? fm.removeItem(atPath: root)
    defer { try? fm.removeItem(atPath: root) }

    let mockBin     = root + "/mockbin"
    let binDir      = root + "/helpers"
    let plistDir    = root + "/daemons"
    let runDir      = root + "/run"
    let supportDir  = root + "/support"
    let dstBin      = binDir + "/com.cnwow.patcher.helper"
    let dstPlist    = plistDir + "/com.cnwow.patcher.helper.plist"
    let sockPath    = runDir + "/cnwow-patcher.sock"
    let maintLock   = runDir + "/maint.lock"
    let sentinelPid = runDir + "/cnwow-patcher.pid"
    let sentinelTsv = supportDir + "/offsets.tsv"
    let stateFile   = root + "/service.state"
    let stuckFlag   = root + "/stuck_service"
    let slowBootout = root + "/slow_bootout"
    let bootMarker  = root + "/in_bootout"
    let bootRelease = root + "/bootout_release"

    for d in [mockBin, binDir, plistDir, runDir, supportDir] {
        try! fm.createDirectory(atPath: d, withIntermediateDirectories: true)
    }

    func writeExec(_ name: String, _ body: String) {
        let path = mockBin + "/" + name
        try! body.write(toFile: path, atomically: true, encoding: .utf8)
        chmod(path, 0o755)
    }

    writeExec("sleep", "#!/bin/sh\nexit 0\n")
    writeExec("pgrep", """
    #!/bin/sh
    [ -f "\(stuckFlag)" ] && exit 0
    exit 1
    """)
    writeExec("pkill", "#!/bin/sh\nexit 0\n")
    writeExec("launchctl", """
    #!/bin/sh
    case "$1" in
      bootout)
        if [ -f "\(slowBootout)" ]; then
          touch "\(bootMarker)"
          w=0
          while [ ! -f "\(bootRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
        fi
        if [ ! -f "\(stuckFlag)" ]; then
          rm -f "\(stateFile)"
        fi
        exit 0
        ;;
      print)
        [ -f "\(stateFile)" ]
        exit $?
        ;;
    esac
    exit 0
    """)

    try! "1234 567890\n".write(toFile: sentinelPid, atomically: true, encoding: .utf8)
    try! "UUID-TEST\t0x1000\t0x1008\n".write(toFile: sentinelTsv, atomically: true, encoding: .utf8)

    func populateInstalled() {
        try! "BIN".write(toFile: dstBin, atomically: true, encoding: .utf8)
        try! "<plist>OLD</plist>\n".write(toFile: dstPlist, atomically: true, encoding: .utf8)
        try! "SOCK".write(toFile: sockPath, atomically: true, encoding: .utf8)
        try! "RUNNING".write(toFile: stateFile, atomically: true, encoding: .utf8)
    }
    func checkSentinels(_ ctx: String) {
        check((try? String(contentsOfFile: sentinelPid)) == "1234 567890\n", "\(ctx): PID lock sentinel must be preserved")
        check((try? String(contentsOfFile: sentinelTsv)) == "UUID-TEST\t0x1000\t0x1008\n", "\(ctx): offsets.tsv sentinel must be preserved")
    }

    let script = DaemonManager.makeUninstallScript(
        dstBin: dstBin, dstPlist: dstPlist, sockPath: sockPath, maintLock: maintLock
    )

    // Case U1: Normal uninstall stops service, removes helper/plist/sock AND all 6 owned transaction fixtures across both POSIX shells (R6 P3 #12),
    // cleans lock, and preserves PID lockfile + offsets.tsv sentinels
    for sh in posixTestShells {
        populateInstalled()
        let txArtifacts = [
            dstBin + ".new", dstBin + ".bak", dstBin + ".bak.tx.1111",
            dstPlist + ".new", dstPlist + ".bak", dstPlist + ".bak.tx.2222",
        ]
        for f in txArtifacts {
            try! "TX_FIXTURE".write(toFile: f, atomically: true, encoding: .utf8)
        }
        check(DaemonManager.hasInstalledDaemonArtifacts(dstPlist: dstPlist, dstBin: dstBin, sockPath: sockPath),
              "Case U1(\(sh.name)) detects installed daemon artifacts")
        let (rc1, err1) = runShellWithMockPath(script, mockBinDir: mockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
        check(rc1 == 0, "Case U1(\(sh.name)) normal uninstall rc=0 (got \(rc1), err=\(err1))")
        check(!fm.fileExists(atPath: stateFile), "Case U1(\(sh.name)) service stopped")
        check(!fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: dstPlist) && !fm.fileExists(atPath: sockPath),
              "Case U1(\(sh.name)) helper/plist/sock removed")
        for f in txArtifacts {
            check(!fm.fileExists(atPath: f), "Case U1(\(sh.name)) transaction artifact removed: \(f)")
        }
        check(!DaemonManager.hasInstalledDaemonArtifacts(dstPlist: dstPlist, dstBin: dstBin, sockPath: sockPath),
              "Case U1(\(sh.name)) hasInstalledDaemonArtifacts is false after clean uninstall (even with sentinels present)")
        check(!fm.fileExists(atPath: maintLock), "Case U1(\(sh.name)) maintLock cleaned")
        checkSentinels("Case U1(\(sh.name))")
    }

    // Case U2: Repeat uninstall is idempotent (rc=0) and preserves sentinels
    let (rc2, err2) = runShellWithMockPath(script, mockBinDir: mockBin)
    check(rc2 == 0, "Case U2 repeat uninstall rc=0 (got \(rc2), err=\(err2))")
    check(!fm.fileExists(atPath: maintLock), "Case U2 maintLock cleaned")
    checkSentinels("Case U2")

    // Case U3: Maintenance lock held by live PID -> fails cleanly WITHOUT deleting other's lock or files
    populateInstalled()
    try! fm.createDirectory(atPath: maintLock, withIntermediateDirectories: true)
    let lockOwner = maintLock + "/owner"
    let liveOwnerStr = "\(getpid())"
    try! "\(liveOwnerStr)\n".write(toFile: lockOwner, atomically: true, encoding: .utf8)
    let (rc3, err3) = runShellWithMockPath(script, mockBinDir: mockBin)
    check(rc3 != 0 && err3.contains("正在进行中"), "Case U3 busy lock rejected (rc=\(rc3), err=\(err3))")
    check(fm.fileExists(atPath: maintLock) &&
          ((try? String(contentsOfFile: lockOwner))?.trimmingCharacters(in: .whitespacesAndNewlines) == liveOwnerStr),
          "Case U3 MUST NOT delete another operation's maintenance lock")
    check(fm.fileExists(atPath: stateFile) && fm.fileExists(atPath: dstBin) && fm.fileExists(atPath: dstPlist),
          "Case U3 must not touch running service or files")
    // Case U3b (R6 P3 #11): Stale maintenance lock (dead PID) -> explicit stale-lock guidance, never auto-deleted
    do {
        let dp = Process()
        dp.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try! dp.run()
        dp.waitUntilExit()
        let deadPid = dp.processIdentifier
        try! "\(deadPid)\n".write(toFile: lockOwner, atomically: true, encoding: .utf8)
        let (rc3b, err3b) = runShellWithMockPath(script, mockBinDir: mockBin)
        check(rc3b != 0 && err3b.contains("过期维护锁") && err3b.contains("\(deadPid)") && err3b.contains(maintLock),
              "Case U3b stale lock reports dead PID & lock path: \(err3b)")
        check(fm.fileExists(atPath: maintLock), "Case U3b stale lock not auto-deleted")
    }
    // Case U3c (R6 P3 #11): Non-numeric / missing owner stamp -> explicit anomalous lock guidance
    try! "CORRUPT\n".write(toFile: lockOwner, atomically: true, encoding: .utf8)
    let (rc3c, err3c) = runShellWithMockPath(script, mockBinDir: mockBin)
    check(rc3c != 0 && err3c.contains("缺少有效所有者记录") && err3c.contains(maintLock),
          "Case U3c invalid owner reports explicit guidance: \(err3c)")
    check(fm.fileExists(atPath: maintLock), "Case U3c anomalous lock not auto-deleted")
    try! fm.removeItem(atPath: maintLock)
    checkSentinels("Case U3")

    // Case U4: Stop failure (stuck service) -> exits non-zero BEFORE removing files, cleans own lock
    populateInstalled()
    try! "1".write(toFile: stuckFlag, atomically: true, encoding: .utf8)
    let (rc4, err4) = runShellWithMockPath(script, mockBinDir: mockBin)
    try? fm.removeItem(atPath: stuckFlag)
    check(rc4 != 0 && err4.contains("旧后台服务未能停止"), "Case U4 stop failure error (rc=\(rc4), err=\(err4))")
    check(fm.fileExists(atPath: stateFile) && fm.fileExists(atPath: dstBin) &&
          fm.fileExists(atPath: dstPlist) && fm.fileExists(atPath: sockPath),
          "Case U4 must NOT delete files when service fails to stop")
    check(!fm.fileExists(atPath: maintLock), "Case U4 own maintLock cleaned")
    checkSentinels("Case U4")

    // Case U5: Partial file delete failure (read-only plistDir) -> exits non-zero with clear error, cleans lock, retry succeeds
    populateInstalled()
    chmod(plistDir, 0o555)
    let (rc5, err5) = runShellWithMockPath(script, mockBinDir: mockBin)
    chmod(plistDir, 0o755)
    check(rc5 != 0, "Case U5 partial delete failure must exit non-zero (got \(rc5))")
    check(err5.contains("部分后台服务文件未能删除，卸载未完成"), "Case U5 clear visible error (got: '\(err5)')")
    check(fm.fileExists(atPath: dstPlist), "Case U5 locked plist still present")
    check(!fm.fileExists(atPath: maintLock), "Case U5 maintLock cleaned")
    checkSentinels("Case U5")
    // Retry after directory writable again must complete cleanly
    let (rc5r, err5r) = runShellWithMockPath(script, mockBinDir: mockBin)
    check(rc5r == 0 && !fm.fileExists(atPath: dstPlist) && !fm.fileExists(atPath: maintLock),
          "Case U5 retry after unlock succeeds (rc=\(rc5r), err=\(err5r))")
    checkSentinels("Case U5 retry")

    // Case U5b (R6 P2 #9): Partial uninstall deletes plist while helper delete fails (read-only binDir) ->
    // GUI driven by hasInstalledDaemonArtifacts MUST retain retry-uninstall & reinstall paths until cleanup completes!
    populateInstalled()
    chmod(binDir, 0o555)
    let (rc5b, err5b) = runShellWithMockPath(script, mockBinDir: mockBin)
    chmod(binDir, 0o755)
    check(rc5b != 0 && err5b.contains("部分后台服务文件未能删除，卸载未完成"),
          "Case U5b partial helper delete failure exits non-zero (rc=\(rc5b), err=\(err5b))")
    check(!fm.fileExists(atPath: dstPlist) && fm.fileExists(atPath: dstBin),
          "Case U5b plist deleted while privileged helper remained on disk")
    check(DaemonManager.hasInstalledDaemonArtifacts(dstPlist: dstPlist, dstBin: dstBin, sockPath: sockPath),
          "Case U5b hasInstalledDaemonArtifacts MUST remain true when helper binary survives without plist")
    do {
        var sess5b = DaemonLifecycleSession()
        var st5b = HelperState(); st5b.phase = .ready; st5b.daemonMode = true; st5b.helperVersion = kExpectedHelperVer; st5b.helperBuild = kExpectedHelperBuild
        _ = sess5b.applyReadyState(st5b)
        check(sess5b.beginUninstall(), "Case U5b beginUninstall")
        let plan5b = sess5b.applyUninstallCompletion(ok: false, stderr: err5b)
        if case .failed = plan5b.outcome { } else {
            check(false, "Case U5b must classify as .failed, got \(plan5b.outcome)")
        }
        // Helper stopped by bootout -> socket disconnects
        sess5b.handleDisconnect()
        let installedAfterPartial = DaemonManager.hasInstalledDaemonArtifacts(dstPlist: dstPlist, dstBin: dstBin, sockPath: sockPath)
        let ctlPartial = sess5b.controlsState(installed: installedAfterPartial)
        check(installedAfterPartial && ctlPartial.primaryAction == .reinstall &&
              !ctlPartial.menuUninstallHidden && ctlPartial.menuUninstallEnabled,
              "Case U5b GUI MUST keep retry-uninstall & reinstall visible after partial uninstall: \(ctlPartial)")

        // Retry uninstall now that binDir is writable -> removes residual helper, returns GUI to .install!
        check(sess5b.beginUninstall(), "Case U5b retry beginUninstall")
        let (rc5br, err5br) = runShellWithMockPath(script, mockBinDir: mockBin)
        check(rc5br == 0, "Case U5b retry uninstall rc=0 (got \(rc5br), err=\(err5br))")
        let plan5br = sess5b.applyUninstallCompletion(ok: true, stderr: err5br)
        check(plan5br.outcome == .uninstalledClean, "Case U5b retry classified clean")
        let installedAfterRetry = DaemonManager.hasInstalledDaemonArtifacts(dstPlist: dstPlist, dstBin: dstBin, sockPath: sockPath)
        let ctlClean = sess5b.controlsState(installed: installedAfterRetry)
        check(!installedAfterRetry && ctlClean.primaryAction == .install && ctlClean.menuUninstallHidden,
              "Case U5b GUI returns to .install only after all owned daemon artifacts are cleaned: \(ctlClean)")
    }
    checkSentinels("Case U5b")

    // Case U6: SIGTERM during uninstall -> exits 143 and cleans own lock
    populateInstalled()
    try! "1".write(toFile: slowBootout, atomically: true, encoding: .utf8)
    try? fm.removeItem(atPath: bootMarker)
    try? fm.removeItem(atPath: bootRelease)
    let tp = Process()
    tp.executableURL = URL(fileURLWithPath: "/bin/sh")
    tp.arguments = ["-c", script]
    var tenv = ProcessInfo.processInfo.environment
    tenv["PATH"] = "\(mockBin):/usr/bin:/bin:/usr/sbin:/sbin"
    tp.environment = tenv
    tp.standardError = Pipe()
    tp.standardOutput = Pipe()
    try! tp.run()
    let dl = Date().addingTimeInterval(5.0)
    while !fm.fileExists(atPath: bootMarker) && Date() < dl { usleep(5_000) }
    check(fm.fileExists(atPath: bootMarker), "Case U6 reached deterministic bootout barrier")
    kill(tp.processIdentifier, SIGTERM)
    try! "1".write(toFile: bootRelease, atomically: true, encoding: .utf8)
    tp.waitUntilExit()
    try? fm.removeItem(atPath: slowBootout)
    check(tp.terminationStatus == 143, "Case U6 SIGTERM exits 143 (got \(tp.terminationStatus))")
    check(!fm.fileExists(atPath: maintLock), "Case U6 maintLock cleaned on SIGTERM")
    checkSentinels("Case U6")

    // Case U7: Uninstall maintLock removal failure -> exits non-zero, reports uninstalled + lock cleanup failure,
    // caller classifies as uninstalledCleanupFailed & still clears UI state!
    let lockFailMockBin = root + "/lock_fail_mockbin"
    try! fm.copyItem(atPath: mockBin, toPath: lockFailMockBin)
    try! """
    #!/bin/sh
    for a in "$@"; do
      if [ "$a" = "\(maintLock)" ]; then echo "mock rm lock failed" >&2; exit 1; fi
    done
    exec /bin/rm "$@"
    """.write(toFile: lockFailMockBin + "/rm", atomically: true, encoding: .utf8)
    chmod(lockFailMockBin + "/rm", 0o755)
    populateInstalled()
    let (rc7, err7) = runShellWithMockPath(script, mockBinDir: lockFailMockBin)
    check(rc7 != 0, "Case U7 uninstall lock-rm failure MUST exit non-zero (got \(rc7))")
    check(!fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: dstPlist) && !fm.fileExists(atPath: sockPath),
          "Case U7 service files were removed")
    check(fm.fileExists(atPath: maintLock), "Case U7 lock genuinely remained on disk")
    check(err7.contains("后台服务文件已卸载") && err7.contains("释放维护锁失败"),
          "Case U7 honest uninstalled + lock-release failure message (err=\(err7))")
    do {
        var sessU7 = DaemonLifecycleSession()
        var st = HelperState(); st.phase = .ready; st.daemonMode = true; st.helperVersion = kExpectedHelperVer; st.helperBuild = kExpectedHelperBuild
        _ = sessU7.applyReadyState(st)
        check(sessU7.beginUninstall(), "Case U7 caller beginUninstall")
        let planU7 = sessU7.applyUninstallCompletion(ok: false, stderr: err7)
        if case .uninstalledCleanupFailed(let w) = planU7.outcome {
            check(w.contains("释放维护锁失败"), "Case U7 caller surfaces lock warning")
        } else {
            check(false, "Case U7 caller must classify as uninstalledCleanupFailed, got \(planU7.outcome)")
        }
        check(planU7.shouldDisconnectAndClearState && sessU7.latestState.phase == .disconnected,
              "Case U7 caller still disconnects and clears stale connected state")
    }
    try? fm.removeItem(atPath: maintLock)
    checkSentinels("Case U7")

    // Case U8 (R4 P2 #1): Legitimate uninstall lock handoff across /bin/sh & /bin/bash --posix MUST exit 0 without warning,
    // while genuine silent-noop rm on own lock still warns & exits non-zero!
    do {
        let uHandoffBin = root + "/u_handoff_mockbin"
        try! fm.copyItem(atPath: mockBin, toPath: uHandoffBin)
        let uHandoffMode = root + "/u_handoff_mode"
        try! """
        #!/bin/sh
        for a in "$@"; do
          if [ "$a" = "\(maintLock)" ]; then
            hmode=""
            [ -f "\(uHandoffMode)" ] && hmode="$(cat "\(uHandoffMode)")"
            case "$hmode" in
              stamped_b)
                /bin/rm "$@" || exit $?
                /bin/mkdir "\(maintLock)" && printf '%s\\n' "NEXT_OP_B" > "\(maintLock)/owner"
                exit 0
                ;;
              unstamped_b)
                /bin/rm "$@" || exit $?
                /bin/mkdir "\(maintLock)"
                exit 0
                ;;
              silent_noop_own)
                exit 0
                ;;
            esac
          fi
        done
        exec /bin/rm "$@"
        """.write(toFile: uHandoffBin + "/rm", atomically: true, encoding: .utf8)
        chmod(uHandoffBin + "/rm", 0o755)

        for sh in posixTestShells {
            // U8-1: Next holder already stamped NEXT_OP_B
            populateInstalled()
            try! "stamped_b".write(toFile: uHandoffMode, atomically: true, encoding: .utf8)
            let (rcU81, errU81) = runShellWithMockPath(script, mockBinDir: uHandoffBin, shellPath: sh.path, shellPrefixArgs: sh.args)
            check(rcU81 == 0 && errU81.isEmpty,
                  "Case U8-1(\(sh.name)) legitimate stamped handoff MUST exit 0 without warning (rc=\(rcU81), err=\(errU81))")
            check(!fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: dstPlist) && !fm.fileExists(atPath: sockPath),
                  "Case U8-1(\(sh.name)) uninstall completed")
            check(fm.fileExists(atPath: maintLock) &&
                  ((try? String(contentsOfFile: maintLock + "/owner"))?.trimmingCharacters(in: .whitespacesAndNewlines) == "NEXT_OP_B"),
                  "Case U8-1(\(sh.name)) next holder's lock & owner intact")
            try? fm.removeItem(atPath: maintLock)

            // U8-2: Next holder created maintLock via mkdir and has not written owner yet
            populateInstalled()
            try! "unstamped_b".write(toFile: uHandoffMode, atomically: true, encoding: .utf8)
            let (rcU82, errU82) = runShellWithMockPath(script, mockBinDir: uHandoffBin, shellPath: sh.path, shellPrefixArgs: sh.args)
            check(rcU82 == 0 && errU82.isEmpty,
                  "Case U8-2(\(sh.name)) legitimate unstamped handoff MUST exit 0 without warning (rc=\(rcU82), err=\(errU82))")
            check(fm.fileExists(atPath: maintLock), "Case U8-2(\(sh.name)) next holder's lock dir survives")
            try? fm.removeItem(atPath: maintLock)

            // U8-3: Two real consecutive uninstall operations handing off lock cleanly
            try? fm.removeItem(atPath: uHandoffMode)
            populateInstalled()
            let uHoldMarker = root + "/u_a_cleanup"
            let uSpinMarker = root + "/u_b_spinning"
            try? fm.removeItem(atPath: uHoldMarker)
            try? fm.removeItem(atPath: uSpinMarker)
            let uRealBin = root + "/u_real_handoff_\(sh.name)"
            try? fm.removeItem(atPath: uRealBin)
            try! fm.copyItem(atPath: mockBin, toPath: uRealBin)
            try! """
            #!/bin/sh
            for a in "$@"; do
              if [ "$a" = "\(maintLock)" ] && [ ! -f "\(uHoldMarker)" ]; then
                touch "\(uHoldMarker)"
                w=0
                while [ ! -f "\(uSpinMarker)" ] && [ $w -lt 300 ]; do /bin/sleep 0.005; w=$((w + 1)); done
                exec /bin/rm "$@"
              fi
            done
            exec /bin/rm "$@"
            """.write(toFile: uRealBin + "/rm", atomically: true, encoding: .utf8)
            chmod(uRealBin + "/rm", 0o755)

            let uA = Process()
            uA.executableURL = URL(fileURLWithPath: sh.path)
            uA.arguments = sh.args + ["-c", script]
            var uEnvA = ProcessInfo.processInfo.environment
            uEnvA["PATH"] = "\(uRealBin):/usr/bin:/bin:/usr/sbin:/sbin"
            uA.environment = uEnvA
            let uErrA = Pipe()
            uA.standardError = uErrA
            uA.standardOutput = Pipe()
            try! uA.run()

            let dlUA = Date().addingTimeInterval(5.0)
            while !fm.fileExists(atPath: uHoldMarker) && Date() < dlUA { usleep(2_000) }
            check(fm.fileExists(atPath: uHoldMarker), "Case U8-3(\(sh.name)) Op A reached handoff point")

            let uB = Process()
            uB.executableURL = URL(fileURLWithPath: sh.path)
            let uSpinCmd = """
            touch '\(uSpinMarker)'; \
            tries=0; \
            while [ $tries -lt 500 ]; do \
                if [ ! -e '\(maintLock)' ]; then break; fi; \
                /bin/sleep 0.002; \
                tries=$((tries + 1)); \
            done; \
            \(script)
            """
            uB.arguments = sh.args + ["-c", uSpinCmd]
            var uEnvB = ProcessInfo.processInfo.environment
            uEnvB["PATH"] = "\(mockBin):/usr/bin:/bin:/usr/sbin:/sbin"
            uB.environment = uEnvB
            let uErrB = Pipe()
            uB.standardError = uErrB
            uB.standardOutput = Pipe()
            try! uB.run()

            let uErrAStr = String(data: uErrA.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let uErrBStr = String(data: uErrB.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            uA.waitUntilExit()
            uB.waitUntilExit()
            check(uA.terminationStatus == 0 && uErrAStr.isEmpty,
                  "Case U8-3(\(sh.name)) Op A exited 0 cleanly (rc=\(uA.terminationStatus), err=\(uErrAStr))")
            check(uB.terminationStatus == 0 && uErrBStr.isEmpty && !fm.fileExists(atPath: maintLock),
                  "Case U8-3(\(sh.name)) Op B exited 0 cleanly (rc=\(uB.terminationStatus), err=\(uErrBStr))")

            // U8-4: Silent no-op rm leaving own PID lock MUST still fail & warn
            populateInstalled()
            try! "silent_noop_own".write(toFile: uHandoffMode, atomically: true, encoding: .utf8)
            let (rcU84, errU84) = runShellWithMockPath(script, mockBinDir: uHandoffBin, shellPath: sh.path, shellPrefixArgs: sh.args)
            check(rcU84 != 0 && errU84.contains("释放维护锁失败"),
                  "Case U8-4(\(sh.name)) own unremoved lock MUST still fail & warn (rc=\(rcU84), err=\(errU84))")
            try? fm.removeItem(atPath: maintLock)
        }
        try? fm.removeItem(atPath: uHandoffMode)
        checkSentinels("Case U8")
    }

    // Case U9 (R4 P2 #2): Interrupt arriving right after mkdir created maintLock (before mkdir hands control back to script)
    // across /bin/sh & /bin/bash --posix and SIGTERM/SIGINT:
    //   Path 1 (acquired own lock): exits non-zero, cleans own lock, preserves installed files, immediate retry uninstalls cleanly!
    //   Path 2 (another operation holds lock): exits non-zero, NEVER deletes other owner's lock!
    do {
        let uAcqBin     = root + "/u_acq_mockbin"
        try! fm.copyItem(atPath: mockBin, toPath: uAcqBin)
        let uAcqMarker  = root + "/u_acq_mkdir_done"
        let uAcqRelease = root + "/u_acq_mkdir_release"
        try! """
        #!/bin/sh
        /bin/mkdir "$@"
        rc=$?
        for a in "$@"; do
          if [ "$a" = "\(maintLock)" ]; then
            touch "\(uAcqMarker)"
            w=0
            while [ ! -f "\(uAcqRelease)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
          fi
        done
        exit $rc
        """.write(toFile: uAcqBin + "/mkdir", atomically: true, encoding: .utf8)
        chmod(uAcqBin + "/mkdir", 0o755)

        for sh in posixTestShells {
            for (sigName, sigNum, expRc) in [("SIGTERM", SIGTERM, Int32(143)), ("SIGINT", SIGINT, Int32(130))] {
                // Path 1: Own lock acquired
                try? fm.removeItem(atPath: maintLock)
                try? fm.removeItem(atPath: uAcqMarker)
                try? fm.removeItem(atPath: uAcqRelease)
                populateInstalled()

                let up1 = Process()
                up1.executableURL = URL(fileURLWithPath: sh.path)
                up1.arguments = sh.args + ["-c", script]
                var uenv1 = ProcessInfo.processInfo.environment
                uenv1["PATH"] = "\(uAcqBin):/usr/bin:/bin:/usr/sbin:/sbin"
                up1.environment = uenv1
                let uerr1 = Pipe()
                up1.standardError = uerr1
                up1.standardOutput = Pipe()
                try! up1.run()

                let udl1 = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: uAcqMarker) && Date() < udl1 { usleep(2_000) }
                check(fm.fileExists(atPath: uAcqMarker) && fm.fileExists(atPath: maintLock),
                      "Case U9-1(\(sh.name),\(sigName)) maintLock physically exists while mkdir holds control")
                kill(up1.processIdentifier, sigNum)
                usleep(15_000)
                try! "1".write(toFile: uAcqRelease, atomically: true, encoding: .utf8)
                _ = uerr1.fileHandleForReading.readDataToEndOfFile()
                up1.waitUntilExit()

                check(up1.terminationStatus == expRc,
                      "Case U9-1(\(sh.name),\(sigName)) exits \(expRc) (got \(up1.terminationStatus))")
                check(!fm.fileExists(atPath: maintLock),
                      "Case U9-1(\(sh.name),\(sigName)) MUST clean newly acquired maintLock on early interrupt")
                check(fm.fileExists(atPath: dstBin) && fm.fileExists(atPath: dstPlist) && fm.fileExists(atPath: stateFile),
                      "Case U9-1(\(sh.name),\(sigName)) installed service untouched before body ran")
                let (rcURetry, errURetry) = runShellWithMockPath(script, mockBinDir: mockBin, shellPath: sh.path, shellPrefixArgs: sh.args)
                check(rcURetry == 0 && !fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: maintLock),
                      "Case U9-1(\(sh.name),\(sigName)) immediate retry uninstall succeeds (rc=\(rcURetry), err=\(errURetry))")

                // Path 2: Another operation already holds maintLock
                try? fm.removeItem(atPath: uAcqMarker)
                try? fm.removeItem(atPath: uAcqRelease)
                populateInstalled()
                try! fm.createDirectory(atPath: maintLock, withIntermediateDirectories: true)
                try! "OTHER_ACTIVE_OP".write(toFile: maintLock + "/owner", atomically: true, encoding: .utf8)

                let up2 = Process()
                up2.executableURL = URL(fileURLWithPath: sh.path)
                up2.arguments = sh.args + ["-c", script]
                up2.environment = uenv1
                let uerr2 = Pipe()
                up2.standardError = uerr2
                up2.standardOutput = Pipe()
                try! up2.run()

                let udl2 = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: uAcqMarker) && Date() < udl2 { usleep(2_000) }
                check(fm.fileExists(atPath: uAcqMarker), "Case U9-2(\(sh.name),\(sigName)) reached mkdir barrier while busy")
                kill(up2.processIdentifier, sigNum)
                usleep(15_000)
                try! "1".write(toFile: uAcqRelease, atomically: true, encoding: .utf8)
                _ = uerr2.fileHandleForReading.readDataToEndOfFile()
                up2.waitUntilExit()

                check(up2.terminationStatus == expRc,
                      "Case U9-2(\(sh.name),\(sigName)) exits \(expRc) (got \(up2.terminationStatus))")
                check(fm.fileExists(atPath: maintLock) &&
                      (try? String(contentsOfFile: maintLock + "/owner")) == "OTHER_ACTIVE_OP",
                      "Case U9-2(\(sh.name),\(sigName)) MUST NEVER delete another operation's maintLock")
                check(fm.fileExists(atPath: dstBin) && fm.fileExists(atPath: dstPlist) && fm.fileExists(atPath: stateFile),
                      "Case U9-2(\(sh.name),\(sigName)) service files untouched")
                try! fm.removeItem(atPath: maintLock)
            }
        }
        checkSentinels("Case U9")
    }

    // Case U10 (R5 P2): Uninstall early interrupt during mkdir followed IMMEDIATELY by real Op B acquiring maintLock
    // BEFORE B writes owner, across /bin/sh & /bin/bash --posix and SIGINT/SIGTERM:
    //   - A exits 130/143 with ZERO manual-cleanup prompt;
    //   - B's lock stays valid and real Op B continues to full uninstall completion (rc=0)!
    //   - Genuine own-lock removal failure during early interrupt still warns!
    do {
        let uBinA = root + "/r5_uninst_a_bin"
        let uBinB = root + "/r5_uninst_b_bin"
        try! fm.copyItem(atPath: mockBin, toPath: uBinA)
        try! fm.copyItem(atPath: mockBin, toPath: uBinB)

        let uaMkDone  = root + "/r5_ua_mk_done"
        let uaMkRel   = root + "/r5_ua_mk_rel"
        let uaDeleted = root + "/r5_ua_rm_done"
        let ubCreated = root + "/r5_ub_mk_created_no_owner"
        let ubMkRel   = root + "/r5_ub_mk_rel"
        let uaRmMode  = root + "/r5_ua_rm_mode"

        try! """
        #!/bin/sh
        /bin/mkdir "$@"
        rc=$?
        for a in "$@"; do
          if [ "$a" = "\(maintLock)" ]; then
            mode=""
            [ -f "\(uaRmMode)" ] && mode="$(cat "\(uaRmMode)")"
            if [ "$mode" = "block_owner_write" ] && [ "$rc" -eq 0 ]; then
              /bin/chmod 555 "\(maintLock)"
            fi
            touch "\(uaMkDone)"
            w=0
            while [ ! -f "\(uaMkRel)" ] && [ $w -lt 500 ]; do /bin/sleep 0.01; w=$((w + 1)); done
          fi
        done
        exit $rc
        """.write(toFile: uBinA + "/mkdir", atomically: true, encoding: .utf8)
        chmod(uBinA + "/mkdir", 0o755)

        try! """
        #!/bin/sh
        for a in "$@"; do
          if [ "$a" = "\(maintLock)" ]; then
            mode=""
            [ -f "\(uaRmMode)" ] && mode="$(cat "\(uaRmMode)")"
            case "$mode" in
              handoff_to_b)
                /bin/rm "$@" || exit $?
                touch "\(uaDeleted)"
                w=0
                while [ ! -f "\(ubCreated)" ] && [ $w -lt 500 ]; do /bin/sleep 0.005; w=$((w + 1)); done
                exit 0
                ;;
              block_owner_write)
                /bin/chmod 755 "\(maintLock)" 2>/dev/null || true
                /bin/rm "$@" || exit $?
                /bin/mkdir "\(maintLock)"
                exit 0
                ;;
              own_lock_noop)
                exit 0
                ;;
            esac
          fi
        done
        exec /bin/rm "$@"
        """.write(toFile: uBinA + "/rm", atomically: true, encoding: .utf8)
        chmod(uBinA + "/rm", 0o755)

        try! """
        #!/bin/sh
        /bin/mkdir "$@"
        rc=$?
        for a in "$@"; do
          if [ "$a" = "\(maintLock)" ] && [ "$rc" -eq 0 ]; then
            touch "\(ubCreated)"
            w=0
            while [ ! -f "\(ubMkRel)" ] && [ $w -lt 500 ]; do /bin/sleep 0.005; w=$((w + 1)); done
          fi
        done
        exit $rc
        """.write(toFile: uBinB + "/mkdir", atomically: true, encoding: .utf8)
        chmod(uBinB + "/mkdir", 0o755)

        for sh in posixTestShells {
            for (sigName, sigNum, expRc) in [("SIGINT", SIGINT, Int32(130)), ("SIGTERM", SIGTERM, Int32(143))] {
                // U10-1: Real 2-process early-interrupt -> empty-owner handoff -> real Op B completes uninstall!
                for f in [maintLock, uaMkDone, uaMkRel, uaDeleted, ubCreated, ubMkRel] { try? fm.removeItem(atPath: f) }
                try! "handoff_to_b".write(toFile: uaRmMode, atomically: true, encoding: .utf8)
                populateInstalled()

                let uA = Process()
                uA.executableURL = URL(fileURLWithPath: sh.path)
                uA.arguments = sh.args + ["-c", script]
                var uenvA = ProcessInfo.processInfo.environment
                uenvA["PATH"] = "\(uBinA):/usr/bin:/bin:/usr/sbin:/sbin"
                uA.environment = uenvA
                let uerrAPipe = Pipe()
                uA.standardError = uerrAPipe
                uA.standardOutput = Pipe()
                try! uA.run()

                let udlMkA = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: uaMkDone) && Date() < udlMkA { usleep(2_000) }
                check(fm.fileExists(atPath: uaMkDone) && fm.fileExists(atPath: maintLock),
                      "Case U10-1(\(sh.name),\(sigName)) A created maintLock")

                let uB = Process()
                uB.executableURL = URL(fileURLWithPath: sh.path)
                let ubWaitAndRun = """
                w=0; \
                while [ ! -f '\(uaDeleted)' ] && [ $w -lt 600 ]; do /bin/sleep 0.005; w=$((w + 1)); done; \
                \(script)
                """
                uB.arguments = sh.args + ["-c", ubWaitAndRun]
                var uenvB = ProcessInfo.processInfo.environment
                uenvB["PATH"] = "\(uBinB):/usr/bin:/bin:/usr/sbin:/sbin"
                uB.environment = uenvB
                let uerrBPipe = Pipe()
                uB.standardError = uerrBPipe
                uB.standardOutput = Pipe()
                try! uB.run()

                kill(uA.processIdentifier, sigNum)
                usleep(15_000)
                try! "1".write(toFile: uaMkRel, atomically: true, encoding: .utf8)

                let uerrAStr = String(data: uerrAPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                uA.waitUntilExit()

                check(uA.terminationStatus == expRc,
                      "Case U10-1(\(sh.name),\(sigName)) Op A exits \(expRc) (got \(uA.terminationStatus))")
                check(!uerrAStr.contains("手动清理") && !uerrAStr.contains("释放维护锁失败") && uerrAStr.isEmpty,
                      "Case U10-1(\(sh.name),\(sigName)) Op A MUST NOT advise deleting B's active lock (err=\(uerrAStr))")
                check(fm.fileExists(atPath: maintLock) && !fm.fileExists(atPath: maintLock + "/owner"),
                      "Case U10-1(\(sh.name),\(sigName)) Op B holds newly created empty-owner maintLock when A exits")

                try! "1".write(toFile: ubMkRel, atomically: true, encoding: .utf8)
                let uerrBStr = String(data: uerrBPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                uB.waitUntilExit()
                check(uB.terminationStatus == 0 && uerrBStr.isEmpty,
                      "Case U10-1(\(sh.name),\(sigName)) real Op B completed uninstall cleanly (rc=\(uB.terminationStatus), err=\(uerrBStr))")
                check(!fm.fileExists(atPath: dstBin) && !fm.fileExists(atPath: dstPlist) &&
                      !fm.fileExists(atPath: sockPath) && !fm.fileExists(atPath: maintLock),
                      "Case U10-1(\(sh.name),\(sigName)) Op B uninstalled service files and cleaned its own lock")

                // U10-2: Even if wrote_owner==0 + early interrupt + empty reappearing dir, NO manual-delete prompt!
                for f in [maintLock, uaMkDone, uaMkRel] { try? fm.removeItem(atPath: f) }
                populateInstalled()
                try! "block_owner_write".write(toFile: uaRmMode, atomically: true, encoding: .utf8)
                let uA2 = Process()
                uA2.executableURL = URL(fileURLWithPath: sh.path)
                uA2.arguments = sh.args + ["-c", script]
                uA2.environment = uenvA
                let uerrA2Pipe = Pipe()
                uA2.standardError = uerrA2Pipe
                uA2.standardOutput = Pipe()
                try! uA2.run()
                let udlA2 = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: uaMkDone) && Date() < udlA2 { usleep(2_000) }
                kill(uA2.processIdentifier, sigNum)
                usleep(15_000)
                try! "1".write(toFile: uaMkRel, atomically: true, encoding: .utf8)
                let uerrA2Str = String(data: uerrA2Pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                uA2.waitUntilExit()
                check(uA2.terminationStatus == expRc && !uerrA2Str.contains("手动清理") && !uerrA2Str.contains("释放维护锁失败"),
                      "Case U10-2(\(sh.name),\(sigName)) empty marker alone NEVER prompts manual lock deletion (rc=\(uA2.terminationStatus), err=\(uerrA2Str))")
                try? fm.removeItem(atPath: maintLock)

                // U10-3: Genuine failure to remove A's own lock on early interrupt MUST still warn!
                for f in [uaMkDone, uaMkRel] { try? fm.removeItem(atPath: f) }
                try! "own_lock_noop".write(toFile: uaRmMode, atomically: true, encoding: .utf8)
                let uA3 = Process()
                uA3.executableURL = URL(fileURLWithPath: sh.path)
                uA3.arguments = sh.args + ["-c", script]
                uA3.environment = uenvA
                let uerrA3Pipe = Pipe()
                uA3.standardError = uerrA3Pipe
                uA3.standardOutput = Pipe()
                try! uA3.run()
                let udlA3 = Date().addingTimeInterval(5.0)
                while !fm.fileExists(atPath: uaMkDone) && Date() < udlA3 { usleep(2_000) }
                kill(uA3.processIdentifier, sigNum)
                usleep(15_000)
                try! "1".write(toFile: uaMkRel, atomically: true, encoding: .utf8)
                let uerrA3Str = String(data: uerrA3Pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                uA3.waitUntilExit()
                check(uA3.terminationStatus == expRc && uerrA3Str.contains("释放维护锁失败"),
                      "Case U10-3(\(sh.name),\(sigName)) genuine unremoved own lock on early interrupt MUST still warn (err=\(uerrA3Str))")
                try? fm.removeItem(atPath: maintLock)
            }
        }
        try? fm.removeItem(atPath: uaRmMode)
        checkSentinels("Case U10")
    }

    print("  [OK] DaemonManager real isolated uninstall script (normal, repeat, busy lock, stop fail, partial delete + retry, SIGTERM, handoff, early INT/TERM, sentinels)")
}

func testDaemonScriptsSyntaxAndLockInvariant() {
    let uninst = DaemonManager.makeUninstallScript()
    let inst   = DaemonManager.makeInstallScript(srcBin: "/tmp/fake-helper")

    check(uninst.hasPrefix("set -e;"), "uninstall must start with set -e")
    check(inst.hasPrefix("set -e;"), "install must start with set -e")
    check(!uninst.contains("cnwow-patcher.pid"), "uninstall must NEVER touch /var/run/cnwow-patcher.pid")
    check(!inst.contains("cnwow-patcher.pid"), "install must NEVER touch /var/run/cnwow-patcher.pid")
    check(!inst.contains("/tmp/fake.plist"), "install must not stage plist in /tmp")
    check(!uninst.contains("/tmp/cnwow-patcher"), "zero legacy /tmp references in uninstall")
    check(inst.contains("trap 'on_signal 143 $?' TERM;"), "install traps TERM via acquisition- & critical-aware handler")
    check(inst.contains("trap 'on_signal 130 $?' INT;"), "install traps INT via acquisition- & critical-aware handler")
    check(uninst.contains("trap 'on_signal 143 $?' TERM;"), "uninstall traps TERM via acquisition-aware handler")
    check(uninst.contains("trap 'on_signal 130 $?' INT;"), "uninstall traps INT via acquisition-aware handler")
    check(inst.contains("pkill -9 -u 0 -x com.cnwow.patcher.helper"), "install stop snippet has SIGKILL fallback for legacy helpers")
    let plistXML = DaemonManager.makeLaunchDaemonPlistXML()
    check(plistXML.contains("AssociatedBundleIdentifiers") && plistXML.contains("com.cnwow.patcher.mac"), "LaunchDaemon plist declares AssociatedBundleIdentifiers")

    for sh in posixTestShells {
        for (name, script) in [("uninstall", uninst), ("install", inst)] {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: sh.path)
            p.arguments = sh.args + ["-n", "-c", script]
            try! p.run()
            p.waitUntilExit()
            check(p.terminationStatus == 0, "\(name) script failed \(sh.name) -n")
        }
    }
    print("  [OK] DaemonManager scripts pass /bin/sh -n & /bin/bash --posix -n & preserve flock lockfile invariant")
}

func testHelperClientSecurityAndEofFraming() {
    let sockPath = "/tmp/cnwow-swift-test-\(getpid()).sock"
    unlink(sockPath)

    let srv = socket(AF_UNIX, SOCK_STREAM, 0)
    check(srv >= 0, "socket")
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = sockPath.utf8CString
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dst in
            for i in 0..<bytes.count { dst[i] = bytes[i] }
        }
    }
    let brc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.bind(srv, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    check(brc == 0 && listen(srv, 4) == 0, "bind/listen")

    // 1. Non-root peer MUST be rejected when requireRootPeer == true (#17)
    if geteuid() != 0 {
        let c1 = HelperClient()
        check(c1.connect(path: sockPath, requireRootPeer: true) == false,
              "HelperClient must reject non-root peer when requireRootPeer=true")
        // Drain c1's closed connection from listen backlog before testing c2
        let rejectedFd = accept(srv, nil, nil)
        if rejectedFd >= 0 { close(rejectedFd) }
    }

    signal(SIGPIPE, SIG_IGN)

    // 2. Fragmented READY + STATE + trailing unterminated LOG on immediate EOF (#14)
    let gotLogs = DispatchSemaphore(value: 0)
    var sawReady = false
    var sawState = false
    var sawTrailingLog = false
    var sawDisconnect = false

    let serverQueue = DispatchQueue(label: "test.mock.server")
    serverQueue.async {
        let cfd = accept(srv, nil, nil)
        if cfd >= 0 {
            let chunks = [
                "READY\tpid=99\tsip=1\tdaemon=1\tver=2.4.7\t",
                "enabled=1\nSTATE\tsip=1\tbnet=1\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0\n",
                "LOG\tFINAL_LINE_NO_NEWLINE"
            ]
            for ch in chunks {
                _ = ch.withCString { Darwin.send(cfd, $0, strlen($0), 0) }
                usleep(15_000)
            }
            close(cfd)
        }
    }

    let c2 = HelperClient()
    c2.onState = { st in
        if st.phase == .ready && st.helperVersion == "2.4.7" && st.enabled { sawReady = true }
        if st.bnetRunning && st.fastGear { sawState = true }
    }
    c2.onLog = { msg, _ in
        if msg == "FINAL_LINE_NO_NEWLINE" { sawTrailingLog = true }
    }
    c2.onDisconnect = {
        sawDisconnect = true
        gotLogs.signal()
    }
    check(c2.connect(path: sockPath, requireRootPeer: false), "connect mock server")

    // Pump main runloop briefly so DispatchQueue.main.async callbacks execute
    let deadline = Date().addingTimeInterval(2.0)
    while !sawDisconnect && Date() < deadline {
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
    _ = gotLogs.wait(timeout: .now())

    check(sawReady, "fragmented READY parsed with ver=2.4.7")
    check(sawState, "STATE parsed")
    check(sawTrailingLog, "EOF trailing LOG delivered before disconnect")
    check(sawDisconnect, "disconnect callback fired")

    // 3. Runaway unterminated frame >64KB MUST drop connection instead of growing unbounded (#24)
    var sawCapDrop = false
    serverQueue.async {
        let cfd = accept(srv, nil, nil)
        if cfd >= 0 {
            let chunk = [UInt8](repeating: 0x41, count: 8192)
            for _ in 0..<12 {
                let n = chunk.withUnsafeBytes { Darwin.send(cfd, $0.baseAddress!, chunk.count, 0) }
                if n <= 0 { break }
                usleep(5_000)
            }
            usleep(100_000)
            close(cfd)
        }
    }
    let c3 = HelperClient()
    c3.onDisconnect = { sawCapDrop = true }
    check(c3.connect(path: sockPath, requireRootPeer: false), "connect runaway server")
    let capDeadline = Date().addingTimeInterval(2.0)
    while !sawCapDrop && Date() < capDeadline {
        RunLoop.main.run(until: Date().addingTimeInterval(0.02))
    }
    check(sawCapDrop, "HelperClient dropped runaway >64KB unterminated stream cleanly")

    // 4. Stale async callbacks queued before disconnect() MUST NOT fire afterward
    do {
        let sentSem = DispatchSemaphore(value: 0)
        serverQueue.async {
            let cfd = accept(srv, nil, nil)
            if cfd >= 0 {
                let msg = "READY\tpid=77\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1\nLOG\tSTALE_LOG\n"
                _ = msg.withCString { Darwin.send(cfd, $0, strlen($0), 0) }
                usleep(30_000)
                sentSem.signal()
                usleep(60_000)
                close(cfd)
            }
        }
        var staleFired = false
        let c4 = HelperClient()
        c4.onState = { _ in staleFired = true }
        c4.onLog = { _, _ in staleFired = true }
        c4.onDisconnect = { staleFired = true }
        check(c4.connect(path: sockPath, requireRootPeer: false), "connect stale-disconnect server")
        _ = sentSem.wait(timeout: .now() + 2.0)
        c4.disconnect()
        RunLoop.main.run(until: Date().addingTimeInterval(0.08))
        check(!staleFired, "stale READY/LOG/onDisconnect MUST NOT fire after disconnect()")
    }

    // 5. Stale onDisconnect from old connection MUST NOT clobber a newer reconnected session
    do {
        let oldClosed = DispatchSemaphore(value: 0)
        let newReadySent = DispatchSemaphore(value: 0)
        serverQueue.async {
            // Session 1: send READY (ver=2.0.0) and immediately close -> queues stale onDisconnect
            let cfd1 = accept(srv, nil, nil)
            if cfd1 >= 0 {
                let msg1 = "READY\tpid=11\tsip=1\tdaemon=1\tver=2.0.0\tenabled=1\n"
                _ = msg1.withCString { Darwin.send(cfd1, $0, strlen($0), 0) }
                close(cfd1)
                usleep(30_000)
                oldClosed.signal()
            }
            // Session 2: stay open with fresh READY (ver=2.4.7)
            let cfd2 = accept(srv, nil, nil)
            if cfd2 >= 0 {
                let msg2 = "READY\tpid=22\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1\n"
                _ = msg2.withCString { Darwin.send(cfd2, $0, strlen($0), 0) }
                usleep(30_000)
                newReadySent.signal()
                usleep(120_000)
                close(cfd2)
            }
        }
        var gotOldVer = false
        var gotDisconnectBeforeNewReady = false
        var gotNewReady = false
        let c5 = HelperClient()
        c5.onState = { st in
            if st.helperVersion == "2.0.0" { gotOldVer = true }
            if st.phase == .ready && st.helperVersion == "2.4.7" { gotNewReady = true }
        }
        c5.onDisconnect = {
            if !gotNewReady { gotDisconnectBeforeNewReady = true }
        }
        check(c5.connect(path: sockPath, requireRootPeer: false), "connect session 1")
        _ = oldClosed.wait(timeout: .now() + 2.0)
        // Reconnect synchronously BEFORE pumping RunLoop.main
        check(c5.connect(path: sockPath, requireRootPeer: false), "reconnect session 2")
        _ = newReadySent.wait(timeout: .now() + 2.0)
        let dl5 = Date().addingTimeInterval(1.0)
        while !gotNewReady && Date() < dl5 {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
        c5.disconnect()
        check(!gotOldVer, "stale session 1 READY MUST NOT be delivered after reconnect")
        check(!gotDisconnectBeforeNewReady, "stale session 1 onDisconnect MUST NOT clobber session 2")
        check(gotNewReady, "fresh session 2 READY delivered cleanly")
    }

    // 6. Queued disconnect followed immediately by a FAILED reconnect MUST NOT drop disconnect or leave UI in .uninstall!
    do {
        let dropSock = "/tmp/cnwow-drop-recon-\(getpid()).sock"
        unlink(dropSock)
        let dsrv = socket(AF_UNIX, SOCK_STREAM, 0)
        check(dsrv >= 0, "create drop-reconnect test socket")
        var daddr = sockaddr_un()
        daddr.sun_family = sa_family_t(AF_UNIX)
        let dbytes = dropSock.utf8CString
        withUnsafeMutablePointer(to: &daddr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: dbytes.count) { dst in
                for i in 0..<dbytes.count { dst[i] = dbytes[i] }
            }
        }
        let drc = withUnsafePointer(to: &daddr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(dsrv, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        check(drc == 0 && listen(dsrv, 4) == 0, "bind & listen drop-reconnect socket")

        var session = DaemonLifecycleSession()
        var disconnectCallbacks = 0
        let c6 = HelperClient()
        c6.onState = { st in
            _ = session.applyReadyState(st)
        }
        c6.onDisconnect = {
            disconnectCallbacks += 1
            session.handleDisconnect()
        }
        check(c6.connect(path: dropSock, requireRootPeer: false), "Case 6 connect initial")
        let peer = accept(dsrv, nil, nil)
        check(peer >= 0, "Case 6 accept peer")
        let readyMsg = "READY\tpid=99\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\n"
        _ = readyMsg.withCString { Darwin.send(peer, $0, strlen($0), 0) }
        let dlReady = Date().addingTimeInterval(2.0)
        while !session.latestState.isConnected && Date() < dlReady {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        check(session.latestState.isConnected, "Case 6 reached connected state")
        let ctlBefore = session.controlsState(installed: true)
        check(ctlBefore.primaryAction == .uninstall && ctlBefore.buttonTitle == "卸载后台服务",
              "Case 6 connected primary button is uninstall before drop")

        // Server drops peer AND unlinks socket so poll reconnect will fail
        close(peer)
        close(dsrv)
        unlink(dropSock)
        // Wait for background queue handleDrop() WITHOUT pumping RunLoop.main (disconnect is now queued on main!)
        let dlDrop = Date().addingTimeInterval(2.0)
        while c6.isSocketOpen && Date() < dlDrop { usleep(5_000) }
        check(!c6.isSocketOpen, "Case 6 background handleDrop completed and queued main notification")

        // Simulate pollTimer attempting reconnect BEFORE main queue executes the queued disconnect
        let reconOk = c6.connect(path: dropSock, requireRootPeer: false)
        check(!reconOk, "Case 6 reconnect fails because daemon socket is gone")

        // Verify HelperClient ITSELF delivers the preserved disconnect when main drains (without relying on caller sync)
        let dlDrain = Date().addingTimeInterval(1.0)
        while disconnectCallbacks == 0 && Date() < dlDrain {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        check(disconnectCallbacks == 1, "Case 6 preserved disconnect delivered exactly once (got \(disconnectCallbacks))")
        check(session.latestState.phase == .disconnected && !session.latestState.isConnected,
              "Case 6 final state is disconnected")

        let ctlAfter = session.controlsState(installed: true)
        check(ctlAfter.primaryAction == .reinstall, "Case 6 primary action MUST be .reinstall, NEVER .uninstall (got \(ctlAfter.primaryAction))")
        check(ctlAfter.buttonTitle == "重装后台服务" && ctlAfter.menuDaemonTitle == "重装后台服务 (v\(kExpectedHelperVer))" && !ctlAfter.menuUninstallHidden,
              "Case 6 main button & menu synced to reinstall + separate menu uninstall")

        // Verify synchronous caller sync (pollTimer failure path) ALSO flips controls immediately before RunLoop drains
        var syncSess = DaemonLifecycleSession()
        var connectedSt = HelperState()
        connectedSt.phase = .ready
        connectedSt.daemonMode = true
        connectedSt.helperVersion = kExpectedHelperVer
        connectedSt.helperBuild = kExpectedHelperBuild
        _ = syncSess.applyReadyState(connectedSt)
        check(syncSess.controlsState(installed: true).primaryAction == .uninstall, "Case 6b pre-sync is uninstall")
        syncSess.handleReconnectAttemptFailed()
        check(syncSess.controlsState(installed: true).primaryAction == .reinstall,
              "Case 6b synchronous poll reconnect failure immediately switches primary action to .reinstall")

        // Subsequent idle failed reconnect must NOT emit duplicate onDisconnect
        let reconAgain = c6.connect(path: dropSock, requireRootPeer: false)
        check(!reconAgain, "Case 6c idle reconnect still fails")
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        check(disconnectCallbacks == 1, "Case 6c idle failed reconnect does NOT spam duplicate onDisconnect (got \(disconnectCallbacks))")
    }

    // 7. R4 P3 & R5 P1: 5-second handshake timeout on a REAL reference-type DaemonMaintenanceHost (stored var daemonSession):
    //   Branch A (socket CLOSED when 5s expires): MUST complete session mutation BEFORE reading back daemonSession in
    //     renderDisconnectedLocalIndicators() (zero Swift exclusivity conflict in Release -O!), showing "未就绪" & enabling reinstall/uninstall.
    //   Branch B (2nd poll socket STILL OPEN without READY when 5s expires): MUST immediately enable main button & menu items
    //     without overwriting open-socket handshaking indicators.
    //   Branch C (stale 5s timer from earlier session): MUST return false and leave new session untouched.
    do {
        final class TestDaemonMaintenanceAppHost: NSObject, NSMenuItemValidation, DaemonMaintenanceHost {
            let client = HelperClient()
            var daemonSession = DaemonLifecycleSession()
            var installed = true
            var cachedLocalSIP: SIPDebugStatus? = .allowed
            var logs: [String] = []
            var disconnectedRenders = 0
            var bnetOpenCount = 0
            var readyCallbackCount = 0

            let btnDaemon = NSButton(title: "安装后台服务", target: nil, action: nil)
            let trayMenu = NSMenu()
            let menuInfoItem = NSMenuItem(title: "CN-WoW Patcher · 未连接", action: nil, keyEquivalent: "")
            let menuEnableItem = NSMenuItem(title: "启用反和谐", action: #selector(onMenuToggleEnable), keyEquivalent: "")
            let menuDaemonItem = NSMenuItem(title: "安装后台服务", action: #selector(onToggleDaemon), keyEquivalent: "")
            let menuUninstallItem = NSMenuItem(title: "卸载后台服务", action: #selector(onUninstallDaemonOnly), keyEquivalent: "")
            let menuQuitItem = NSMenuItem(title: "退出界面", action: #selector(onQuitApp), keyEquivalent: "q")
            let lblSIP = NSTextField(labelWithString: "")
            let lblStatus = NSTextField(labelWithString: "")
            let lblHelper = NSTextField(labelWithString: "")

            var isHelperSocketOpen: Bool { client.isSocketOpen }
            func isDaemonInstalled() -> Bool { installed }
            func appendMaintenanceLog(_ message: String) { logs.append(message) }

            @objc func onMenuToggleEnable() {}
            @objc func onToggleDaemon() {}
            @objc func onUninstallDaemonOnly() {}
            @objc func onQuitApp() {}

            override init() {
                super.init()
                menuInfoItem.isEnabled = false
                menuEnableItem.target = self
                menuDaemonItem.target = self
                menuUninstallItem.target = self
                menuUninstallItem.isHidden = true
                menuQuitItem.target = self

                trayMenu.addItem(menuInfoItem)
                trayMenu.addItem(.separator())
                trayMenu.addItem(menuEnableItem)
                trayMenu.addItem(.separator())
                trayMenu.addItem(menuDaemonItem)
                trayMenu.addItem(menuUninstallItem)
                trayMenu.addItem(.separator())
                trayMenu.addItem(menuQuitItem)

                client.onState = { [weak self] st in
                    guard let self = self else { return }
                    self.daemonSession.latestState = st
                    self.menuEnableItem.isEnabled = st.isConnected
                    if st.phase == .handshaking {
                        self.applyDaemonControls(self.daemonSession.controlsState(installed: self.isDaemonInstalled()))
                        return
                    }
                    if st.phase == .ready {
                        let readyPlan = self.daemonSession.applyReadyState(st)
                        for m in readyPlan.logs { self.logs.append(m) }
                        if readyPlan.shouldOpenBattleNet {
                            self.bnetOpenCount += 1
                        }
                        self.readyCallbackCount += 1
                    }
                    self.applyDaemonControls(self.daemonSession.controlsState(installed: self.isDaemonInstalled()))
                }
                client.onDisconnect = { [weak self] in
                    guard let self = self else { return }
                    self.daemonSession.handleDisconnect()
                    self.refreshDaemonUI()
                }
            }

            func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
                return validateTrayMenuItem(
                    menuItem,
                    enableItem: menuEnableItem,
                    daemonItem: menuDaemonItem,
                    uninstallItem: menuUninstallItem
                )
            }

            func applyDaemonControls(_ ctl: DaemonControlsState) {
                btnDaemon.title = ctl.buttonTitle
                btnDaemon.isEnabled = ctl.buttonEnabled
                menuDaemonItem.title = ctl.menuDaemonTitle
                menuDaemonItem.isEnabled = ctl.menuDaemonEnabled
                menuUninstallItem.isHidden = ctl.menuUninstallHidden
                menuUninstallItem.isEnabled = ctl.menuUninstallEnabled
            }

            func renderDisconnectedLocalIndicators() {
                disconnectedRenders += 1
                menuEnableItem.isEnabled = false
                // Explicitly re-read stored self.daemonSession fields on the real class holder (mirroring AppDelegate)
                _ = self.daemonSession.daemonOpInProgress
                _ = self.daemonSession.pendingDaemonVerify
                _ = self.daemonSession.daemonHandshakeTimedOut
                let ind = self.daemonSession.disconnectedIndicatorsState(
                    cachedLocalSIP: cachedLocalSIP,
                    installed: isDaemonInstalled()
                )
                lblSIP.stringValue = ind.sipText
                lblStatus.stringValue = ind.statusText
                lblHelper.stringValue = ind.helperText
                menuInfoItem.title = ind.menuInfoTitle
            }
        }

        let toSock = "/tmp/cnwow-swift-timeout-ui-\(getpid()).sock"
        unlink(toSock)
        let tsrv = socket(AF_UNIX, SOCK_STREAM, 0)
        check(tsrv >= 0, "Case 7p-host create socket")
        var taddr = sockaddr_un()
        taddr.sun_family = sa_family_t(AF_UNIX)
        let tbytes = toSock.utf8CString
        withUnsafeMutablePointer(to: &taddr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: tbytes.count) { dst in
                for i in 0..<tbytes.count { dst[i] = tbytes[i] }
            }
        }
        let trc = withUnsafePointer(to: &taddr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(tsrv, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        check(trc == 0 && listen(tsrv, 4) == 0, "Case 7p-host bind & listen")

        // --- Branch A: Socket is ALREADY CLOSED when 5s handshake timeout fires (R5 P1 Release exclusivity regression) ---
        do {
            let hostA = TestDaemonMaintenanceAppHost()
            check(hostA.daemonSession.beginInstall(openBattleNetOnReady: true), "Case 7p-closed beginInstall")
            let planA = hostA.daemonSession.applyInstallCompletion(ok: true, stderr: "")
            hostA.refreshDaemonUI()
            check(hostA.lblStatus.stringValue == "正在连接并校验后台服务，请稍候…" &&
                  hostA.lblHelper.stringValue == "后台校验中…" &&
                  !hostA.btnDaemon.isEnabled && hostA.btnDaemon.title == "握手校验中…",
                  "Case 7p-closed initial verify-window UI rendered")

            // Connect once and drop immediately so socket is CLOSED when 5s expires
            check(hostA.client.connect(path: toSock, requireRootPeer: false), "Case 7p-closed 1st connect")
            let pA1 = accept(tsrv, nil, nil)
            check(pA1 >= 0, "Case 7p-closed accept 1st peer")
            close(pA1)
            let dlA = Date().addingTimeInterval(1.0)
            while hostA.isHelperSocketOpen && Date() < dlA {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
            check(!hostA.isHelperSocketOpen && hostA.daemonSession.pendingDaemonVerify,
                  "Case 7p-closed socket is closed before 5s timeout")

            let rendersBeforeA = hostA.disconnectedRenders
            let firedA = hostA.handleScheduledVerifyTimeout(expectedGen: planA.verifyGen)
            check(firedA && hostA.disconnectedRenders == rendersBeforeA + 1,
                  "Case 7p-closed timeout completed full disconnected rendering without exclusivity trap")
            check(hostA.logs.contains(where: { $0.contains("5 秒内未返回握手") }),
                  "Case 7p-closed warning logged")
            check(hostA.lblStatus.stringValue == "后台服务已注册但未就绪，可先在菜单栏重连，或点击右下角「重装后台服务」" &&
                  hostA.lblHelper.stringValue == "后台服务：未连接" &&
                  hostA.menuInfoItem.title == "CN-WoW Patcher · 未连接",
                  "Case 7p-closed status clearly shows daemon not ready (got status=\(hostA.lblStatus.stringValue), helper=\(hostA.lblHelper.stringValue))")
            check(hostA.btnDaemon.isEnabled && hostA.btnDaemon.title == "重装后台服务" &&
                  hostA.menuDaemonItem.isEnabled && hostA.menuDaemonItem.title == "重装后台服务 (v\(kExpectedHelperVer))" &&
                  !hostA.menuUninstallItem.isHidden && hostA.menuUninstallItem.isEnabled,
                  "Case 7p-closed maintenance buttons & menu items enabled for immediate retry")
            check(hostA.daemonSession.beginInstall(openBattleNetOnReady: false),
                  "Case 7p-closed user can immediately start reinstall after closed-socket timeout")
        }

        // --- Branch B: 2nd poll socket is STILL OPEN without READY when 5s handshake timeout fires (R4 P3 regression) ---
        do {
            let hostB = TestDaemonMaintenanceAppHost()
            check(hostB.daemonSession.beginInstall(openBattleNetOnReady: true), "Case 7p-open beginInstall")
            let planB = hostB.daemonSession.applyInstallCompletion(ok: true, stderr: "")
            hostB.refreshDaemonUI()

            check(hostB.client.connect(path: toSock, requireRootPeer: false), "Case 7p-open 1st connect")
            let pB1 = accept(tsrv, nil, nil)
            check(pB1 >= 0, "Case 7p-open accept 1st peer")
            close(pB1)
            let dlB1 = Date().addingTimeInterval(1.0)
            while hostB.isHelperSocketOpen && Date() < dlB1 {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))

            // 2nd socket opens and stays open without sending READY
            check(hostB.client.connect(path: toSock, requireRootPeer: false), "Case 7p-open 2nd connect")
            let pB2 = accept(tsrv, nil, nil)
            check(pB2 >= 0, "Case 7p-open accept 2nd peer")
            let dlB2 = Date().addingTimeInterval(1.0)
            while hostB.daemonSession.latestState.phase != .handshaking && Date() < dlB2 {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            check(hostB.isHelperSocketOpen && !hostB.client.isConnected && !hostB.btnDaemon.isEnabled,
                  "Case 7p-open 2nd socket open in .handshaking with controls still busy before 5s")

            let rendersBeforeB = hostB.disconnectedRenders
            let firedB = hostB.handleScheduledVerifyTimeout(expectedGen: planB.verifyGen)
            check(firedB && hostB.isHelperSocketOpen && !hostB.client.isConnected,
                  "Case 7p-open timeout fired while 2nd socket remained open without READY")
            check(hostB.disconnectedRenders == rendersBeforeB,
                  "Case 7p-open disconnected indicators skipped while 2nd socket is open")
            check(hostB.btnDaemon.isEnabled && hostB.btnDaemon.title == "重装后台服务" &&
                  hostB.menuDaemonItem.isEnabled && hostB.menuDaemonItem.title == "重装后台服务 (v\(kExpectedHelperVer))" &&
                  !hostB.menuUninstallItem.isHidden && hostB.menuUninstallItem.isEnabled,
                  "Case 7p-open main button & menu items immediately enabled while 2nd socket is open")

            // Branch C: Stale timer from an older session MUST NOT disrupt a new session!
            check(hostB.daemonSession.beginInstall(openBattleNetOnReady: true), "Case 7p-stale start new session")
            let planNew = hostB.daemonSession.applyInstallCompletion(ok: true, stderr: "")
            hostB.refreshDaemonUI()
            let logCountBeforeStale = hostB.logs.count
            let staleFired = hostB.handleScheduledVerifyTimeout(expectedGen: planB.verifyGen)
            check(!staleFired && hostB.logs.count == logCountBeforeStale &&
                  hostB.daemonSession.pendingDaemonVerify && hostB.daemonSession.pendingOpenBattleNet &&
                  !hostB.daemonSession.daemonHandshakeTimedOut &&
                  hostB.daemonSession.daemonVerifyGen == planNew.verifyGen &&
                  !hostB.btnDaemon.isEnabled && hostB.btnDaemon.title == "握手校验中…",
                  "Case 7p-stale old timer MUST NOT affect newer verify session")

            close(pB2)
            hostB.client.disconnect()
        }

        // --- Branch D (R6 P2 #8): "安装后打开战网" MUST bind strictly to post-deploy verification READY ---
        // Regression sequence: beginInstall(openBattleNetOnReady: true) -> old READY -> applyInstallCompletion -> new READY
        //   1) Outdated old READY (2.3.0) during install MUST NOT consume pendingOpenBattleNet; final new READY opens once!
        //   2) Same-version old READY (kExpectedHelperVer) during install MUST NOT open Battle.net prematurely; final new READY opens once!
        do {
            // Live socket end-to-end Case 1: old connection delivers outdated 2.3.0 READY during install
            let hostBnet1 = TestDaemonMaintenanceAppHost()
            check(hostBnet1.client.connect(path: toSock, requireRootPeer: false), "R6 #8-1 old socket handshaking")
            let pOld1 = accept(tsrv, nil, nil)
            check(pOld1 >= 0, "R6 #8-1 accept old peer")

            // User starts install(openBattleNetOnReady: true) while old socket is handshaking
            check(hostBnet1.daemonSession.beginInstall(openBattleNetOnReady: true), "R6 #8-1 beginInstall")
            check(hostBnet1.daemonSession.pendingOpenBattleNet && hostBnet1.bnetOpenCount == 0, "R6 #8-1 armed for install")

            // Old socket delivers outdated 2.3.0 READY BEFORE applyInstallCompletion
            let oldMsg230 = "READY\tpid=101\tsip=1\tdaemon=1\tver=2.3.0\tenabled=1\n"
            _ = oldMsg230.withCString { Darwin.send(pOld1, $0, strlen($0), 0) }
            close(pOld1)
            let dlOld1 = Date().addingTimeInterval(1.0)
            while hostBnet1.isHelperSocketOpen && Date() < dlOld1 {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
            check(hostBnet1.bnetOpenCount == 0 && hostBnet1.daemonSession.pendingOpenBattleNet,
                  "R6 #8-1 old 2.3.0 READY + disconnect MUST NOT consume pendingOpenBattleNet")

            // Install finishes -> post-deploy verification starts -> new kExpectedHelperVer READY arrives -> opens ONCE!
            let planBnet1 = hostBnet1.daemonSession.applyInstallCompletion(ok: true, stderr: "")
            check(planBnet1.shouldVerifyHandshake && hostBnet1.daemonSession.pendingOpenBattleNet,
                  "R6 #8-1 post-deploy verify armed")
            hostBnet1.client.disconnect()
            hostBnet1.daemonSession.latestState = HelperState()
            let readyBeforeNew1 = hostBnet1.readyCallbackCount
            check(hostBnet1.client.connect(path: toSock, requireRootPeer: false), "R6 #8-1 post-deploy connect")
            let pNew1 = accept(tsrv, nil, nil)
            check(pNew1 >= 0, "R6 #8-1 accept new peer")
            let newMsgExpected = "READY\tpid=202\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\nSTATE\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tenabled=1\n"
            _ = newMsgExpected.withCString { Darwin.send(pNew1, $0, strlen($0), 0) }
            let dlNew1 = Date().addingTimeInterval(1.0)
            while hostBnet1.bnetOpenCount < 1 && Date() < dlNew1 {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            check(hostBnet1.readyCallbackCount >= readyBeforeNew1 + 2 &&
                  hostBnet1.bnetOpenCount == 1 && !hostBnet1.daemonSession.pendingOpenBattleNet,
                  "R6 #8-1 Battle.net opened exactly once after post-deploy READY+STATE main callback (count=\(hostBnet1.bnetOpenCount))")
            close(pNew1)
            hostBnet1.client.disconnect()

            // Live socket end-to-end Case 2: old connection delivers SAME-VERSION READY BEFORE applyInstallCompletion
            let hostBnet2 = TestDaemonMaintenanceAppHost()
            check(hostBnet2.client.connect(path: toSock, requireRootPeer: false), "R6 #8-2 old socket handshaking")
            let pOld2 = accept(tsrv, nil, nil)
            check(pOld2 >= 0, "R6 #8-2 accept old peer")
            check(hostBnet2.daemonSession.beginInstall(openBattleNetOnReady: true), "R6 #8-2 beginInstall")

            _ = newMsgExpected.withCString { Darwin.send(pOld2, $0, strlen($0), 0) }
            let dlOld2 = Date().addingTimeInterval(1.0)
            while hostBnet2.readyCallbackCount < 2 && Date() < dlOld2 {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            check(hostBnet2.readyCallbackCount >= 2 && hostBnet2.bnetOpenCount == 0 && hostBnet2.daemonSession.pendingOpenBattleNet,
                  "R6 #8-2 pre-completion same-version READY+STATE MUST NOT prematurely open Battle.net!")

            // Install finishes: unconditionally disconnect & advance generation (mirroring AppDelegate.installOrUpdateDaemon)
            let planBnet2 = hostBnet2.daemonSession.applyInstallCompletion(ok: true, stderr: "")
            check(planBnet2.shouldVerifyHandshake, "R6 #8-2 verify handshake scheduled")
            hostBnet2.client.disconnect()
            hostBnet2.daemonSession.latestState = HelperState()
            close(pOld2)

            let readyBeforeNew2 = hostBnet2.readyCallbackCount
            check(hostBnet2.client.connect(path: toSock, requireRootPeer: false), "R6 #8-2 post-deploy connect")
            let pNew2 = accept(tsrv, nil, nil)
            check(pNew2 >= 0, "R6 #8-2 accept post-deploy peer")
            _ = newMsgExpected.withCString { Darwin.send(pNew2, $0, strlen($0), 0) }
            let dlNew2 = Date().addingTimeInterval(1.0)
            while hostBnet2.bnetOpenCount < 1 && Date() < dlNew2 {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
            check(hostBnet2.readyCallbackCount >= readyBeforeNew2 + 2 &&
                  hostBnet2.bnetOpenCount == 1 && !hostBnet2.daemonSession.pendingOpenBattleNet,
                  "R6 #8-2 Battle.net opened once ONLY on final post-deploy READY+STATE main callback (count=\(hostBnet2.bnetOpenCount))")

            // Any subsequent READY on later reconnect MUST NOT re-open Battle.net
            var stAgain = HelperState(); stAgain.phase = .ready; stAgain.daemonMode = true; stAgain.helperVersion = kExpectedHelperVer; stAgain.helperBuild = kExpectedHelperBuild; stAgain.sipOK = true
            let rpAgain = hostBnet2.daemonSession.applyReadyState(stAgain)
            check(!rpAgain.shouldOpenBattleNet && hostBnet2.bnetOpenCount == 1,
                  "R6 #8-2 subsequent READY does not re-open Battle.net")
            close(pNew2)
            hostBnet2.client.disconnect()

            // Live socket queue-barrier Cases 3 & 4 (R6 P2 #3 & P3 #14):
            // EOF closes fd on background IPC queue BEFORE main queue delivers the old socket's queued READY.
            // Unconditional client.disconnect() on entering post-deploy verify MUST invalidate both same-version
            // (kExpectedHelperVer) and outdated (2.3.0) queued READY callbacks so ONLY the post-deploy connection opens Battle.net once!
            do {
                // Barrier negative control: prove that spinning with usleep (without pumping RunLoop.main) genuinely
                // leaves the old READY queued on DispatchQueue.main AFTER !client.isSocketOpen!
                let probeClient = HelperClient()
                var probeReady = 0
                probeClient.onState = { st in
                    if st.phase == .ready { probeReady += 1 }
                }
                check(probeClient.connect(path: toSock, requireRootPeer: false), "R6 #3 barrier-probe connect")
                let pProbe = accept(tsrv, nil, nil)
                check(pProbe >= 0, "R6 #3 barrier-probe accept")
                RunLoop.main.run(until: Date().addingTimeInterval(0.03))
                _ = newMsgExpected.withCString { Darwin.send(pProbe, $0, strlen($0), 0) }
                close(pProbe)
                let dlProbe = Date().addingTimeInterval(1.0)
                while probeClient.isSocketOpen && Date() < dlProbe { usleep(1_000) }
                check(!probeClient.isSocketOpen && probeReady == 0,
                      "R6 #3 barrier-probe confirmed EOF closed fd while READY is still queued on main queue")
                RunLoop.main.run(until: Date().addingTimeInterval(0.05))
                check(probeReady >= 1, "R6 #3 barrier-probe confirmed queued READY+STATE executes if generation is not invalidated")
                probeClient.disconnect()
            }

            for (caseLabel, staleReadyLine) in [
                ("same-ver-\(kExpectedHelperVer)", newMsgExpected),
                ("outdated-2.3.0", oldMsg230),
            ] {
                let hostRace = TestDaemonMaintenanceAppHost()
                check(hostRace.client.connect(path: toSock, requireRootPeer: false), "R6 #3(\(caseLabel)) old connect")
                let pOldRace = accept(tsrv, nil, nil)
                check(pOldRace >= 0, "R6 #3(\(caseLabel)) accept old peer")
                let dlHs = Date().addingTimeInterval(1.0)
                while hostRace.daemonSession.latestState.phase != .handshaking && Date() < dlHs {
                    RunLoop.main.run(until: Date().addingTimeInterval(0.01))
                }
                check(hostRace.daemonSession.beginInstall(openBattleNetOnReady: true), "R6 #3(\(caseLabel)) beginInstall")

                // Old peer emits READY and immediately sends EOF; hold main queue via usleep until IPC queue closes fd!
                _ = staleReadyLine.withCString { Darwin.send(pOldRace, $0, strlen($0), 0) }
                close(pOldRace)
                let dlEof = Date().addingTimeInterval(1.0)
                while hostRace.isHelperSocketOpen && Date() < dlEof {
                    usleep(1_000)
                }
                check(!hostRace.isHelperSocketOpen && hostRace.readyCallbackCount == 0,
                      "R6 #3(\(caseLabel)) barrier: fd closed by EOF while old READY is still queued on main")

                // Install completes while !isHelperSocketOpen -> unconditional disconnect() MUST invalidate queued old READY!
                let planRace = hostRace.daemonSession.applyInstallCompletion(ok: true, stderr: "")
                check(planRace.shouldVerifyHandshake, "R6 #3(\(caseLabel)) armed post-deploy verify")
                hostRace.client.disconnect()
                hostRace.daemonSession.latestState = HelperState()

                // Flush all queued main-queue callbacks from the old connection
                RunLoop.main.run(until: Date().addingTimeInterval(0.06))
                check(hostRace.readyCallbackCount == 0 &&
                      hostRace.daemonSession.pendingDaemonVerify &&
                      hostRace.bnetOpenCount == 0 &&
                      hostRace.daemonSession.pendingOpenBattleNet,
                      "R6 #3(\(caseLabel)) queued old READY after EOF MUST NOT complete verify or consume Battle.net!")

                // Only the fresh post-deploy connection completes verification and opens Battle.net once
                check(hostRace.client.connect(path: toSock, requireRootPeer: false), "R6 #3(\(caseLabel)) post-deploy connect")
                let pNewRace = accept(tsrv, nil, nil)
                check(pNewRace >= 0, "R6 #3(\(caseLabel)) accept post-deploy peer")
                _ = newMsgExpected.withCString { Darwin.send(pNewRace, $0, strlen($0), 0) }
                let dlNewRace = Date().addingTimeInterval(1.0)
                while hostRace.bnetOpenCount < 1 && Date() < dlNewRace {
                    RunLoop.main.run(until: Date().addingTimeInterval(0.01))
                }
                check(hostRace.readyCallbackCount >= 2 &&
                      !hostRace.daemonSession.pendingDaemonVerify &&
                      hostRace.bnetOpenCount == 1 &&
                      !hostRace.daemonSession.pendingOpenBattleNet,
                      "R6 #3(\(caseLabel)) fresh post-deploy READY+STATE verified & opened Battle.net once (count=\(hostRace.bnetOpenCount))")
                close(pNewRace)
                hostRace.client.disconnect()
            }
        }

        // --- Branch E (R6 P3 #9): Real AppKit NSMenu automatic validation (menu.update()) across busy, disconnected & recovered states ---
        do {
            _ = NSApplication.shared // Required so AppKit NSMenu.update() runs real target/action auto-validation!

            // Negative control: verify AppKit NSMenu.update() genuinely re-enables an unvalidated target's disabled item
            final class UnvalidatedMenuTarget: NSObject {
                @objc func onAction() {}
            }
            let rawTarget = UnvalidatedMenuTarget()
            let rawMenu = NSMenu()
            check(rawMenu.autoenablesItems, "NSMenu defaults to autoenablesItems == true")
            let rawItem = NSMenuItem(title: "Raw", action: #selector(UnvalidatedMenuTarget.onAction), keyEquivalent: "")
            rawItem.target = rawTarget
            rawItem.isEnabled = false
            rawMenu.addItem(rawItem)
            rawMenu.update()
            check(rawItem.isEnabled, "Negative control: real AppKit NSMenu.update() flips unvalidated disabled item to true")

            let hostMenu = TestDaemonMaintenanceAppHost()
            check(hostMenu.trayMenu.autoenablesItems, "Production-mirroring trayMenu uses default autoenablesItems == true")

            // 1. Disconnected state (installed == true & installed == false)
            hostMenu.installed = true
            hostMenu.refreshDaemonUI()
            hostMenu.trayMenu.update()
            check(!hostMenu.menuInfoItem.isEnabled &&
                  !hostMenu.menuEnableItem.isEnabled &&
                  hostMenu.menuDaemonItem.isEnabled == hostMenu.btnDaemon.isEnabled &&
                  hostMenu.menuDaemonItem.isEnabled &&
                  hostMenu.menuDaemonItem.title == "重装后台服务 (v\(kExpectedHelperVer))" &&
                  !hostMenu.menuUninstallItem.isHidden && hostMenu.menuUninstallItem.isEnabled &&
                  hostMenu.menuQuitItem.isEnabled,
                  "R6 #9 disconnected(installed=true) after trayMenu.update()")

            hostMenu.installed = false
            hostMenu.refreshDaemonUI()
            hostMenu.trayMenu.update()
            check(!hostMenu.menuEnableItem.isEnabled &&
                  hostMenu.menuDaemonItem.isEnabled &&
                  hostMenu.menuDaemonItem.title.contains("安装后台服务") &&
                  hostMenu.menuUninstallItem.isHidden && !hostMenu.menuUninstallItem.isEnabled,
                  "R6 #9 disconnected(installed=false) after trayMenu.update()")

            // 2. Busy state (both daemonOpInProgress AND post-deploy pendingDaemonVerify window)
            hostMenu.installed = true
            check(hostMenu.daemonSession.beginInstall(openBattleNetOnReady: false), "R6 #9 enter busy op")
            hostMenu.refreshDaemonUI()
            hostMenu.trayMenu.update()
            check(!hostMenu.btnDaemon.isEnabled &&
                  !hostMenu.menuDaemonItem.isEnabled &&
                  hostMenu.menuDaemonItem.title == "后台服务维护进行中…" &&
                  hostMenu.menuUninstallItem.isHidden && !hostMenu.menuUninstallItem.isEnabled &&
                  !hostMenu.menuEnableItem.isEnabled &&
                  hostMenu.menuQuitItem.isEnabled,
                  "R6 #9 busy(op in progress): trayMenu.update() MUST NOT re-enable disabled maintenance items!")

            let planMenu = hostMenu.daemonSession.applyInstallCompletion(ok: true, stderr: "")
            hostMenu.refreshDaemonUI()
            hostMenu.trayMenu.update()
            check(!hostMenu.btnDaemon.isEnabled &&
                  !hostMenu.menuDaemonItem.isEnabled &&
                  hostMenu.menuDaemonItem.title == "后台服务握手校验中…" &&
                  hostMenu.menuUninstallItem.isHidden && !hostMenu.menuUninstallItem.isEnabled &&
                  !hostMenu.menuEnableItem.isEnabled,
                  "R6 #9 busy(pending verify): trayMenu.update() MUST keep maintenance items disabled!")

            // 3. Recovery & Connected states (post-timeout recovery, connected current 2.4.7, connected outdated 2.3.2)
            check(hostMenu.handleScheduledVerifyTimeout(expectedGen: planMenu.verifyGen), "R6 #9 timeout recovery")
            hostMenu.trayMenu.update()
            check(hostMenu.btnDaemon.isEnabled &&
                  hostMenu.menuDaemonItem.isEnabled &&
                  hostMenu.menuDaemonItem.title == "重装后台服务 (v\(kExpectedHelperVer))" &&
                  !hostMenu.menuUninstallItem.isHidden && hostMenu.menuUninstallItem.isEnabled &&
                  !hostMenu.menuEnableItem.isEnabled,
                  "R6 #9 recovered after timeout: trayMenu.update() enables reinstall + uninstall while enable toggle stays disabled")

            var stReadyCur = HelperState()
            stReadyCur.phase = .ready; stReadyCur.daemonMode = true; stReadyCur.helperVersion = kExpectedHelperVer; stReadyCur.helperBuild = kExpectedHelperBuild; stReadyCur.sipOK = true
            _ = hostMenu.daemonSession.applyReadyState(stReadyCur)
            hostMenu.menuEnableItem.isEnabled = true
            hostMenu.applyDaemonControls(hostMenu.daemonSession.controlsState(installed: true))
            hostMenu.trayMenu.update()
            check(hostMenu.menuEnableItem.isEnabled &&
                  hostMenu.menuDaemonItem.isEnabled && hostMenu.menuDaemonItem.title == "卸载后台服务" &&
                  hostMenu.menuUninstallItem.isHidden && !hostMenu.menuUninstallItem.isEnabled,
                  "R6 #9 connected(current \(kAppVersion)) after trayMenu.update()")

            var stReadyOld = stReadyCur
            stReadyOld.helperVersion = "2.3.2"
            _ = hostMenu.daemonSession.applyReadyState(stReadyOld)
            hostMenu.applyDaemonControls(hostMenu.daemonSession.controlsState(installed: true))
            hostMenu.trayMenu.update()
            check(hostMenu.menuEnableItem.isEnabled &&
                  hostMenu.menuDaemonItem.isEnabled && hostMenu.menuDaemonItem.title == "更新后台服务到 v\(kExpectedHelperVer)" &&
                  !hostMenu.menuUninstallItem.isHidden && hostMenu.menuUninstallItem.isEnabled,
                  "R6 #9 connected(outdated v2.3.2) after trayMenu.update()")
        }

        close(tsrv)
        unlink(toSock)
    }

    close(srv)
    unlink(sockPath)
    print("  [OK] HelperClient getpeereid(uid==0) gate, fragmented EOF, stale drop, queued-disconnect & Release closed/open-socket 5s timeout")
}

func testProtocolV2SnapshotsFreshnessAndR10R11R16() {
    let utc = TimeZone(secondsFromGMT: 0)!
    let t0 = Date(timeIntervalSince1970: 1_700_000_000)

    // --- 1. Legacy STATE regression fixes (§2.2): omitted rpatch resets to 0 & duplicate keys rejected ---
    do {
        var st = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", into: &st)
        let ev1 = HelperClient.parseProtocolLine(
            "STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=1\tperm=0",
            into: &st
        )
        check(ev1 != nil && st.retailPatchState == 1, "legacy STATE sets rpatch=1")
        // Omitting rpatch in subsequent STATE MUST reset retailPatchState to 0 (no sticky 1!)
        let ev2 = HelperClient.parseProtocolLine(
            "STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\tperm=0",
            into: &st
        )
        check(ev2 != nil && st.retailPatchState == 0, "§2.2 omitted rpatch MUST reset to 0, got \(st.retailPatchState)")
        // Duplicate key in STATE MUST be rejected completely without mutating prior state
        let evDup = HelperClient.parseProtocolLine(
            "STATE\tsip=1\tbnet=0\tgame=0\tprocs=0\tuncensor=idle\trpatch=1\trpatch=2",
            into: &st
        )
        check(evDup == nil && st.gameRunning && st.retailPatchState == 0, "§2.2 duplicate key in STATE rejected")
    }

    // --- 2. New UI + Old v1 Helper (§2.1): zero HELLO sent, explicit "仅有总体状态", zero fabricated instances ---
    do {
        var sess = HelperProtocolSession()
        let rReady = sess.ingestLine("READY\tpid=10\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0)
        check(rReady.outgoingCommands.isEmpty, "§2.1 legacy v1 helper MUST NOT receive HELLO")
        check(sess.state.lastValidSnapshotAt == nil, "§2.2 READY alone MUST NOT set lastValidSnapshotAt")
        _ = sess.ingestLine(
            "STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0",
            now: t0.addingTimeInterval(0.1)
        )
        check(sess.state.isLegacySummaryOnly && !sess.state.hasInstanceSnapshots && sess.state.instances.isEmpty,
              "§2.1 v1 helper keeps summary-only mode with empty instances")
        let hint = StatusFormatter.bottomHint(sess.state)
        check(hint.text.contains("仅有总体状态"), "§2.1 v1 helper bottomHint clearly states summary-only: \(hint.text)")
    }

    // --- 3. Protocol negotiation failure & read-only incompatible mode (§2.1) ---
    do {
        var sess = HelperProtocolSession()
        let r1 = sess.ingestLine("READY\tpid=10\tsip=1\tdaemon=1\tver=4.0.0\tenabled=1\tproto=4\tepoch=55\tcaps=inst_v2", now: t0)
        check(r1.outgoingCommands == ["HELLO\tproto=2\tcaps=inst_v1"], "unknown major attempts HELLO negotiation")
        let r2 = sess.ingestLine("HELLO_ERR\treason=unsupported_proto\tmin_proto=3\tmax_proto=4", now: t0.addingTimeInterval(0.1))
        check(r2.outgoingCommands.isEmpty && sess.state.protocolIncompatible && !sess.state.hasInstanceSnapshots,
              "§2.1 incompatible major sets protocolIncompatible without v1 fallback when min_proto=3")
        let disp = StatusFormatter.format(sess.state, timeZone: utc)
        check(disp.tone == .orange && disp.trayMode == .paused && disp.text.contains("不兼容"),
              "§2.1 incompatible display: \(disp.text)")

        // Common v1 fallback when min_proto=1
        var sessFb = HelperProtocolSession()
        _ = sessFb.ingestLine("READY\tpid=10\tsip=1\tdaemon=1\tver=4.0.0\tenabled=1\tproto=4\tepoch=55\tcaps=inst_v2", now: t0)
        let rFb = sessFb.ingestLine("HELLO_ERR\treason=unsupported_proto\tmin_proto=1\tmax_proto=4", now: t0.addingTimeInterval(0.1))
        check(rFb.outgoingCommands == ["HELLO\tproto=1"] && !sessFb.state.protocolIncompatible,
              "§2.1 tries explicit HELLO proto=1 when server supports min_proto=1")
        _ = sessFb.ingestLine("HELLO_OK\tproto=1\tepoch=55\tcaps=", now: t0.addingTimeInterval(0.2))
        check(sessFb.state.negotiatedProto == 1 && !sessFb.state.hasInstanceSnapshots && !sessFb.state.protocolIncompatible,
              "§2.1 common v1 fallback settled")
    }

    // --- 4. Atomic SNAP_BEGIN/INST/SNAP_END, R10 dual Forever, R12 restart reasons, Retail code 6 vs 1, unknown enums, cap_trunc ---
    do {
        var sess = HelperProtocolSession()
        let rReady = sess.ingestLine("READY\tpid=10\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=1000\tcaps=inst_v1", now: t0)
        check(rReady.outgoingCommands == ["HELLO\tproto=2\tcaps=inst_v1"], "v2 READY triggers HELLO opt-in")
        check(sess.state.lastValidSnapshotAt == nil, "READY never sets lastValidSnapshotAt")
        _ = sess.ingestLine("HELLO_OK\tproto=2\tepoch=1000\tcaps=inst_v1", now: t0.addingTimeInterval(0.05))

        // Dual Forever: #1 active + #2 need_restart (new_build_calibrated, persisted=1)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=1000\tseq=5\tcount=2\tcap_trunc=0\twseq=10\twage_ms=20\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(0.1))
        _ = sess.ingestLine("INST\tepoch=1000\tseq=5\tid=101\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000000\tconfirm_ts=1700000002", now: t0.addingTimeInterval(0.1))
        _ = sess.ingestLine("INST\tepoch=1000\tseq=5\tid=102\tflavor=forever\tstate=need_restart\trestart=1\treason=new_build_calibrated\tpersisted=1\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000060\tconfirm_ts=0", now: t0.addingTimeInterval(0.1))
        let resCommit = sess.ingestLine("SNAP_END\tepoch=1000\tseq=5\tcount=2", now: t0.addingTimeInterval(0.1))
        check(resCommit.event != nil && sess.state.instances.count == 2 && sess.state.snapshotSeq == 5 &&
              sess.state.lastValidSnapshotAt == t0.addingTimeInterval(0.1),
              "atomic dual-Forever snapshot committed")

        let dDual = StatusFormatter.format(sess.state, timeZone: utc)
        check(dDual.tone == .orange && dDual.trayMode == .ready &&
              dDual.text.contains("无限服 2 个窗口") && dDual.text.contains("1 个已验证") && dDual.text.contains("1 个需重启"),
              "R10 same-flavor dual Forever disambiguated: \(dDual.text)")
        let instLines = StatusFormatter.formatInstanceLines(sess.state, timeZone: utc)
        check(instLines.count == 2 &&
              instLines[0].contains("无限服 #1") && instLines[0].contains("已验证") && instLines[0].contains("确认于") &&
              instLines[1].contains("无限服 #2") && instLines[1].contains("版本已识别并保存"),
              "R10/R12 anonymous per-instance lines: \(instLines)")

        // Ordering: older seq=4 MUST be dropped without mutating state or renewing timestamp
        let tOld = t0.addingTimeInterval(1.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=1000\tseq=4\tcount=0\tcap_trunc=0\twseq=9\twage_ms=10\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: tOld)
        let rOld = sess.ingestLine("SNAP_END\tepoch=1000\tseq=4\tcount=0", now: tOld)
        check(rOld.event == nil && sess.state.snapshotSeq == 5 && sess.state.instances.count == 2 &&
              sess.state.lastValidSnapshotAt == t0.addingTimeInterval(0.1),
              "§2.2 old seq=4 dropped cleanly without mutating or renewing freshness")

        // Ordering: duplicate seq=5 with IDENTICAL payload -> idempotent no-op, NEVER renews freshness!
        let tDup = t0.addingTimeInterval(2.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=1000\tseq=5\tcount=2\tcap_trunc=0\twseq=10\twage_ms=20\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: tDup)
        _ = sess.ingestLine("INST\tepoch=1000\tseq=5\tid=101\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000000\tconfirm_ts=1700000002", now: tDup)
        _ = sess.ingestLine("INST\tepoch=1000\tseq=5\tid=102\tflavor=forever\tstate=need_restart\trestart=1\treason=new_build_calibrated\tpersisted=1\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000060\tconfirm_ts=0", now: tDup)
        let rDup = sess.ingestLine("SNAP_END\tepoch=1000\tseq=5\tcount=2", now: tDup)
        check(rDup.event == nil && rDup.outgoingCommands.isEmpty &&
              sess.state.lastValidSnapshotAt == t0.addingTimeInterval(0.1),
              "§2.2 identical seq=5 is idempotent and does NOT renew lastValidSnapshotAt")

        // Ordering: duplicate seq=5 with DIFFERENT payload -> refuses commit & emits STATUS resync!
        let tConflict = t0.addingTimeInterval(2.5)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=1000\tseq=5\tcount=0\tcap_trunc=0\twseq=10\twage_ms=20\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: tConflict)
        let rConflict = sess.ingestLine("SNAP_END\tepoch=1000\tseq=5\tcount=0", now: tConflict)
        check(rConflict.outgoingCommands == ["STATUS"] && sess.state.isStateStale &&
              sess.state.instances.count == 2 && sess.state.snapshotSeq == 5,
              "§2.2 same seq with different payload triggers STATUS resync without committing")

        // Corrupt snapshots (duplicate ID, count mismatch, duplicate key) MUST NOT partially commit
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=1000\tseq=6\tcount=2\tcap_trunc=0\twseq=11\twage_ms=10\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: tConflict)
        _ = sess.ingestLine("INST\tepoch=1000\tseq=6\tid=201\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000000\tconfirm_ts=1700000002", now: tConflict)
        _ = sess.ingestLine("INST\tepoch=1000\tseq=6\tid=201\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000000\tconfirm_ts=1700000002", now: tConflict)
        let rDupId = sess.ingestLine("SNAP_END\tepoch=1000\tseq=6\tcount=2", now: tConflict)
        check(rDupId.event == nil && sess.state.snapshotSeq == 5, "§2.2 duplicate instance id rejected atomically")

        _ = sess.ingestLine("SNAP_BEGIN\tepoch=1000\tseq=6\tcount=2\tcap_trunc=0\twseq=11\twage_ms=10\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: tConflict)
        _ = sess.ingestLine("INST\tepoch=1000\tseq=6\tid=201\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000000\tconfirm_ts=1700000002", now: tConflict)
        let rMismatch = sess.ingestLine("SNAP_END\tepoch=1000\tseq=6\tcount=2", now: tConflict)
        check(rMismatch.event == nil && sess.state.snapshotSeq == 5, "§2.2 count mismatch rejected atomically")

        // R19 C07: Mid-connection epoch jump WITHOUT new READY+HELLO_OK MUST be rejected!
        let tRestart = t0.addingTimeInterval(3.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=2000\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=6\tperm=0", now: tRestart)
        _ = sess.ingestLine("INST\tepoch=2000\tseq=1\tid=301\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=6\trcov=partial\trstab=pending\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: tRestart)
        let rRogueEpoch = sess.ingestLine("SNAP_END\tepoch=2000\tseq=1\tcount=1", now: tRestart)
        check(rRogueEpoch.event == nil && sess.state.serverEpoch == 1000 && sess.state.snapshotSeq == 5,
              "R19 C07 mid-connection rogue epoch jump MUST be rejected")

        // R19 C19: Genuine reconnect with new READY + HELLO_OK (epoch=2000) allows small seq=1 and Retail code 6 ("复核中") vs code 1 ("已确认")!
        _ = sess.ingestLine("READY\tpid=20\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=2000\tcaps=inst_v1", now: tRestart)
        check(sess.state.negotiationState == .negotiatingV2 && !sess.state.isControlsEnabled, "R17/§4 controls disabled while negotiating v2")
        // Compatibility STATE with rpatch=6 arriving during .negotiatingV2 MUST NOT publish green .active!
        let rCompatState = sess.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=6\tperm=0", now: tRestart)
        check(rCompatState.event == nil && StatusFormatter.format(sess.state, timeZone: utc).trayMode != .active,
              "R17 compatibility STATE during v2 negotiation MUST NOT flash .active")
        _ = sess.ingestLine("HELLO_OK\tproto=2\tepoch=2000\tcaps=inst_v1", now: tRestart)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=2000\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=6\tperm=0", now: tRestart)
        _ = sess.ingestLine("INST\tepoch=2000\tseq=1\tid=301\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=6\trcov=partial\trstab=pending\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: tRestart)
        let rCode6 = sess.ingestLine("SNAP_END\tepoch=2000\tseq=1\tcount=1", now: tRestart)
        check(rCode6.event != nil && sess.state.serverEpoch == 2000 && sess.state.snapshotSeq == 1 &&
              sess.state.negotiationState == .v2Ready && sess.state.isControlsEnabled && !sess.state.isStateStale,
              "R19 C19 fresh reconnect epoch allows seq=1 and enters v2Ready")
        let dCode6 = StatusFormatter.format(sess.state, timeZone: utc)
        check(dCode6.text.contains("复核中") && dCode6.trayMode == .ready,
              "§2.2 v2 Retail code 6 shows 复核中 and non-final tray: \(dCode6.text)")

        // Upgrade to Retail code 1 -> "已确认" & final .active
        let tCode1 = t0.addingTimeInterval(4.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=2000\tseq=2\tcount=1\tcap_trunc=0\twseq=2\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=1\tperm=0", now: tCode1)
        _ = sess.ingestLine("INST\tepoch=2000\tseq=2\tid=301\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=1\trcov=complete\trstab=confirmed\tlaunch_ts=1700000100\tconfirm_ts=1700000120", now: tCode1)
        _ = sess.ingestLine("SNAP_END\tepoch=2000\tseq=2\tcount=1", now: tCode1)
        let dCode1 = StatusFormatter.format(sess.state, timeZone: utc)
        check(dCode1.text.contains("已确认") && dCode1.tone == .green && dCode1.trayMode == .active,
              "§2.2 v2 Retail code 1 shows 已确认 and active tray: \(dCode1.text)")

        // Unknown state enum & cap_trunc=1 MUST NOT be marked green/active (§2.2)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=2000\tseq=3\tcount=1\tcap_trunc=1\twseq=3\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: tCode1.addingTimeInterval(1))
        _ = sess.ingestLine("INST\tepoch=2000\tseq=3\tid=302\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000120", now: tCode1.addingTimeInterval(1))
        _ = sess.ingestLine("SNAP_END\tepoch=2000\tseq=3\tcount=1", now: tCode1.addingTimeInterval(1))
        let dTrunc = StatusFormatter.format(sess.state, timeZone: utc)
        check(dTrunc.tone == .orange && dTrunc.trayMode == .ready && dTrunc.text.contains("已达追踪上限"),
              "§2.2 cap_trunc=1 MUST NOT claim green complete: \(dTrunc.text)")

        _ = sess.ingestLine("SNAP_BEGIN\tepoch=2000\tseq=4\tcount=1\tcap_trunc=0\twseq=4\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=mystery\tfstate=mystery\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: tCode1.addingTimeInterval(2))
        _ = sess.ingestLine("INST\tepoch=2000\tseq=4\tid=303\tflavor=forever\tstate=mystery_enum\trestart=0\treason=none\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=0", now: tCode1.addingTimeInterval(2))
        _ = sess.ingestLine("SNAP_END\tepoch=2000\tseq=4\tcount=1", now: tCode1.addingTimeInterval(2))
        let dUnk = StatusFormatter.format(sess.state, timeZone: utc)
        check(dUnk.tone == .orange && dUnk.trayMode == .ready && dUnk.text.contains("未知"),
              "§2.2 unknown enum MUST show 未知 and never green: \(dUnk.text)")

        // Valid empty list count=0 clears instances cleanly
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=2000\tseq=5\tcount=0\tcap_trunc=0\twseq=5\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: tCode1.addingTimeInterval(3))
        _ = sess.ingestLine("SNAP_END\tepoch=2000\tseq=5\tcount=0", now: tCode1.addingTimeInterval(3))
        check(sess.state.instances.isEmpty && !sess.state.gameRunning, "§2.2 valid empty list count=0 clears instances")

        // Single-instance restart reasons: already_running vs new_build_calibrated (persisted vs unpersisted)
        for (reason, persisted, extra, expectedSub) in [
            ("none", 0, "", "游戏启动前开启"),
            ("unverified", 0, "", "首次结果未验证"),
            ("already_running", 0, "", "游戏早于后台启动"),
            ("new_build_calibrated", 1, "", "版本已识别并保存"),
            ("new_build_calibrated", 0, "", "暂未保存"),
            ("new_build_calibrated", 1, "\textra_pending=1", "扩展信息暂未保存"),
            ("new_build_calibrated", 0, "\textra_pending=1", "保持后台运行"),
            ("new_build_calibrated", 1, "\textra_pending=bad", "")
        ] {
            var sR = HelperProtocolSession()
            _ = sR.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=3000\tcaps=inst_v1", now: t0)
            _ = sR.ingestLine("HELLO_OK\tproto=2\tepoch=3000\tcaps=inst_v1", now: t0)
            _ = sR.ingestLine("SNAP_BEGIN\tepoch=3000\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0)
            _ = sR.ingestLine("INST\tepoch=3000\tseq=1\tid=401\tflavor=forever\tstate=need_restart\trestart=1\treason=\(reason)\tpersisted=\(persisted)\(extra)\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=0", now: t0)
            _ = sR.ingestLine("SNAP_END\tepoch=3000\tseq=1\tcount=1", now: t0)
            if expectedSub.isEmpty {
                check(sR.state.instances.isEmpty, "Malformed optional storage state invalidates the snapshot")
                continue
            }
            let dr = StatusFormatter.format(sR.state, timeZone: utc)
            let hint = StatusFormatter.bottomHint(sR.state)
            check(hint.tone == .orange && hint.text.contains("需重启") && !hint.text.contains("即可自动生效"),
                  "Restart requirement takes priority over generic Battle.net instructions")
            if reason == "new_build_calibrated" {
                let cards = PatcherViewModel.buildInstanceCards(from: sR.state, timeZone: utc)
                let label = persisted == 0 ? "未保存" : (extra.isEmpty ? "已保存" : "部分保存")
                check(cards.first?.extraBadge == label && cards.first?.detail.contains(expectedSub) == true,
                      "Per-window storage badge and detail match restart state")
                check(!dr.text.contains("新版本") && !dr.text.contains("已生效") && dr.text.contains("退出游戏"),
                      "Empty cache does not imply an update or success")
            }
            if reason == "none" {
                let cards = PatcherViewModel.buildInstanceCards(from: sR.state, timeZone: utc)
                check(sR.state.enabled && !dr.text.contains("请先开启") &&
                      cards.first?.detail.contains(expectedSub) == true, "Consistent v2 restart fallback")
            }
            check(dr.tone == .orange && dr.trayMode == .ready && dr.text.contains(expectedSub),
                  "R12 restart reason \(reason)/\(persisted): \(dr.text)")
        }
    }

    // --- 5. Freshness: LOG never renews, 3 silent PING ticks -> stale, stalled worker (IPC alive) -> stale, wake -> stale ---
    do {
        var sess = HelperProtocolSession()
        _ = sess.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=5000\tcaps=inst_v1", now: t0)
        _ = sess.ingestLine("HELLO_OK\tproto=2\tepoch=5000\tcaps=inst_v1", now: t0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=5000\tseq=1\tcount=0\tcap_trunc=0\twseq=5\twage_ms=10\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(0.5))
        _ = sess.ingestLine("SNAP_END\tepoch=5000\tseq=1\tcount=0", now: t0.addingTimeInterval(0.5))
        let lastConfirm = t0.addingTimeInterval(0.5)
        check(!sess.state.isStateStale && sess.state.lastValidSnapshotAt == lastConfirm, "fresh initial snapshot")

        // Tick 1 consumes receivedFreshSinceLastTick -> not stale yet
        check(sess.onPingTick(now: t0.addingTimeInterval(2.0)) == nil && !sess.state.isStateStale, "tick 1 healthy")
        // LOG arriving during silence MUST NOT renew freshness
        _ = sess.ingestLine("LOG\tsome heartbeat noise", now: t0.addingTimeInterval(3.5))
        check(sess.state.lastValidSnapshotAt == lastConfirm, "LOG must not renew lastValidSnapshotAt")
        check(sess.onPingTick(now: t0.addingTimeInterval(4.0)) == nil && !sess.state.isStateStale, "tick 2 missed=1")
        check(sess.onPingTick(now: t0.addingTimeInterval(6.0)) == nil && !sess.state.isStateStale, "tick 3 missed=2")
        // Tick 4 (3rd missed silent cycle) -> MUST flip to stale with timestamp!
        let staleSt = sess.onPingTick(now: t0.addingTimeInterval(8.0))
        check(staleSt != nil && sess.state.isStateStale && sess.state.lastValidSnapshotAt == lastConfirm,
              "§2.2 3 missed cycles marks state stale")
        let dStale = StatusFormatter.format(sess.state, timeZone: utc)
        check(dStale.tone == .orange && dStale.trayMode == .ready && dStale.text.contains("后台暂未更新") && dStale.text.contains("上次确认于"),
              "§2.2 stale display shows last confirm time: \(dStale.text)")

        // Fresh snapshot with advancing wseq=6 recovers immediately
        let tRec = t0.addingTimeInterval(9.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=5000\tseq=2\tcount=0\tcap_trunc=0\twseq=6\twage_ms=10\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: tRec)
        _ = sess.ingestLine("SNAP_END\tepoch=5000\tseq=2\tcount=0", now: tRec)
        check(!sess.state.isStateStale && sess.state.lastValidSnapshotAt == tRec, "fresh snapshot clears stale")

        // Stalled worker while IPC thread STILL responds to PING (wseq stuck at 6, wage_ms=6500) -> MUST flip stale!
        let tStall = t0.addingTimeInterval(16.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=5000\tseq=3\tcount=0\tcap_trunc=0\twseq=6\twage_ms=6500\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: tStall)
        _ = sess.ingestLine("SNAP_END\tepoch=5000\tseq=3\tcount=0", now: tStall)
        check(sess.state.isStateStale && sess.state.staleReason == "worker_stalled" &&
              sess.state.lastPeerResponseAt == tStall && sess.state.lastValidSnapshotAt == tRec,
              "§2.2 responsive IPC with stalled worker marks stale without renewing lastValidSnapshotAt")

        // Sleep wake immediately marks stale until fresh post-wake snapshot arrives
        let tPreWake = t0.addingTimeInterval(18.0)
        _ = sess.ingestLine("SNAP_BEGIN\tepoch=5000\tseq=4\tcount=0\tcap_trunc=0\twseq=7\twage_ms=15\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: tPreWake)
        _ = sess.ingestLine("SNAP_END\tepoch=5000\tseq=4\tcount=0", now: tPreWake)
        check(!sess.state.isStateStale, "healthy before sleep")
        let wakeSt = sess.markWakeFromSleep()
        check(wakeSt != nil && sess.state.isStateStale && sess.state.staleReason == "wake", "§2.2 wake marks stale")
    }

    // --- 5b. Peer Recheck R17/R18/R19/R21/§4 Counterexample Matrix (C01..C21) ---
    do {
        // R18 C01: wseq=0, wage_ms=-1 across 6 snapshots MUST NEVER renew lastValidSnapshotAt & MUST go stale!
        var sC01 = HelperProtocolSession()
        _ = sC01.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=6001\tcaps=inst_v1", now: t0, monoNow: 100.0)
        _ = sC01.ingestLine("HELLO_OK\tproto=2\tepoch=6001\tcaps=inst_v1", now: t0, monoNow: 100.0)
        for step in 1...6 {
            let dt = Double(step * 2)
            _ = sC01.ingestLine("SNAP_BEGIN\tepoch=6001\tseq=\(step)\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(dt), monoNow: 100.0 + dt)
            _ = sC01.ingestLine("SNAP_END\tepoch=6001\tseq=\(step)\tcount=0", now: t0.addingTimeInterval(dt), monoNow: 100.0 + dt)
            _ = sC01.onPingTick(now: t0.addingTimeInterval(dt), monoNow: 100.0 + dt)
        }
        check(sC01.state.lastValidSnapshotAt == nil && sC01.state.isStateStale,
              "R18 C01 wseq=0/wage_ms=-1 MUST NEVER renew lastValidSnapshotAt and MUST mark stale")

        // R18 C03: Delayed first onPingTick at t=12s MUST immediately flip stale on the VERY FIRST check!
        var sC03 = HelperProtocolSession()
        _ = sC03.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=6003\tcaps=inst_v1", now: t0, monoNow: 200.0)
        _ = sC03.ingestLine("HELLO_OK\tproto=2\tepoch=6003\tcaps=inst_v1", now: t0, monoNow: 200.0)
        _ = sC03.ingestLine("SNAP_BEGIN\tepoch=6003\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 200.0)
        _ = sC03.ingestLine("INST\tepoch=6003\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000102", now: t0, monoNow: 200.0)
        _ = sC03.ingestLine("SNAP_END\tepoch=6003\tseq=1\tcount=1", now: t0, monoNow: 200.0)
        let delayedStale = sC03.onPingTick(now: t0.addingTimeInterval(12.0), monoNow: 212.0)
        check(delayedStale != nil && sC03.state.isStateStale &&
              StatusFormatter.format(sC03.state, timeZone: utc).tone == .orange,
              "R18 C03 delayed first tick at t=12s MUST immediately mark stale")
        // R21: Stale detail lines MUST carry [上次状态] prefix so they don't contradict stale orange header!
        let staleLines = StatusFormatter.formatInstanceLines(sC03.state, timeZone: utc)
        check(staleLines.count == 1 && staleLines[0].hasPrefix("[上次状态] "),
              "R21 stale detail line prefixed with [上次状态]: \(staleLines)")
        let timedOut = PatcherViewModel.buildInstanceCards(from: sC03.state, timeZone: utc)
        check(timedOut.count == 1 && timedOut[0].stateTone == .gray && timedOut[0].stateBadge == "上次已验证" &&
              timedOut[0].detail == "上次确认于 22:15:02", "Timeout must preserve the previous confirmation without a live green badge")

        // R18 C04/C20: 80 rapid broadcasts with same wseq over 4s MUST NOT false-alarm; real wseq advance at 5s renews
        var sC04 = HelperProtocolSession()
        _ = sC04.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=6004\tcaps=inst_v1", now: t0, monoNow: 300.0)
        _ = sC04.ingestLine("HELLO_OK\tproto=2\tepoch=6004\tcaps=inst_v1", now: t0, monoNow: 300.0)
        _ = sC04.ingestLine("SNAP_BEGIN\tepoch=6004\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 300.0)
        _ = sC04.ingestLine("SNAP_END\tepoch=6004\tseq=1\tcount=0", now: t0, monoNow: 300.0)
        for k in 2...81 {
            let dt = Double(k - 1) * 0.05 // 0.05s..4.0s
            _ = sC04.ingestLine("SNAP_BEGIN\tepoch=6004\tseq=\(k)\tcount=0\tcap_trunc=0\twseq=1\twage_ms=20\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=\(k % 2)\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(dt), monoNow: 300.0 + dt)
            _ = sC04.ingestLine("SNAP_END\tepoch=6004\tseq=\(k)\tcount=0", now: t0.addingTimeInterval(dt), monoNow: 300.0 + dt)
        }
        check(sC04.onPingTick(now: t0.addingTimeInterval(2.0), monoNow: 302.0) == nil && !sC04.state.isStateStale, "C04 tick at 2s clean")
        check(sC04.onPingTick(now: t0.addingTimeInterval(4.0), monoNow: 304.0) == nil && !sC04.state.isStateStale &&
              sC04.state.lastValidSnapshotAt == t0, "C04 80 broadcasts over 4s neither false-alarm nor renew")
        _ = sC04.ingestLine("SNAP_BEGIN\tepoch=6004\tseq=82\tcount=0\tcap_trunc=0\twseq=2\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(5.0), monoNow: 305.0)
        _ = sC04.ingestLine("SNAP_END\tepoch=6004\tseq=82\tcount=0", now: t0.addingTimeInterval(5.0), monoNow: 305.0)
        check(!sC04.state.isStateStale && sC04.state.lastValidSnapshotAt == t0.addingTimeInterval(5.0), "C20 real wseq advance renews at 5s")

        // R19 C06: Raw SNAP after HELLO_ERR MUST NOT clear .incompatible!
        var sC06 = HelperProtocolSession()
        _ = sC06.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=4.0.0\tenabled=1\tproto=4\tepoch=6006\tcaps=inst_v2", now: t0)
        _ = sC06.ingestLine("HELLO_ERR\treason=unsupported_proto\tmin_proto=3\tmax_proto=4", now: t0)
        check(sC06.state.protocolIncompatible && !sC06.state.isControlsEnabled, "C06 incompatible locked")
        _ = sC06.ingestLine("SNAP_BEGIN\tepoch=6006\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0)
        let rC06 = sC06.ingestLine("SNAP_END\tepoch=6006\tseq=1\tcount=0", now: t0)
        check(rC06.event == nil && sC06.state.protocolIncompatible, "R19 C06 raw SNAP MUST NOT bypass .incompatible")

        // R19 C08 (count=0 vs procs=1/game=1 contradiction), C09 (rpatch=1 + rcov=conflict/rstab=invalidated), C10 (wseq 4->2 & 4->0), C11 (same seq diff wseq)
        var sC08 = HelperProtocolSession()
        _ = sC08.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=6008\tcaps=inst_v1", now: t0)
        _ = sC08.ingestLine("HELLO_OK\tproto=2\tepoch=6008\tcaps=inst_v1", now: t0)
        _ = sC08.ingestLine("SNAP_BEGIN\tepoch=6008\tseq=1\tcount=1\tcap_trunc=0\twseq=4\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=1\tperm=0", now: t0)
        _ = sC08.ingestLine("INST\tepoch=6008\tseq=1\tid=10\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=1\trcov=conflict\trstab=invalidated\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: t0)
        _ = sC08.ingestLine("SNAP_END\tepoch=6008\tseq=1\tcount=1", now: t0)
        let dC09 = StatusFormatter.format(sC08.state, timeZone: utc)
        check(dC09.tone == .orange && dC09.trayMode == .ready && !dC09.text.contains("已确认"),
              "R19 C09 rpatch=1 with conflict/invalidated MUST NOT claim 已确认/.active: \(dC09.text)")

        // C08: contradictory count=0 with procs=1, game=1 -> rejected!
        _ = sC08.ingestLine("SNAP_BEGIN\tepoch=6008\tseq=2\tcount=0\tcap_trunc=0\twseq=5\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=1\tperm=0", now: t0)
        let rC08 = sC08.ingestLine("SNAP_END\tepoch=6008\tseq=2\tcount=0", now: t0)
        check(rC08.event == nil && sC08.state.snapshotSeq == 1 && sC08.state.instances.count == 1, "R19 C08 inconsistent count=0/procs=1 rejected")

        // C10 & C14: backward wseq (4 -> 2 and 4 -> 0) -> rejected!
        _ = sC08.ingestLine("SNAP_BEGIN\tepoch=6008\tseq=2\tcount=0\tcap_trunc=0\twseq=2\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0)
        check(sC08.ingestLine("SNAP_END\tepoch=6008\tseq=2\tcount=0", now: t0).event == nil && sC08.state.snapshotSeq == 1, "R19 C10 wseq 4->2 rejected")
        _ = sC08.ingestLine("SNAP_BEGIN\tepoch=6008\tseq=2\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0)
        check(sC08.ingestLine("SNAP_END\tepoch=6008\tseq=2\tcount=0", now: t0).event == nil && sC08.state.snapshotSeq == 1, "R18 C14 wseq 4->0 rejected")

        // C11: same seq=1 with differing wseq (4 -> 5) triggers STATUS resync!
        _ = sC08.ingestLine("SNAP_BEGIN\tepoch=6008\tseq=1\tcount=1\tcap_trunc=0\twseq=5\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=1\tperm=0", now: t0)
        _ = sC08.ingestLine("INST\tepoch=6008\tseq=1\tid=10\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=1\trcov=conflict\trstab=invalidated\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: t0)
        let rC11 = sC08.ingestLine("SNAP_END\tepoch=6008\tseq=1\tcount=1", now: t0)
        check(rC11.outgoingCommands == ["STATUS"], "R19 C11 same seq with changed wseq triggers resync")

        // R19 C12: legacy STATE with ONLY unknown keys MUST NOT wipe prior trusted state!
        var sC12 = HelperProtocolSession()
        _ = sC12.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0)
        _ = sC12.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0)
        let rC12 = sC12.ingestLine("STATE\tfuture_unknown_key=42", now: t0.addingTimeInterval(5.0))
        check(rC12.event == nil && sC12.state.gameRunning && sC12.state.uncensorState == "active" && sC12.state.lastValidSnapshotAt == t0,
              "R19 C12 unknown-only legacy STATE MUST NOT wipe prior state or renew timestamp")

        // R21: Stable per-epoch ordinal numbering (#2 stays #2 when #1 exits!) + same-minute HH:MM:SS disambiguation
        var sR21 = HelperProtocolSession()
        _ = sR21.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=6021\tcaps=inst_v1", now: t0)
        _ = sR21.ingestLine("HELLO_OK\tproto=2\tepoch=6021\tcaps=inst_v1", now: t0)
        _ = sR21.ingestLine("SNAP_BEGIN\tepoch=6021\tseq=1\tcount=2\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0)
        _ = sR21.ingestLine("INST\tepoch=6021\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000005\tconfirm_ts=1700000008", now: t0)
        _ = sR21.ingestLine("INST\tepoch=6021\tseq=1\tid=2\tflavor=forever\tstate=need_restart\trestart=1\treason=already_running\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000025\tconfirm_ts=0", now: t0)
        _ = sR21.ingestLine("SNAP_END\tepoch=6021\tseq=1\tcount=2", now: t0)
        let linesBefore = StatusFormatter.formatInstanceLines(sR21.state, timeZone: utc)
        check(linesBefore.count == 2 && linesBefore[0].contains("#1 (22:13:25)") && linesBefore[1].contains("#2 (22:13:45)"),
              "R21 same-minute dual-box shows HH:MM:SS and #1/#2: \(linesBefore)")
        // Window #1 exits -> survivor id=2 MUST remain #2, NOT renumber to #1!
        _ = sR21.ingestLine("SNAP_BEGIN\tepoch=6021\tseq=2\tcount=1\tcap_trunc=0\twseq=2\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(2))
        _ = sR21.ingestLine("INST\tepoch=6021\tseq=2\tid=2\tflavor=forever\tstate=need_restart\trestart=1\treason=already_running\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000025\tconfirm_ts=0", now: t0.addingTimeInterval(2))
        _ = sR21.ingestLine("SNAP_END\tepoch=6021\tseq=2\tcount=1", now: t0.addingTimeInterval(2))
        let linesAfter = StatusFormatter.formatInstanceLines(sR21.state, timeZone: utc)
        check(sR21.state.instanceOrdinals[2] == 2 && linesAfter.count == 1 &&
              linesAfter[0].hasPrefix("无限服 (") && !linesAfter[0].contains("#"),
              "R21 survivor keeps #2 internally and hides it while alone: \(linesAfter)")
        _ = sR21.ingestLine("SNAP_BEGIN\tepoch=6021\tseq=3\tcount=2\tcap_trunc=0\twseq=3\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(3))
        for id in [3, 2] {
            _ = sR21.ingestLine("INST\tepoch=6021\tseq=3\tid=\(id)\tflavor=forever\tstate=need_restart\trestart=1\treason=already_running\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=\(id == 2 ? 1700000025 : 1700000035)\tconfirm_ts=0", now: t0.addingTimeInterval(3))
        }
        _ = sR21.ingestLine("SNAP_END\tepoch=6021\tseq=3\tcount=2", now: t0.addingTimeInterval(3))
        let returned = StatusFormatter.formatInstanceLines(sR21.state, timeZone: utc)
        check(returned.count == 2 && returned[0].hasPrefix("无限服 #3 (") && returned[1].hasPrefix("无限服 #2 ("),
              "R21 reordered windows must restore #2 alongside #3: \(returned)")

        // §4 (C30): Unparseable unknown daemon version enters strict read-only protection (no update, no uninstall, no toggle)!
        var stUnkVer = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=unknown-custom-build\tenabled=1", into: &stUnkVer)
        check(stUnkVer.daemonVersionRelation == .unknown && stUnkVer.isDaemonVersionUnknown && !stUnkVer.isDaemonOutdated && !stUnkVer.isControlsEnabled,
              "§4 unparseable version MUST be strict read-only (not outdated, controls disabled)")
        var sessUnkVer = DaemonLifecycleSession()
        _ = sessUnkVer.applyReadyState(stUnkVer)
        let ctlUnkVer = sessUnkVer.controlsState(installed: true)
        check(!ctlUnkVer.buttonEnabled && !ctlUnkVer.menuDaemonTitle.contains("更新后台服务") &&
              ctlUnkVer.menuDaemonTitle.contains("核对版本") &&
              ctlUnkVer.menuUninstallHidden && !ctlUnkVer.menuUninstallEnabled,
              "§4 unknown version disables update AND hides independent uninstall: \(ctlUnkVer)")
    }

    // --- 6. Live Unix socket E2E: exact accept() READY+STATE(rpatch=6) -> HELLO -> SNAP(rpatch=6), zero .active flash, half-SNAP EOF + trailing LOG, silent stale ---
    do {
        let sockPath = "/tmp/cnwow-swift-v2-\(getpid()).sock"
        unlink(sockPath)
        let srv = socket(AF_UNIX, SOCK_STREAM, 0)
        check(srv >= 0, "v2 e2e socket")
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = sockPath.utf8CString
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dst in
                for i in 0..<bytes.count { dst[i] = bytes[i] }
            }
        }
        let brc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(srv, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        check(brc == 0 && listen(srv, 4) == 0, "v2 e2e bind & listen")

        let client = HelperClient()
        var states: [HelperState] = []
        var logs: [String] = []
        client.onState = { st in states.append(st) }
        client.onLog = { msg, _ in logs.append(msg) }
        check(client.connect(path: sockPath, requireRootPeer: false), "v2 e2e connect")
        let peer = accept(srv, nil, nil)
        check(peer >= 0, "v2 e2e accept")

        // Server sends EXACT real accept() payload: v2 READY + compatibility STATE(rpatch=6) -> client must auto-send HELLO and NEVER flash .active!
        let acceptBurst =
            "READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1\tproto=2\tepoch=8888\tcaps=inst_v1\n" +
            "STATE\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=6\tperm=0\n"
        _ = acceptBurst.withCString { Darwin.send(peer, $0, strlen($0), 0) }
        var recvBuf = [CChar](repeating: 0, count: 512)
        var gotHello = ""
        let dlHello = Date().addingTimeInterval(2.0)
        _ = fcntl(peer, F_SETFL, O_NONBLOCK)
        while !gotHello.contains("\n") && Date() < dlHello {
            let n = Darwin.recv(peer, &recvBuf, recvBuf.count - 1, 0)
            if n > 0 {
                recvBuf[n] = 0
                gotHello += String(cString: recvBuf)
            } else {
                RunLoop.main.run(until: Date().addingTimeInterval(0.01))
            }
        }
        check(gotHello == "HELLO\tproto=2\tcaps=inst_v1\n", "v2 live socket sent exact HELLO: \(gotHello)")

        // Send HELLO_OK + fragmented complete snapshot seq=1 (Retail code 6)
        let parts = [
            "HELLO_OK\tproto=2\tepoch=8888\tcaps=inst_v1\nSNAP_BEGIN\tepoch=8888\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=0\tretail=1\tprocs=1\tuncensor=active\tfstate=idle\trstate=active\tenabled=1\tgear=fast\trpatch=6\tperm=0\n",
            "INST\tepoch=8888\tseq=1\tid=901\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=6\trcov=partial\trstab=pending\tlaunch_ts=1700000100\tconfirm_ts=1700000103\n",
            "SNAP_END\tepoch=8888\tseq=1\tcount=1\n"
        ]
        for frag in parts {
            _ = frag.withCString { Darwin.send(peer, $0, strlen($0), 0) }
            usleep(10_000)
        }
        let dlSnap = Date().addingTimeInterval(2.0)
        while !(states.last?.negotiationState == .v2Ready) && Date() < dlSnap {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        check(states.last?.negotiationState == .v2Ready && states.last?.instances.count == 1 && states.last?.snapshotSeq == 1,
              "v2 live socket committed fragmented snapshot seq=1")
        // R17 end-to-end invariant: NEVER once produced .active across entire READY+STATE(rpatch=6)+HELLO_OK+SNAP(rpatch=6) callback trace!
        check(!states.contains(where: { StatusFormatter.format($0, timeZone: utc).trayMode == .active }),
              "R17 live socket trace MUST NEVER flash .active for rpatch=6!")

        // Send silent PING ticks with advancing monotonic timestamps -> must flip isStateStale == true
        let baseT = Date()
        let baseMono = ProcessInfo.processInfo.systemUptime
        client.sendPingAndCheckFreshness(now: baseT.addingTimeInterval(2.0), monoNow: baseMono + 2.0)
        client.sendPingAndCheckFreshness(now: baseT.addingTimeInterval(4.0), monoNow: baseMono + 4.0)
        client.sendPingAndCheckFreshness(now: baseT.addingTimeInterval(6.0), monoNow: baseMono + 6.0)
        client.sendPingAndCheckFreshness(now: baseT.addingTimeInterval(8.0), monoNow: baseMono + 8.0)
        let dlStale = Date().addingTimeInterval(2.0)
        while !(states.last?.isStateStale ?? false) && Date() < dlStale {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        check(states.last?.isStateStale == true, "v2 live socket flipped stale after silent PING cycles")

        // Send HALF-SNAPSHOT seq=2 (missing SNAP_END) + trailing LOG without '\n' + close EOF:
        // trailing LOG MUST be delivered, while half-snapshot seq=2 MUST NEVER commit!
        let halfAndEof =
            "SNAP_BEGIN\tepoch=8888\tseq=2\tcount=2\tcap_trunc=0\twseq=2\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0\n" +
            "INST\tepoch=8888\tseq=2\tid=999\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000200\tconfirm_ts=1700000205\n" +
            "LOG\tEOF_TRAILING_LOG_V2"
        _ = halfAndEof.withCString { Darwin.send(peer, $0, strlen($0), 0) }
        close(peer)
        let dlEof = Date().addingTimeInterval(2.0)
        while (!logs.contains("EOF_TRAILING_LOG_V2") || client.isSocketOpen) && Date() < dlEof {
            RunLoop.main.run(until: Date().addingTimeInterval(0.01))
        }
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        check(logs.contains("EOF_TRAILING_LOG_V2"), "§2.2 trailing LOG delivered on EOF")
        check(!states.contains(where: { $0.snapshotSeq == 2 }), "§2.2 half-snapshot before EOF MUST NEVER commit!")

        client.disconnect()
        close(srv)
        unlink(sockPath)
    }

    print("  [OK] R10/R11/R16/R17-R21 Protocol v2 snapshots, handshake isolation, monotonic freshness, C01-C21 & EOF safety passed")
}

func testDiagnosticsReleaseLinksAndExternalDrivePrecheck() {
    // 1. DiagnosticsBuilder privacy sanitization (R28 C31 + C44: slash paths AND fail-closed standalone paths incl. commas/parens/equals/Chinese)
    let dirtyLogs = [
        "[系统] PID 53279 pid=53279 path=/Users/alice/Games/WoW vol=/Volumes/MySecretSSD/World of Warcraft base=0x104C40000 rva=0x63616B8",
        "[系统] /Volumes/Lab EvidenceSeaglass/World of Warcraft/_retail_",
        "[系统] /Volumes/O'ExampleDisk/World of Warcraft/_forever_",
        "[系统] /Users/Fake TestLocal/Library/Application Support",
        "[系统] /Volumes/Lab EvidenceSeaglass",
        "[系统] /Volumes/O'ExampleDisk",
        "[系统] /Users/Fake TestLocal",
        "[系统] /Volumes/测试 盘号二",
        "[系统] /Volumes/Test, BlueMarker",
        "[系统] /Volumes/Test) BlueMarker",
        "[系统] /Volumes/Lab owner=BlueMarker",
        "[系统] /Volumes/Test, BlueMarker/World of Warcraft/_retail_",
        "[系统] PID=24680 pid 13579 pid:99887"
    ]
    let forbiddenTokens = [
        "53279", "alice", "MySecretSSD", "0x104C40000",
        "Lab EvidenceSeaglass", "EvidenceSeaglass",
        "O'ExampleDisk", "ExampleDisk",
        "Fake TestLocal", "TestLocal",
        "测试 盘号二", "盘号二",
        "BlueMarker",
        "24680", "13579", "99887"
    ]
    for dl in dirtyLogs {
        let cl = DiagnosticsBuilder.sanitizeLogLine(dl)
        for forbidden in forbiddenTokens {
            check(!cl.contains(forbidden), "C31/C44 forbidden token '\(forbidden)' leaked in: \(cl)")
        }
    }
    let clean0 = DiagnosticsBuilder.sanitizeLogLine(dirtyLogs[0])
    let cleanCommaSlash = DiagnosticsBuilder.sanitizeLogLine(dirtyLogs[11])
    check(clean0.contains("0x63616B8") && clean0.contains("/Users/<user>") && clean0.contains("/Volumes/<volume>"),
          "R28 preserves small RVA & redaction tokens: \(clean0)")
    check(cleanCommaSlash == "[系统] /Volumes/<volume>/World of Warcraft/_retail_",
          "C44 slash-delimited comma volume preserves WoW suffix: \(cleanCommaSlash)")

    // R28 C35: 16 instances + capTruncated MUST report "Instances (16, truncated):" (NOT 17)
    var st = HelperState()
    st.phase = .ready; st.daemonMode = true; st.helperVersion = kExpectedHelperVer; st.helperBuild = kExpectedHelperBuild; st.sipOK = true
    st.negotiationState = .v2Ready; st.negotiatedProto = 2; st.hasInstanceSnapshots = true
    st.gameRunning = true; st.hasForever = true; st.procCount = 16; st.uncensorState = "active"; st.capTruncated = true
    st.instances = []
    for i in 1...16 {
        let baseTs: Int64 = 1700000100 + Int64(i) * 60
        st.instances.append(HelperInstanceState(
            id: UInt64(i), flavor: "forever", state: "active",
            needRestart: false, restartReason: "none", persisted: false,
            firstEffect: "verified", retailPatch: nil,
            retailCoverage: "na", retailStability: "na",
            launchEpoch: baseTs, confirmEpoch: baseTs + 2
        ))
        st.instanceOrdinals[UInt64(i)] = i
    }
    let report = DiagnosticsBuilder.buildReport(
        state: st, cachedLocalSIP: .allowed, daemonInstalled: true,
        macOSVersion: "15.2.0", externalWoWDetected: true,
        recentLogs: dirtyLogs, now: Date(timeIntervalSince1970: 1700000200),
        timeZone: TimeZone(secondsFromGMT: 0)!
    )
    check(report.contains(kAppVersion) && report.contains("15.2.0") && report.contains("v2_ready") &&
          report.contains("Instances (16, truncated):") && !report.contains("Instances (17):") &&
          report.contains("Instances Truncated: yes"),
          "R28 C35 exact instance count & separate truncation line")
    for forbidden in forbiddenTokens {
        check(!report.contains(forbidden), "C31/C44 full report leaked '\(forbidden)'")
    }

    // Timeout detail must survive redaction, without an accidental error tone or raw PID.
    let retailTimeout = "正式服载入界面 (PID 87904): 2分钟内未匹配到 g_LocaleDB 运行时解析表（反和谐不受影响），已停止监听 [扫描=2次,末次节点=22,读=22656B,缺口=0,截断=0,根短=0,子短=0,子错=0,页尾钳位=1,桶错=0 | 累计候选=2,读错=0/0/0,空槽不符=0/1/0,保留键=0/0/0,记录不符=0/1/0]"
    let timeoutReport = DiagnosticsBuilder.buildReport(
        state: st, cachedLocalSIP: .allowed, daemonInstalled: true,
        macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [retailTimeout])
    check(!timeoutReport.contains("87904") &&
          timeoutReport.contains(retailTimeout.replacingOccurrences(of: "PID 87904", with: "PID=<redacted>")),
          "Retail timeout columns and byte counts survive redaction")
    check(LogWindowView.colorForLine(retailTimeout) == LogWindowView.colorForLine("普通日志"),
          "Retail timeout keeps its neutral tone")

    // 2. Static ReleaseLinks (zero URLSession / zero outbound API fetch)
    check(ReleaseLinks.releasesPageURL == "https://github.com/vecelli12/CN_WoW_Uncensor_Patch_macOS/releases",
          "static GitHub releases page constant verified")

    // 3. ExternalDrivePrecheck: skips symlinked root volume, detects real external WoW volume
    let fm = FileManager.default
    let fakeVols = "/tmp/cnwow-vols-test-\(getpid())"
    try? fm.removeItem(atPath: fakeVols)
    try! fm.createDirectory(atPath: fakeVols, withIntermediateDirectories: true)
    try! fm.createSymbolicLink(atPath: fakeVols + "/Macintosh HD", withDestinationPath: "/")
    try! fm.createDirectory(atPath: fakeVols + "/GameSSD/World of Warcraft/_retail_", withIntermediateDirectories: true)
    try! fm.createDirectory(atPath: fakeVols + "/EmptyUSB", withIntermediateDirectories: true)
    let detected = ExternalDrivePrecheck.detectExternalWoWVolumes(volumesRoot: fakeVols)
    check(detected == ["GameSSD"], "external WoW volume detection: got \(detected)")
    try? fm.removeItem(atPath: fakeVols)
    check(ExternalDrivePrecheck.detectExternalWoWVolumes(volumesRoot: fakeVols).isEmpty,
          "Unmounted volume must not remain in the external drive hint")

    // 4. SIPGuide commands & steps
    check(SIPGuide.enableDebugCommand == "csrutil enable --without debug" &&
          SIPGuide.restoreDefaultCommand == "csrutil enable" &&
          SIPGuide.appleSiliconSteps.count == 4, "SIPGuide data verified")

    print("  [OK] R28 (C31/C35/C44) Diagnostics sanitization, static ReleaseLinks, ExternalDrivePrecheck & SIPGuide passed")
}

func testVolumeContainmentAndRefreshOrdering() {
    let fm = FileManager.default
    let tmp = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    let mounts = tmp.appendingPathComponent("Volumes")
    let detector = ExternalDrivePrecheck()
    func scan() -> [String] { ExternalDrivePrecheck.detectExternalWoWVolumes(volumesRoot: mounts.path) }
    func mkdir(_ dir: URL) throws { try fm.createDirectory(at: dir, withIntermediateDirectories: true) }

    do {
        try mkdir(mounts)
        defer { try? fm.removeItem(at: tmp) }
        let internalApps = tmp.appendingPathComponent("Internal/Applications")
        let image = mounts.appendingPathComponent("Install")
        let other = mounts.appendingPathComponent("Install-backup")
        let genuine = mounts.appendingPathComponent("游戏 SSD")
        try mkdir(internalApps.appendingPathComponent("World of Warcraft/_forever_"))
        try mkdir(image)
        try fm.createSymbolicLink(at: image.appendingPathComponent("Applications"), withDestinationURL: internalApps)
        check(scan().isEmpty, "An install image must not inherit a local installation")
        try mkdir(other.appendingPathComponent("World of Warcraft/_retail_"))
        try mkdir(image.appendingPathComponent("Games"))
        try fm.createSymbolicLink(at: image.appendingPathComponent("Games/World of Warcraft"),
                                  withDestinationURL: other.appendingPathComponent("World of Warcraft"))
        check(scan() == ["Install-backup"], "A common path prefix does not imply containment")
        try mkdir(genuine.appendingPathComponent("Library/World of Warcraft/_forever_"))
        try fm.createSymbolicLink(atPath: genuine.appendingPathComponent("Games").path, withDestinationPath: "Library")
        check(scan() == ["Install-backup", "游戏 SSD"], "Same-volume aliases remain usable alongside an image")
        try fm.removeItem(at: other)
        try fm.createSymbolicLink(at: mounts.appendingPathComponent("Alias"), withDestinationURL: genuine)
        check(scan() == ["游戏 SSD"], "Broken links and volume-root aliases cannot create extra hints")
        try fm.removeItem(at: genuine)
        check(scan().isEmpty, "No hints after unplug")
    } catch { check(false, "volume fixture: \(error)") }

    var callbacks: [ExternalDrivePrecheck.Completion] = []
    var updates: [[String]] = []
    for _ in 0..<3 {
        detector.refresh(start: { callbacks.append($0) }, update: { updates.append($0) })
    }
    callbacks[0](["old"])
    callbacks[2]([])
    callbacks[1](["older"])
    check(updates == [[]], "Only the newest mount result may update the panel")
    detector.refresh(start: { $0(["SSD"]) }, update: { updates.append($0) })
    check(updates == [[], ["SSD"]], "New mount can still show a real drive")
    print("  [OK] Volume boundary, internal aliases, unplug and out-of-order scans")
}

func testStaleRecoveryAndSIPHints() {
    var session = HelperProtocolSession()
    session.resetForHandshake()
    _ = session.ingestLine("READY\tpid=23\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=304\tcaps=inst_v1", monoNow: 0)
    _ = session.ingestLine("HELLO_OK\tproto=2\tepoch=304\tcaps=inst_v1", monoNow: 0)
    func send(_ seq: Int, _ worker: Int, age: Int, at mono: Double) {
        _ = session.ingestLine("SNAP_BEGIN\tepoch=304\tseq=\(seq)\tcount=0\tcap_trunc=0\twseq=\(worker)\twage_ms=\(age)\tsip=1\tbnet=1\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", monoNow: mono)
        _ = session.ingestLine("SNAP_END\tepoch=304\tseq=\(seq)\tcount=0", monoNow: mono)
        check(session.state.snapshotSeq == seq, "test snapshot committed")
    }
    var daemon = DaemonLifecycleSession()
    func plan(_ st: HelperState) -> BattleNetLaunchRecoveryPlan {
        _ = daemon.applyReadyState(st)
        return daemon.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: true, registrationStatus: .enabled)
    }
    send(1, 1, age: 1, at: 1)
    let good = session.state
    check(good.effectiveBattleNetRunning(local: false) && !good.isStateStale, "normal helper wins")
    for sip: SIPDebugStatus in [.allowed, .restricted, .unknown] {
        for running in [true, false] {
            var st = good
            st.sipStatus = sip
            st.bnetRunning = running
            _ = plan(st)
            let ui = daemon.resolveConnectedDisplay(controls: daemon.controlsState(installed: true))
            check(ui.hintText.contains("从战网正常进入游戏") == (sip == .allowed && running), "SIP CTA \(sip)")
            if sip != .allowed {
                check(ui.hintText.contains("SIP") && ui.hintTone == .orange && !ui.hintText.contains("点击"), "SIP guide may already be expanded")
                check(ui.hintText.contains("暂时无法确认") == (sip == .unknown), "unknown is distinct")
            }
        }
    }
    _ = plan(good)
    check(daemon.lastKnownConnectedState == good, "establish pre-wake baseline after SIP cases")
    _ = session.markWakeFromSleep(monoNow: 7.4)
    let first = plan(session.state)
    check(first.kind == .proceedDirect && daemon.shouldOfferTrayReconnect && !session.state.effectiveBattleNetRunning(local: false), "no stale green or launch interruption during wake")
    check(session.onPingTick(monoNow: 7.6) == nil && !session.state.shouldWarnBeforeBattleNet, "wake grace measured from wake")
    send(2, 1, age: 12345, at: 8)
    check(!session.state.shouldWarnBeforeBattleNet && session.state.isStateStale, "old frame cannot cancel wake grace")
    let limit = 7.4 + HelperProtocolSession.silentStaleWallSeconds
    check(session.onPingTick(monoNow: limit - 0.01) == nil, "still in grace")
    check(session.onPingTick(monoNow: limit) != nil, "one callback when grace expires")
    let stalled = session.state
    let recovery = plan(stalled)
    check(daemon.canExecuteManualReconnect(installed: true) && recovery.kind == .reconnectStaleDaemon &&
          recovery.secondaryButtonTitle == "仍打开战网" && recovery.hasCancelButton, "manual recovery and launch choice")
    check(daemon.lastKnownConnectedState == good, "old frame does not replace last good state")
    let diag = DiagnosticsBuilder.buildReport(state: stalled, cachedLocalSIP: nil, daemonInstalled: true,
        macOSVersion: "test", externalWoWDetected: false, recentLogs: [], localBattleNetRunning: false)
    check(diag.contains("Battle.net (local, helper stale): stopped") && diag.contains("stale=yes") &&
          !diag.contains("Battle.net (helper): running"), "diagnostics agree with local state")
    var off = stalled
    off.bnetRunning = false
    check(off.effectiveBattleNetRunning(local: true), "local can also switch to running")
    send(3, 2, age: 1, at: 15)
    check(plan(session.state).kind == .proceedDirect && !daemon.shouldOfferTrayReconnect && session.state.wakeGraceUntil == nil, "recovery removes action")
    _ = session.markWakeFromSleep(monoNow: 16)
    send(4, 3, age: 1, at: 16.1)
    check(session.state.hasAuthoritativeHelperBattleNet && session.state.wakeGraceUntil == nil, "fresh before grace expires")
    _ = session.onPingTick(monoNow: 30)
    check(plan(session.state).kind == .reconnectStaleDaemon, "ordinary silence after recovery")
    _ = session.markWakeFromSleep(monoNow: 30)
    _ = session.markWakeFromSleep(monoNow: 35)
    check(session.onPingTick(monoNow: 37) == nil, "last wake wins")
    check(session.onPingTick(monoNow: 42)?.staleReason == "silent" && session.state.shouldWarnBeforeBattleNet, "wake with no frames expires")
    var legacy = good
    legacy.negotiationState = .v1Settled
    legacy.hasInstanceSnapshots = false
    legacy.hasReceivedLegacyState = true
    legacy.isStateStale = true
    check(plan(legacy).kind == .reconnectStaleDaemon && !legacy.effectiveBattleNetRunning(local: false), "legacy stale recovery")
    daemon.daemonOpInProgress = true
    check(plan(legacy).kind == .waitDeploying && !daemon.canExecuteManualReconnect(installed: true), "maintenance remains protected")
    print("  [OK] SIP consistency, stale/local Battle.net, manual reconnect, wake grace and maintenance")
}

func testApprovalAndDropTiming() {
    for failures in 0...5 {
        for pollFirst in [false, true] {
            var retry = ReconnectBackoff()
            retry.observeRegistration(.requiresApproval)
            for _ in 0..<failures { retry.recordFailure(monoNow: 100) }
            if pollFirst {
                retry.recordFailure(monoNow: 150)
                retry.observeRegistration(.enabled)
                check(retry.shouldAttempt(monoNow: 150), "approval lifts idle delay, even with \(failures) prior failures")
            }
            retry.observeRegistration(.enabled)
            check(retry.takeApprovalRetry(status: .enabled), "one foreground retry for either ordering")
            retry.recordFailure(monoNow: 151)
            retry.observeRegistration(.enabled)
            check(!retry.takeApprovalRetry(status: .enabled) && !retry.shouldAttempt(monoNow: 152.9),
                  "switching windows cannot repeatedly reset the timer")
            check(retry.shouldAttempt(monoNow: 153), "normal follow-up after first failure")
        }
    }
    for last: LegacyDaemonRegistrationStatus in [.unknown, .notRegistered, .notFound, .requiresApproval] {
        var retry = ReconnectBackoff()
        retry.observeRegistration(.requiresApproval)
        retry.observeRegistration(.enabled)
        retry.observeRegistration(last)
        check(!retry.takeApprovalRetry(status: last), "approval cannot initiate connection after state change")
        retry.observeRegistration(.enabled)
        check(retry.takeApprovalRetry(status: .enabled) == (last == .requiresApproval), "no stale retry after removal")
    }
    var retry = ReconnectBackoff()
    retry.observeRegistration(.requiresApproval)
    retry.observeRegistration(.enabled)
    retry.reset() // poll completed the handshake or the service was removed
    check(!retry.takeApprovalRetry(status: .enabled), "successful background connection cancels pending activation")
    retry.connectionDropped(from: .handshaking, monoNow: 70)
    check(retry.nextAttemptMono == 72 && retry.consecutiveFailures == 1, "failed handshake backs off")
    retry.connectionDropped(from: .disconnected, monoNow: 71)
    check(retry.nextAttemptMono == 72 && retry.consecutiveFailures == 1, "a failed poll must not be double-counted")
    retry.connectionDropped(from: .ready, monoNow: 71)
    check(retry.consecutiveFailures == 0 && retry.shouldAttempt(monoNow: 71), "established connection retries at the next poll")
    print("  [OK] Approval orderings, old approval invalidation and reconnect timing")
}

func testPinnedServicePresentation() {
    var service = HelperState()
    service.phase = .ready
    service.daemonMode = true
    service.helperVersion = kExpectedHelperVer
    service.helperBuild = kExpectedHelperBuild
    service.sipStatus = .allowed
    service.negotiationState = .v2Ready
    service.hasInstanceSnapshots = true
    service.hasCompletedInitialScan = true
    var daemon = DaemonLifecycleSession()
    _ = daemon.applyReadyState(service)
    check(service.daemonVersionRelation == .exact && daemon.controlsState(installed: true).primaryAction == .uninstall,
          "a matching service must never require reinstallation")
    let report = DiagnosticsBuilder.buildReport(state: service, cachedLocalSIP: .allowed, daemonInstalled: true,
        macOSVersion: "test", externalWoWDetected: false, recentLogs: [])
    check(report.contains(kAppVersion) && report.contains("app_build=\(kAppBuild)") &&
          report.contains("expected helper \(kExpectedHelperVer) build \(kExpectedHelperBuild)"), "report distinguishes GUI and service")
    var old = service
    old.helperVersion = "3.0.2"
    old.helperBuild = 3103
    _ = daemon.applyReadyState(old)
    let update = daemon.controlsState(installed: true)
    check(update.primaryAction == .update && update.menuDaemonTitle == "更新后台服务到 v\(kExpectedHelperVer)",
          "the menu advertises the actual service version")
    daemon.handleDisconnect()
    check(daemon.controlsState(installed: true).menuDaemonTitle == "重装后台服务 (v\(kExpectedHelperVer))",
          "the reinstall target uses the service version")
    var newer = service
    newer.helperVersion = futureHelperVersion
    _ = daemon.applyReadyState(newer)
    let controls = daemon.controlsState(installed: true)
    check(controls.primaryAction == .newerDaemon && !controls.buttonEnabled && !daemon.canStartUninstall,
          "a newer service is never downgraded or removed")
    print("  [OK] GUI vs helper version, upgrade, reconnect, reinstall and no downgrade")
}

func testWindowLabelsAndRetailMiss() {
    let tz = TimeZone(secondsFromGMT: 0)!
    func window(_ id: UInt64, _ flavor: String, _ patch: Int? = nil, state: String = "active") -> HelperInstanceState {
        HelperInstanceState(id: id, flavor: flavor, state: state, needRestart: state == "need_restart",
                            restartReason: state == "need_restart" ? "already_running" : "none",
                            persisted: true, firstEffect: state == "active" ? "verified" : "unknown",
                            retailPatch: patch, retailCoverage: patch == 1 ? "complete" : "na",
                            retailStability: patch == 1 ? "confirmed" : "na",
                            launchEpoch: 1700000000 + Int64(id), confirmEpoch: 1700000025)
    }
    let f = window(1, "forever"), f2 = window(2, "forever")
    let r = window(3, "retail", 2), r2 = window(4, "retail", 1)
    var st = HelperState()
    st.phase = .ready; st.daemonMode = true; st.helperVersion = kExpectedHelperVer; st.helperBuild = kExpectedHelperBuild
    st.sipOK = true; st.gameRunning = true; st.negotiationState = .v2Ready; st.hasInstanceSnapshots = true
    st.instanceOrdinals = [1: 6, 2: 7, 3: 4, 4: 8]

    func assertLabels(_ windows: [HelperInstanceState], _ labels: [String]) {
        st.instances = windows
        st.procCount = windows.count
        st.hasRetail = windows.contains { $0.flavor == "retail" }
        st.hasForever = windows.contains { $0.flavor == "forever" }
        let cards = PatcherViewModel.buildInstanceCards(from: st, timeZone: tz)
        let history = PatcherViewModel.buildHistoricalCards(from: st, timeZone: tz)
        let menu = StatusFormatter.formatInstanceLines(st, timeZone: tz)
        let report = DiagnosticsBuilder.buildReport(state: st, cachedLocalSIP: nil, daemonInstalled: true,
            macOSVersion: "test", externalWoWDetected: false, recentLogs: [], timeZone: tz)
        check(cards.map(\.flavorLabel) == labels && history.map(\.flavorLabel) == labels,
              "B3 card labels: \(cards.map(\.flavorLabel)), history: \(history.map(\.flavorLabel))")
        check(menu.count == windows.count + (st.capTruncated ? 1 : 0), "B3 menu row count")
        for i in labels.indices {
            let prefix = (st.isStateStale ? "[上次状态] " : "") + labels[i] + " (" + cards[i].launchTime + ")"
            check(menu[i].hasPrefix(prefix) && report.contains("  - \(menu[i])\n"),
                  "B3 menu/report must match card: \(prefix), got \(menu[i])")
        }
        check(report.contains("Instances Truncated:") == st.capTruncated && !report.contains("注意：已达追踪上限"),
              "B3 diagnostics must keep the report's own truncation warning only")
    }

    assertLabels([f], ["无限服"])
    assertLabels([f, r2], ["无限服", "正式服"])
    assertLabels([f, r, f2], ["无限服 #6", "正式服", "无限服 #7"])
    assertLabels([r, r2], ["正式服 #4", "正式服 #8"])
    let before = PatcherViewModel.buildInstanceCards(from: st, timeZone: tz)
    let note = "不影响角色模型反和谐"
    check(before[0].detail.contains(note) && !before[1].detail.contains(note), "B3 scope warning to affected window")
    assertLabels([r2], ["正式服"])
    let survivor = PatcherViewModel.buildInstanceCards(from: st, timeZone: tz)[0]
    check(survivor.ordinal == 8 && survivor.id == before[1].id && survivor.stateBadge == "反和谐已验证" &&
          survivor.extraBadge == "12.0 已确认" && survivor.detail == before[1].detail,
          "B3 hiding the ordinal must preserve verification and time")
    assertLabels([r], ["正式服"])
    let status = StatusFormatter.format(st)
    let hint = StatusFormatter.bottomHint(st)
    check(status.text == "12.0 载入界面未匹配，\(note)" && status.tone == .orange && status.trayMode == .ready &&
          hint.text.contains("「日志」→「复制脱敏诊断」"), "B3 verified models with unmatched loading screen")
    assertLabels([f, r2], ["无限服", "正式服"])
    let live = PatcherViewModel.buildInstanceCards(from: st, timeZone: tz)
    var session = HelperProtocolSession()
    session.state = st
    _ = session.markWakeFromSleep()
    let stale = PatcherViewModel.buildInstanceCards(from: session.state, timeZone: tz)
    check(stale.count == 2 && stale.allSatisfy { $0.isStale && $0.stateBadge == "上次已验证" &&
          $0.stateTone == .gray && $0.detail == "上次确认于 22:13:45" },
          "Wake must label both windows as historical and retain confirmation times")
    check(stale[1].extraBadge == "12.0 已确认" && stale[1].extraTone == .gray &&
          live[1].extraTone == .green && live.allSatisfy { $0.stateTone == .green && !$0.isStale },
          "Only fresh cards may show green model and loading badges")
    st.isStateStale = true
    assertLabels([r, f], ["正式服", "无限服"])
    check(!PatcherViewModel.buildInstanceCards(from: st)[0].detail.contains(note), "B3 stale cards cannot reassure")
    assertLabels([r], ["正式服"])
    check(!StatusFormatter.format(st).text.contains(note) && !StatusFormatter.bottomHint(st).text.contains("复制脱敏诊断"),
          "B3 stale status overrides last result")
    st.isStateStale = false
    for other in [window(3, "retail", 2, state: "locked"), window(3, "retail", 3), window(3, "retail", 7)] {
        st.instances = [other]
        check(!StatusFormatter.format(st).text.contains(note) && !StatusFormatter.bottomHint(st).text.contains("复制脱敏诊断"),
              "B3 no false model confirmation or generic failure override")
    }
    assertLabels([r, window(1, "forever", state: "need_restart")], ["正式服", "无限服"])
    check(StatusFormatter.bottomHint(st).text.contains("「需重启」"), "B3 other window must still receive restart guidance")
    st.instances = [r, window(1, "forever", state: "perm_denied")]
    check(st.hasPermDenied && StatusFormatter.bottomHint(st).text.contains("外置盘"), "B3 real permission failure wins")
    st.instances = [window(1, "forever", state: "region_unknown")]
    check(!st.hasPermDenied && !StatusFormatter.bottomHint(st).text.contains("放行外置盘"),
          "B3 missing region data must not imply a permission failure")
    st.instances = [r, window(4, "retail", 7)]
    check(StatusFormatter.bottomHint(st).text.contains("对应窗口"), "B3 a second, different loading error stays visible")
    st.capTruncated = true
    st.instanceOrdinals = [2: 1]
    assertLabels([f, f2, r], ["无限服 #2", "无限服 #1", "正式服"])
    check(st.instanceOrdinals == [2: 1], "B3 fallback numbering is display-only")
    print("  [OK] B3 per-flavor labels, stable identity, menu/report/history, stale and partial states")
}

func testControlCenterViewModel() {
    let tz = TimeZone(secondsFromGMT: 0)!
    var st = HelperState()
    st.phase = .ready
    st.negotiationState = .negotiatingV2
    st.hasInstanceSnapshots = true
    st.instances = [
        HelperInstanceState(id: 2, flavor: "retail", state: "active", needRestart: false, restartReason: "none", persisted: true, firstEffect: "verified", retailPatch: 1, retailCoverage: "conflict", retailStability: "confirmed", launchEpoch: 1700000105, confirmEpoch: 1700000110)
    ]
    st.instanceOrdinals = [2: 2]
    check(PatcherViewModel.buildInstanceCards(from: st, timeZone: tz).isEmpty,
          "ControlCenterViewModel must suppress instance cards while negotiatingV2")

    st.negotiationState = .v2Ready
    st.isStateStale = true
    st.instances.append(
        HelperInstanceState(id: 3, flavor: "forever", state: "need_restart", needRestart: true, restartReason: "new_build_calibrated", persisted: false, firstEffect: "need_restart", retailPatch: nil, retailCoverage: "na", retailStability: "na", launchEpoch: 1700000115, confirmEpoch: 0)
    )
    st.instanceOrdinals[3] = 1
    let cards = PatcherViewModel.buildInstanceCards(from: st, timeZone: tz)
    check(cards.count == 2, "builds 2 instance cards")
    check(cards[0].ordinal == 2 && cards[0].flavorLabel == "正式服" && cards[0].isStale,
          "preserves stable ordinal #2 and stale flag")
    check(cards[0].launchTime.split(separator: ":").count == 3 && cards[1].launchTime.split(separator: ":").count == 3,
          "same-minute launches render HH:MM:SS: \(cards[0].launchTime), \(cards[1].launchTime)")
    check(cards[0].extraTone == .orange && cards[0].extraBadge == "12.0 复核异常",
          "retail coverage conflict renders orange warning badge, not green active: \(cards[0].extraBadge ?? "nil")")
    check(cards[1].extraBadge == "未保存" && cards[1].extraTone == .orange,
          "new_build_calibrated unpersisted renders orange 未保存 badge")

    // R29 (C32): Hidden NSWindow + 4-edge NSHostingView layout height MUST stay bounded <= maxWindowHeight even with 16 instances + SIP guide + external drive!
    do {
        _ = NSApplication.shared
        let vm = PatcherViewModel()
        vm.maxWindowHeight = 680
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 444, height: 356),
            styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        let host = NSHostingView(rootView: ControlCenterView(model: vm))
        host.translatesAutoresizingMaskIntoConstraints = false
        let content = win.contentView!
        content.addSubview(host)
        NSLayoutConstraint.activate([
            host.topAnchor.constraint(equalTo: content.topAnchor),
            host.bottomAnchor.constraint(equalTo: content.bottomAnchor),
            host.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            host.trailingAnchor.constraint(equalTo: content.trailingAnchor)
        ])

        func measureHeight() -> CGFloat {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
            host.layoutSubtreeIfNeeded()
            let targetH = min(max(ceil(host.fittingSize.height), 290), vm.maxWindowHeight)
            win.setContentSize(NSSize(width: 444, height: targetH))
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
            host.layoutSubtreeIfNeeded()
            return content.bounds.height
        }

        // Case 1: 2 instances @ 680pt (compact, no scroll)
        vm.maxWindowHeight = 680
        vm.instanceCards = cards
        let h2 = measureHeight()
        check(h2 <= 540, "R29(2 inst @ 680) stays compact: \(h2)")

        // Case 2: 2 instances + SIP guide + external drive @ 680pt
        vm.showSIPGuide = true
        vm.externalWoWVolumes = ["GameSSD"]
        let h2Sip = measureHeight()
        check(h2Sip <= 680.5, "R29(2 inst + SIP + external @ 680) MUST NOT exceed 680pt: got \(h2Sip)")

        // Case 3: 16 instances + capTruncated + SIP guide + external drive @ 680pt
        vm.state.capTruncated = true
        var cards16: [InstanceCardItem] = []
        for i in 1...16 {
            cards16.append(InstanceCardItem(
                id: UInt64(i), ordinal: i, flavor: "retail", flavorLabel: "正式服",
                launchTime: "14:00:0\(i % 10)", stateBadge: "反和谐已验证", stateTone: .green,
                extraBadge: "12.0 已确认", extraTone: .green, detail: "确认于 14:00:10", isStale: false
            ))
        }
        vm.instanceCards = cards16
        let h16 = measureHeight()
        check(h16 <= 680.5, "R29(16 inst + cap_trunc + SIP + external @ 680) MUST stay <= 680pt: got \(h16)")

        // Case 4 (C32 low-height): 16 instances + SIP + external @ 544pt
        vm.maxWindowHeight = 544
        let h544 = measureHeight()
        check(h544 <= 544.5, "R29 C32(16 inst + SIP + external @ 544) MUST stay <= 544pt: got \(h544)")

        // Case 5 (C32 low-height): 2 instances, no extra hints @ 440pt
        vm.showSIPGuide = false
        vm.externalWoWVolumes = []
        vm.state.capTruncated = false
        vm.instanceCards = cards
        vm.maxWindowHeight = 440
        let h440 = measureHeight()
        check(h440 <= 440.5, "R29 C32(2 inst @ 440) MUST stay <= 440pt: got \(h440)")

        // Case 6 (C32 low-height): 2 instances, no extra hints @ 360pt
        vm.maxWindowHeight = 360
        let h360 = measureHeight()
        check(h360 <= 360.5, "R29 C32(2 inst @ 360) MUST stay <= 360pt: got \(h360)")

        // Case 7 (C32 low-height): 1 instance + external drive @ 460pt
        vm.instanceCards = [cards[0]]
        vm.externalWoWVolumes = ["GameSSD"]
        vm.maxWindowHeight = 460
        let h460 = measureHeight()
        check(h460 <= 460.5, "R29 C32(1 inst + external @ 460) MUST stay <= 460pt: got \(h460)")

        // Case 8: Collapse back at 680pt -> shrinks cleanly
        vm.maxWindowHeight = 680
        vm.showSIPGuide = false
        vm.externalWoWVolumes = []
        vm.state.capTruncated = false
        vm.instanceCards = []
        let hCollapsed = measureHeight()
        check(hCollapsed < 460, "R29 collapse shrinks cleanly: got \(hCollapsed)")
    }

    print("  [OK] Scheme C ControlCenterViewModel card mapping & R29(C32 680/544/460/440/360) bounded layout passed")
}

func testR25R26R27LifecycleAndBuildIdentity() {
    let t0 = Date(timeIntervalSince1970: 1_700_100_000)

    // R25 (C28): Disconnect at all 4 handshake/negotiation breakpoints MUST clear .negotiatingV2 and unlock recovery (.reinstall + uninstall)
    for stage in ["pre_ready", "mid_negotiatingV2", "mid_half_frame", "post_first_snapshot"] {
        var proto = HelperProtocolSession()
        var daemon = DaemonLifecycleSession()
        proto.resetForHandshake()
        if stage != "pre_ready" {
            let r1 = proto.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=91\tcaps=inst_v1", now: t0, monoNow: 100)
            if case .state(let st) = r1.event { _ = daemon.applyReadyState(st) }
        }
        if stage == "mid_half_frame" || stage == "post_first_snapshot" {
            _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=91\tcaps=inst_v1", now: t0, monoNow: 100.1)
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=91\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 100.2)
        }
        if stage == "post_first_snapshot" {
            let rEnd = proto.ingestLine("SNAP_END\tepoch=91\tseq=1\tcount=0", now: t0, monoNow: 100.2)
            if case .state(let st) = rEnd.event { _ = daemon.applyReadyState(st) }
        }

        // Peer disconnects + 4 reconnect attempts fail
        proto.resetForDisconnect()
        daemon.handleDisconnect()
        for _ in 0..<4 { daemon.handleReconnectAttemptFailed() }

        let ctl = daemon.controlsState(installed: true)
        check(proto.state.phase == .disconnected && proto.state.negotiationState == .unnegotiated && !proto.hasPendingSnapshot,
              "R25(\(stage)) protocol session cleared cleanly on disconnect")
        check(ctl.primaryAction == .reinstall && ctl.buttonEnabled && !ctl.menuUninstallHidden && ctl.menuUninstallEnabled,
              "R25(\(stage)) disconnected recovery MUST be enabled (.reinstall + uninstall), got \(ctl)")
        check(!daemon.latestState.isControlsEnabled, "R25(\(stage)) normal anti-censorship toggle stays disabled while disconnected")

        // Subsequent clean reconnect restores .uninstall without auto-reinstall
        proto.resetForHandshake()
        let r2 = proto.ingestLine("READY\tpid=2\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=91\tcaps=inst_v1", now: t0.addingTimeInterval(5), monoNow: 105)
        if case .state(let st) = r2.event { _ = daemon.applyReadyState(st) }
        _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=91\tcaps=inst_v1", now: t0.addingTimeInterval(5), monoNow: 105.1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=91\tseq=2\tcount=0\tcap_trunc=0\twseq=2\twage_ms=3\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(5), monoNow: 105.2)
        let r2End = proto.ingestLine("SNAP_END\tepoch=91\tseq=2\tcount=0", now: t0.addingTimeInterval(5), monoNow: 105.2)
        if case .state(let st) = r2End.event { _ = daemon.applyReadyState(st) }
        let ctlRec = daemon.controlsState(installed: true)
        check(ctlRec.primaryAction == .uninstall && ctlRec.buttonEnabled && daemon.latestState.isControlsEnabled,
              "R25(\(stage)) subsequent clean reconnect restores .uninstall & controls")
    }

    // R26 (C29): Post-install auto-open Battle.net MUST NOT trigger on bare READY or wseq=0; fires ONCE on first trusted snapshot, 0 times on incompatible/timeout/wrong-build
    do {
        var proto = HelperProtocolSession()
        var daemon = DaemonLifecycleSession()
        check(daemon.beginInstall(openBattleNetOnReady: true), "R26 beginInstall")
        let installPlan = daemon.applyInstallCompletion(ok: true, stderr: "")
        check(installPlan.shouldVerifyHandshake && daemon.pendingDaemonVerify, "R26 armed verify")

        var verifyLogs = 0
        var openCount = 0
        var wakeCount = 0

        // 1. Bare READY (still .negotiatingV2) -> MUST NOT complete verify or open Battle.net!
        proto.resetForHandshake()
        let rReady = proto.ingestLine("READY\tpid=10\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=101\tcaps=inst_v1", now: t0, monoNow: 200)
        if case .state(let st) = rReady.event {
            let p = daemon.applyReadyState(st)
            verifyLogs += p.logs.filter { $0.contains("握手校验通过") }.count
            if p.shouldOpenBattleNet { openCount += 1; if st.isControlsEnabled { wakeCount += 1 } }
        }
        check(daemon.pendingDaemonVerify && verifyLogs == 0 && openCount == 0 && wakeCount == 0,
              "R26 bare READY MUST wait for negotiated first trusted snapshot")

        // 2. HELLO_OK + wseq=0 initial scan pending -> STILL waits!
        _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=101\tcaps=inst_v1", now: t0, monoNow: 200.1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=101\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 200.2)
        let rInit = proto.ingestLine("SNAP_END\tepoch=101\tseq=1\tcount=0", now: t0, monoNow: 200.2)
        if case .state(let st) = rInit.event {
            let p = daemon.applyReadyState(st)
            verifyLogs += p.logs.filter { $0.contains("握手校验通过") }.count
            if p.shouldOpenBattleNet { openCount += 1; if st.isControlsEnabled { wakeCount += 1 } }
        }
        check(daemon.pendingDaemonVerify && verifyLogs == 0 && openCount == 0,
              "R26 wseq=0 pre-first-scan snapshot MUST NOT prematurely verify or launch Battle.net")

        // 3. First valid wseq=1 snapshot -> completes ONCE with isControlsEnabled==true (WAKE + launch both 1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=101\tseq=2\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 201)
        let rValid = proto.ingestLine("SNAP_END\tepoch=101\tseq=2\tcount=0", now: t0.addingTimeInterval(1), monoNow: 201)
        if case .state(let st) = rValid.event {
            let p = daemon.applyReadyState(st)
            verifyLogs += p.logs.filter { $0.contains("握手校验通过") }.count
            if p.shouldOpenBattleNet { openCount += 1; if st.isControlsEnabled { wakeCount += 1 } }
        }
        check(!daemon.pendingDaemonVerify && verifyLogs == 1 && openCount == 1 && wakeCount == 1,
              "R26 first trusted snapshot completes verify, WAKE & Battle.net launch exactly once")

        // 4. Subsequent snapshot MUST NOT re-trigger
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=101\tseq=3\tcount=0\tcap_trunc=0\twseq=2\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 202)
        let rNext = proto.ingestLine("SNAP_END\tepoch=101\tseq=3\tcount=0", now: t0.addingTimeInterval(2), monoNow: 202)
        if case .state(let st) = rNext.event {
            let p = daemon.applyReadyState(st)
            check(!p.shouldOpenBattleNet && p.logs.isEmpty, "R26 second snapshot does not re-trigger")
        }

        // 5. Failure control: READY followed by HELLO_ERR (incompatible) -> 0 verify, 0 launch, clears pendingDaemonVerify
        var protoErr = HelperProtocolSession()
        var daemonErr = DaemonLifecycleSession()
        _ = daemonErr.beginInstall(openBattleNetOnReady: true)
        _ = daemonErr.applyInstallCompletion(ok: true, stderr: "")
        protoErr.resetForHandshake()
        if case .state(let stR) = protoErr.ingestLine("READY\tpid=11\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=3\tepoch=102\tcaps=inst_v2", now: t0, monoNow: 210).event {
            let pR = daemonErr.applyReadyState(stR)
            check(daemonErr.pendingDaemonVerify && !pR.shouldOpenBattleNet, "R26 incompatible control waits on READY")
        }
        if case .state(let stE) = protoErr.ingestLine("HELLO_ERR\tmin_proto=3\tmax_proto=3", now: t0, monoNow: 210.1).event {
            let pE = daemonErr.applyReadyState(stE)
            check(!daemonErr.pendingDaemonVerify && !pE.shouldOpenBattleNet && pE.logs.contains(where: { $0.contains("协议不兼容") }),
                  "R26 HELLO_ERR terminates verification cleanly with 0 Battle.net launches")
        } else {
            check(false, "R26 expected incompatible state event from HELLO_ERR")
        }
    }

    // R27 (C38): Distinguish older prereleases and the last stable version from this candidate
    do {
        check(SemVer.parse("2.4.7")! < SemVer.parse("3.0.0-alpha.1")! &&
              SemVer.parse("3.0.0-alpha.1")! < SemVer.parse("3.0.0-alpha.1.1")! &&
              SemVer.parse("3.0.0-alpha.1.1")! < SemVer.parse("3.0.0-alpha.2")! &&
              SemVer.parse("3.0.0-alpha.2")! < SemVer.parse("3.0.0-beta.1")! &&
              SemVer.parse("3.0.0-beta.1")! < SemVer.parse("3.0.0-beta.2")! &&
              SemVer.parse("3.0.0-beta.2")! < SemVer.parse("3.0.0-beta.3")! &&
              SemVer.parse("3.0.0-beta.3")! < SemVer.parse("3.0.0-rc.1")! &&
              SemVer.parse("3.0.0-rc.1")! < SemVer.parse("3.0.0")!,
              "R27 SemVer multi-token prerelease precedence")

        for oldPreVer in ["3.0.0-alpha.1", "3.0.0-alpha.1.1", "3.0.0-beta.1", "3.0.0-beta.2", "3.0.0-beta.3", "3.0.0-rc.1", "3.0.0", "3.0.1-alpha.1", "3.0.1-rc.1", "3.0.1-rc.2", "3.0.2-rc.1"] {
            var stOldAlpha = HelperState()
            _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(oldPreVer)\tenabled=1\tproto=2\tepoch=50\tcaps=inst_v1", into: &stOldAlpha)
            check(stOldAlpha.daemonVersionRelation == .older && stOldAlpha.isDaemonOutdated,
                  "R27 old \(oldPreVer) daemon MUST be flagged outdated by \(kExpectedHelperVer) UI")
            var dOld = DaemonLifecycleSession(); _ = dOld.applyReadyState(stOldAlpha)
            check(dOld.controlsState(installed: true).primaryAction == .update, "R27 old \(oldPreVer) offers .update")
        }

        let releasedHelpers = [("3.0.0", 3100), ("3.0.1-rc.1", 3101), ("3.0.1", 3102), ("3.0.2", 3103), ("3.0.3", 3104)]
        for (version, build) in releasedHelpers where version != kExpectedHelperVer || build != kExpectedHelperBuild {
            var prior = HelperState()
            _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(version)\tbuild=\(build)\tenabled=1\tproto=2\tepoch=50\tcaps=inst_v1", into: &prior)
            var session = DaemonLifecycleSession()
            _ = session.applyReadyState(prior)
            let controls = session.controlsState(installed: true)
            check(prior.isDaemonOutdated && controls.primaryAction == .update && controls.buttonEnabled,
                  "Installed \(version) build \(build) must offer an active update button")
        }

        // Same SemVer with older/exact/newer build numbers
        var stOldBuild = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild - 1)\tenabled=1", into: &stOldBuild)
        check(stOldBuild.daemonVersionRelation == .older && stOldBuild.isDaemonOutdated, "R27 lower build detected as .older")

        var stExactBuild = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1", into: &stExactBuild)
        check(stExactBuild.daemonVersionRelation == .exact && !stExactBuild.isDaemonOutdated, "R27 exact build detected as .exact")

        var stNewerBuild = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild + 1)\tenabled=1", into: &stNewerBuild)
        check(stNewerBuild.daemonVersionRelation == .newer && stNewerBuild.isDaemonNewer && !stNewerBuild.isDaemonOutdated,
              "R27 higher build detected as .newer without downgrade prompt")

        // C42 (R27): Same version with MISSING or MALFORMED build= MUST NOT match .exact or pass post-install verify!
        var stMissingBuild = HelperState()
        _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tenabled=1", into: &stMissingBuild)
        stMissingBuild.negotiationState = .v1Settled; stMissingBuild.hasReceivedLegacyState = true
        check(stMissingBuild.helperBuildState == .missing &&
              stMissingBuild.daemonVersionRelation == .older &&
              stMissingBuild.isDaemonOutdated &&
              stMissingBuild.helperBuildDiagnosticLabel == "build=missing",
              "C42 same-version missing build= MUST classify .older (never .exact)")
        var dMiss = DaemonLifecycleSession()
        _ = dMiss.beginInstall(openBattleNetOnReady: true)
        _ = dMiss.applyInstallCompletion(ok: true, stderr: "")
        let pMiss = dMiss.applyReadyState(stMissingBuild)
        check(!dMiss.pendingDaemonVerify && !pMiss.shouldOpenBattleNet && pMiss.logs.contains(where: { $0.contains("build 缺失") }),
              "C42 missing build fails post-install verify with 0 Battle.net launches")
        let diagMiss = DiagnosticsBuilder.buildReport(state: stMissingBuild, cachedLocalSIP: .allowed, daemonInstalled: true, macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [])
        check(diagMiss.contains("build=missing"), "C42 diagnostics records build=missing")

        for badVal in ["bad", "0", "-1", "+3003", ""] {
            var stBadBuild = HelperState()
            _ = HelperClient.parseProtocolLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(badVal)\tenabled=1", into: &stBadBuild)
            stBadBuild.negotiationState = .v1Settled; stBadBuild.hasReceivedLegacyState = true
            check(stBadBuild.daemonVersionRelation == .unknown &&
                  stBadBuild.isDaemonVersionUnknown &&
                  !stBadBuild.isControlsEnabled &&
                  stBadBuild.helperBuildDiagnosticLabel == "build=malformed",
                  "C42 malformed build='\(badVal)' MUST enter strict read-only .unknown")
            var dBad = DaemonLifecycleSession()
            _ = dBad.beginInstall(openBattleNetOnReady: true)
            _ = dBad.applyInstallCompletion(ok: true, stderr: "")
            let pBad = dBad.applyReadyState(stBadBuild)
            let ctlBad = dBad.controlsState(installed: true)
            check(!dBad.pendingDaemonVerify && !pBad.shouldOpenBattleNet &&
                  ctlBad.primaryAction == .newerDaemon && !ctlBad.buttonEnabled && ctlBad.menuUninstallHidden,
                  "C42 malformed build='\(badVal)' fails verify with 0 launches & stays strict read-only")
            let diagBad = DiagnosticsBuilder.buildReport(state: stBadBuild, cachedLocalSIP: .allowed, daemonInstalled: true, macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [])
            check(diagBad.contains("build=malformed"), "C42 diagnostics records build=malformed")
        }
    }

    // R31 (C41): Connected peer stalled in negotiatingV2 (no EOF!) MUST unlock recovery (.reinstall + uninstall) on verify/sync timeout,
    // keep switches disabled, preserve newer/unknown read-only protections, never auto-reinstall, and recover cleanly on slow response without late Battle.net launch!
    do {
        for mode in ["only_ready", "hello_ok_no_snap", "half_frame_stalled"] {
            var proto = HelperProtocolSession()
            var daemon = DaemonLifecycleSession()
            check(daemon.beginInstall(openBattleNetOnReady: true), "R31(\(mode)) beginInstall")
            let ip = daemon.applyInstallCompletion(ok: true, stderr: "")
            check(ip.shouldVerifyHandshake, "R31(\(mode)) armed verify")

            proto.resetForHandshake()
            if case .state(let stR) = proto.ingestLine("READY\tpid=31\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=310\tcaps=inst_v1", now: t0, monoNow: 500).event {
                let p = daemon.applyReadyState(stR)
                check(daemon.pendingDaemonVerify && !p.shouldOpenBattleNet, "R31(\(mode)) waits on READY")
            }
            if mode == "hello_ok_no_snap" || mode == "half_frame_stalled" {
                _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=310\tcaps=inst_v1", now: t0, monoNow: 500.1)
            }
            if mode == "half_frame_stalled" {
                _ = proto.ingestLine("SNAP_BEGIN\tepoch=310\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 500.2)
                _ = proto.ingestLine("INST\tepoch=310\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=1700200001", now: t0, monoNow: 500.2)
            }

            // At t=5s: verify timeout fires while connection is STILL open -> MUST immediately unlock .reinstall + uninstall!
            let warn = daemon.handleVerifyTimeout(expectedGen: ip.verifyGen)
            check(warn != nil && !daemon.pendingDaemonVerify && daemon.isNegotiationSyncTimedOut,
                  "R31(\(mode)) 5s verify timeout triggers isNegotiationSyncTimedOut")
            let ctl5 = daemon.controlsState(installed: true)
            check(ctl5.primaryAction == .reinstall && ctl5.buttonEnabled && !ctl5.menuUninstallHidden && ctl5.menuUninstallEnabled && !daemon.latestState.isControlsEnabled,
                  "R31(\(mode)) 5s timeout unlocks reinstall+uninstall while toggle stays disabled: \(ctl5)")

            // At t=8s: ping tick marks sync_timeout (connection still open) -> STILL .reinstall + uninstall, switch disabled
            if let staleSt = proto.onPingTick(now: t0.addingTimeInterval(8), monoNow: 508.0) {
                let pStale = daemon.applyReadyState(staleSt)
                check(!pStale.shouldOpenBattleNet && staleSt.staleReason == "sync_timeout",
                      "R31(\(mode)) 8s ping marks sync_timeout")
            } else {
                check(false, "R31(\(mode)) expected sync_timeout state on 8s ping tick")
            }
            let ctl8 = daemon.controlsState(installed: true)
            check(ctl8.primaryAction == .reinstall && ctl8.buttonEnabled && !ctl8.menuUninstallHidden && !daemon.latestState.isControlsEnabled,
                  "R31(\(mode)) 8s sync_timeout keeps recovery unlocked: \(ctl8)")

            // Slow-response recovery at t=12s: valid first snapshot arrives -> smoothly returns to .uninstall & enables controls,
            // while timed-out install emits 0 success logs & 0 Battle.net launches!
            if mode == "only_ready" {
                _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=310\tcaps=inst_v1", now: t0.addingTimeInterval(12), monoNow: 512.0)
            }
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=310\tseq=2\tcount=0\tcap_trunc=0\twseq=1\twage_ms=3\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(12), monoNow: 512.1)
            if case .state(let stRec) = proto.ingestLine("SNAP_END\tepoch=310\tseq=2\tcount=0", now: t0.addingTimeInterval(12), monoNow: 512.1).event {
                let pRec = daemon.applyReadyState(stRec)
                check(!pRec.shouldOpenBattleNet && pRec.logs.isEmpty && !daemon.isNegotiationSyncTimedOut && !daemon.daemonHandshakeTimedOut,
                      "R31(\(mode)) slow recovery clears timeout without late verify success or Battle.net launch")
                let ctlRec = daemon.controlsState(installed: true)
                check(ctlRec.primaryAction == .uninstall && ctlRec.buttonEnabled && daemon.latestState.isControlsEnabled,
                      "R31(\(mode)) slow recovery restores normal .uninstall & controls: \(ctlRec)")
            } else {
                check(false, "R31(\(mode)) expected valid slow recovery snapshot")
            }
        }

        // R31 version protection: newer or unknown daemon stalling in negotiatingV2 MUST stay strictly read-only (.newerDaemon) even after sync_timeout!
        for protVer in [futureHelperVersion, "weird-ver"] {
            var pProt = HelperProtocolSession()
            var dProt = DaemonLifecycleSession()
            pProt.resetForHandshake()
            if case .state(let stR) = pProt.ingestLine("READY\tpid=32\tsip=1\tdaemon=1\tver=\(protVer)\tenabled=1\tproto=2\tepoch=311\tcaps=inst_v1", now: t0, monoNow: 600).event {
                _ = dProt.applyReadyState(stR)
            }
            if let stStale = pProt.onPingTick(now: t0.addingTimeInterval(8), monoNow: 608.0) {
                _ = dProt.applyReadyState(stStale)
            }
            let ctlProt = dProt.controlsState(installed: true)
            check(dProt.isNegotiationSyncTimedOut && ctlProt.primaryAction == .newerDaemon && !ctlProt.buttonEnabled && ctlProt.menuUninstallHidden && !dProt.latestState.isControlsEnabled,
                  "R31(\(protVer)) version protection MUST override sync_timeout recovery: \(ctlProt)")
        }
    }

    // C43 (R26): Explicit single-install-transaction 5s semantics across transient disconnect
    do {
        // 1. Disconnect during verify + reconnect BEFORE 5s timeout -> opens Battle.net ONCE
        var proto = HelperProtocolSession()
        var daemon = DaemonLifecycleSession()
        _ = daemon.beginInstall(openBattleNetOnReady: true)
        let ip = daemon.applyInstallCompletion(ok: true, stderr: "")
        proto.resetForHandshake()
        if case .state(let st1) = proto.ingestLine("READY\tpid=41\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=430\tcaps=inst_v1", now: t0, monoNow: 700).event {
            _ = daemon.applyReadyState(st1)
        }
        proto.resetForDisconnect()
        daemon.handleDisconnect()
        check(daemon.pendingDaemonVerify, "C43-1 single install transaction stays armed across transient launchd disconnect before timeout")
        proto.resetForHandshake()
        if case .state(let st2) = proto.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=431\tcaps=inst_v1", now: t0.addingTimeInterval(1), monoNow: 701).event {
            _ = daemon.applyReadyState(st2)
        }
        _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=431\tcaps=inst_v1", now: t0.addingTimeInterval(1), monoNow: 701.1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=431\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 701.2)
        if case .state(let stOk) = proto.ingestLine("SNAP_END\tepoch=431\tseq=1\tcount=0", now: t0.addingTimeInterval(1), monoNow: 701.2).event {
            let pOk = daemon.applyReadyState(stOk)
            check(pOk.shouldOpenBattleNet && !daemon.pendingDaemonVerify, "C43-1 reconnect within 5s window opens Battle.net once")
        } else {
            check(false, "C43-1 expected snapshot")
        }
        check(daemon.handleVerifyTimeout(expectedGen: ip.verifyGen) == nil, "C43-1 expired timer after completion is no-op")

        // 2. Disconnect during verify + 5s timeout fires + late reconnect/snapshot arrives -> 0 Battle.net launches!
        var dLate = DaemonLifecycleSession()
        _ = dLate.beginInstall(openBattleNetOnReady: true)
        let ipLate = dLate.applyInstallCompletion(ok: true, stderr: "")
        dLate.handleDisconnect()
        check(dLate.handleVerifyTimeout(expectedGen: ipLate.verifyGen) != nil, "C43-2 timeout fires")
        var pLate = HelperProtocolSession()
        pLate.resetForHandshake()
        _ = pLate.ingestLine("READY\tpid=43\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=432\tcaps=inst_v1", now: t0.addingTimeInterval(6), monoNow: 706)
        _ = pLate.ingestLine("HELLO_OK\tproto=2\tepoch=432\tcaps=inst_v1", now: t0.addingTimeInterval(6), monoNow: 706.1)
        _ = pLate.ingestLine("SNAP_BEGIN\tepoch=432\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(6), monoNow: 706.2)
        if case .state(let stLate) = pLate.ingestLine("SNAP_END\tepoch=432\tseq=1\tcount=0", now: t0.addingTimeInterval(6), monoNow: 706.2).event {
            let rLate = dLate.applyReadyState(stLate)
            check(!rLate.shouldOpenBattleNet && rLate.logs.isEmpty, "C43-2 late reconnect after timeout yields 0 launches")
        }

        // 3. New install transaction starts after prior timeout -> old gen timer & callbacks isolated
        check(dLate.beginInstall(openBattleNetOnReady: false), "C43-3 second install without auto-bnet")
        let ip2 = dLate.applyInstallCompletion(ok: true, stderr: "")
        check(ip2.verifyGen != ipLate.verifyGen && dLate.handleVerifyTimeout(expectedGen: ipLate.verifyGen) == nil,
              "C43-3 old verifyGen cannot cancel new install transaction")
    }

    print("  [OK] R25/R26/R27/R31 (C28-C30, C38, C41-C43) disconnect/sync-timeout recovery, post-install gating & build identity passed")
}

func testR18R19R21HardeningC22ToC36() {
    let t0 = Date(timeIntervalSince1970: 1_700_200_000)
    let utc = TimeZone(secondsFromGMT: 0)!

    // C22: wseq=0, wage_ms=-1 MUST display "后台首次扫描中…" (NOT "等待游戏启动") and disable controls
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=701\tcaps=inst_v1", now: t0, monoNow: 10)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=701\tcaps=inst_v1", now: t0, monoNow: 10.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=701\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 10.2)
        _ = s.ingestLine("SNAP_END\tepoch=701\tseq=1\tcount=0", now: t0, monoNow: 10.2)
        let d = StatusFormatter.format(s.state, timeZone: utc)
        check(d.text.contains("首次扫描") && !d.text.contains("等待游戏启动") && d.tone == .orange && !s.state.isControlsEnabled,
              "C22 wseq=0 displays initial scan pending & disables controls: \(d.text)")
    }

    // C23: Positive wseq with negative wage_ms (-1) MUST NOT produce green first success; 5999ms valid, 6000ms stale
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=702\tcaps=inst_v1", now: t0, monoNow: 20)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=702\tcaps=inst_v1", now: t0, monoNow: 20.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=702\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=-1\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 20.2)
        _ = s.ingestLine("INST\tepoch=702\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=1700200001", now: t0, monoNow: 20.2)
        _ = s.ingestLine("SNAP_END\tepoch=702\tseq=1\tcount=1", now: t0, monoNow: 20.2)
        let dNeg = StatusFormatter.format(s.state, timeZone: utc)
        check(s.state.isStateStale && dNeg.tone == .orange && dNeg.trayMode != .active && s.state.lastValidSnapshotAt == nil,
              "C23 negative wage_ms MUST NOT yield green active: \(dNeg)")

        // 5999ms valid -> recovers to green active
        _ = s.ingestLine("SNAP_BEGIN\tepoch=702\tseq=2\tcount=1\tcap_trunc=0\twseq=2\twage_ms=5999\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 21)
        _ = s.ingestLine("INST\tepoch=702\tseq=2\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=1700200001", now: t0.addingTimeInterval(1), monoNow: 21)
        _ = s.ingestLine("SNAP_END\tepoch=702\tseq=2\tcount=1", now: t0.addingTimeInterval(1), monoNow: 21)
        check(!s.state.isStateStale && StatusFormatter.format(s.state, timeZone: utc).trayMode == .active, "C23 5999ms valid")

        // 6000ms stale -> orange
        _ = s.ingestLine("SNAP_BEGIN\tepoch=702\tseq=3\tcount=1\tcap_trunc=0\twseq=3\twage_ms=6000\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 22)
        _ = s.ingestLine("INST\tepoch=702\tseq=3\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=1700200001", now: t0.addingTimeInterval(2), monoNow: 22)
        _ = s.ingestLine("SNAP_END\tepoch=702\tseq=3\tcount=1", now: t0.addingTimeInterval(2), monoNow: 22)
        check(s.state.isStateStale && StatusFormatter.format(s.state, timeZone: utc).tone == .orange, "C23 6000ms stale")
    }

    // C24: High-water wseq regression after stale (wseq=1 valid -> wseq=7 stale -> wseq=4 MUST be rejected and NOT clear stale!)
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=703\tcaps=inst_v1", now: t0, monoNow: 30)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=703\tcaps=inst_v1", now: t0, monoNow: 30.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=703\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 30.2)
        _ = s.ingestLine("SNAP_END\tepoch=703\tseq=1\tcount=0", now: t0, monoNow: 30.2)
        check(!s.state.isStateStale, "C24 baseline wseq=1 fresh")

        _ = s.ingestLine("SNAP_BEGIN\tepoch=703\tseq=2\tcount=0\tcap_trunc=0\twseq=7\twage_ms=6500\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 31)
        _ = s.ingestLine("SNAP_END\tepoch=703\tseq=2\tcount=0", now: t0.addingTimeInterval(1), monoNow: 31)
        check(s.state.isStateStale, "C24 wseq=7 stale")

        let rBack = s.ingestLine("SNAP_BEGIN\tepoch=703\tseq=3\tcount=0\tcap_trunc=0\twseq=4\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 32)
        _ = rBack
        let rBackEnd = s.ingestLine("SNAP_END\tepoch=703\tseq=3\tcount=0", now: t0.addingTimeInterval(2), monoNow: 32)
        check(rBackEnd.event == nil && s.state.isStateStale && s.state.workerTickSeq == 7,
              "C24 backward wseq=4 after stale wseq=7 MUST be rejected and MUST NOT clear stale")
    }

    // C25: Contradictory summary(active) + instance(failed) rejected; Retail rpatch=1 + partial/pending MUST NOT be final confirmed
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=704\tcaps=inst_v1", now: t0, monoNow: 40)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=704\tcaps=inst_v1", now: t0, monoNow: 40.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=704\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 40.2)
        _ = s.ingestLine("INST\tepoch=704\tseq=1\tid=1\tflavor=forever\tstate=failed\trestart=0\treason=none\tpersisted=0\tfirst=failed\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=0", now: t0, monoNow: 40.2)
        let badEnd = s.ingestLine("SNAP_END\tepoch=704\tseq=1\tcount=1", now: t0, monoNow: 40.2)
        check(badEnd.event == nil && s.state.instances.isEmpty, "C25 contradictory summary=active + inst=failed rejected")

        let rdPart = StatusFormatter.retailPatchDetailV2(1, coverage: "partial", stability: "pending")
        check(!rdPart.isFinalConfirmed && rdPart.label == "12.0 复核中", "C25 rpatch=1 + partial/pending MUST NOT be final confirmed")
    }

    // C26: Same-epoch reconnect preserves stable #2 ordinal; new-epoch reconnect resets cleanly
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=81\tcaps=inst_v1", now: t0, monoNow: 50)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=81\tcaps=inst_v1", now: t0, monoNow: 50.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=81\tseq=1\tcount=2\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=2\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 50.2)
        _ = s.ingestLine("INST\tepoch=81\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=1700200001", now: t0, monoNow: 50.2)
        _ = s.ingestLine("INST\tepoch=81\tseq=1\tid=2\tflavor=forever\tstate=need_restart\trestart=1\treason=already_running\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200010\tconfirm_ts=0", now: t0, monoNow: 50.2)
        _ = s.ingestLine("SNAP_END\tepoch=81\tseq=1\tcount=2", now: t0, monoNow: 50.2)
        check(s.state.instanceOrdinals[2] == 2, "C26 initial ordinal #2")

        // Disconnect & reconnect to SAME epoch=81 with only id=2 still running -> MUST keep #2!
        s.resetForDisconnect()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=81\tcaps=inst_v1", now: t0.addingTimeInterval(2), monoNow: 52)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=81\tcaps=inst_v1", now: t0.addingTimeInterval(2), monoNow: 52.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=81\tseq=2\tcount=1\tcap_trunc=0\twseq=2\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 52.2)
        _ = s.ingestLine("INST\tepoch=81\tseq=2\tid=2\tflavor=forever\tstate=need_restart\trestart=1\treason=already_running\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200010\tconfirm_ts=0", now: t0.addingTimeInterval(2), monoNow: 52.2)
        _ = s.ingestLine("SNAP_END\tepoch=81\tseq=2\tcount=1", now: t0.addingTimeInterval(2), monoNow: 52.2)
        check(s.state.instanceOrdinals[2] == 2, "C26 same-epoch reconnect MUST keep #2 (got \(s.state.instanceOrdinals))")

        // Reconnect to NEW epoch=82 (daemon restarted) -> resets cleanly so id=2 gets #1
        s.resetForDisconnect()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=2\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=82\tcaps=inst_v1", now: t0.addingTimeInterval(4), monoNow: 54)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=82\tcaps=inst_v1", now: t0.addingTimeInterval(4), monoNow: 54.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=82\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=need_restart\tfstate=need_restart\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(4), monoNow: 54.2)
        _ = s.ingestLine("INST\tepoch=82\tseq=1\tid=2\tflavor=forever\tstate=need_restart\trestart=1\treason=already_running\tpersisted=0\tfirst=unknown\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200010\tconfirm_ts=0", now: t0.addingTimeInterval(4), monoNow: 54.2)
        _ = s.ingestLine("SNAP_END\tepoch=82\tseq=1\tcount=1", now: t0.addingTimeInterval(4), monoNow: 54.2)
        check(s.state.instanceOrdinals[2] == 1, "C26 new-epoch reconnect resets ordinal cleanly")
    }

    // C27: HELLO_ERR arriving mid-snapshot MUST discard pendingSnapshot so trailing SNAP_END cannot flip .incompatible -> .v2Ready!
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=705\tcaps=inst_v1", now: t0, monoNow: 60)
        _ = s.ingestLine("HELLO_OK\tproto=2\tepoch=705\tcaps=inst_v1", now: t0, monoNow: 60.1)
        _ = s.ingestLine("SNAP_BEGIN\tepoch=705\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 60.2)
        _ = s.ingestLine("INST\tepoch=705\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700200000\tconfirm_ts=1700200001", now: t0, monoNow: 60.2)
        _ = s.ingestLine("HELLO_ERR\tmin_proto=3\tmax_proto=3", now: t0, monoNow: 60.3)
        check(s.state.protocolIncompatible && !s.hasPendingSnapshot, "C27 HELLO_ERR clears pendingSnapshot")
        let endRes = s.ingestLine("SNAP_END\tepoch=705\tseq=1\tcount=1", now: t0, monoNow: 60.4)
        check(endRes.event == nil && s.state.protocolIncompatible && !s.state.isControlsEnabled,
              "C27 trailing SNAP_END after HELLO_ERR MUST NOT restore .v2Ready or controls")
    }

    // C36: Legacy STATE with malformed procs=bad or game=1/procs=0 MUST be rejected without mutating state or renewing freshness
    do {
        var s = HelperProtocolSession()
        s.resetForHandshake()
        _ = s.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0, monoNow: 70)
        _ = s.ingestLine("STATE\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tenabled=1", now: t0, monoNow: 70.1)
        let savedAt = s.state.lastValidSnapshotAt
        let badRes = s.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=bad\tuncensor=active\tenabled=1", now: t0.addingTimeInterval(5), monoNow: 75)
        check(badRes.event == nil && !s.state.gameRunning && s.state.lastValidSnapshotAt == savedAt,
              "C36 procs=bad rejected cleanly without touching state or renewing freshness")
        let mismatchRes = s.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=0\tuncensor=active\tenabled=1", now: t0.addingTimeInterval(6), monoNow: 76)
        check(mismatchRes.event == nil && !s.state.gameRunning && s.state.lastValidSnapshotAt == savedAt,
              "C36 game=1 with procs=0 rejected cleanly")
    }

    print("  [OK] R18/R19/R21 hardening (C22-C27, C36) passed")
}

func testR32ToR36AndDesignHardenings() {
    let t0 = Date(timeIntervalSince1970: 1_700_300_000)
    let utc = TimeZone(secondsFromGMT: 0)!

    // R32 (P1): Pre-first-frame wake MUST neither prematurely claim timeout nor prevent/erase sync_timeout recovery!
    do {
        // 1. wake-first: READY + HELLO_OK -> wake at t=1s -> honest wake text (NOT timeout!), then at t=7s -> sync_timeout unlocks recovery!
        var p1 = HelperProtocolSession()
        var d1 = DaemonLifecycleSession()
        p1.resetForHandshake()
        if case .state(let stR) = p1.ingestLine("READY\tpid=1\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=320\tcaps=inst_v1", now: t0, monoNow: 100.0).event {
            _ = d1.applyReadyState(stR)
        }
        _ = p1.ingestLine("HELLO_OK\tproto=2\tepoch=320\tcaps=inst_v1", now: t0, monoNow: 100.1)
        if let stWake = p1.markWakeFromSleep() {
            _ = d1.applyReadyState(stWake)
            let dispWake = StatusFormatter.format(stWake, timeZone: utc)
            check(!stWake.initialSyncTimedOut && !d1.isNegotiationSyncTimedOut && !d1.shouldOfferTrayReconnect,
                  "R32 wake-first at t=1s MUST NOT falsely claim sync timeout yet")
            check(dispWake.text.contains("系统唤醒") && !dispWake.text.contains("重装"),
                  "R32 wake-first text matches locked busy state: \(dispWake.text)")
            check(d1.controlsState(installed: true).primaryAction == .busy, "R32 wake-first stays .busy before deadline")
        } else {
            check(false, "R32 wake-first expected wake state")
        }
        // Now monotonic clock reaches 107s (past 6.5s deadline) while isStateStale is ALREADY true from wake!
        if let stTmo = p1.onPingTick(now: t0.addingTimeInterval(7), monoNow: 107.0) {
            _ = d1.applyReadyState(stTmo)
            check(stTmo.initialSyncTimedOut && d1.isNegotiationSyncTimedOut && d1.shouldOfferTrayReconnect,
                  "R32 wake-first MUST still set initialSyncTimedOut at 7s even though wake already set isStateStale!")
            let ctlTmo = d1.controlsState(installed: true)
            let dispTmo = StatusFormatter.format(stTmo, timeZone: utc)
            check(ctlTmo.primaryAction == .reinstall && ctlTmo.buttonEnabled && !ctlTmo.menuUninstallHidden && !d1.latestState.isControlsEnabled,
                  "R32 wake-first unlocks reinstall+uninstall at 7s while toggle stays disabled: \(ctlTmo)")
            check(dispTmo.text.contains("同步超时"), "R32 wake-first timeout text matches buttons: \(dispTmo.text)")
        } else {
            check(false, "R32 wake-first expected sync_timeout transition at 7s")
        }

        // 2. wake-later: timeout unlocks at 8s, THEN wake at 9s MUST NOT erase initialSyncTimedOut or hide recovery buttons!
        var p2 = HelperProtocolSession()
        var d2 = DaemonLifecycleSession()
        p2.resetForHandshake()
        if case .state(let stR) = p2.ingestLine("READY\tpid=2\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=321\tcaps=inst_v1", now: t0, monoNow: 200.0).event {
            _ = d2.applyReadyState(stR)
        }
        _ = p2.ingestLine("HELLO_OK\tproto=2\tepoch=321\tcaps=inst_v1", now: t0, monoNow: 200.1)
        if let stTmo = p2.onPingTick(now: t0.addingTimeInterval(8), monoNow: 208.0) {
            _ = d2.applyReadyState(stTmo)
        }
        check(d2.isNegotiationSyncTimedOut && d2.controlsState(installed: true).primaryAction == .reinstall,
              "R32 wake-later unlocked at 8s")
        if let stWake2 = p2.markWakeFromSleep() {
            _ = d2.applyReadyState(stWake2)
            check(stWake2.initialSyncTimedOut && d2.isNegotiationSyncTimedOut && d2.shouldOfferTrayReconnect,
                  "R32 wake-later at 9s MUST preserve initialSyncTimedOut & reconnect!")
            let ctlAfterWake = d2.controlsState(installed: true)
            check(ctlAfterWake.primaryAction == .reinstall && ctlAfterWake.buttonEnabled && !ctlAfterWake.menuUninstallHidden,
                  "R32 wake-later at 9s MUST keep reinstall+uninstall unlocked: \(ctlAfterWake)")
        }
        // Valid slow snapshot at 12s clears initialSyncTimedOut & recovers cleanly with 0 auto-launch
        _ = p2.ingestLine("SNAP_BEGIN\tepoch=321\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(12), monoNow: 212.0)
        if case .state(let stOk) = p2.ingestLine("SNAP_END\tepoch=321\tseq=1\tcount=0", now: t0.addingTimeInterval(12), monoNow: 212.0).event {
            let plan = d2.applyReadyState(stOk)
            check(!stOk.initialSyncTimedOut && !d2.isNegotiationSyncTimedOut && !d2.shouldOfferTrayReconnect &&
                  !plan.shouldOpenBattleNet && d2.controlsState(installed: true).primaryAction == .uninstall && stOk.isControlsEnabled,
                  "R32 wake-later slow recovery clears timeout cleanly")
        }

        // 3. half-frame + wake -> discards half-frame, then 8s timeout unlocks recovery
        var p3 = HelperProtocolSession()
        var d3 = DaemonLifecycleSession()
        p3.resetForHandshake()
        if case .state(let stR) = p3.ingestLine("READY\tpid=3\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=322\tcaps=inst_v1", now: t0, monoNow: 300.0).event {
            _ = d3.applyReadyState(stR)
        }
        _ = p3.ingestLine("HELLO_OK\tproto=2\tepoch=322\tcaps=inst_v1", now: t0, monoNow: 300.1)
        _ = p3.ingestLine("SNAP_BEGIN\tepoch=322\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 300.2)
        if let stW3 = p3.markWakeFromSleep() { _ = d3.applyReadyState(stW3) }
        check(!p3.hasPendingSnapshot, "R32 half-frame discarded on wake")
        if let stT3 = p3.onPingTick(now: t0.addingTimeInterval(8), monoNow: 308.0) { _ = d3.applyReadyState(stT3) }
        check(d3.isNegotiationSyncTimedOut && d3.controlsState(installed: true).primaryAction == .reinstall,
              "R32 half-frame + wake still unlocks recovery at 8s")

        // 4. Newer/unknown daemon + wake + timeout -> stays protected .newerDaemon!
        for protV in [futureHelperVersion, "weird-ver"] {
            var pp = HelperProtocolSession(); var dp = DaemonLifecycleSession()
            pp.resetForHandshake()
            if case .state(let stR) = pp.ingestLine("READY\tpid=4\tsip=1\tdaemon=1\tver=\(protV)\tenabled=1\tproto=2\tepoch=323\tcaps=inst_v1", now: t0, monoNow: 400.0).event {
                _ = dp.applyReadyState(stR)
            }
            if let sw = pp.markWakeFromSleep() { _ = dp.applyReadyState(sw) }
            if let st = pp.onPingTick(now: t0.addingTimeInterval(8), monoNow: 408.0) { _ = dp.applyReadyState(st) }
            let ctlP = dp.controlsState(installed: true)
            check(dp.isNegotiationSyncTimedOut && ctlP.primaryAction == .newerDaemon && !ctlP.buttonEnabled && ctlP.menuUninstallHidden,
                  "R32(\(protV)) newer/unknown protection survives wake + sync_timeout")
        }
    }

    // R33 (P2): Connected with full snapshot wseq=0 (initial scan pending) -> accurate verify timeout message & tray reconnect without bogus "未返回握手"
    do {
        var proto = HelperProtocolSession()
        var daemon = DaemonLifecycleSession()
        check(daemon.beginInstall(openBattleNetOnReady: true), "R33 beginInstall")
        let ip = daemon.applyInstallCompletion(ok: true, stderr: "")
        proto.resetForHandshake()
        _ = proto.ingestLine("READY\tpid=33\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=330\tcaps=inst_v1", now: t0, monoNow: 500.0)
        _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=330\tcaps=inst_v1", now: t0, monoNow: 500.1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=330\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 500.2)
        if case .state(let st0) = proto.ingestLine("SNAP_END\tepoch=330\tseq=1\tcount=0", now: t0, monoNow: 500.2).event {
            let p0 = daemon.applyReadyState(st0)
            check(daemon.pendingDaemonVerify && !p0.shouldOpenBattleNet && daemon.isInitialScanPendingAfterConnect,
                  "R33 wseq=0 enters v2Ready with initial scan pending")
        }
        let warn = daemon.handleVerifyTimeout(expectedGen: ip.verifyGen) ?? ""
        check(warn.contains("已连接并完成握手") && warn.contains("尚未完成首次扫描") && !warn.contains("未返回握手"),
              "R33 timeout log accurately reports pending initial scan: \(warn)")
        check(daemon.controlsState(installed: true).primaryAction == .uninstall && daemon.shouldOfferTrayReconnect && !daemon.latestState.isControlsEnabled,
              "R33 exposes uninstall + zero-password tray reconnect while keeping switch disabled")
        // Late first scan completes after timeout -> 0 late auto-launch, clears tray reconnect
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=330\tseq=2\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(8), monoNow: 508.0)
        if case .state(let st1) = proto.ingestLine("SNAP_END\tepoch=330\tseq=2\tcount=0", now: t0.addingTimeInterval(8), monoNow: 508.0).event {
            let p1 = daemon.applyReadyState(st1)
            check(!p1.shouldOpenBattleNet && !daemon.shouldOfferTrayReconnect && st1.isControlsEnabled,
                  "R33 late first scan restores normal state with 0 auto-launches")
        }
    }

    // R34 (P2): Manual Battle.net launch success consumes pending automatic launch for same install transaction; failure preserves retry
    do {
        var daemon = DaemonLifecycleSession()
        check(daemon.beginInstall(openBattleNetOnReady: true), "R34 beginInstall")
        _ = daemon.applyInstallCompletion(ok: true, stderr: "")
        check(daemon.pendingOpenBattleNet, "R34 armed auto-open")
        let tx = daemon.installTxId
        // Manual launch fails -> MUST keep auto-open armed!
        daemon.recordManualBattleNetLaunch(succeeded: false, capturedTxId: tx)
        check(daemon.pendingOpenBattleNet, "R34 failed manual launch keeps retry armed")
        // Manual launch succeeds -> consumes auto-open intent while keeping pendingDaemonVerify active!
        daemon.recordManualBattleNetLaunch(succeeded: true, capturedTxId: tx)
        check(!daemon.pendingOpenBattleNet && daemon.pendingDaemonVerify, "R34 manual success consumes auto-open but keeps verify active")

        var stReady = HelperState()
        stReady.phase = .ready; stReady.daemonMode = true; stReady.helperVersion = kExpectedHelperVer; stReady.helperBuild = kExpectedHelperBuild
        stReady.sipOK = true; stReady.negotiationState = .v2Ready; stReady.hasInstanceSnapshots = true; stReady.hasCompletedInitialScan = true
        let plan = daemon.applyReadyState(stReady)
        check(!daemon.pendingDaemonVerify && !plan.shouldOpenBattleNet && plan.logs.contains(where: { $0.contains("握手校验通过") }),
              "R34 verify still logs success with 0 duplicate auto-open after manual launch succeeded")
    }

    // R35 (P2): All-non_cn windows MUST NOT report "已生效 · 反和谐运行中" in menu bar (both single/multi & enabled on/off)
    do {
        for en in [true, false] {
            for flavors in [["forever"], ["retail"], ["forever", "forever"], ["forever", "retail"]] {
                var st = HelperState()
                st.phase = .ready; st.daemonMode = true; st.helperVersion = kExpectedHelperVer; st.helperBuild = kExpectedHelperBuild
                st.sipOK = true; st.enabled = en; st.negotiationState = .v2Ready; st.hasInstanceSnapshots = true; st.hasCompletedInitialScan = true
                st.gameRunning = true; st.procCount = flavors.count; st.uncensorState = "non_cn"
                st.instances = flavors.enumerated().map { idx, fl in
                    HelperInstanceState(id: UInt64(idx + 1), flavor: fl, state: "non_cn", needRestart: false, restartReason: "none",
                                        persisted: false, firstEffect: "na", retailPatch: nil, retailCoverage: "na", retailStability: "na",
                                        launchEpoch: 1700300000 + Int64(idx), confirmEpoch: 0)
                }
                let disp = StatusFormatter.format(st, timeZone: utc)
                check(disp.tone == .green && disp.trayMode == .ready &&
                      disp.menuTitle == "CN-WoW Patcher · 外服已跳过，无需处理" && !disp.menuTitle.contains("已生效"),
                      "R35 all-non_cn (en=\(en), \(flavors)) MUST NOT claim active: \(disp)")
            }
        }
        // Mixed verified active + non_cn keeps green .active + "已生效 · 反和谐运行中"
        var stMix = HelperState()
        stMix.phase = .ready; stMix.daemonMode = true; stMix.helperVersion = kExpectedHelperVer; stMix.helperBuild = kExpectedHelperBuild
        stMix.sipOK = true; stMix.negotiationState = .v2Ready; stMix.hasInstanceSnapshots = true; stMix.hasCompletedInitialScan = true
        stMix.gameRunning = true; stMix.procCount = 2; stMix.uncensorState = "active"
        stMix.instances = [
            HelperInstanceState(id: 1, flavor: "forever", state: "active", needRestart: false, restartReason: "none",
                                persisted: false, firstEffect: "verified", retailPatch: nil, retailCoverage: "na", retailStability: "na",
                                launchEpoch: 1700300000, confirmEpoch: 1700300001),
            HelperInstanceState(id: 2, flavor: "retail", state: "non_cn", needRestart: false, restartReason: "none",
                                persisted: false, firstEffect: "na", retailPatch: nil, retailCoverage: "na", retailStability: "na",
                                launchEpoch: 1700300005, confirmEpoch: 0)
        ]
        let dispMix = StatusFormatter.format(stMix, timeZone: utc)
        check(dispMix.tone == .green && dispMix.trayMode == .active && dispMix.menuTitle == "已生效 · 反和谐运行中",
              "R35 mixed active+non_cn keeps active tray & title: \(dispMix)")
    }

    // R36 (P2) + Question #1 + beginInstall protection: Disconnected diagnostics & lastSeen version visibility
    do {
        var daemon = DaemonLifecycleSession()
        var stNew = HelperState()
        stNew.phase = .ready; stNew.daemonMode = true; stNew.helperVersion = futureHelperVersion; stNew.sipOK = true
        stNew.bnetRunning = true; stNew.enabled = true; stNew.workerTickSeq = 7; stNew.isStateStale = false
        stNew.lastValidSnapshotAt = t0
        _ = daemon.applyReadyState(stNew)

        // Defense in depth: beginInstall MUST reject while connected to newer daemon (covers mid-modal arrival!)
        check(!daemon.beginInstall(openBattleNetOnReady: true), "beginInstall MUST reject while connected to newer daemon \(futureHelperVersion)")

        // Disconnect -> lastSeen preserved in indicators & diagnostics, stale helper bnet/enabled/stale=no NEVER reported as live!
        daemon.handleDisconnect()
        let ind = daemon.disconnectedIndicatorsState(cachedLocalSIP: .allowed, installed: true)
        check(ind.statusText.contains("上次识别为较新版 \(futureHelperVersion)") && daemon.controlsState(installed: true).primaryAction == .reinstall,
              "Question #1 disconnected indicator names lastSeen newer version while allowing deliberate recovery: \(ind.statusText)")
        let diag = DiagnosticsBuilder.buildReport(
            state: daemon.latestState,
            cachedLocalSIP: .allowed,
            daemonInstalled: true,
            macOSVersion: "15.2.0",
            externalWoWDetected: false,
            recentLogs: [],
            localBattleNetRunning: false,
            lastSeenHelperVersion: daemon.lastSeenHelperVersion,
            lastSeenVersionRelation: daemon.lastSeenVersionRelation,
            now: t0.addingTimeInterval(30),
            timeZone: utc
        )
        check(diag.contains("Helper Version: none (disconnected) | last_seen=\(futureHelperVersion) (newer)") &&
              diag.contains("Enabled: unknown (disconnected)") &&
              diag.contains("Battle.net (local): stopped") &&
              !diag.contains("Battle.net: running") &&
              diag.contains("Freshness: disconnected (not live)") &&
              !diag.contains("stale=no"),
              "R36 disconnected diagnostics separates local/historical facts and never reports stale=no: \(diag)")
    }

    print("  [OK] R32-R36 (pre-frame wake, wseq=0 timeout, R34 launch merge, R35 all-non_cn, R36 disconnected diag & modal guard) passed")
}

func testR38ToR40AndR33R36Polish() {
    let t0 = Date(timeIntervalSince1970: 1_700_400_000)
    let utc = TimeZone(secondsFromGMT: 0)!

    // R38 (P2): Confirmation-driven toggle feedback (no premature "已暂停", cleared on disconnect/new epoch/opposite state/rapid reverse/timeout)
    do {
        var proto = HelperProtocolSession()
        var tf = ToggleFeedbackSession()
        proto.resetForHandshake()
        _ = proto.ingestLine("READY\tpid=38\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=380\tcaps=inst_v1", now: t0, monoNow: 10.0)
        _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=380\tcaps=inst_v1", now: t0, monoNow: 10.1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=380\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 10.2)
        _ = proto.ingestLine("INST\tepoch=380\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0, monoNow: 10.2)
        _ = proto.ingestLine("SNAP_END\tepoch=380\tseq=1\tcount=1", now: t0, monoNow: 10.2)

        // 1. Begin pause: sends ENABLED\t0 + STATUS, shows "正在暂停…" (NEVER "已暂停"), does NOT mutate proto.state.enabled!
        guard let req1 = tf.beginToggle(target: false, currentState: proto.state) else {
            check(false, "R38 beginToggle should succeed when controls enabled"); return
        }
        check(req1.commands == ["ENABLED\t0", "STATUS"] &&
              (req1.bannerText?.contains("正在暂停") == true) &&
              !(req1.bannerText?.contains("已暂停") == true) &&
              proto.state.enabled == true,
              "R38 pending shows 正在暂停 without prematurely declaring 已暂停: \(String(describing: req1.bannerText))")

        // Local wake / ping tick with no peer reply MUST NOT confirm pending toggle
        if let stWake = proto.markWakeFromSleep() {
            let pWake = tf.applyAuthoritativeState(stWake)
            check(pWake.scheduleAutoDismissSeq == nil && (pWake.bannerText?.contains("正在暂停") == true),
                  "R38 local wake MUST NOT falsely confirm pending toggle")
        }

        // 2. Disconnect BEFORE confirmation -> banner cleared immediately!
        proto.resetForDisconnect()
        _ = tf.handleDisconnect()
        check(tf.bannerText == nil && tf.phase == .idle, "R38 disconnect clears unconfirmed toggle banner")

        // 3. Normal confirmation on fresh connection, then opposite state from NEW daemon epoch within 5.5s clears old banner!
        proto.resetForHandshake()
        _ = proto.ingestLine("READY\tpid=39\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=381\tcaps=inst_v1", now: t0.addingTimeInterval(1), monoNow: 11.0)
        _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=381\tcaps=inst_v1", now: t0.addingTimeInterval(1), monoNow: 11.1)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=381\tseq=1\tcount=1\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 11.2)
        _ = proto.ingestLine("INST\tepoch=381\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0.addingTimeInterval(1), monoNow: 11.2)
        _ = proto.ingestLine("SNAP_END\tepoch=381\tseq=1\tcount=1", now: t0.addingTimeInterval(1), monoNow: 11.2)

        guard let req2 = tf.beginToggle(target: false, currentState: proto.state) else {
            check(false, "R38 req2 failed"); return
        }
        // Authoritative reply confirms enabled=0 (even with same wseq=1 immediately after ipc_server broadcast_state!)
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=381\tseq=2\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=0\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 12.0)
        _ = proto.ingestLine("INST\tepoch=381\tseq=2\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0.addingTimeInterval(2), monoNow: 12.0)
        _ = proto.ingestLine("SNAP_END\tepoch=381\tseq=2\tcount=1", now: t0.addingTimeInterval(2), monoNow: 12.0)
        let pConf = tf.applyAuthoritativeState(proto.state)
        check(pConf.scheduleAutoDismissSeq == req2.pendingSeq && (pConf.bannerText?.contains("已暂停：") == true),
              "R38 authoritative enabled=0 confirms 已暂停: \(String(describing: pConf.bannerText))")

        // Simulated new daemon epoch=382 returning enabled=1 within 5.5s (even without disconnect call!) MUST clear "已暂停"!
        var stNewSrv = proto.state
        stNewSrv.serverEpoch = 382
        stNewSrv.snapshotSeq = 1
        stNewSrv.enabled = true
        let pNewSrv = tf.applyAuthoritativeState(stNewSrv)
        check(pNewSrv.bannerText == nil && tf.phase == .idle,
              "R38 new daemon reporting enabled=1 MUST immediately clear old 已暂停 banner")

        // 4. Rapid reverse click (Pause -> Enable before reply): single-in-flight coalescing dispatches Enable ONLY after Pause lands!
        proto.state.enabled = true
        guard let reqPause = tf.beginToggle(target: false, currentState: proto.state) else { check(false, "R38 reqPause"); return }
        guard let reqEnable = tf.beginToggle(target: true, currentState: proto.state) else { check(false, "R38 reqEnable"); return }
        check(reqPause.commands == ["ENABLED\t0", "STATUS"] && reqEnable.commands.isEmpty && (reqEnable.bannerText?.contains("正在开启") == true),
              "R38 rapid reverse coalesces without sending concurrent competing command")
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=381\tseq=3\tcount=1\tcap_trunc=0\twseq=2\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=0\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(3), monoNow: 13.0)
        _ = proto.ingestLine("INST\tepoch=381\tseq=3\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0.addingTimeInterval(3), monoNow: 13.0)
        _ = proto.ingestLine("SNAP_END\tepoch=381\tseq=3\tcount=1", now: t0.addingTimeInterval(3), monoNow: 13.0)
        let pMid = tf.applyAuthoritativeState(proto.state)
        check(pMid.scheduleAutoDismissSeq == nil && pMid.outgoingCommands == ["ENABLED\t1", "STATUS"] && pMid.schedulePendingTimeoutSeq != nil && (pMid.bannerText?.contains("正在开启") == true),
              "R38 intermediate enabled=0 dispatches follow-up ENABLED 1 + STATUS instead of falsely confirming")
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=381\tseq=4\tcount=1\tcap_trunc=0\twseq=3\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(4), monoNow: 14.0)
        _ = proto.ingestLine("INST\tepoch=381\tseq=4\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0.addingTimeInterval(4), monoNow: 14.0)
        _ = proto.ingestLine("SNAP_END\tepoch=381\tseq=4\tcount=1", now: t0.addingTimeInterval(4), monoNow: 14.0)
        let pFinal = tf.applyAuthoritativeState(proto.state)
        check(pFinal.scheduleAutoDismissSeq == pMid.schedulePendingTimeoutSeq && (pFinal.bannerText?.contains("已开启：") == true),
              "R38 rapid reverse confirms 已开启 on enabled=1")
        check(!tf.handleAutoDismiss(expectedSeq: reqPause.pendingSeq) && !tf.handleAutoDismiss(expectedSeq: reqEnable.pendingSeq) && tf.bannerText != nil,
              "R38 stale seq timers MUST NOT dismiss newer confirmed banner")

        // 5. Already-at-target value confirmed via STATUS reply (both v2 SNAP and legacy v1 STATE)
        guard let reqSame = tf.beginToggle(target: true, currentState: proto.state) else { check(false, "R38 reqSame"); return }
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=381\tseq=5\tcount=1\tcap_trunc=0\twseq=3\twage_ms=4\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(5), monoNow: 15.0)
        _ = proto.ingestLine("INST\tepoch=381\tseq=5\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0.addingTimeInterval(5), monoNow: 15.0)
        _ = proto.ingestLine("SNAP_END\tepoch=381\tseq=5\tcount=1", now: t0.addingTimeInterval(5), monoNow: 15.0)
        let pSame = tf.applyAuthoritativeState(proto.state)
        check(pSame.scheduleAutoDismissSeq == reqSame.pendingSeq && (pSame.bannerText?.contains("已开启：") == true),
              "R38 already-at-target v2 confirms cleanly via STATUS reply")

        var protoV1 = HelperProtocolSession()
        protoV1.resetForHandshake()
        _ = protoV1.ingestLine("READY\tpid=40\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0, monoNow: 20.0)
        _ = protoV1.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tenabled=1", now: t0, monoNow: 20.1)
        guard let reqV1Same = tf.beginToggle(target: true, currentState: protoV1.state) else { check(false, "R38 reqV1Same"); return }
        _ = protoV1.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tenabled=1", now: t0.addingTimeInterval(1), monoNow: 21.0)
        let pV1Same = tf.applyAuthoritativeState(protoV1.state)
        check(pV1Same.scheduleAutoDismissSeq == reqV1Same.pendingSeq && (pV1Same.bannerText?.contains("已开启：") == true),
              "R38 already-at-target legacy v1 confirms cleanly via STATUS STATE reply")

        // 6. Pending timeout (3s) replaces pending text with non-contradictory message & clears on late peer reply
        guard let reqTmo = tf.beginToggle(target: false, currentState: proto.state) else { check(false, "R38 reqTmo"); return }
        let tmoPlan = tf.handlePendingTimeout(expectedSeq: reqTmo.pendingSeq, currentState: proto.state)
        check(tmoPlan != nil && (tmoPlan?.bannerText?.contains("暂未确认") == true) && !(tmoPlan?.bannerText?.contains("已暂停") == true),
              "R38 3s pending timeout replaces pending banner with honest non-contradictory note")
        _ = proto.ingestLine("SNAP_BEGIN\tepoch=381\tseq=6\tcount=1\tcap_trunc=0\twseq=4\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(8), monoNow: 18.0)
        _ = proto.ingestLine("INST\tepoch=381\tseq=6\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700399900\tconfirm_ts=1700399901", now: t0.addingTimeInterval(8), monoNow: 18.0)
        _ = proto.ingestLine("SNAP_END\tepoch=381\tseq=6\tcount=1", now: t0.addingTimeInterval(8), monoNow: 18.0)
        let pAfterTmo = tf.applyAuthoritativeState(proto.state)
        check(pAfterTmo.bannerText == nil && tf.phase == .idle, "R38 subsequent peer snapshot clears timed-out toggle note")
    }

    // R39 (P2): Prior verify timeout MUST NOT poison a brand-new connection at t=0s, AND MUST NOT hide newer/unknown version notices on disconnect!
    do {
        var daemon = DaemonLifecycleSession()
        check(daemon.beginInstall(openBattleNetOnReady: true), "R39 beginInstall")
        let ip = daemon.applyInstallCompletion(ok: true, stderr: "")
        // 5s verify timeout while disconnected
        _ = daemon.handleVerifyTimeout(expectedGen: ip.verifyGen)
        check(daemon.daemonHandshakeTimedOut && !daemon.currentConnectionVerifyTimedOut,
              "R39 disconnected verify timeout sets session timeout only")

        // Brand-new connection arrives with READY + HELLO_OK at t=0s (matching build) -> MUST show syncing (.busy), NOT premature timeout!
        var pNew = HelperProtocolSession()
        pNew.resetForHandshake()
        if case .state(let stR) = pNew.ingestLine("READY\tpid=390\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=390\tcaps=inst_v1", now: t0, monoNow: 100.0).event {
            _ = daemon.applyReadyState(stR)
        }
        _ = pNew.ingestLine("HELLO_OK\tproto=2\tepoch=390\tcaps=inst_v1", now: t0, monoNow: 100.1)
        let ctlAt0s = daemon.controlsState(installed: true)
        let dispAt0s = StatusFormatter.format(daemon.latestState, timeZone: utc)
        check(!daemon.isNegotiationSyncTimedOut && !daemon.shouldOfferTrayReconnect &&
              ctlAt0s.primaryAction == .busy && dispAt0s.text == "正在同步后台状态…",
              "R39 brand-new connection at t=0s MUST NOT inherit prior install timeout: ctl=\(ctlAt0s), disp=\(dispAt0s)")

        // Prior timeout + newer/unknown/same-SemVer-newer-build connects & disconnects BEFORE first snapshot -> version notice MUST take priority!
        let cases: [(ver: String, buildArg: String, expectedSub: String)] = [
            (futureHelperVersion, "", "上次识别为较新版 \(futureHelperVersion)"),
            (kExpectedHelperVer, "\tbuild=\(kExpectedHelperBuild + 1)", "上次识别为较新版 \(kExpectedHelperVer) (build \(kExpectedHelperBuild + 1))"),
            ("weird-ver", "", "上次识别为未知版本 weird-ver"),
            (kExpectedHelperVer, "\tbuild=bad", "上次识别为未知版本 \(kExpectedHelperVer) (build 非法)")
        ]
        for c in cases {
            var d = DaemonLifecycleSession()
            check(d.beginInstall(openBattleNetOnReady: true), "R39(\(c.ver)) beginInstall")
            let p = d.applyInstallCompletion(ok: true, stderr: "")
            _ = d.handleVerifyTimeout(expectedGen: p.verifyGen)
            var ps = HelperProtocolSession()
            ps.resetForHandshake()
            if case .state(let st) = ps.ingestLine("READY\tpid=391\tsip=1\tdaemon=1\tver=\(c.ver)\(c.buildArg)\tenabled=1\tproto=2\tepoch=391\tcaps=inst_v1", now: t0, monoNow: 200.0).event {
                _ = d.applyReadyState(st)
            }
            d.handleDisconnect()
            d.handleReconnectAttemptFailed()
            let ind = d.disconnectedIndicatorsState(cachedLocalSIP: .allowed, installed: true)
            check(ind.statusText.contains(c.expectedSub) && ind.statusText.contains("上次安装校验超时"),
                  "R39(\(c.ver)\(c.buildArg)) disconnected notice prioritizes version & notes prior timeout: \(ind.statusText)")
        }

        // Contrast: live-connection verify timeout on SAME connection STILL preserves R31/R32 wake behavior, then clears on disconnect!
        var dLive = DaemonLifecycleSession()
        var pLive = HelperProtocolSession()
        check(dLive.beginInstall(openBattleNetOnReady: true), "R39 live beginInstall")
        let ipLive = dLive.applyInstallCompletion(ok: true, stderr: "")
        pLive.resetForHandshake()
        if case .state(let stR) = pLive.ingestLine("READY\tpid=392\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=392\tcaps=inst_v1", now: t0, monoNow: 300.0).event {
            _ = dLive.applyReadyState(stR)
        }
        _ = dLive.handleVerifyTimeout(expectedGen: ipLive.verifyGen)
        check(dLive.currentConnectionVerifyTimedOut && dLive.isNegotiationSyncTimedOut && dLive.controlsState(installed: true).primaryAction == .reinstall,
              "R39 live-connection timeout unlocks recovery immediately on same connection")
        if let stW = pLive.markWakeFromSleep() {
            _ = dLive.applyReadyState(stW)
            check(dLive.currentConnectionVerifyTimedOut && dLive.isNegotiationSyncTimedOut,
                  "R39 live-connection timeout survives wake on same connection")
        }
        dLive.handleDisconnect()
        check(!dLive.currentConnectionVerifyTimedOut && dLive.daemonHandshakeTimedOut,
              "R39 disconnect clears connection-scoped timeout while preserving session memory")
    }

    // R40 (P2): Stale manual Battle.net launch callback from Install #1 MUST NOT clear Install #2's pendingOpenBattleNet!
    do {
        var d = DaemonLifecycleSession()
        // Pre-install manual launch (txId == 0)
        let preTx = d.installTxId
        check(preTx == 0, "R40 initial installTxId == 0")

        // Install #1 starts and enters verify
        check(d.beginInstall(openBattleNetOnReady: true), "R40 install #1 begin")
        let tx1 = d.installTxId
        let p1 = d.applyInstallCompletion(ok: true, stderr: "")
        check(tx1 > 0 && d.pendingOpenBattleNet, "R40 install #1 armed")
        // Pre-install callback (tx=0) must NOT clear install #1
        check(!d.recordManualBattleNetLaunch(succeeded: true, capturedTxId: preTx) && d.pendingOpenBattleNet,
              "R40 pre-install callback tx=0 ignored")

        // Install #1 times out & disconnects while its manual launch callback (tx1) is still in flight
        _ = d.handleVerifyTimeout(expectedGen: p1.verifyGen)
        d.handleDisconnect()

        // Install #2 starts with openBattleNetOnReady=true
        check(d.beginInstall(openBattleNetOnReady: true), "R40 install #2 begin")
        let tx2 = d.installTxId
        check(tx2 != tx1 && tx2 > tx1, "R40 install #2 gets distinct monotonic installTxId")
        _ = d.applyInstallCompletion(ok: true, stderr: "")
        check(d.pendingOpenBattleNet, "R40 install #2 armed")

        // Delayed manual launch callback from Install #1 arrives during Install #2 verify!
        let consumed = d.recordManualBattleNetLaunch(succeeded: true, capturedTxId: tx1)
        check(!consumed && d.pendingOpenBattleNet,
              "R40 delayed tx1 callback MUST NOT clear Install #2's pendingOpenBattleNet")

        // Install #2 completes verification -> MUST still open Battle.net!
        var stOk = HelperState()
        stOk.phase = .ready; stOk.daemonMode = true; stOk.helperVersion = kExpectedHelperVer; stOk.helperBuild = kExpectedHelperBuild
        stOk.sipOK = true; stOk.negotiationState = .v2Ready; stOk.hasInstanceSnapshots = true; stOk.hasCompletedInitialScan = true
        let ready2 = d.applyReadyState(stOk)
        check(ready2.shouldOpenBattleNet && !d.pendingOpenBattleNet && !d.pendingDaemonVerify,
              "R40 install #2 still opens Battle.net after ignoring stale tx1 callback")
    }

    // R33-P3: Protected newer/unknown versions during wseq=0 initial-scan-pending MUST NOT suggest "/卸载"!
    do {
        let protVersions: [(ver: String, buildArg: String)] = [
            (futureHelperVersion, ""),
            (kExpectedHelperVer, "\tbuild=\(kExpectedHelperBuild + 1)"),
            ("weird-ver", ""),
            (kExpectedHelperVer, "\tbuild=abc")
        ]
        for pv in protVersions {
            var ps = HelperProtocolSession()
            var dm = DaemonLifecycleSession()
            ps.resetForHandshake()
            _ = ps.ingestLine("READY\tpid=41\tsip=1\tdaemon=1\tver=\(pv.ver)\(pv.buildArg)\tenabled=1\tproto=2\tepoch=410\tcaps=inst_v1", now: t0, monoNow: 400.0)
            _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=410\tcaps=inst_v1", now: t0, monoNow: 400.1)
            _ = ps.ingestLine("SNAP_BEGIN\tepoch=410\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 400.2)
            if case .state(let st0) = ps.ingestLine("SNAP_END\tepoch=410\tseq=1\tcount=0", now: t0, monoNow: 400.2).event {
                _ = dm.applyReadyState(st0)
            }
            let ctl = dm.controlsState(installed: true)
            let copy = dm.initialScanPendingStatusText(controls: ctl)
            check(ctl.primaryAction == .newerDaemon && ctl.menuUninstallHidden &&
                  copy.contains("重新连接后台") && !copy.contains("卸载"),
                  "R33-P3(\(pv.ver)\(pv.buildArg)) omits 卸载 when protected: \(copy)")
        }
        // Matching version keeps both 重新连接后台 and 卸载
        var dmMatch = DaemonLifecycleSession()
        var stMatch = HelperState()
        stMatch.phase = .ready; stMatch.daemonMode = true; stMatch.helperVersion = kExpectedHelperVer; stMatch.helperBuild = kExpectedHelperBuild
        stMatch.sipOK = true; stMatch.negotiationState = .v2Ready; stMatch.hasInstanceSnapshots = true; stMatch.hasCompletedInitialScan = false
        _ = dmMatch.applyReadyState(stMatch)
        let ctlMatch = dmMatch.controlsState(installed: true)
        let copyMatch = dmMatch.initialScanPendingStatusText(controls: ctlMatch)
        check(ctlMatch.primaryAction == .uninstall && copyMatch.contains("重新连接后台") && copyMatch.contains("卸载"),
              "R33-P3 matching version retains both actions: \(copyMatch)")
    }

    // R36-P3: Four-state Diagnostics accuracy (uninstalled disconnected, installed disconnected, negotiatingV2 pre-snapshot, post-first-snapshot)
    do {
        // 1. Disconnected & uninstalled
        let dUninst = DiagnosticsBuilder.buildReport(
            state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: false,
            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
            localBattleNetRunning: true, now: t0, timeZone: utc
        )
        check(dUninst.contains("Summary: 后台服务未连接（未安装），请点击右下角「安装后台服务」") &&
              dUninst.contains("Battle.net (local): running") && !dUninst.contains("stale=no"),
              "R36-P3(1) uninstalled disconnected summary & facts: \(dUninst)")

        // 2. Disconnected & installed with same-SemVer newer build last_seen
        let dInst = DiagnosticsBuilder.buildReport(
            state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true,
            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
            localBattleNetRunning: false,
            lastSeenHelperVersion: kExpectedHelperVer,
            lastSeenHelperBuildState: .valid(kExpectedHelperBuild + 1),
            lastSeenVersionRelation: .newer,
            now: t0, timeZone: utc
        )
        check(dInst.contains("Summary: 后台服务未连接（已安装），可点击「重装后台服务」或在菜单栏卸载") &&
              !dInst.contains("请点击右下角「安装后台服务」") &&
              dInst.contains("last_seen=\(kExpectedHelperVer) build=\(kExpectedHelperBuild + 1) (newer)"),
              "R36-P3(2) installed disconnected summary matches reinstall & includes build: \(dInst)")

        // 3. Connected in negotiatingV2 (READY + HELLO_OK only; no business snapshot yet!)
        var ps = HelperProtocolSession()
        ps.resetForHandshake()
        _ = ps.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=420\tcaps=inst_v1", now: t0, monoNow: 500.0)
        _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=420\tcaps=inst_v1", now: t0, monoNow: 500.1)
        let dNeg = DiagnosticsBuilder.buildReport(
            state: ps.state, cachedLocalSIP: .allowed, daemonInstalled: true,
            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
            localBattleNetRunning: true, now: t0, timeZone: utc
        )
        check(dNeg.contains("SIP Debug: allowed (helper_ready) | Enabled: on (ready) | Battle.net (local, awaiting first snapshot): running") &&
              !dNeg.contains("Battle.net (helper): stopped") &&
              dNeg.contains("Freshness: awaiting_first_snapshot | initial_sync_timed_out=no | wseq=none") &&
              !dNeg.contains("stale=no"),
              "R36-P3(3) negotiatingV2 never claims helper bnet=stopped or stale=no: \(dNeg)")

        // 4. Post-first-snapshot (v2Ready + hasInstanceSnapshots)
        _ = ps.ingestLine("SNAP_BEGIN\tepoch=420\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 501.0)
        _ = ps.ingestLine("SNAP_END\tepoch=420\tseq=1\tcount=0", now: t0.addingTimeInterval(1), monoNow: 501.0)
        let dPost = DiagnosticsBuilder.buildReport(
            state: ps.state, cachedLocalSIP: .allowed, daemonInstalled: true,
            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
            localBattleNetRunning: false, now: t0.addingTimeInterval(1), timeZone: utc
        )
        check(dPost.contains("SIP Debug: allowed (helper) | Enabled: on | Battle.net (helper): running") &&
              dPost.contains("Freshness: stale=no | wseq=1 | wage_ms=5"),
              "R36-P3(4) post-first-snapshot reports live helper facts: \(dPost)")
    }

    print("  [OK] R38-R40 + R33-P3 + R36-P3 (toggle confirmation, timeout scope, cross-tx launch, protected wseq=0 copy, 4-state diag) passed")
}

func testR38V2R41R42AndUnifiedGates() {
    let t0 = Date(timeIntervalSince1970: 1_700_500_000)
    let utc = TimeZone(secondsFromGMT: 0)!

    // 1. R38 (P2): Menu/Panel rapid double-flip (from BOTH ON and OFF) + pre-request priorPing MUST NOT prematurely confirm!
    do {
        for startEnabled in [true, false] {
            var proto = HelperProtocolSession()
            var tf = ToggleFeedbackSession()
            let startEnInt = startEnabled ? 1 : 0
            let flipEnInt = startEnabled ? 0 : 1
            let ep: UInt64 = startEnabled ? 501 : 502

            proto.resetForHandshake()
            _ = proto.ingestLine("READY\tpid=50\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=\(startEnInt)\tproto=2\tepoch=\(ep)\tcaps=inst_v1", now: t0, monoNow: 10.0)
            _ = proto.ingestLine("HELLO_OK\tproto=2\tepoch=\(ep)\tcaps=inst_v1", now: t0, monoNow: 10.1)
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=\(ep)\tseq=2\tcount=1\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(startEnInt)\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 10.2)
            _ = proto.ingestLine("INST\tepoch=\(ep)\tseq=2\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700499900\tconfirm_ts=1700499901", now: t0, monoNow: 10.2)
            _ = proto.ingestLine("SNAP_END\tepoch=\(ep)\tseq=2\tcount=1", now: t0, monoNow: 10.2)

            // Rapid menu/panel flip #1 (no reply yet)
            let target1 = tf.nextToggleTarget(confirmedEnabled: proto.state.enabled)
            check(target1 == !startEnabled, "R38(\(startEnabled)) flip #1 targets \(!startEnabled)")
            guard let req1 = tf.beginToggle(target: target1, currentState: proto.state) else { check(false, "R38 req1"); return }
            check(req1.commands == ["ENABLED\t\(flipEnInt)", "STATUS"], "R38(\(startEnabled)) flip #1 sends ENABLED \(flipEnInt) + STATUS")

            // Rapid menu/panel flip #2 BEFORE reply arrives -> MUST invert desiredTarget back to startEnabled (NOT duplicate target1!),
            // and MUST NOT send a competing wire command yet!
            let target2 = tf.nextToggleTarget(confirmedEnabled: proto.state.enabled)
            check(target2 == startEnabled, "R38(\(startEnabled)) flip #2 via menu/panel reverses back to \(startEnabled)")
            guard let req2 = tf.beginToggle(target: target2, currentState: proto.state) else { check(false, "R38 req2"); return }
            check(req2.commands.isEmpty && (req2.bannerText?.contains(startEnabled ? "正在开启" : "正在暂停") == true),
                  "R38(\(startEnabled)) flip #2 coalesces desiredTarget cleanly with 0 competing wire send")

            // Pre-request priorPing arrives (seq=3, enabled=startEnInt) -> MUST NOT prematurely declare confirmed!
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=\(ep)\tseq=3\tcount=1\tcap_trunc=0\twseq=2\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(startEnInt)\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(0.1), monoNow: 10.3)
            _ = proto.ingestLine("INST\tepoch=\(ep)\tseq=3\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700499900\tconfirm_ts=1700499901", now: t0.addingTimeInterval(0.1), monoNow: 10.3)
            _ = proto.ingestLine("SNAP_END\tepoch=\(ep)\tseq=3\tcount=1", now: t0.addingTimeInterval(0.1), monoNow: 10.3)
            let pPing = tf.applyAuthoritativeState(proto.state)
            check(pPing.scheduleAutoDismissSeq == nil && pPing.outgoingCommands.isEmpty &&
                  (pPing.bannerText?.contains(startEnabled ? "正在开启" : "正在暂停") == true) &&
                  !(pPing.bannerText?.contains(startEnabled ? "已开启" : "已暂停") == true),
                  "R38(\(startEnabled)) pre-request priorPing MUST NOT prematurely confirm reversed target: \(String(describing: pPing.bannerText))")

            // Now flip #1 lands on daemon (seq=4, enabled=flipEnInt) -> dispatches follow-up ENABLED startEnInt + STATUS!
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=\(ep)\tseq=4\tcount=1\tcap_trunc=0\twseq=3\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(flipEnInt)\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(0.2), monoNow: 10.4)
            _ = proto.ingestLine("INST\tepoch=\(ep)\tseq=4\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700499900\tconfirm_ts=1700499901", now: t0.addingTimeInterval(0.2), monoNow: 10.4)
            _ = proto.ingestLine("SNAP_END\tepoch=\(ep)\tseq=4\tcount=1", now: t0.addingTimeInterval(0.2), monoNow: 10.4)
            let pFlip1 = tf.applyAuthoritativeState(proto.state)
            check(pFlip1.outgoingCommands == ["ENABLED\t\(startEnInt)", "STATUS"] &&
                  pFlip1.schedulePendingTimeoutSeq != nil &&
                  pFlip1.scheduleAutoDismissSeq == nil &&
                  (pFlip1.bannerText?.contains(startEnabled ? "正在开启" : "正在暂停") == true),
                  "R38(\(startEnabled)) landing of flip #1 dispatches follow-up command with fresh timeout seq")

            // Leftover STATUS from flip #1 (seq=5, enabled=flipEnInt) -> stays pending waiting for flip #2
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=\(ep)\tseq=5\tcount=1\tcap_trunc=0\twseq=3\twage_ms=3\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(flipEnInt)\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(0.25), monoNow: 10.45)
            _ = proto.ingestLine("INST\tepoch=\(ep)\tseq=5\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700499900\tconfirm_ts=1700499901", now: t0.addingTimeInterval(0.25), monoNow: 10.45)
            _ = proto.ingestLine("SNAP_END\tepoch=\(ep)\tseq=5\tcount=1", now: t0.addingTimeInterval(0.25), monoNow: 10.45)
            let pLeftover = tf.applyAuthoritativeState(proto.state)
            check(pLeftover.scheduleAutoDismissSeq == nil && pLeftover.outgoingCommands.isEmpty,
                  "R38(\(startEnabled)) leftover flip #1 STATUS does not falsely confirm flip #2")

            // Flip #2 lands on daemon (seq=6, enabled=startEnInt) -> NOW confirms final state cleanly!
            _ = proto.ingestLine("SNAP_BEGIN\tepoch=\(ep)\tseq=6\tcount=1\tcap_trunc=0\twseq=4\twage_ms=2\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(startEnInt)\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(0.3), monoNow: 10.5)
            _ = proto.ingestLine("INST\tepoch=\(ep)\tseq=6\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=0\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700499900\tconfirm_ts=1700499901", now: t0.addingTimeInterval(0.3), monoNow: 10.5)
            _ = proto.ingestLine("SNAP_END\tepoch=\(ep)\tseq=6\tcount=1", now: t0.addingTimeInterval(0.3), monoNow: 10.5)
            let pDone = tf.applyAuthoritativeState(proto.state)
            check(pDone.scheduleAutoDismissSeq == pFlip1.schedulePendingTimeoutSeq &&
                  pDone.outgoingCommands.isEmpty &&
                  (pDone.bannerText?.contains(startEnabled ? "已开启：" : "已暂停：") == true) &&
                  proto.state.enabled == startEnabled,
                  "R38(\(startEnabled)) flip #2 reply confirms final banner matching daemon state: \(String(describing: pDone.bannerText))")
        }

        // Triple rapid flip (ON -> false -> true -> false before any reply) coalesces into ONE round trip!
        var st3 = HelperState()
        st3.phase = .ready; st3.daemonMode = true; st3.helperVersion = kExpectedHelperVer; st3.helperBuild = kExpectedHelperBuild
        st3.sipOK = true; st3.enabled = true; st3.gameRunning = true; st3.negotiationState = .v2Ready
        st3.hasInstanceSnapshots = true; st3.hasCompletedInitialScan = true; st3.serverEpoch = 503; st3.snapshotSeq = 1; st3.peerSnapshotCount = 1
        var tf3 = ToggleFeedbackSession()
        let f1 = tf3.nextToggleTarget(confirmedEnabled: st3.enabled)
        _ = tf3.beginToggle(target: f1, currentState: st3) // false
        let f2 = tf3.nextToggleTarget(confirmedEnabled: st3.enabled)
        let r2 = tf3.beginToggle(target: f2, currentState: st3) // true
        let f3 = tf3.nextToggleTarget(confirmedEnabled: st3.enabled)
        let r3 = tf3.beginToggle(target: f3, currentState: st3) // false
        check(f1 == false && f2 == true && f3 == false && r2?.commands.isEmpty == true && r3?.commands.isEmpty == true,
              "R38 triple flip alternates false -> true -> false with 0 extra wire sends")
        var st3Done = st3; st3Done.enabled = false; st3Done.snapshotSeq = 2; st3Done.peerSnapshotCount = 2
        let p3 = tf3.applyAuthoritativeState(st3Done)
        check(p3.outgoingCommands.isEmpty && p3.scheduleAutoDismissSeq == r3?.pendingSeq && (p3.bannerText?.contains("已暂停：") == true),
              "R38 triple flip finishes in single round trip once ENABLED 0 lands")
    }

    // 2. R41 (P2) + beginUninstall Hardening + v1 Pre-STATE Toggle Symmetry: Unified read-only & action matrix
    do {
        func makeV2Ready(ver: String, buildArg: String, epoch: UInt64) -> HelperState {
            var ps = HelperProtocolSession()
            ps.resetForHandshake()
            _ = ps.ingestLine("READY\tpid=60\tsip=1\tdaemon=1\tver=\(ver)\(buildArg)\tenabled=1\tproto=2\tepoch=\(epoch)\tcaps=inst_v1", now: t0, monoNow: 100.0)
            _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=\(epoch)\tcaps=inst_v1", now: t0, monoNow: 100.1)
            _ = ps.ingestLine("SNAP_BEGIN\tepoch=\(epoch)\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 100.2)
            _ = ps.ingestLine("SNAP_END\tepoch=\(epoch)\tseq=1\tcount=0", now: t0, monoNow: 100.2)
            return ps.state
        }
        func makeIncompatible(ver: String, buildArg: String, epoch: UInt64) -> HelperState {
            var ps = HelperProtocolSession()
            ps.resetForHandshake()
            _ = ps.ingestLine("READY\tpid=61\tsip=1\tdaemon=1\tver=\(ver)\(buildArg)\tenabled=1\tproto=3\tepoch=\(epoch)\tcaps=inst_v2", now: t0, monoNow: 110.0)
            _ = ps.ingestLine("HELLO_ERR\treason=unsupported_proto\tmin_proto=3\tmax_proto=3", now: t0, monoNow: 110.1)
            return ps.state
        }

        // Compatible older build (kExpectedHelperBuild - 1) -> toggle ON, .update + uninstall, install & uninstall accepted
        var dOldOk = DaemonLifecycleSession()
        _ = dOldOk.applyReadyState(makeV2Ready(ver: kExpectedHelperVer, buildArg: "\tbuild=\(kExpectedHelperBuild - 1)", epoch: 601))
        let ctlOldOk = dOldOk.controlsState(installed: true)
        check(dOldOk.latestState.isControlsEnabled && ctlOldOk.primaryAction == .update && !ctlOldOk.menuUninstallHidden &&
              dOldOk.canStartInstall && dOldOk.canStartUninstall,
              "R41 compatible older build remains upgradeable & uninstallable")

        // Incompatible older build, older SemVer (2.4.7), missing build, current build, newer build, unknown -> ALL STRICT READ-ONLY!
        let incompCases: [(String, String, UInt64)] = [
            (kExpectedHelperVer, "\tbuild=\(kExpectedHelperBuild - 1)", 602),
            ("2.4.7", "", 603),
            (kExpectedHelperVer, "", 604),
            (kExpectedHelperVer, "\tbuild=\(kExpectedHelperBuild)", 605),
            (kExpectedHelperVer, "\tbuild=\(kExpectedHelperBuild + 1)", 606),
            ("weird-ver", "", 607)
        ]
        for (ver, barg, ep) in incompCases {
            var d = DaemonLifecycleSession()
            _ = d.applyReadyState(makeIncompatible(ver: ver, buildArg: barg, epoch: ep))
            let ctl = d.controlsState(installed: true)
            check(!d.latestState.isControlsEnabled &&
                  ctl.primaryAction == .newerDaemon && !ctl.buttonEnabled && ctl.menuUninstallHidden &&
                  !d.beginInstall(openBattleNetOnReady: false) && !d.beginUninstall(),
                  "R41 incompatible (\(ver)\(barg)) MUST reject toggle, UI controls, beginInstall & beginUninstall: \(ctl)")
            // True disconnect unlocks deliberate repair (.reinstall + uninstall)
            d.handleDisconnect()
            let ctlDisc = d.controlsState(installed: true)
            check(ctlDisc.primaryAction == .reinstall && ctlDisc.buttonEnabled && !ctlDisc.menuUninstallHidden &&
                  d.canStartInstall && d.canStartUninstall,
                  "R41(\(ver)\(barg)) true disconnect restores deliberate reinstall & uninstall")
        }

        // Compatible newer build / SemVer & unknown -> beginUninstall() ALSO rejected directly on state machine!
        for (ver, barg, ep, expectToggle) in [
            (kExpectedHelperVer, "\tbuild=\(kExpectedHelperBuild + 1)", UInt64(608), true),
            (futureHelperVersion, "", UInt64(609), true),
            ("weird-ver", "", UInt64(610), false),
            (kExpectedHelperVer, "\tbuild=abc", UInt64(611), false)
        ] {
            var d = DaemonLifecycleSession()
            _ = d.applyReadyState(makeV2Ready(ver: ver, buildArg: barg, epoch: ep))
            let ctl = d.controlsState(installed: true)
            check(d.latestState.isControlsEnabled == expectToggle &&
                  ctl.primaryAction == .newerDaemon && ctl.menuUninstallHidden &&
                  !d.beginInstall(openBattleNetOnReady: false) && !d.beginUninstall(),
                  "R41 hardening (\(ver)\(barg)) rejects direct beginInstall & beginUninstall")
        }

        // v1 (2.4.7) pre-STATE vs post-STATE toggle symmetry
        var psV1 = HelperProtocolSession()
        psV1.resetForHandshake()
        _ = psV1.ingestLine("READY\tpid=62\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0, monoNow: 120.0)
        check(psV1.state.negotiationState == .v1Settled && !psV1.state.hasReceivedLegacyState &&
              !psV1.state.isControlsEnabled && !psV1.state.hasAuthoritativeHelperBattleNet,
              "v1 READY before first STATE keeps toggle disabled & bnet non-authoritative")
        _ = psV1.ingestLine("STATE\tsip=1\tbnet=1\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tenabled=1", now: t0, monoNow: 120.1)
        check(psV1.state.isControlsEnabled && psV1.state.hasAuthoritativeHelperBattleNet && psV1.state.bnetRunning,
              "v1 after valid STATE enables toggle & trusts helper bnet")
    }

    // 3. R42 (P3): Battle.net source across pre-snapshot, wseq=0 (initial scan pending), and post-initial-scan
    do {
        var ps = HelperProtocolSession()
        ps.resetForHandshake()
        _ = ps.ingestLine("READY\tpid=63\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=630\tcaps=inst_v1", now: t0, monoNow: 200.0)
        _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=630\tcaps=inst_v1", now: t0, monoNow: 200.1)
        check(!ps.state.hasAuthoritativeHelperBattleNet, "R42 Stage 1 negotiatingV2 uses local bnet")

        // Stage 2: Full snapshot wseq=0, wage_ms=-1, bnet=0 (helper default!) while local Battle.net is running / stopped / unknown
        _ = ps.ingestLine("SNAP_BEGIN\tepoch=630\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 200.2)
        _ = ps.ingestLine("SNAP_END\tepoch=630\tseq=1\tcount=0", now: t0, monoNow: 200.2)
        check(!ps.state.hasAuthoritativeHelperBattleNet, "R42 Stage 2 wseq=0 keeps bnet non-authoritative (no button flicker!)")
        let hintWait = StatusFormatter.bottomHint(ps.state)
        check(hintWait.text.contains("首次进程扫描") && !hintWait.text.contains("战网未运行"),
              "R42 Stage 2 wseq=0 bottomHint does not falsely claim 战网未运行: \(hintWait.text)")
        for (localOpt, expStr) in [(true as Bool?, "running"), (false as Bool?, "stopped"), (nil as Bool?, "unknown")] {
            let dWait = DiagnosticsBuilder.buildReport(
                state: ps.state, cachedLocalSIP: .allowed, daemonInstalled: true,
                macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                localBattleNetRunning: localOpt, now: t0, timeZone: utc
            )
            check(dWait.contains("Battle.net (local, awaiting initial scan): \(expStr)") &&
                  !dWait.contains("Battle.net (helper): stopped"),
                  "R42 Stage 2 wseq=0 diag (local=\(String(describing: localOpt))) labels local awaiting initial scan: \(dWait)")
        }

        // Stage 3: wseq=1 first scan completes -> trusts helper even when local differs (both bnet=1 and bnet=0!)
        _ = ps.ingestLine("SNAP_BEGIN\tepoch=630\tseq=2\tcount=0\tcap_trunc=0\twseq=1\twage_ms=3\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 201.0)
        _ = ps.ingestLine("SNAP_END\tepoch=630\tseq=2\tcount=0", now: t0.addingTimeInterval(1), monoNow: 201.0)
        check(ps.state.hasAuthoritativeHelperBattleNet, "R42 Stage 3 wseq=1 trusts helper bnet")
        let dExited = DiagnosticsBuilder.buildReport(
            state: ps.state, cachedLocalSIP: .allowed, daemonInstalled: true,
            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
            localBattleNetRunning: true, now: t0.addingTimeInterval(1), timeZone: utc
        )
        check(dExited.contains("Battle.net (helper): stopped"),
              "R42 Stage 3 post-first-scan respects helper stopped even if local=true: \(dExited)")
    }

    // 4. R33-P3 Adjacent Busy Case (verify + wseq=0 + wake) & AppKit validateTrayMenuItem(reconnectItem:)
    do {
        final class ReconnectMenuHost: DaemonMaintenanceHost {
            var daemonSession = DaemonLifecycleSession()
            var isHelperSocketOpen = true
            func isDaemonInstalled() -> Bool { true }
            func appendMaintenanceLog(_ message: String) {}
            func applyDaemonControls(_ controls: DaemonControlsState) {}
            func renderDisconnectedLocalIndicators() {}
        }
        let host = ReconnectMenuHost()
        let mEnable = NSMenuItem(title: "启用反和谐", action: nil, keyEquivalent: "")
        let mDaemon = NSMenuItem(title: "维护", action: nil, keyEquivalent: "")
        let mUninst = NSMenuItem(title: "卸载", action: nil, keyEquivalent: "")
        let mReconn = NSMenuItem(title: "重新连接后台", action: nil, keyEquivalent: "")

        check(host.daemonSession.beginInstall(openBattleNetOnReady: true), "R33-busy beginInstall")
        let ip = host.daemonSession.applyInstallCompletion(ok: true, stderr: "")
        var ps = HelperProtocolSession()
        ps.resetForHandshake()
        _ = ps.ingestLine("READY\tpid=64\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=640\tcaps=inst_v1", now: t0, monoNow: 300.0)
        _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=640\tcaps=inst_v1", now: t0, monoNow: 300.1)
        _ = ps.ingestLine("SNAP_BEGIN\tepoch=640\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 300.2)
        if case .state(let st0) = ps.ingestLine("SNAP_END\tepoch=640\tseq=1\tcount=0", now: t0, monoNow: 300.2).event {
            _ = host.daemonSession.applyReadyState(st0)
        }
        // Wake happens BEFORE 5s verify expires!
        if let stWake = ps.markWakeFromSleep() {
            _ = host.daemonSession.applyReadyState(stWake)
        }
        let ctlBusy = host.daemonSession.controlsState(installed: true)
        let copyBusy = host.daemonSession.initialScanPendingStatusText(controls: ctlBusy)
        let validBusy = host.validateTrayMenuItem(mReconn, enableItem: mEnable, daemonItem: mDaemon, uninstallItem: mUninst, reconnectItem: mReconn)
        check(ctlBusy.primaryAction == .busy && !host.daemonSession.canExecuteTrayReconnect &&
              !validBusy && mReconn.isHidden &&
              !copyBusy.contains("重新连接") && !copyBusy.contains("卸载"),
              "R33-P3 busy verify + wseq=0 + wake hides reconnect item & omits unavailable actions: \(copyBusy)")

        // Once 5s verify timer expires, reconnect & uninstall become available and copy matches!
        _ = host.daemonSession.handleVerifyTimeout(expectedGen: ip.verifyGen)
        let ctlAfter = host.daemonSession.controlsState(installed: true)
        let copyAfter = host.daemonSession.initialScanPendingStatusText(controls: ctlAfter)
        let validAfter = host.validateTrayMenuItem(mReconn, enableItem: mEnable, daemonItem: mDaemon, uninstallItem: mUninst, reconnectItem: mReconn)
        check(ctlAfter.primaryAction == .uninstall && host.daemonSession.canExecuteTrayReconnect &&
              validAfter && !mReconn.isHidden &&
              copyAfter.contains("重新连接后台") && copyAfter.contains("卸载"),
              "R33-P3 after 5s timeout unlocks reconnect & uninstall cleanly: \(copyAfter)")
    }

    // 5. R39 Empty-ver + valid-build diagnostics parity
    do {
        var ps = HelperProtocolSession()
        var dm = DaemonLifecycleSession()
        ps.resetForHandshake()
        if case .state(let st) = ps.ingestLine("READY\tpid=65\tsip=1\tdaemon=1\tver=\tbuild=\(kExpectedHelperBuild + 1)\tenabled=1", now: t0, monoNow: 400.0).event {
            _ = dm.applyReadyState(st)
        }
        dm.handleDisconnect()
        let ind = dm.disconnectedIndicatorsState(cachedLocalSIP: .allowed, installed: true)
        let diag = DiagnosticsBuilder.buildReport(
            state: dm.latestState, cachedLocalSIP: .allowed, daemonInstalled: true,
            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
            localBattleNetRunning: false,
            lastSeenHelperVersion: dm.lastSeenHelperVersion,
            lastSeenHelperBuildState: dm.hasSeenReadyDaemon ? dm.lastSeenHelperBuildState : nil,
            lastSeenVersionRelation: dm.hasSeenReadyDaemon ? dm.lastSeenVersionRelation : nil,
            now: t0, timeZone: utc
        )
        check(ind.statusText.contains("未知版本 未知 (build \(kExpectedHelperBuild + 1))") &&
              diag.contains("last_seen=unknown_empty build=\(kExpectedHelperBuild + 1) (unknown)"),
              "R39 empty-ver + valid-build preserved in BOTH UI indicator and diagnostics: ind=\(ind.statusText), diag=\(diag)")
    }

    // 6. R43 (P3): Bottom hint consistency (v1 READY pre-STATE enabled on/off, unknown/empty/malformed build paused, compatible newer control)
    do {
        // Sample 1: v1 (2.4.7) READY before first STATE (both enabled=1 and enabled=0) -> waiting hint (NEVER "战网未运行" or "开启右侧开关")
        for enInt in [1, 0] {
            var ps = HelperProtocolSession()
            ps.resetForHandshake()
            _ = ps.ingestLine("READY\tpid=70\tsip=1\tdaemon=1\tver=2.4.7\tenabled=\(enInt)", now: t0, monoNow: 500.0)
            let h = StatusFormatter.bottomHint(ps.state)
            check(h.text.contains("等待首份业务状态") && !h.text.contains("战网未运行") && !h.text.contains("开启右侧开关"),
                  "R43 v1 READY pre-STATE (enabled=\(enInt)) gives honest waiting hint: \(h.text)")
            // Once first STATE arrives with enabled=0, switch IS enabled and hint may recommend toggling
            _ = ps.ingestLine("STATE\tsip=1\tbnet=1\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=paused\tenabled=0", now: t0, monoNow: 500.1)
            let hAfter = StatusFormatter.bottomHint(ps.state)
            check(ps.state.isControlsEnabled && hAfter.text.contains("开启右侧开关"),
                  "R43 v1 post-STATE paused allows toggling hint: \(hAfter.text)")
        }

        // Sample 2: Unknown / empty / malformed-build daemon in paused state -> strict read-only hint (NEVER "开启右侧开关")
        let badHints: [(String, String)] = [
            ("weird-ver", ""),
            ("", "\tbuild=\(kExpectedHelperBuild)"),
            (kExpectedHelperVer, "\tbuild=abc")
        ]
        for (ver, barg) in badHints {
            var ps = HelperProtocolSession()
            ps.resetForHandshake()
            _ = ps.ingestLine("READY\tpid=71\tsip=1\tdaemon=1\tver=\(ver)\(barg)\tenabled=0\tproto=2\tepoch=710\tcaps=inst_v1", now: t0, monoNow: 510.0)
            _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=710\tcaps=inst_v1", now: t0, monoNow: 510.1)
            _ = ps.ingestLine("SNAP_BEGIN\tepoch=710\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=paused\tfstate=idle\trstate=idle\tenabled=0\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 510.2)
            _ = ps.ingestLine("SNAP_END\tepoch=710\tseq=1\tcount=0", now: t0, monoNow: 510.2)
            let h = StatusFormatter.bottomHint(ps.state)
            check(!ps.state.isControlsEnabled && h.text.contains("只读保护") && !h.text.contains("开启右侧开关"),
                  "R43 unknown/malformed paused (\(ver)\(barg)) never recommends disabled switch: \(h.text)")
        }

        // Control: Compatible newer daemon post-first-scan paused -> controls enabled, toggle hint allowed
        var psNew = HelperProtocolSession()
        psNew.resetForHandshake()
        _ = psNew.ingestLine("READY\tpid=72\tsip=1\tdaemon=1\tver=\(futureHelperVersion)\tenabled=0\tproto=2\tepoch=720\tcaps=inst_v1", now: t0, monoNow: 520.0)
        _ = psNew.ingestLine("HELLO_OK\tproto=2\tepoch=720\tcaps=inst_v1", now: t0, monoNow: 520.1)
        _ = psNew.ingestLine("SNAP_BEGIN\tepoch=720\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=paused\tfstate=idle\trstate=idle\tenabled=0\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 520.2)
        _ = psNew.ingestLine("SNAP_END\tepoch=720\tseq=1\tcount=0", now: t0, monoNow: 520.2)
        let hNew = StatusFormatter.bottomHint(psNew.state)
        check(psNew.state.isControlsEnabled && hNew.text.contains("开启右侧开关"),
              "R43 compatible newer daemon post-first-scan keeps toggle hint: \(hNew.text)")
    }

    // 7. R38 Supplementary: 3s timeout with queued reverse intent warns unsent switch & preserves retry hint on late contradicting reply
    do {
        var st = HelperState()
        st.phase = .ready; st.daemonMode = true; st.helperVersion = kExpectedHelperVer; st.helperBuild = kExpectedHelperBuild
        st.sipOK = true; st.enabled = true; st.gameRunning = true; st.negotiationState = .v2Ready
        st.hasInstanceSnapshots = true; st.hasCompletedInitialScan = true; st.serverEpoch = 730; st.snapshotSeq = 1; st.peerSnapshotCount = 1

        var tf = ToggleFeedbackSession()
        _ = tf.beginToggle(target: false, currentState: st)
        guard let reqRev = tf.beginToggle(target: true, currentState: st) else { check(false, "R38-tmo reqRev"); return }
        guard let tmo = tf.handlePendingTimeout(expectedSeq: reqRev.pendingSeq, currentState: st) else { check(false, "R38-tmo expected timeout"); return }
        check(tmo.bannerText?.contains("最后一次切换尚未发送") == true,
              "R38-tmo warns that queued reverse switch was not sent: \(String(describing: tmo.bannerText))")

        // Late contradicting pause reply arrives -> keeps explicit retry banner visible until user acts!
        var stLatePause = st; stLatePause.enabled = false; stLatePause.snapshotSeq = 2; stLatePause.peerSnapshotCount = 2
        let pLate = tf.applyAuthoritativeState(stLatePause)
        check(pLate.scheduleAutoDismissSeq == nil && (pLate.bannerText?.contains("收到延迟回复") == true) && (pLate.bannerText?.contains("重新开启") == true),
              "R38-tmo late contradicting reply keeps visible retry hint: \(String(describing: pLate.bannerText))")
        // Stale auto-dismiss timer MUST NOT wipe .lateMismatch
        check(!tf.handleAutoDismiss(expectedSeq: reqRev.pendingSeq) && tf.bannerText != nil,
              "R38-tmo auto-dismiss does not wipe lateMismatch retry hint")

        // User clicks toggle once -> nextToggleTarget(false) == true -> sends ENABLED 1 & confirms cleanly!
        let nextT = tf.nextToggleTarget(confirmedEnabled: stLatePause.enabled)
        check(nextT == true, "R38-tmo nextToggleTarget recovers expected true")
        guard let reqRetry = tf.beginToggle(target: nextT, currentState: stLatePause) else { check(false, "R38-tmo retry"); return }
        check(reqRetry.commands == ["ENABLED\t1", "STATUS"], "R38-tmo retry sends ENABLED 1 + STATUS")
        var stRecovered = stLatePause; stRecovered.enabled = true; stRecovered.snapshotSeq = 3; stRecovered.peerSnapshotCount = 3
        let pRec = tf.applyAuthoritativeState(stRecovered)
        check(pRec.bannerText?.contains("已开启：") == true && pRec.scheduleAutoDismissSeq == reqRetry.pendingSeq,
              "R38-tmo user retry recovers & confirms cleanly")
    }

    // 8. Gate 3 UX Polish: Zero-bounce toggle height stability (0.0pt height delta across ON/pending/OFF/confirmed/timeout/lateMismatch)
    //    and natural Chinese counter copy ("2 个已验证", "2 个已生效")
    do {
        _ = NSApplication.shared
        let vm = PatcherViewModel()
        vm.maxWindowHeight = 680
        var stIdle = HelperState()
        stIdle.phase = .ready; stIdle.daemonMode = true; stIdle.helperVersion = kExpectedHelperVer; stIdle.helperBuild = kExpectedHelperBuild
        stIdle.sipOK = true; stIdle.bnetRunning = true; stIdle.enabled = true; stIdle.negotiationState = .v2Ready
        stIdle.hasInstanceSnapshots = true; stIdle.hasCompletedInitialScan = true
        vm.state = stIdle
        vm.statusText = StatusFormatter.format(stIdle).text
        vm.hintText = StatusFormatter.bottomHint(stIdle).text

        let host = NSHostingView(rootView: ControlCenterView(model: vm))
        host.frame = NSRect(x: 0, y: 0, width: 444, height: 680)
        func measureHeight() -> CGFloat {
            host.layoutSubtreeIfNeeded()
            return ceil(host.fittingSize.height)
        }
        let hOn = measureHeight()
        vm.togglePendingLabel = "暂停中…"
        let hPendingInline = measureHeight()
        vm.toggleFeedback = "正在暂停反和谐，等待后台确认…"
        let hPendingBanner = measureHeight()
        vm.togglePendingLabel = nil
        vm.toggleFeedback = "已暂停：仅影响后台此后新识别的游戏窗口（已接管窗口保持现状）"
        stIdle.enabled = false; vm.state = stIdle
        vm.statusText = StatusFormatter.format(stIdle).text
        vm.hintText = StatusFormatter.bottomHint(stIdle).text
        let hConfirmedOff = measureHeight()
        vm.toggleFeedback = "收到延迟回复：当前已暂停，请重新开启反和谐以恢复预期状态"
        let hLateMismatch = measureHeight()
        vm.toggleFeedback = nil
        let hOffClean = measureHeight()
        check(abs(hOn - hPendingInline) < 0.5 &&
              abs(hOn - hPendingBanner) < 0.5 &&
              abs(hOn - hConfirmedOff) < 0.5 &&
              abs(hOn - hLateMismatch) < 0.5 &&
              abs(hOn - hOffClean) < 0.5,
              "Gate3 zero-bounce toggle heights must match (hOn=\(hOn), hPI=\(hPendingInline), hPB=\(hPendingBanner), hCO=\(hConfirmedOff), hLM=\(hLateMismatch), hOC=\(hOffClean))")

        // Verify cross-flavor 2+2 natural Chinese counter copy
        var stQuad = stIdle; stQuad.enabled = true; stQuad.gameRunning = true; stQuad.procCount = 4
        stQuad.instances = [
            HelperInstanceState(id: 1, flavor: "forever", state: "active", needRestart: false, restartReason: "none", persisted: false, firstEffect: "verified", retailPatch: nil, retailCoverage: "na", retailStability: "na", launchEpoch: 1700500000, confirmEpoch: 1700500001),
            HelperInstanceState(id: 2, flavor: "forever", state: "active", needRestart: false, restartReason: "none", persisted: false, firstEffect: "verified", retailPatch: nil, retailCoverage: "na", retailStability: "na", launchEpoch: 1700500002, confirmEpoch: 1700500003),
            HelperInstanceState(id: 3, flavor: "retail", state: "active", needRestart: false, restartReason: "none", persisted: false, firstEffect: "verified", retailPatch: 6, retailCoverage: "partial", retailStability: "pending", launchEpoch: 1700500004, confirmEpoch: 1700500005),
            HelperInstanceState(id: 4, flavor: "retail", state: "active", needRestart: false, restartReason: "none", persisted: false, firstEffect: "verified", retailPatch: 6, retailCoverage: "partial", retailStability: "pending", launchEpoch: 1700500006, confirmEpoch: 1700500007)
        ]
        let dQuad = StatusFormatter.format(stQuad, timeZone: utc)
        check(dQuad.text == "无限服：2 个已验证 · 正式服：2 个已生效(12.0 复核中)",
              "Gate3 natural counter copy: \(dQuad.text)")
    }

    print("  [OK] R38(v2 coalescing+priorPing+late-tmo) + R41(incompatible read-only+uninstall guard) + R42(wseq=0 bnet) + R43(bottomHint) + R33-busy + empty-ver diag + zero-bounce toggle passed")
}

func testR44R47R50AndMacNativeM01ToM06() {
    let utc = TimeZone(secondsFromGMT: 0)!
    let t0 = Date(timeIntervalSince1970: 1_700_600_000)

    // 1. R44 & R47 UI/Formatter distinction: conflict (rpatch=7) vs write-fail (rpatch=3) vs incomplete (rpatch=5 + partial/undecided)
    do {
        let instConflict = HelperInstanceState(
            id: 1, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
            persisted: true, firstEffect: "verified", retailPatch: 7, retailCoverage: "conflict",
            retailStability: "invalidated", launchEpoch: 1700600000, confirmEpoch: 1700600010
        )
        let instWriteFail = HelperInstanceState(
            id: 2, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
            persisted: true, firstEffect: "verified", retailPatch: 3, retailCoverage: "conflict",
            retailStability: "invalidated", launchEpoch: 1700600000, confirmEpoch: 1700600010
        )
        let instIncomplete = HelperInstanceState(
            id: 3, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
            persisted: true, firstEffect: "verified", retailPatch: 5, retailCoverage: "partial",
            retailStability: "pending", launchEpoch: 1700600000, confirmEpoch: 1700600010
        )

        var stBase = HelperState()
        stBase.phase = .ready; stBase.daemonMode = true; stBase.helperVersion = kExpectedHelperVer; stBase.helperBuild = kExpectedHelperBuild
        stBase.sipOK = true; stBase.enabled = true; stBase.gameRunning = true; stBase.hasRetail = true; stBase.procCount = 1
        stBase.negotiationState = .v2Ready; stBase.hasInstanceSnapshots = true; stBase.hasCompletedInitialScan = true

        var stConf = stBase; stConf.instances = [instConflict]; stConf.instanceOrdinals = [1: 1]
        let dConf = StatusFormatter.format(stConf, timeZone: utc)
        let cConf = PatcherViewModel.buildInstanceCards(from: stConf, timeZone: utc)
        let lConf = StatusFormatter.formatInstanceLine(instConflict, index: 1, timeZone: utc)
        check(dConf.tone == .orange && dConf.text.contains("结果冲突") && !dConf.text.contains("写入失败"),
              "R47 conflict (rpatch=7) MUST NOT say 写入失败: \(dConf.text)")
        check(cConf.count == 1 && cConf[0].extraBadge == "载入界面结果冲突，未能确认" && cConf[0].extraTone == .orange &&
              cConf[0].detail.contains("反和谐核对于"),
              "R47 card separates conflict & scopes confirm time to anti-censorship: \(cConf[0])")
        check(lConf.contains("反和谐确认于") && lConf.contains("结果冲突"),
              "R47 instance line scopes timestamp clearly: \(lConf)")

        var stWF = stBase; stWF.instances = [instWriteFail]; stWF.instanceOrdinals = [2: 1]
        let dWF = StatusFormatter.format(stWF, timeZone: utc)
        let cWF = PatcherViewModel.buildInstanceCards(from: stWF, timeZone: utc)
        check(dWF.text.contains("写入失败") && cWF[0].extraBadge == "12.0 写入失败" && cWF[0].extraTone == .red,
              "R47 actual write_failed (rpatch=3) retains write failure label: \(dWF.text)")

        var stInc = stBase; stInc.instances = [instIncomplete]; stInc.instanceOrdinals = [3: 1]
        let dInc = StatusFormatter.format(stInc, timeZone: utc)
        let cInc = PatcherViewModel.buildInstanceCards(from: stInc, timeZone: utc)
        check(dInc.tone == .orange && dInc.text.contains("复核不完整") && cInc[0].extraBadge == "载入界面复核不完整，暂时无法确认",
              "R44 incomplete coverage (rpatch=5, rcov=partial) surfaces honest incomplete wording: \(dInc.text)")

        // Legacy v1 neutral unknown rpatch code != 0
        var stLeg = HelperState()
        stLeg.phase = .ready; stLeg.daemonMode = true; stLeg.sipOK = true; stLeg.enabled = true
        stLeg.gameRunning = true; stLeg.hasRetail = true; stLeg.uncensorState = "active"; stLeg.retailState = "active"
        stLeg.negotiationState = .v1Settled; stLeg.hasReceivedLegacyState = true
        stLeg.retailPatchState = 7
        let dLeg7 = StatusFormatter.format(stLeg, timeZone: utc)
        check(dLeg7.tone == .orange && dLeg7.text.contains("结果冲突") && !dLeg7.text.contains("写入失败"),
              "R47 legacy summary rpatch=7 shows conflict: \(dLeg7.text)")
        stLeg.retailPatchState = 99
        let dLeg99 = StatusFormatter.format(stLeg, timeZone: utc)
        check(dLeg99.tone == .orange && dLeg99.text.contains("未能确认") && !dLeg99.text.contains("扫描中"),
              "R47 legacy unknown rpatch falls back to neutral failure: \(dLeg99.text)")
    }

    // 2. Offline bottom hint matrix (8 states) + M03 requiresApproval + R33 no-plist online edge
    do {
        var dm = DaemonLifecycleSession()
        for bnet in [false, true] {
            // Uninstalled + SIP allowed -> install hint
            let ctlInst = dm.controlsState(installed: false)
            let hInst = dm.disconnectedHint(controls: ctlInst, cachedLocalSIP: .allowed, registrationStatus: .notFound, bnetRunning: bnet)
            check(hInst.text.contains("完成后台服务安装后") && hInst.text.contains("首次识别") && hInst.text.contains("重开"), "offline uninstalled hint: \(hInst.text)")

            // Installed + disconnected -> reconnect/reinstall hint (NOT "安装后台服务后…")
            let ctlReinst = dm.controlsState(installed: true)
            let hReinst = dm.disconnectedHint(controls: ctlReinst, cachedLocalSIP: .allowed, registrationStatus: .notRegistered, bnetRunning: bnet)
            check(hReinst.text.contains("重新连接") && !hReinst.text.contains("安装后台服务后"),
                  "offline installed-disconnected hint: \(hReinst.text)")

            // Installed + requiresApproval -> Login Items approval guidance (without redundant triple repetition)
            let hAppr = dm.disconnectedHint(controls: ctlReinst, cachedLocalSIP: .allowed, registrationStatus: .requiresApproval, bnetRunning: bnet)
            let indAppr = dm.disconnectedIndicatorsState(cachedLocalSIP: .allowed, installed: true, registrationStatus: .requiresApproval)
            check(hAppr.text.contains("返回本界面") && hAppr.text.contains("无需重装") &&
                  indAppr.statusText.contains("等待系统批准") && indAppr.helperText.contains("等待系统批准"),
                  "M03 requiresApproval guides cleanly without triple repetition: \(hAppr.text) / \(indAppr.statusText)")

            // SIP restricted -> recovery mode guidance
            let hSip = dm.disconnectedHint(controls: ctlInst, cachedLocalSIP: .restricted, registrationStatus: .notFound, bnetRunning: bnet)
            check(hSip.text.contains("恢复模式") && hSip.tone == .orange, "offline SIP restricted hint: \(hSip.text)")
        }

        // Busy install/verify -> waiting hint
        check(dm.beginInstall(openBattleNetOnReady: false), "beginInstall for busy hint")
        let ctlBusy = dm.controlsState(installed: true)
        let hBusy = dm.disconnectedHint(controls: ctlBusy, cachedLocalSIP: .allowed, registrationStatus: .enabled, bnetRunning: true)
        check(hBusy.text.contains("请稍候") && !hBusy.text.contains("安装后台服务后"),
              "offline busy hint: \(hBusy.text)")

        // R33 edge: online exact daemon with NO plist on disk (installed=false) -> uninstall hidden, copy MUST NOT suggest /卸载!
        var dmNoPlist = DaemonLifecycleSession()
        var stOnline = HelperState()
        stOnline.phase = .ready; stOnline.daemonMode = true; stOnline.helperVersion = kExpectedHelperVer; stOnline.helperBuild = kExpectedHelperBuild
        stOnline.sipOK = true; stOnline.negotiationState = .v2Ready; stOnline.hasInstanceSnapshots = true; stOnline.hasCompletedInitialScan = false
        _ = dmNoPlist.applyReadyState(stOnline)
        let ctlNoPlist = dmNoPlist.controlsState(installed: false)
        let txtNoPlist = dmNoPlist.initialScanPendingStatusText(controls: ctlNoPlist)
        check(ctlNoPlist.menuUninstallHidden && !txtNoPlist.contains("卸载"),
              "R33 no-plist online initial-scan copy omits unavailable uninstall: \(txtNoPlist)")

        // Last-known snapshot retention across disconnect (Scene 05) + cleared on uninstall
        var dmSnap = DaemonLifecycleSession()
        var stLive = stOnline; stLive.hasCompletedInitialScan = true; stLive.gameRunning = true; stLive.lastValidSnapshotAt = t0
        stLive.instances = [
            HelperInstanceState(id: 1, flavor: "forever", state: "active", needRestart: false, restartReason: "none", persisted: true, firstEffect: "verified", retailPatch: nil, retailCoverage: "na", retailStability: "na", launchEpoch: 1700600000, confirmEpoch: 1700600005)
        ]
        stLive.instanceOrdinals = [1: 1]
        _ = dmSnap.applyReadyState(stLive)
        dmSnap.handleDisconnect()
        check(dmSnap.lastKnownConnectedState != nil && dmSnap.canExecuteManualReconnect(installed: true),
              "M01/M03 disconnect retains lastKnownConnectedState & unlocks zero-password reconnect")
        let histCards = PatcherViewModel.buildHistoricalCards(from: dmSnap.lastKnownConnectedState!, timeZone: utc)
        check(histCards.count == 1 && histCards[0].stateBadge == "上次已验证" && histCards[0].isStale && histCards[0].stateTone == .gray,
              "M01/M05 historical card renders neutral 上次已验证: \(histCards)")
        check(dmSnap.beginUninstall(), "beginUninstall")
        _ = dmSnap.applyUninstallCompletion(ok: true, stderr: "")
        check(dmSnap.lastKnownConnectedState == nil && !dmSnap.canExecuteManualReconnect(installed: false),
              "clean uninstall clears lastKnownConnectedState & disables reconnect")
    }

    // 3. M02 Decoupled Dock & Launch-Window Policy (all 4 combinations)
    do {
        check(AppLaunchWindowPolicy.shouldShowMainWindowOnLaunch(hideDockIcon: false, launchMinimized: false) == true, "M02 Dock+Open")
        check(AppLaunchWindowPolicy.shouldShowMainWindowOnLaunch(hideDockIcon: false, launchMinimized: true) == false, "M02 Dock+Min")
        check(AppLaunchWindowPolicy.shouldShowMainWindowOnLaunch(hideDockIcon: true, launchMinimized: false) == true, "M02 NoDock+Open (independent!)")
        check(AppLaunchWindowPolicy.shouldShowMainWindowOnLaunch(hideDockIcon: true, launchMinimized: true) == false, "M02 NoDock+Min")
    }

    // 4. M05 WindowGeometry visibleFrame clamping & LogEntry stable IDs across 205-entry rotation
    do {
        let vis = NSRect(x: 0, y: 0, width: 1440, height: 900)
        // Starting 8pt above bottom edge (height 437 -> top=445), growing to 680 MUST clamp inside [0, 900] (no -235 offscreen!)
        let cur = NSRect(x: 100, y: 8, width: 444, height: 437)
        let clamped = WindowGeometry.clampedFrame(
            currentFrame: cur,
            targetContentSize: NSSize(width: 444, height: 680),
            frameForContent: { $0 },
            visibleFrame: vis
        )
        check(clamped.minY >= vis.minY && clamped.maxY <= vis.maxY && clamped.minX >= vis.minX && clamped.maxX <= vis.maxX,
              "M05 WindowGeometry clamps tall growth strictly within visibleFrame: \(clamped)")

        // Multi-monitor unplug: off-screen origin (2000, 1200) clamps back into primary visibleFrame
        let offscreen = NSRect(x: 2000, y: 1200, width: 444, height: 400)
        let recovered = WindowGeometry.clampedFrame(
            currentFrame: offscreen,
            targetContentSize: NSSize(width: 444, height: 400),
            frameForContent: { $0 },
            visibleFrame: vis
        )
        check(recovered.minX >= vis.minX && recovered.maxX <= vis.maxX &&
              recovered.minY >= vis.minY && recovered.maxY <= vis.maxY,
              "M05 WindowGeometry pulls disconnected-monitor window back into visibleFrame: \(recovered)")

        // Stable monotonic LogEntry IDs across 205 inserts (200-cap)
        var ring: [LogEntry] = []
        var nextID: UInt64 = 0
        var lastIDChanges = 0
        var prevLast: UInt64 = 0
        for i in 1...205 {
            nextID += 1
            ring.append(LogEntry(id: nextID, text: "line \(i)"))
            if ring.count > 200 { ring.removeFirst(ring.count - 200) }
            if let lid = ring.last?.id, lid != prevLast {
                lastIDChanges += 1
                prevLast = lid
            }
        }
        check(ring.count == 200 && ring.first?.id == 6 && ring.last?.id == 205 && lastIDChanges == 205,
              "M05 LogEntry stable monotonic IDs fire change on all 205 inserts (including 201..205 rotation)")
    }

    // 5. M06 ReconnectBackoff schedule & instant reset
    do {
        var rb = ReconnectBackoff()
        check(rb.shouldAttempt(monoNow: 0), "M06 initial attempt immediate")
        rb.recordFailure(monoNow: 10) // +2 -> 12
        check(!rb.shouldAttempt(monoNow: 11.9) && rb.shouldAttempt(monoNow: 12.0) && rb.currentDelaySeconds == 2, "M06 step 1 = 2s")
        rb.recordFailure(monoNow: 12) // +4 -> 16
        check(!rb.shouldAttempt(monoNow: 15.9) && rb.shouldAttempt(monoNow: 16.0) && rb.currentDelaySeconds == 4, "M06 step 2 = 4s")
        rb.recordFailure(monoNow: 16) // +8 -> 24
        rb.recordFailure(monoNow: 24) // +15 -> 39
        rb.recordFailure(monoNow: 39) // +30 -> 69
        check(!rb.shouldAttempt(monoNow: 68.9) && rb.shouldAttempt(monoNow: 69.0) && rb.currentDelaySeconds == 30, "M06 cap = 30s")
        rb.reset()
        check(rb.shouldAttempt(monoNow: 40) && rb.consecutiveFailures == 0, "M06 reset restores immediate attempt")
    }

    // 6. R50 & ControlCenterView/LogWindowView locked-Dark rendering smoke test
    do {
        _ = NSApplication.shared
        let vm = PatcherViewModel()
        vm.isSocketOpen = false
        vm.registrationStatus = .requiresApproval
        vm.lastKnownUpdatedTime = "09:15"
        vm.lastKnownCards = [
            InstanceCardItem(
                id: 1, ordinal: 1, flavor: "retail", flavorLabel: "正式服", launchTime: "09:10",
                stateBadge: "上次已验证", stateTone: .gray, extraBadge: nil, extraTone: .gray,
                detail: "上次确认于 09:10:02 · 12.0", isStale: true
            )
        ]
        let mainHost = NSHostingView(rootView: ControlCenterView(model: vm))
        mainHost.frame = NSRect(x: 0, y: 0, width: 444, height: 420)
        mainHost.layoutSubtreeIfNeeded()
        check(mainHost.fittingSize.width >= 440 && mainHost.fittingSize.height > 260,
              "ControlCenterView Scheme A obsidian renders cleanly: \(mainHost.fittingSize)")

        // Scheme A ObsidianGlassTintView invariants: non-opaque, click-through (preserves window drag),
        // zero-bitmap GPU CALayer with top-aligned 56pt sheen tracking resize frames
        let tintView = ObsidianGlassTintView(frame: NSRect(x: 0, y: 0, width: 444, height: 360))
        tintView.layoutSubtreeIfNeeded()
        check(!tintView.isOpaque && tintView.wantsLayer && tintView.hitTest(NSPoint(x: 20, y: 20)) == nil,
              "ObsidianGlassTintView must be non-opaque, layer-backed, and click-through")
        let sheenSub = tintView.layer?.sublayers?.first
        check(sheenSub != nil && abs(sheenSub!.frame.height - 56.0) < 0.5 && abs(sheenSub!.frame.maxY - 360.0) < 0.5,
              "ObsidianGlassTintView sheenLayer must sit flush at top edge (360pt)")
        tintView.frame = NSRect(x: 0, y: 0, width: 444, height: 480)
        tintView.layoutSubtreeIfNeeded()
        check(sheenSub != nil && abs(sheenSub!.frame.maxY - 480.0) < 0.5,
              "ObsidianGlassTintView sheenLayer tracks animated window resize flush at top (480pt)")

        // R54: Unified Battle.net launch recovery decision & showsApprovalShortcut & handshaking gates
        do {
            var dmR54 = DaemonLifecycleSession()
            // 1. requiresApproval -> openLoginItemsApproval (NOT reinstall!)
            let pAppr = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: false, registrationStatus: .requiresApproval)
            check(pAppr.kind == .openLoginItemsApproval && pAppr.primaryButtonTitle == "打开登录项设置" && pAppr.secondaryButtonTitle == "仍打开战网" && pAppr.hasCancelButton,
                  "R54 requiresApproval defaults to Login Items: \(pAppr)")
            // 2. approved & disconnected -> reconnectApprovedDaemon (NOT reinstall!)
            let pEn = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: false, registrationStatus: .enabled)
            check(pEn.kind == .reconnectApprovedDaemon && pEn.primaryButtonTitle == "重新连接后台" && pEn.hasCancelButton,
                  "R54 enabled-disconnected defaults to reconnect: \(pEn)")
            // 3. socket open / handshaking -> waitHandshaking (NOT reinstall!), isNegotiationSyncBusy=true, canExecuteDisconnectedReconnect=false
            let pSock = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: true, registrationStatus: .enabled)
            check(pSock.kind == .waitHandshaking && pSock.primaryButtonTitle == "等待连接",
                  "R54 open socket defaults to waitHandshaking: \(pSock)")
            dmR54.latestState.phase = .handshaking
            check(!dmR54.canExecuteDisconnectedReconnect(installed: true) && dmR54.canStartInstall,
                  "R54 handshaking disables disconnected reconnect while preserving manual repair escape hatch (R6 #3)")
            let pHs = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: true, registrationStatus: .notFound)
            check(pHs.kind == .waitHandshaking && pHs.primaryButtonTitle == "等待连接",
                  "R54 handshaking phase defaults to waitHandshaking: \(pHs)")
            // 4. notFound / notRegistered (installed, disconnected) -> installOrReinstallDaemon(installed: true)
            dmR54.latestState.phase = .disconnected
            check(dmR54.canExecuteDisconnectedReconnect(installed: true), "R54 disconnected restores reconnect")
            let pNF = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: false, registrationStatus: .notFound)
            let pNR = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: false, registrationStatus: .notRegistered)
            check(pNF.kind == .installOrReinstallDaemon(installed: true) && pNF.primaryButtonTitle == "重装后台服务",
                  "R54 notFound offers reinstall: \(pNF)")
            check(pNR.kind == .installOrReinstallDaemon(installed: true) && pNR.primaryButtonTitle == "重装后台服务",
                  "R54 notRegistered offers reinstall: \(pNR)")
            // 5. Post-modal state drift: opened on notFound, changed to requiresApproval -> kinds differ -> stale reinstall cancelled
            check(pNF.kind != pAppr.kind && pNF.kind != pHs.kind,
                  "R54 post-modal drift cancels stale reinstall")
            // 6. Uninstalled -> installOrReinstallDaemon(installed: false)
            let pUninst = dmR54.battleNetLaunchRecoveryPlan(installed: false, isSocketOpen: false, registrationStatus: .notFound)
            check(pUninst.kind == .installOrReinstallDaemon(installed: false) && pUninst.primaryButtonTitle == "安装后台服务",
                  "R54 uninstalled offers install: \(pUninst)")
            // 7. Ready & healthy -> proceedDirect
            var stReady = HelperState()
            stReady.phase = .ready; stReady.daemonMode = true; stReady.helperVersion = kExpectedHelperVer
            stReady.helperBuild = kExpectedHelperBuild; stReady.sipOK = true; stReady.enabled = true
            stReady.negotiationState = .v2Ready; stReady.hasInstanceSnapshots = true; stReady.hasCompletedInitialScan = true
            _ = dmR54.applyReadyState(stReady)
            let pReady = dmR54.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: true, registrationStatus: .enabled)
            check(pReady.kind == .proceedDirect, "R54 ready daemon proceeds directly: \(pReady)")

            // 8. showsApprovalShortcut hides redundant bottom-right Reinstall ONLY when offline + requiresApproval + primaryAction == .reinstall
            let vmShortcut = PatcherViewModel()
            vmShortcut.isSocketOpen = false
            vmShortcut.registrationStatus = .requiresApproval
            vmShortcut.controls = DaemonLifecycleSession().controlsState(installed: true)
            check(vmShortcut.showsApprovalShortcut, "R54 showsApprovalShortcut true when offline requiresApproval")
            vmShortcut.isSocketOpen = true
            check(!vmShortcut.showsApprovalShortcut, "R54 showsApprovalShortcut false when socket open")
            vmShortcut.isSocketOpen = false
            vmShortcut.controls = DaemonLifecycleSession().controlsState(installed: false)
            check(!vmShortcut.showsApprovalShortcut, "R54 showsApprovalShortcut false when uninstalled")

            // 9. R54/R47 bottomHint prioritizes Retail 12.0 problem codes (3, 5, 7) over generic bnetRunning hint,
            //    while keeping normal hint for confirmed (1) and rechecking (6)
            for code in [3, 5, 7] {
                var stProb = stReady
                stProb.bnetRunning = true; stProb.gameRunning = true; stProb.hasRetail = true; stProb.procCount = 1
                stProb.instances = [
                    HelperInstanceState(id: 1, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
                                        persisted: true, firstEffect: "verified", retailPatch: code,
                                        retailCoverage: code == 5 ? "undecided" : "conflict",
                                        retailStability: code == 5 ? "pending" : "invalidated",
                                        launchEpoch: 1700600000, confirmEpoch: 1700600010)
                ]
                let h = StatusFormatter.bottomHint(stProb)
                check(h.tone == .orange && h.text.contains("正式服载入界面尚未确认"),
                      "R54/R47 bottomHint problem code \(code) surfaces specific guidance: \(h.text)")
            }
            for code in [1, 6] {
                var stOk = stReady
                stOk.bnetRunning = true; stOk.gameRunning = true; stOk.hasRetail = true; stOk.procCount = 1
                stOk.instances = [
                    HelperInstanceState(id: 1, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
                                        persisted: true, firstEffect: "verified", retailPatch: code,
                                        retailCoverage: "complete",
                                        retailStability: code == 1 ? "confirmed" : "pending",
                                        launchEpoch: 1700600000, confirmEpoch: 1700600010)
                ]
                let h = StatusFormatter.bottomHint(stOk)
                check(h.text.contains("从战网正常进入游戏"), "R54/R47 bottomHint ok code \(code) keeps normal hint: \(h.text)")
            }

            // 10. R58: Retail v2 code=1 MUST require positive evidence on BOTH coverage=="complete" AND stability=="confirmed".
            //     Any "na"/missing combination keeps anti-censorship green/preserved while flagging loading screen orange
            //     as "载入界面证据不足"; Forever (rpatch=nil, rcov=na, rstab=na) and legacy v1 remain completely unaffected.
            do {
                let rdClean = StatusFormatter.retailPatchDetailV2(1, coverage: "complete", stability: "confirmed")
                check(rdClean.label == "12.0 已确认" && rdClean.isFinalConfirmed && !rdClean.isProblem && !rdClean.isUnknown,
                      "R58 complete/confirmed emits final green 12.0 已确认")

                for (cov, stab) in [("na", "na"), ("na", "confirmed"), ("complete", "na"), ("partial", "na"), ("na", "pending")] {
                    let rdBad = StatusFormatter.retailPatchDetailV2(1, coverage: cov, stability: stab)
                    check(rdBad.label == "载入界面证据不足" && !rdBad.isFinalConfirmed && rdBad.isProblem && !rdBad.isUnknown,
                          "R58 code=1 (\(cov)/\(stab)) MUST emit problem 载入界面证据不足, got \(rdBad)")

                    var stInc = stReady
                    stInc.bnetRunning = true; stInc.gameRunning = true; stInc.hasRetail = true; stInc.procCount = 1
                    stInc.instances = [
                        HelperInstanceState(id: 21, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
                                            persisted: true, firstEffect: "verified", retailPatch: 1,
                                            retailCoverage: cov, retailStability: stab,
                                            launchEpoch: 1700600000, confirmEpoch: 1700600010)
                    ]
                    let dispInc = StatusFormatter.format(stInc)
                    check(dispInc.tone == .orange && dispInc.trayMode == .ready &&
                          dispInc.text.contains("正式服反和谐") && dispInc.text.contains("载入界面证据不足") &&
                          !dispInc.text.contains("已确认"),
                          "R58 format (\(cov)/\(stab)) keeps anti-censorship + orange problem: \(dispInc.text)")
                    let lineInc = StatusFormatter.formatInstanceLine(stInc.instances[0], index: 1, timeZone: TimeZone(secondsFromGMT: 0)!)
                    check(lineInc.contains("载入界面证据不足") && lineInc.contains("反和谐确认于 "),
                          "R58 line (\(cov)/\(stab)) scopes timestamp to anti-censorship: \(lineInc)")
                    let cardsInc = PatcherViewModel.buildInstanceCards(from: stInc, timeZone: TimeZone(secondsFromGMT: 0)!)
                    check(cardsInc.count == 1 && cardsInc[0].stateBadge == "反和谐已验证" && cardsInc[0].stateTone == .green &&
                          cardsInc[0].extraBadge == "载入界面证据不足" && cardsInc[0].extraTone == .orange &&
                          cardsInc[0].detail.contains("反和谐核对于 "),
                          "R58 card (\(cov)/\(stab)) preserves green uncensor + orange extra badge")
                    let hintInc = StatusFormatter.bottomHint(stInc)
                    check(hintInc.tone == .orange && hintInc.text.contains("正式服载入界面尚未确认"),
                          "R58 bottomHint (\(cov)/\(stab)) surfaces loading-screen warning")
                }

                // In-progress combinations remain "12.0 复核中" (not error, not confirmed)
                for (cov, stab) in [("complete", "pending"), ("partial", "pending"), ("partial", "confirmed")] {
                    let rdProg = StatusFormatter.retailPatchDetailV2(1, coverage: cov, stability: stab)
                    check(rdProg.label == "12.0 复核中" && !rdProg.isFinalConfirmed && !rdProg.isProblem,
                          "R58 code=1 (\(cov)/\(stab)) stays in-progress 12.0 复核中")
                }

                // Multi-window Retail (na/na) + Forever (active, rpatch=nil, na/na): Forever stays green, Retail flags orange
                var stMixed = stReady
                stMixed.bnetRunning = true; stMixed.gameRunning = true; stMixed.hasRetail = true; stMixed.hasForever = true; stMixed.procCount = 2
                stMixed.instances = [
                    HelperInstanceState(id: 31, flavor: "forever", state: "active", needRestart: false, restartReason: "none",
                                        persisted: true, firstEffect: "verified", retailPatch: nil,
                                        retailCoverage: "na", retailStability: "na",
                                        launchEpoch: 1700600000, confirmEpoch: 1700600005),
                    HelperInstanceState(id: 32, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
                                        persisted: true, firstEffect: "verified", retailPatch: 1,
                                        retailCoverage: "na", retailStability: "na",
                                        launchEpoch: 1700600010, confirmEpoch: 1700600015)
                ]
                let cardsMixed = PatcherViewModel.buildInstanceCards(from: stMixed, timeZone: TimeZone(secondsFromGMT: 0)!)
                check(cardsMixed.count == 2 &&
                      cardsMixed[0].flavor == "forever" && cardsMixed[0].stateTone == .green && cardsMixed[0].extraBadge == nil &&
                      cardsMixed[1].flavor == "retail" && cardsMixed[1].stateTone == .green &&
                      cardsMixed[1].extraBadge == "载入界面证据不足" && cardsMixed[1].extraTone == .orange,
                      "R58 multi-window isolates Retail missing-evidence from healthy Forever")

                // Standalone Forever (rpatch=nil, na/na) stays green .active
                var stF = stReady
                stF.gameRunning = true; stF.hasForever = true; stF.procCount = 1
                stF.instances = [stMixed.instances[0]]
                let dispF = StatusFormatter.format(stF)
                check(dispF.tone == .green && dispF.trayMode == .active, "R58 Forever na/na stays green .active")

                // Legacy v1 (no instance snapshots, retailPatchState == 1) keeps independent legacy summary
                var stV1 = HelperState()
                stV1.phase = .ready; stV1.negotiationState = .v1Settled; stV1.hasReceivedLegacyState = true
                stV1.sipStatus = .allowed; stV1.enabled = true; stV1.gameRunning = true; stV1.hasRetail = true
                stV1.uncensorState = "active"; stV1.retailState = "active"; stV1.retailPatchState = 1
                let dispV1 = StatusFormatter.format(stV1)
                check(dispV1.tone == .green && dispV1.text.contains("载入界面 → 12.0"),
                      "R58 legacy v1 summary path remains untouched: \(dispV1.text)")
            }

            // 11. R59: Handshaking bottomHint sync on all 5 approval-return paths (no stale System Settings prompt)
            do {
                let sessR59 = DaemonLifecycleSession()
                let ctlInst = sessR59.controlsState(installed: true)
                // Path 1: unapproved return -> approval shortcut + approval hint
                let hUnapproved = sessR59.disconnectedHint(controls: ctlInst, cachedLocalSIP: .allowed, registrationStatus: .requiresApproval, bnetRunning: false)
                check(hUnapproved.text.contains("登录项") || hUnapproved.text.contains("系统设置"),
                      "R59 path 1 unapproved shows approval hint: \(hUnapproved.text)")

                // Path 2: approved return -> entering .handshaking updates hint immediately (no stale approval copy)
                var stHandshake = HelperState()
                stHandshake.phase = .handshaking
                let hHandshake = StatusFormatter.bottomHint(stHandshake)
                check(hHandshake.tone == .muted &&
                      hHandshake.text == "正在等待后台服务响应，连接完成后将自动刷新" &&
                      !hHandshake.text.contains("系统设置") && !hHandshake.text.contains("批准"),
                      "R59 path 2 handshaking syncs bottomHint without stale approval copy: \(hHandshake.text)")

                // Path 3: handshake timeout -> disconnected with .enabled offers reconnect/repair, NOT approval
                let hTimeout = sessR59.disconnectedHint(controls: ctlInst, cachedLocalSIP: .allowed, registrationStatus: .enabled, bnetRunning: true)
                check(!hTimeout.text.contains("批准") && !hTimeout.text.contains("登录项"),
                      "R59 path 3 timeout disconnected (.enabled) clears approval hint: \(hTimeout.text)")

                // Path 4: ready -> normal ready hint
                var stRdy59 = stReady
                stRdy59.bnetRunning = true
                let hRdy59 = StatusFormatter.bottomHint(stRdy59)
                check(hRdy59.text.contains("从战网正常进入游戏"), "R59 path 4 ready hint: \(hRdy59.text)")

                // Path 5: toggleFeedback still takes precedence over handshaking hintText
                let vm59 = PatcherViewModel()
                vm59.isSocketOpen = true
                vm59.registrationStatus = .enabled
                vm59.hintText = hHandshake.text
                vm59.hintTone = hHandshake.tone
                vm59.toggleFeedback = "正在暂停反和谐，等待后台确认…"
                check(!vm59.showsApprovalShortcut && (vm59.toggleFeedback ?? vm59.hintText).contains("正在暂停"),
                      "R59 path 5 toggleFeedback wins over handshaking hintText while approval shortcut stays hidden")
            }

            // 12. R52: Unified pause timestamp wording across idle status, bottom hint, and paused instance card
            do {
                var stPausedIdle = stReady
                stPausedIdle.enabled = false
                stPausedIdle.gameRunning = false
                stPausedIdle.instances = []
                let dispPaused = StatusFormatter.format(stPausedIdle)
                check(dispPaused.tone == .orange && dispPaused.trayMode == .paused &&
                      dispPaused.text.contains("此后后台新识别的窗口") && !dispPaused.text.contains("新开游戏"),
                      "R52 idle paused title uses unified recognition-time basis: \(dispPaused.text)")
                let hintPaused = StatusFormatter.bottomHint(stPausedIdle)
                check(hintPaused.text.contains("后台此后新识别的游戏窗口"),
                      "R52 paused bottomHint uses unified recognition-time basis: \(hintPaused.text)")

                var stPausedInst = stReady
                stPausedInst.enabled = false
                stPausedInst.gameRunning = true
                stPausedInst.hasRetail = true
                stPausedInst.procCount = 1
                stPausedInst.instances = [
                    HelperInstanceState(id: 41, flavor: "retail", state: "paused", needRestart: false, restartReason: "none",
                                        persisted: false, firstEffect: "paused", retailPatch: nil,
                                        retailCoverage: "na", retailStability: "na",
                                        launchEpoch: 1700600000, confirmEpoch: 0)
                ]
                let pCards = PatcherViewModel.buildInstanceCards(from: stPausedInst, timeZone: TimeZone(secondsFromGMT: 0)!)
                check(pCards.count == 1 && pCards[0].detail.contains("后台识别时") && !pCards[0].detail.contains("启动时"),
                      "R52 paused instance card uses recognition-time basis: \(pCards[0].detail)")
            }

            // 13. R61: Exported diagnostics summary strictly matches System Registration status & never recommends hidden controls
            do {
                let dReq = DiagnosticsBuilder.buildReport(
                    state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true,
                    macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                    localBattleNetRunning: false, registrationStatus: .requiresApproval, now: t0, timeZone: utc
                )
                check(dReq.contains("System Registration: requires_approval") &&
                      dReq.contains("Summary: 后台服务等待系统批准") &&
                      dReq.contains("无需重装") &&
                      !dReq.contains("可点击「重装后台服务」"),
                      "R61 requires_approval diagnostic summary guides to System Settings without hidden Reinstall: \(dReq)")

                let dEn = DiagnosticsBuilder.buildReport(
                    state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true,
                    macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                    localBattleNetRunning: false, registrationStatus: .enabled, now: t0, timeZone: utc
                )
                check(dEn.contains("System Registration: enabled") &&
                      dEn.contains("Summary: 后台服务未连接（系统已允许运行），可先在菜单栏「重新连接后台」"),
                      "R61 enabled disconnected summary prioritizes menu-bar reconnect: \(dEn)")

                for reg in [LegacyDaemonRegistrationStatus.notRegistered, .notFound] {
                    let dNR = DiagnosticsBuilder.buildReport(
                        state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true,
                        macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                        localBattleNetRunning: false, registrationStatus: reg, now: t0, timeZone: utc
                    )
                    check(dNR.contains("Summary: 后台服务未连接（已安装文件但系统未注册/未找到）") &&
                          dNR.contains("核对安装状态"),
                          "R61 \(reg.diagnosticLabel) summary advises checking install/reinstall: \(dNR)")
                }

                var stHs61 = HelperState(); stHs61.phase = .handshaking
                let dHs = DiagnosticsBuilder.buildReport(
                    state: stHs61, cachedLocalSIP: .allowed, daemonInstalled: true,
                    macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                    localBattleNetRunning: false, registrationStatus: .enabled, now: t0, timeZone: utc
                )
                check(dHs.contains("Summary: 正在与后台服务握手验证…"), "R61 handshaking summary preserved: \(dHs)")
            }

            // 14. R62 (Option 1): Disconnected historical cards strictly preserve same-frame provenance:
            //     5,999ms fresh updates; 6,000/6,001/7,000ms stale retains prior valid frame; first-frame-stale
            //     leaves history nil (no Date() fabrication); same-wseq repeat never mixes instances/timestamp;
            //     fresh recovery updates together; fresh empty exit clears old cards.
            do {
                let baseT = Date(timeIntervalSince1970: 1700001001) // 2023-11-14 22:30:01 UTC
                func makeReadySession() -> (HelperProtocolSession, DaemonLifecycleSession) {
                    var ps = HelperProtocolSession()
                    ps.resetForHandshake()
                    _ = ps.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=700\tcaps=inst_v1", now: baseT, monoNow: 100.0)
                    _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=700\tcaps=inst_v1", now: baseT, monoNow: 100.1)
                    let dm = DaemonLifecycleSession()
                    return (ps, dm)
                }
                func sendSnap(_ ps: inout HelperProtocolSession, _ dm: inout DaemonLifecycleSession,
                              seq: Int, wseq: Int, wageMs: Int, instLine: String?, at: Date, mono: TimeInterval) {
                    let cnt = instLine == nil ? 0 : 1
                    let game = instLine == nil ? 0 : 1
                    let rstate = instLine == nil ? "idle" : "active"
                    let rpatch = instLine == nil ? 0 : 1
                    _ = ps.ingestLine("SNAP_BEGIN\tepoch=700\tseq=\(seq)\tcount=\(cnt)\tcap_trunc=0\twseq=\(wseq)\twage_ms=\(wageMs)\tsip=1\tbnet=1\tgame=\(game)\tforever=0\tretail=\(game)\tprocs=\(cnt)\tuncensor=\(rstate)\tfstate=idle\trstate=\(rstate)\tenabled=1\tgear=fast\trpatch=\(rpatch)\tperm=0", now: at, monoNow: mono)
                    if let il = instLine {
                        _ = ps.ingestLine(il, now: at, monoNow: mono)
                    }
                    let res = ps.ingestLine("SNAP_END\tepoch=700\tseq=\(seq)\tcount=\(cnt)", now: at, monoNow: mono)
                    if case .state(let st) = res.event {
                        _ = dm.applyReadyState(st)
                    }
                }
                let inst15 = "INST\tepoch=700\tseq=1\tid=15\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=7\trcov=conflict\trstab=invalidated\tlaunch_ts=1700000100\tconfirm_ts=1700000120"
                let inst16Seq2 = "INST\tepoch=700\tseq=2\tid=16\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=1\trcov=complete\trstab=confirmed\tlaunch_ts=1700000200\tconfirm_ts=1700000220"
                let inst16Seq3 = "INST\tepoch=700\tseq=3\tid=16\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=1\trcov=complete\trstab=confirmed\tlaunch_ts=1700000200\tconfirm_ts=1700000220"

                // (a) 5,999ms fresh boundary updates content & timestamp together
                do {
                    var (ps, dm) = makeReadySession()
                    sendSnap(&ps, &dm, seq: 1, wseq: 10, wageMs: 5, instLine: inst15, at: baseT, mono: 101.0)
                    let t2 = baseT.addingTimeInterval(10)
                    sendSnap(&ps, &dm, seq: 2, wseq: 11, wageMs: 5999, instLine: inst16Seq2, at: t2, mono: 111.0)
                    dm.handleDisconnect()
                    check(dm.lastKnownConnectedState?.instances.first?.id == 16 && dm.lastKnownSnapshotAt == t2,
                          "R62 5999ms fresh frame updates history content & timestamp together")
                }

                // (b) 6,000ms & 6,001ms & 7,000ms stale frames MUST retain Frame 1 (id=15 + baseT), then recover cleanly on Frame 3, then clear on empty Frame 4
                for staleAge in [6000, 6001, 7000] {
                    var (ps, dm) = makeReadySession()
                    sendSnap(&ps, &dm, seq: 1, wseq: 10, wageMs: 5, instLine: inst15, at: baseT, mono: 101.0)
                    let tStale = baseT.addingTimeInterval(121)
                    sendSnap(&ps, &dm, seq: 2, wseq: 11, wageMs: staleAge, instLine: inst16Seq2, at: tStale, mono: 222.0)
                    check(dm.lastKnownConnectedState?.instances.first?.id == 15 &&
                          dm.lastKnownConnectedState?.snapshotSeq == 1 &&
                          dm.lastKnownSnapshotAt == baseT,
                          "R62 wage_ms=\(staleAge) stale frame MUST NOT overwrite Frame 1 (id=15) or mismatch timestamp")

                    let tRec = baseT.addingTimeInterval(122)
                    sendSnap(&ps, &dm, seq: 3, wseq: 12, wageMs: 10, instLine: inst16Seq3, at: tRec, mono: 223.0)
                    check(dm.lastKnownConnectedState?.instances.first?.id == 16 &&
                          dm.lastKnownConnectedState?.snapshotSeq == 3 &&
                          dm.lastKnownSnapshotAt == tRec,
                          "R62 fresh recovery frame (seq=3) atomically updates id=16 & tRec")

                    let tExit = baseT.addingTimeInterval(130)
                    sendSnap(&ps, &dm, seq: 4, wseq: 13, wageMs: 10, instLine: nil, at: tExit, mono: 231.0)
                    dm.handleDisconnect()
                    check(dm.lastKnownConnectedState?.instances.isEmpty == true &&
                          PatcherViewModel.buildHistoricalCards(from: dm.lastKnownConnectedState!, timeZone: utc).isEmpty,
                          "R62 fresh empty exit frame clears historical cards on disconnect")
                }

                // (c) First frame already stale (7,000ms, never valid) -> NO history card, NO Date() fallback!
                do {
                    var (ps, dm) = makeReadySession()
                    let inst16First = "INST\tepoch=700\tseq=1\tid=16\tflavor=retail\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=1\trcov=complete\trstab=confirmed\tlaunch_ts=1700000200\tconfirm_ts=1700000220"
                    sendSnap(&ps, &dm, seq: 1, wseq: 10, wageMs: 7000, instLine: inst16First, at: baseT.addingTimeInterval(121), mono: 222.0)
                    dm.handleDisconnect()
                    check(dm.lastKnownConnectedState == nil && dm.lastKnownSnapshotAt == nil,
                          "R62 first-frame-stale leaves history nil with ZERO Date() clock fallback")
                }

                // (d) Same-wseq repeat (not marked stale, but workerAdvanced==false) MUST NOT mix new window with old timestamp!
                do {
                    var (ps, dm) = makeReadySession()
                    sendSnap(&ps, &dm, seq: 1, wseq: 10, wageMs: 5, instLine: inst15, at: baseT, mono: 101.0)
                    sendSnap(&ps, &dm, seq: 2, wseq: 10, wageMs: 5, instLine: inst16Seq2, at: baseT.addingTimeInterval(5), mono: 106.0)
                    dm.handleDisconnect()
                    check(dm.lastKnownConnectedState?.instances.first?.id == 15 &&
                          dm.lastKnownSnapshotAt == baseT,
                          "R62 same-wseq repeat MUST NOT overwrite Frame 1 content with unrenewed timestamp")
                }
            }

            // 15. R63: Separate locked (unverified write-only) vs active (verified) timestamps across menu, live card & historical card
            do {
                // locked + Retail rpatch in {0, 6, 7}: NEVER "反和谐确认于" or generic "确认于"
                for (code, cov, stab) in [(0, "na", "na"), (6, "partial", "pending"), (7, "conflict", "invalidated")] {
                    var stL = stReady; stL.gameRunning = true; stL.hasRetail = true; stL.procCount = 1
                    stL.instances = [
                        HelperInstanceState(id: 51, flavor: "retail", state: "locked", needRestart: false, restartReason: "none",
                                            persisted: true, firstEffect: "locked", retailPatch: code,
                                            retailCoverage: cov, retailStability: stab,
                                            launchEpoch: 1700600000, confirmEpoch: 1700600010)
                    ]
                    let lineL = StatusFormatter.formatInstanceLine(stL.instances[0], index: 1, timeZone: utc)
                    let liveL = PatcherViewModel.buildInstanceCards(from: stL, timeZone: utc)
                    let histL = PatcherViewModel.buildHistoricalCards(from: stL, timeZone: utc)
                    check(lineL.contains("已锁定(未读回 CVar)") && lineL.contains("记录于 ") &&
                          !lineL.contains("反和谐确认于") && !lineL.contains(" · 确认于"),
                          "R63 locked+\(code) menu uses neutral 记录于, never 反和谐确认于: \(lineL)")
                    check(liveL.count == 1 && liveL[0].stateTone == .orange && liveL[0].detail.contains("未读回 CVar 验证") &&
                          !liveL[0].detail.contains("确认于"),
                          "R63 locked+\(code) live card preserves unverified state: \(liveL[0])")
                    check(histL.count == 1 && histL[0].stateBadge == "上次已锁定" &&
                          histL[0].detail.contains("上次记录于 ") && !histL[0].detail.contains("上次确认于"),
                          "R63 locked+\(code) historical card uses 上次记录于: \(histL[0].detail)")
                }

                // locked + Retail rpatch=1 (complete/confirmed): scope confirmation strictly to loading screen ("载入界面确认于")
                do {
                    var stL1 = stReady; stL1.gameRunning = true; stL1.hasRetail = true; stL1.procCount = 1
                    stL1.instances = [
                        HelperInstanceState(id: 52, flavor: "retail", state: "locked", needRestart: false, restartReason: "none",
                                            persisted: true, firstEffect: "locked", retailPatch: 1,
                                            retailCoverage: "complete", retailStability: "confirmed",
                                            launchEpoch: 1700600000, confirmEpoch: 1700600010)
                    ]
                    let lineL1 = StatusFormatter.formatInstanceLine(stL1.instances[0], index: 1, timeZone: utc)
                    let liveL1 = PatcherViewModel.buildInstanceCards(from: stL1, timeZone: utc)
                    let histL1 = PatcherViewModel.buildHistoricalCards(from: stL1, timeZone: utc)
                    check(lineL1.contains("载入界面确认于 ") && !lineL1.contains(" · 确认于") && !lineL1.contains("反和谐确认于"),
                          "R63 locked+12.0 menu scopes confirmation strictly to loading screen: \(lineL1)")
                    check(liveL1.count == 1 && liveL1[0].stateTone == .orange && liveL1[0].extraBadge == "12.0 已确认" &&
                          liveL1[0].extraTone == .green && liveL1[0].detail.contains("载入界面确认于 "),
                          "R63 locked+12.0 live card allows orange main + green extra with scoped ts: \(liveL1[0])")
                    check(histL1.count == 1 && histL1[0].stateBadge == "上次已锁定" &&
                          histL1[0].detail.contains("上次载入界面确认于 ") && histL1[0].detail.contains("12.0 已确认"),
                          "R63 locked+12.0 historical card scopes loading-screen ts: \(histL1[0].detail)")
                }

                // active + Retail conflict (7): live card AND historical card BOTH scope timestamp to anti-censorship!
                do {
                    var stAC = stReady; stAC.gameRunning = true; stAC.hasRetail = true; stAC.procCount = 1
                    stAC.instances = [
                        HelperInstanceState(id: 53, flavor: "retail", state: "active", needRestart: false, restartReason: "none",
                                            persisted: true, firstEffect: "verified", retailPatch: 7,
                                            retailCoverage: "conflict", retailStability: "invalidated",
                                            launchEpoch: 1700600000, confirmEpoch: 1700600010)
                    ]
                    let liveAC = PatcherViewModel.buildInstanceCards(from: stAC, timeZone: utc)
                    let histAC = PatcherViewModel.buildHistoricalCards(from: stAC, timeZone: utc)
                    check(liveAC[0].detail.contains("反和谐核对于 ") &&
                          histAC[0].detail.contains("上次反和谐核对于 ") &&
                          !histAC[0].detail.contains("上次确认于 ") &&
                          histAC[0].detail.contains("载入界面结果冲突，未能确认"),
                          "R63 active+conflict historical card keeps scoped 上次反和谐核对于: \(histAC[0].detail)")
                }
            }

            // 16. M04: VoiceOver toggleAccessibilityValue distinguishes cold/historical disconnected vs live states
            do {
                let vmA11y = PatcherViewModel()
                check(vmA11y.toggleAccessibilityValue == "尚未连接", "M04 cold disconnected value: \(vmA11y.toggleAccessibilityValue)")
                vmA11y.lastKnownToggleEnabled = false
                check(vmA11y.toggleAccessibilityValue == "未连接（上次已暂停）", "M04 disconnected last-paused value")
                vmA11y.lastKnownToggleEnabled = true
                check(vmA11y.toggleAccessibilityValue == "未连接（上次已启用）", "M04 disconnected last-enabled value")
                vmA11y.state.phase = .ready; vmA11y.state.enabled = false
                check(vmA11y.toggleAccessibilityValue == "已暂停", "M04 live paused value")
                vmA11y.state.enabled = true
                check(vmA11y.toggleAccessibilityValue == "已启用", "M04 live enabled value")
            }

            // 17. R64: Disconnected toggle consistency across panel, menu checkmark & VoiceOver a11y when ENABLED
            //     broadcast arrives with same wseq (before next watcher scan), plus unconfirmed click & uninstall guards
            do {
                let baseT = Date(timeIntervalSince1970: 1700001001)
                func runToggleDisconnect(startEnabled: Bool, withPriorPing: Bool, staleBroadcast: Bool) {
                    var ps = HelperProtocolSession(); ps.resetForHandshake()
                    let en0 = startEnabled ? 1 : 0
                    let en1 = startEnabled ? 0 : 1
                    _ = ps.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=\(en0)\tproto=2\tepoch=800\tcaps=inst_v1", now: baseT, monoNow: 100.0)
                    _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=800\tcaps=inst_v1", now: baseT, monoNow: 100.1)
                    var dm = DaemonLifecycleSession()
                    var tg = ToggleFeedbackSession()

                    // Initial fresh window scan (seq=2, wseq=1)
                    _ = ps.ingestLine("SNAP_BEGIN\tepoch=800\tseq=2\tcount=1\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(en0)\tgear=fast\trpatch=0\tperm=0", now: baseT, monoNow: 101.0)
                    _ = ps.ingestLine("INST\tepoch=800\tseq=2\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: baseT, monoNow: 101.0)
                    let rInit = ps.ingestLine("SNAP_END\tepoch=800\tseq=2\tcount=1", now: baseT, monoNow: 101.0)
                    if case .state(let s0) = rInit.event {
                        _ = dm.applyReadyState(s0)
                        _ = tg.applyAuthoritativeState(s0)
                    }
                    check(dm.lastConfirmedEnabled == startEnabled && dm.lastKnownConnectedState?.snapshotSeq == 2,
                          "R64 initial confirmed toggle=\(startEnabled), historySeq=2")

                    // User clicks toggle (panel or menu -> ToggleFeedbackSession)
                    let req = tg.beginToggle(target: !startEnabled, currentState: ps.state)
                    check(req != nil && dm.lastConfirmedEnabled == startEnabled,
                          "R64 unacknowledged local click MUST NOT mutate lastConfirmedEnabled")

                    if withPriorPing {
                        // In-flight STATUS reply carrying old enabled value (seq=4, wseq=1)
                        _ = ps.ingestLine("SNAP_BEGIN\tepoch=800\tseq=4\tcount=1\tcap_trunc=0\twseq=1\twage_ms=1\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(en0)\tgear=fast\trpatch=0\tperm=0", now: baseT.addingTimeInterval(0.2), monoNow: 101.2)
                        _ = ps.ingestLine("INST\tepoch=800\tseq=4\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: baseT.addingTimeInterval(0.2), monoNow: 101.2)
                        let rPing = ps.ingestLine("SNAP_END\tepoch=800\tseq=4\tcount=1", now: baseT.addingTimeInterval(0.2), monoNow: 101.2)
                        if case .state(let sp) = rPing.event {
                            _ = dm.applyReadyState(sp)
                            _ = tg.applyAuthoritativeState(sp)
                        }
                    }

                    // Daemon broadcasts confirmed toggle (seq=5, SAME wseq=1, optional stale wage_ms=7000)
                    let wage = staleBroadcast ? 7000 : 1
                    _ = ps.ingestLine("SNAP_BEGIN\tepoch=800\tseq=5\tcount=1\tcap_trunc=0\twseq=1\twage_ms=\(wage)\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=\(en1)\tgear=fast\trpatch=0\tperm=0", now: baseT.addingTimeInterval(0.5), monoNow: 101.5)
                    _ = ps.ingestLine("INST\tepoch=800\tseq=5\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: baseT.addingTimeInterval(0.5), monoNow: 101.5)
                    let rAck = ps.ingestLine("SNAP_END\tepoch=800\tseq=5\tcount=1", now: baseT.addingTimeInterval(0.5), monoNow: 101.5)
                    if case .state(let sAck) = rAck.event {
                        _ = dm.applyReadyState(sAck)
                        let tp = tg.applyAuthoritativeState(sAck)
                        check(tp.bannerText != nil, "R64 live toggle ack confirmed")
                    }

                    // Disconnect BEFORE next wseq scan -> window history stays at seq=2 (R62), while panel/menu/a11y ALL reflect !startEnabled (R64)!
                    dm.handleDisconnect()
                    tg.handleDisconnect()
                    let expectEn = !startEnabled
                    var dispSt = dm.latestState
                    if let knownEn = dm.lastConfirmedEnabled { dispSt.enabled = knownEn }
                    let vm64 = PatcherViewModel()
                    vm64.isSocketOpen = false
                    vm64.state = dispSt
                    vm64.lastKnownToggleEnabled = dm.lastConfirmedEnabled
                    let menuChecked = dm.lastConfirmedEnabled ?? dm.latestState.enabled
                    let expectA11y = expectEn ? "未连接（上次已启用）" : "未连接（上次已暂停）"
                    check(dm.lastKnownConnectedState?.snapshotSeq == 2 &&
                          dm.lastConfirmedEnabled == expectEn &&
                          vm64.state.enabled == expectEn &&
                          menuChecked == expectEn &&
                          vm64.toggleAccessibilityValue == expectA11y,
                          "R64 disconnect parity (start=\(startEnabled), ping=\(withPriorPing), stale=\(staleBroadcast)): histSeq=\(String(describing: dm.lastKnownConnectedState?.snapshotSeq)) visual=\(vm64.state.enabled) menu=\(menuChecked) a11y=\(vm64.toggleAccessibilityValue)")

                    // Unconfirmed reverse click before disconnect never alters lastConfirmedEnabled, and clean uninstall clears it to nil
                    check(dm.beginUninstall(), "R64 beginUninstall")
                    _ = dm.applyUninstallCompletion(ok: true, stderr: "")
                    check(dm.lastConfirmedEnabled == nil, "R64 clean uninstall clears lastConfirmedEnabled")
                }
                for startEn in [true, false] {
                    for ping in [false, true] {
                        runToggleDisconnect(startEnabled: startEn, withPriorPing: ping, staleBroadcast: false)
                    }
                }
                runToggleDisconnect(startEnabled: true, withPriorPing: false, staleBroadcast: true)
            }

            // 18. R65: Tracking-cap warning strictly matches displayed snapshot (live vs disconnected historical)
            do {
                let vm65 = PatcherViewModel()
                let oneCard = [InstanceCardItem(id: 1, ordinal: 1, flavor: "forever", flavorLabel: "无限服",
                                                launchTime: "06:30", stateBadge: "上次已验证", stateTone: .gray,
                                                extraBadge: nil, extraTone: .gray, detail: "上次确认于 06:30:01", isStale: true)]
                // (a) gained: 1 valid card (cap=false) + stale 16-card frame (state.capTruncated=true) -> disconnected MUST NOT show warning!
                vm65.isSocketOpen = false
                vm65.state.capTruncated = true
                vm65.lastKnownCards = oneCard
                vm65.lastKnownCapTruncated = false
                check(vm65.displayedCapTruncatedWarning == nil,
                      "R65 gained: stale capTruncated MUST NOT leak onto 1-card valid history")

                // (b) lost: 16 valid cards (cap=true) + stale 1-card frame (state.capTruncated=false) -> disconnected MUST preserve warning!
                vm65.state.capTruncated = false
                vm65.lastKnownCapTruncated = true
                check(vm65.displayedCapTruncatedWarning == "注意：上次记录已达追踪上限，部分运行窗口可能未完整列出",
                      "R65 lost: valid history capTruncated preserved on disconnect: \(String(describing: vm65.displayedCapTruncatedWarning))")

                // (c) no-prior: first frame stale cap=true, no history cards -> MUST NOT show orphan warning!
                vm65.state.capTruncated = true
                vm65.lastKnownCards = []
                vm65.lastKnownCapTruncated = false
                check(vm65.displayedCapTruncatedWarning == nil,
                      "R65 no-prior: zero orphan cap warning without valid history")

                // (d) live connected cap=true shows live warning; negotiatingV2 suppresses it
                vm65.isSocketOpen = true
                vm65.state.negotiationState = .v2Ready
                vm65.state.capTruncated = true
                check(vm65.displayedCapTruncatedWarning == "注意：已达追踪上限，部分运行窗口可能未完整列出",
                      "R65 live connected cap warning preserved")
                vm65.state.negotiationState = .negotiatingV2
                check(vm65.displayedCapTruncatedWarning == nil, "R65 negotiatingV2 suppresses unsettled cap warning")
            }

            // 19. R61 maintenance-phase diagnostics guard: while operating/verifying, NEVER recommend disabled/hidden actions
            do {
                for reg in [LegacyDaemonRegistrationStatus.requiresApproval, .enabled, .notRegistered, .notFound, .unknown] {
                    let dOp = DiagnosticsBuilder.buildReport(
                        state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true,
                        macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                        localBattleNetRunning: false, registrationStatus: reg,
                        isMaintenanceOperating: true, isMaintenanceVerifying: false, now: t0, timeZone: utc
                    )
                    check(dOp.contains("Summary: 后台服务正在执行部署或卸载维护，请稍候完成后再操作") &&
                          !dOp.contains("重新连接后台") && !dOp.contains("重装后台服务"),
                          "R61 operating (\(reg.diagnosticLabel)) advises waiting, no disabled controls: \(dOp)")

                    let dVer = DiagnosticsBuilder.buildReport(
                        state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true,
                        macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                        localBattleNetRunning: false, registrationStatus: reg,
                        isMaintenanceOperating: false, isMaintenanceVerifying: true, now: t0, timeZone: utc
                    )
                    check(dVer.contains("Summary: 后台服务已部署，正在等待连接与握手校验，请稍候") &&
                          !dVer.contains("重新连接后台") && !dVer.contains("重装后台服务") && !dVer.contains("卸载"),
                          "R61 verifying (\(reg.diagnosticLabel)) advises waiting, no hidden controls: \(dVer)")
                }
            }

            // 20. R61 connected-maintenance guard: sync-timeout while still connected -> beginInstall / beginUninstall -> failure restore -> snapshot recovery
            do {
                for opKind in ["deploy", "uninstall"] {
                    var ps = HelperProtocolSession(); ps.resetForHandshake()
                    _ = ps.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=701\tcaps=inst_v1", now: t0, monoNow: 100.0)
                    _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=701\tcaps=inst_v1", now: t0, monoNow: 100.1)
                    // Tick at +7s triggers initialSyncTimedOut
                    if let stTmo = ps.onPingTick(now: t0.addingTimeInterval(7), monoNow: 107.0) {
                        var dm = DaemonLifecycleSession()
                        _ = dm.applyReadyState(stTmo)
                        check(dm.isNegotiationSyncTimedOut, "R61 connected(\(opKind)): sync timeout active at 7s")
                        let ctlBefore = dm.controlsState(installed: true)
                        check(ctlBefore.primaryAction == .reinstall && ctlBefore.buttonTitle == "重装后台服务",
                              "R61 connected(\(opKind)): reinstall available before op")

                        let started = (opKind == "deploy") ? dm.beginInstall(openBattleNetOnReady: false) : dm.beginUninstall()
                        check(started && dm.daemonOpInProgress, "R61 connected(\(opKind)): maintenance started while still connected")
                        let ctlOp = dm.controlsState(installed: true)
                        check(ctlOp.primaryAction == .busy && !ctlOp.buttonEnabled && ctlOp.buttonTitle == "处理中…" &&
                              !dm.canExecuteManualReconnect(installed: true) && ctlOp.menuUninstallHidden,
                              "R61 connected(\(opKind)): controls locked during op")
                        let maintStatus = dm.connectedMaintenanceStatusText() ?? ""
                        check(maintStatus.contains("上次同步超时") && maintStatus.contains("请稍候") &&
                              !maintStatus.contains("重连") && !maintStatus.contains("重装"),
                              "R61 connected(\(opKind)): connectedMaintenanceStatusText preserves timeout & drops disabled actions: \(maintStatus)")
                        let maintHint = dm.syncTimedOutBottomHint(controls: ctlOp)
                        check(maintHint.text.contains("请稍候") && !maintHint.text.contains("重装") && !maintHint.text.contains("重连"),
                              "R61 connected(\(opKind)): hint advises waiting: \(maintHint.text)")
                        let diagOp = DiagnosticsBuilder.buildReport(
                            state: dm.latestState, cachedLocalSIP: .allowed, daemonInstalled: true,
                            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                            localBattleNetRunning: false, registrationStatus: .enabled,
                            isMaintenanceOperating: dm.daemonOpInProgress, isMaintenanceVerifying: dm.pendingDaemonVerify,
                            isNegotiationSyncTimedOut: dm.isNegotiationSyncTimedOut, now: t0.addingTimeInterval(8), timeZone: utc
                        )
                        check(diagOp.contains("Summary: 上次同步超时，后台服务正在执行部署或卸载维护，请稍候完成后再操作") &&
                              !diagOp.contains("可点击「重装") && !diagOp.contains("重新连接"),
                              "R61 connected(\(opKind)): diagnostics summary suppresses disabled controls while connected: \(diagOp)")

                        // Simulate maintenance failure while still connected -> controls & sync-timeout recovery restore cleanly
                        if opKind == "deploy" {
                            _ = dm.applyInstallCompletion(ok: false, stderr: "User canceled")
                        } else {
                            _ = dm.applyUninstallCompletion(ok: false, stderr: "User canceled")
                        }
                        check(!dm.daemonOpInProgress && dm.connectedMaintenanceStatusText() == nil,
                              "R61 connected(\(opKind)): failure clears maintenance busy")
                        let ctlAfterFail = dm.controlsState(installed: true)
                        let textAfterFail = dm.syncTimedOutStatusText(controls: ctlAfterFail)
                        check(ctlAfterFail.primaryAction == .reinstall && ctlAfterFail.buttonEnabled &&
                              dm.canExecuteManualReconnect(installed: true) && textAfterFail.contains("重装后台服务"),
                              "R61 connected(\(opKind)): failure restores reinstall & reconnect guidance: \(textAfterFail)")

                        // First fresh snapshot arrives -> clears sync timeout cleanly
                        _ = ps.ingestLine("SNAP_BEGIN\tepoch=701\tseq=1\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(10), monoNow: 110.0)
                        if case .state(let stOk) = ps.ingestLine("SNAP_END\tepoch=701\tseq=1\tcount=0", now: t0.addingTimeInterval(10), monoNow: 110.0).event {
                            _ = dm.applyReadyState(stOk)
                            check(!dm.isNegotiationSyncTimedOut && dm.controlsState(installed: true).primaryAction == .uninstall,
                                  "R61 connected(\(opKind)): fresh snapshot clears sync timeout")
                        }
                    } else {
                        check(false, "R61 connected(\(opKind)): expected timeout state at 7s")
                    }
                }
            }

            // 21. R66: Sync-timeout action label parity across all 4 version relations x 2 installed states + at5-hello local 5s timeout
            do {
                let versionCases: [(String, String, Int, Bool, String, Bool)] = [
                    // (label, ver, build, installed, expectedButtonOrProtected, isProtected)
                    ("exact-present",   kExpectedHelperVer, kExpectedHelperBuild,     true,  "重装后台服务", false),
                    ("exact-absent",    kExpectedHelperVer, kExpectedHelperBuild,     false, "安装后台服务", false),
                    ("old-present",     kExpectedHelperVer, kExpectedHelperBuild - 1, true,  "更新后台服务", false),
                    ("old-absent",      kExpectedHelperVer, kExpectedHelperBuild - 1, false, "安装后台服务", false),
                    ("newer-present",   kExpectedHelperVer, kExpectedHelperBuild + 1, true,  "已只读保护",   true),
                    ("newer-absent",    kExpectedHelperVer, kExpectedHelperBuild + 1, false, "已只读保护",   true),
                    ("unknown-present", "badver",           0,                        true,  "已只读保护",   true),
                    ("unknown-absent",  "badver",           0,                        false, "已只读保护",   true),
                ]
                for (lbl, ver, bld, inst, expectSub, isProt) in versionCases {
                    var ps = HelperProtocolSession(); ps.resetForHandshake()
                    let bldPart = bld > 0 ? "\tbuild=\(bld)" : ""
                    _ = ps.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(ver)\(bldPart)\tenabled=1\tproto=2\tepoch=710\tcaps=inst_v1", now: t0, monoNow: 200.0)
                    _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=710\tcaps=inst_v1", now: t0, monoNow: 200.1)
                    if let stTmo = ps.onPingTick(now: t0.addingTimeInterval(7), monoNow: 207.0) {
                        var dm = DaemonLifecycleSession(); _ = dm.applyReadyState(stTmo)
                        let ctl = dm.controlsState(installed: inst)
                        let syncText = dm.syncTimedOutStatusText(controls: ctl)
                        let syncHint = dm.syncTimedOutBottomHint(controls: ctl)
                        let bnetPlan = dm.battleNetLaunchRecoveryPlan(installed: inst, isSocketOpen: true, registrationStatus: .enabled)
                        let repairArg: String? = (ctl.primaryAction == .install || ctl.primaryAction == .update || ctl.primaryAction == .reinstall) ? ctl.buttonTitle : nil
                        let diag = DiagnosticsBuilder.buildReport(
                            state: dm.latestState, cachedLocalSIP: .allowed, daemonInstalled: inst,
                            macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                            localBattleNetRunning: false, registrationStatus: .enabled,
                            isMaintenanceOperating: false, isMaintenanceVerifying: false,
                            isNegotiationSyncTimedOut: dm.isNegotiationSyncTimedOut,
                            repairActionTitle: repairArg, now: t0.addingTimeInterval(7), timeZone: utc
                        )
                        check(syncText.contains(expectSub) && syncHint.text.contains(expectSub) && diag.contains(expectSub),
                              "R66 (\(lbl)): title/hint/diag must match '\(expectSub)' | title=\(syncText) | hint=\(syncHint.text)")
                        if isProt {
                            check(ctl.primaryAction == .newerDaemon && bnetPlan.kind == .proceedDirect,
                                  "R66 (\(lbl)): read-only protected daemon never prompts overwrite")
                        } else {
                            check(ctl.buttonTitle == expectSub && bnetPlan.primaryButtonTitle == expectSub &&
                                  bnetPlan.alertBody.contains("「\(expectSub)」"),
                                  "R66 (\(lbl)): button & Battle.net prompt match '\(expectSub)' (got \(ctl.buttonTitle) / \(bnetPlan.primaryButtonTitle))")
                        }
                        // StatusFormatter.format(st) without install context must NOT hardcode "重装后台服务"
                        let fmtNoCtx = StatusFormatter.format(stTmo, timeZone: utc)
                        check(!fmtNoCtx.text.contains("重装后台服务"),
                              "R66 (\(lbl)): context-free StatusFormatter must not hardcode 重装后台服务: \(fmtNoCtx.text)")
                    } else {
                        check(false, "R66 (\(lbl)): expected sync timeout state at 7s")
                    }
                }

                // at5-hello: Local 5s verify timeout on exact build fires BEFORE HelperState.initialSyncTimedOut flips -> diagnostics MUST agree with panel!
                var ps5 = HelperProtocolSession(); ps5.resetForHandshake()
                _ = ps5.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=715\tcaps=inst_v1", now: t0, monoNow: 300.0)
                _ = ps5.ingestLine("HELLO_OK\tproto=2\tepoch=715\tcaps=inst_v1", now: t0, monoNow: 300.1)
                let stPreTmo = ps5.state
                var dm5 = DaemonLifecycleSession()
                _ = dm5.beginInstall(openBattleNetOnReady: false)
                let instPlan = dm5.applyInstallCompletion(ok: true, stderr: "")
                _ = dm5.applyReadyState(stPreTmo)
                _ = dm5.handleVerifyTimeout(expectedGen: instPlan.verifyGen)
                check(!stPreTmo.initialSyncTimedOut && dm5.isNegotiationSyncTimedOut,
                      "R66 at5-hello: local verify timeout sets isNegotiationSyncTimedOut before client 6s timer")
                let ctl5 = dm5.controlsState(installed: true)
                let diag5 = DiagnosticsBuilder.buildReport(
                    state: dm5.latestState, cachedLocalSIP: .allowed, daemonInstalled: true,
                    macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [],
                    localBattleNetRunning: false, registrationStatus: .enabled,
                    isMaintenanceOperating: false, isMaintenanceVerifying: false,
                    isNegotiationSyncTimedOut: dm5.isNegotiationSyncTimedOut,
                    repairActionTitle: ctl5.buttonTitle, now: t0.addingTimeInterval(5), timeZone: utc
                )
                check(diag5.contains("Freshness: awaiting_first_snapshot (sync_timeout) | initial_sync_timed_out=yes") &&
                      diag5.contains("Summary: 后台同步超时，未收到首份有效状态（可在菜单栏重连或点击右下角「重装后台服务」）") &&
                      !diag5.contains("正在同步后台状态"),
                      "R66 at5-hello: diagnostics reflects local 5s sync timeout + exact button title: \(diag5)")
            }

            // 22. R67: Legacy v1 (or v2->v1 fallback) before first valid STATE must NOT prematurely report "等待游戏启动…"
            do {
                // (a) legacy-on: 2.4.7 READY enabled=1 (no STATE yet)
                var psOn = HelperProtocolSession(); psOn.resetForHandshake()
                _ = psOn.ingestLine("READY\tpid=80\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0, monoNow: 400.0)
                let dOn = StatusFormatter.format(psOn.state, timeZone: utc)
                let hOn = StatusFormatter.bottomHint(psOn.state)
                let diagOn = DiagnosticsBuilder.buildReport(state: psOn.state, cachedLocalSIP: .allowed, daemonInstalled: true, macOSVersion: "15.2.0", externalWoWDetected: false, recentLogs: [], localBattleNetRunning: false, now: t0, timeZone: utc)
                check(dOn.text == "已连接，正在等待后台状态…" && dOn.tone == .orange &&
                      dOn.menuTitle == "CN-WoW Patcher · 已连接，正在等待后台状态…" &&
                      hOn.text.contains("正在等待首份业务状态") &&
                      diagOn.contains("Summary: 已连接，正在等待后台状态…") &&
                      !diagOn.contains("等待游戏启动"),
                      "R67 legacy-on waits for first STATE across title/menu/diag: \(dOn.text)")

                // (b) legacy-off: 2.4.7 READY enabled=0 preserves known paused fact
                var psOff = HelperProtocolSession(); psOff.resetForHandshake()
                _ = psOff.ingestLine("READY\tpid=81\tsip=1\tdaemon=1\tver=2.4.7\tenabled=0", now: t0, monoNow: 400.0)
                let dOff = StatusFormatter.format(psOff.state, timeZone: utc)
                check(dOff.text.contains("反和谐已暂停") && dOff.tone == .orange,
                      "R67 legacy-off preserves known paused fact: \(dOff.text)")

                // (c) legacy-fallback: V2 daemon falls back to v1 without STATE yet
                var psFb = HelperProtocolSession(); psFb.resetForHandshake()
                _ = psFb.ingestLine("READY\tpid=82\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=720\tcaps=inst_v1", now: t0, monoNow: 400.0)
                _ = psFb.ingestLine("HELLO_ERR\tmin_proto=1\tmax_proto=1", now: t0, monoNow: 400.1)
                _ = psFb.ingestLine("HELLO_OK\tproto=1\tepoch=720", now: t0, monoNow: 400.2)
                let dFb = StatusFormatter.format(psFb.state, timeZone: utc)
                check(psFb.state.negotiationState == .v1Settled && !psFb.state.hasReceivedLegacyState &&
                      dFb.text == "已连接，正在等待后台状态…" && StatusFormatter.daemonLabel(psFb.state) == "后台服务：同步中…",
                      "R67 legacy-fallback waits for STATE & labels syncing: \(dFb.text)")

                // (d) legacy-invalid: malformed STATE rejected -> still waits
                _ = psOn.ingestLine("STATE\tmalformed_without_required_fields=1", now: t0.addingTimeInterval(1), monoNow: 401.0)
                check(!psOn.state.hasReceivedLegacyState && StatusFormatter.format(psOn.state, timeZone: utc).text == "已连接，正在等待后台状态…",
                      "R67 legacy-invalid keeps waiting")

                // (e) legacy-wait: stale timeout before first STATE -> preserves initial_scan_pending text
                _ = psOn.onPingTick(now: t0.addingTimeInterval(7), monoNow: 407.0)
                check(psOn.state.isStateStale && StatusFormatter.format(psOn.state, timeZone: utc).text.contains("首次扫描"),
                      "R67 legacy-wait preserves timeout text: \(StatusFormatter.format(psOn.state, timeZone: utc).text)")

                // (f) legacy-complete: valid STATE arrives -> transitions to active / idle cleanly
                _ = psOn.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(8), monoNow: 408.0)
                let dDone = StatusFormatter.format(psOn.state, timeZone: utc)
                check(psOn.state.hasReceivedLegacyState && dDone.text.contains("已生效"),
                      "R67 legacy-complete recovers to active summary: \(dDone.text)")
            }

            // 23. R68: Base-first live refresh clears maintenance residue on exact exit (Path A: wseq=0 verify timeout; Path B: local-timeout deploy/uninstall cancel)
            do {
                final class R68Host: DaemonMaintenanceHost {
                    var daemonSession = DaemonLifecycleSession()
                    var isHelperSocketOpen = true
                    var installed = true
                    let viewModel = PatcherViewModel()
                    var statusText: String { viewModel.statusText }
                    var helperText: String { viewModel.helperText }
                    var hintText: String { viewModel.hintText }
                    var menuTitle = ""
                    var trayDesc = ""
                    var controls: DaemonControlsState {
                        get { viewModel.controls }
                        set { viewModel.controls = newValue }
                    }
                    var logs: [String] = []
                    func isDaemonInstalled() -> Bool { installed }
                    func appendMaintenanceLog(_ message: String) { logs.append(message) }
                    func renderDisconnectedLocalIndicators() {}
                    func applyDaemonControls(_ ctl: DaemonControlsState) {
                        viewModel.controls = ctl
                        guard daemonSession.latestState.isConnected else { return }
                        let ui = daemonSession.resolveConnectedDisplay(controls: ctl)
                        // Production viewModel commit point shared directly with AppDelegate.applyDaemonControls
                        viewModel.applyConnectedDisplay(ui)
                        menuTitle = ui.menuTitle
                        trayDesc = ui.trayAccessibilityDescription
                    }
                }

                // Path A: deploy ok -> READY + HELLO_OK + wseq=0 empty snapshot -> 5s verify timeout (NO next frame!)
                let hostA = R68Host()
                _ = hostA.daemonSession.beginInstall(openBattleNetOnReady: false)
                let planA = hostA.daemonSession.applyInstallCompletion(ok: true, stderr: "")
                var psA = HelperProtocolSession(); psA.resetForHandshake()
                _ = psA.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=910\tcaps=inst_v1", now: t0, monoNow: 100.0)
                _ = psA.ingestLine("HELLO_OK\tproto=2\tepoch=910\tcaps=inst_v1", now: t0, monoNow: 100.1)
                _ = psA.ingestLine("SNAP_BEGIN\tepoch=910\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 100.2)
                _ = psA.ingestLine("SNAP_END\tepoch=910\tseq=1\tcount=0", now: t0, monoNow: 100.2)
                _ = hostA.daemonSession.applyReadyState(psA.state)
                hostA.refreshDaemonUI()
                check(hostA.hintText == "后台服务正在部署与校验，请稍候片刻…" && hostA.trayDesc == "CN-WoW Patcher 后台校验中",
                      "R68 Path A before timeout shows verifying hint & tray desc")
                let firedA = hostA.handleScheduledVerifyTimeout(expectedGen: planA.verifyGen)
                check(firedA && hostA.controls.buttonTitle == "卸载后台服务" && hostA.controls.buttonEnabled &&
                      hostA.daemonSession.canExecuteManualReconnect(installed: true) &&
                      hostA.hintText == "后台已完成连接，正在执行首次进程扫描，请稍候…" &&
                      !hostA.hintText.contains("部署与校验") &&
                      hostA.trayDesc == "CN-WoW Patcher 后台首次扫描中",
                      "R68 Path A zero-expire MUST immediately clear verifying hint without waiting for next frame: hint=\(hostA.hintText)")

                // Path B: local verify timeout on negotiatingV2 (no client 6.5s timeout yet) -> start deploy/uninstall -> cancel (NO next frame!)
                for opKind in ["deploy", "uninstall"] {
                    let hostB = R68Host()
                    _ = hostB.daemonSession.beginInstall(openBattleNetOnReady: false)
                    let planB = hostB.daemonSession.applyInstallCompletion(ok: true, stderr: "")
                    var psB = HelperProtocolSession(); psB.resetForHandshake()
                    _ = psB.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=911\tcaps=inst_v1", now: t0, monoNow: 200.0)
                    _ = psB.ingestLine("HELLO_OK\tproto=2\tepoch=911\tcaps=inst_v1", now: t0, monoNow: 200.1)
                    _ = hostB.daemonSession.applyReadyState(psB.state)
                    _ = hostB.handleScheduledVerifyTimeout(expectedGen: planB.verifyGen)
                    check(hostB.daemonSession.isNegotiationSyncTimedOut && hostB.controls.primaryAction == .reinstall,
                          "R68 Path B(\(opKind)): local timeout enables reinstall")
                    let okStart = (opKind == "deploy") ? hostB.daemonSession.beginInstall(openBattleNetOnReady: false) : hostB.daemonSession.beginUninstall()
                    hostB.refreshDaemonUI()
                    check(okStart && hostB.statusText.contains("正在执行部署或卸载维护") && hostB.trayDesc == "CN-WoW Patcher 后台维护中",
                          "R68 Path B(\(opKind)): op started shows maintenance")
                    if opKind == "deploy" {
                        _ = hostB.daemonSession.applyInstallCompletion(ok: false, stderr: "User canceled")
                    } else {
                        _ = hostB.daemonSession.applyUninstallCompletion(ok: false, stderr: "User canceled")
                    }
                    hostB.refreshDaemonUI()
                    check(hostB.statusText == "正在同步后台状态…" &&
                          hostB.hintText == "正在与后台协商协议并同步首份状态，请稍候…" &&
                          hostB.menuTitle == "CN-WoW Patcher · 正在同步后台状态…" &&
                          hostB.trayDesc == "CN-WoW Patcher 正在同步后台状态" &&
                          !hostB.statusText.contains("维护") && !hostB.hintText.contains("部署与校验"),
                          "R68 Path B(\(opKind)): immediate cancel clears maintenance residue on exact refresh: status=\(hostB.statusText), hint=\(hostB.hintText)")
                }
            }

            // 24. R69: Menu bar tray icon accessibilityDescription accurately reflects live/syncing/stale/idle states
            do {
                var ps = HelperProtocolSession(); ps.resetForHandshake()
                var stHs = HelperState(); stHs.phase = .handshaking
                check(StatusFormatter.trayAccessibilityDescription(for: stHs) == "CN-WoW Patcher 正在连接后台",
                      "R69 handshaking must not say 等待游戏启动")
                check(StatusFormatter.trayAccessibilityDescription(for: HelperState()) == "CN-WoW Patcher 后台未连接",
                      "R69 disconnected reports 后台未连接")
                _ = ps.ingestLine("READY\tpid=80\tsip=1\tdaemon=1\tver=2.4.7\tenabled=1", now: t0, monoNow: 500.0)
                check(StatusFormatter.trayAccessibilityDescription(for: ps.state) == "CN-WoW Patcher 正在等待后台状态",
                      "R69 legacy-on must not claim 等待游戏启动")
                _ = ps.ingestLine("STATE\tinvalid=1", now: t0.addingTimeInterval(1), monoNow: 501.0)
                check(StatusFormatter.trayAccessibilityDescription(for: ps.state) == "CN-WoW Patcher 正在等待后台状态",
                      "R69 legacy-bad must not claim 等待游戏启动")
                _ = ps.ingestLine("STATE\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 502.0)
                check(StatusFormatter.trayAccessibilityDescription(for: ps.state) == "CN-WoW Patcher 反和谐已生效",
                      "R69 legacy-done reports 反和谐已生效")

                var ps2 = HelperProtocolSession(); ps2.resetForHandshake()
                _ = ps2.ingestLine("READY\tpid=81\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=920\tcaps=inst_v1", now: t0, monoNow: 600.0)
                _ = ps2.ingestLine("HELLO_OK\tproto=2\tepoch=920\tcaps=inst_v1", now: t0, monoNow: 600.1)
                check(StatusFormatter.trayAccessibilityDescription(for: ps2.state) == "CN-WoW Patcher 正在同步后台状态",
                      "R69 negotiatingV2 reports 正在同步后台状态")
                _ = ps2.ingestLine("SNAP_BEGIN\tepoch=920\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 600.2)
                _ = ps2.ingestLine("SNAP_END\tepoch=920\tseq=1\tcount=0", now: t0, monoNow: 600.2)
                check(StatusFormatter.trayAccessibilityDescription(for: ps2.state) == "CN-WoW Patcher 后台首次扫描中" &&
                      StatusFormatter.daemonLabel(ps2.state) == "后台服务：等待首扫…",
                      "R69 wseq=0 must report 后台首次扫描中 & 后台服务：等待首扫…, NOT 省电/等待游戏启动")
                _ = ps2.ingestLine("SNAP_BEGIN\tepoch=920\tseq=2\tcount=0\tcap_trunc=0\twseq=1\twage_ms=5\tsip=1\tbnet=1\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(1), monoNow: 601.0)
                _ = ps2.ingestLine("SNAP_END\tepoch=920\tseq=2\tcount=0", now: t0.addingTimeInterval(1), monoNow: 601.0)
                check(StatusFormatter.trayAccessibilityDescription(for: ps2.state) == "CN-WoW Patcher 等待游戏启动",
                      "R69 valid non-stale idle reports 等待游戏启动")
                _ = ps2.ingestLine("SNAP_BEGIN\tepoch=920\tseq=3\tcount=1\tcap_trunc=0\twseq=2\twage_ms=7000\tsip=1\tbnet=1\tgame=1\tforever=1\tretail=0\tprocs=1\tuncensor=active\tfstate=active\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(8), monoNow: 608.0)
                _ = ps2.ingestLine("INST\tepoch=920\tseq=3\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: t0.addingTimeInterval(8), monoNow: 608.0)
                _ = ps2.ingestLine("SNAP_END\tepoch=920\tseq=3\tcount=1", now: t0.addingTimeInterval(8), monoNow: 608.0)
                check(StatusFormatter.trayAccessibilityDescription(for: ps2.state) == "CN-WoW Patcher 后台暂未更新",
                      "R69 stale snapshot with cards must report 后台暂未更新, NOT 等待游戏启动")
                var stPaused = ps2.state; stPaused.isStateStale = false; stPaused.gameRunning = false; stPaused.enabled = false
                check(StatusFormatter.trayAccessibilityDescription(for: stPaused) == "CN-WoW Patcher 反和谐已暂停",
                      "R69 paused reports 反和谐已暂停")
            }

            // 25. M07: Log window positioning preserves user placement when already visible on-screen, docks when hidden or off-screen
            do {
                let screenVis = CGRect(x: 0, y: 0, width: 1512, height: 900)
                let logSize = CGSize(width: 620, height: 390)
                let mainRight = CGRect(x: 74, y: 138, width: 444, height: 400)
                // Visible & on-screen user-moved position -> returns nil (DO NOT move on ⌘F!)
                let keepPos = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: 832, y: 405), logSize: logSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis]
                )
                check(keepPos == nil, "M07 visible on-screen log window keeps user placement on ⌘F")
                // Visible but off-screen (e.g. unplugged monitor) -> recovers cleanly beside main window
                let recoverPos = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: -1100, y: 405), logSize: logSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis]
                )
                check(recoverPos == CGPoint(x: 530, y: 138), "M07 off-screen log window recovers to (530, 138): \(String(describing: recoverPos))")
                // First open / hidden with room on right -> docks right
                let dockRight = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: .zero, logSize: logSize, isVisible: false,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis]
                )
                check(dockRight == CGPoint(x: 530, y: 138), "M07 hidden log window docks right (530, 138)")
                // Hidden with main window near right edge -> docks left
                let mainNearRight = CGRect(x: 1020, y: 138, width: 444, height: 400)
                let dockLeft = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: .zero, logSize: logSize, isVisible: false,
                    mainFrame: mainNearRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis]
                )
                check(dockLeft == CGPoint(x: 388, y: 138), "M07 hidden log window near right edge docks left (388, 138): \(String(describing: dockLeft))")
                // Barely-peeking edge slivers (1pt / 12pt / 48pt overlap -> search bar off-screen) rescue back beside main window
                for peek in [1.0, 12.0, 48.0] {
                    let sliverOrigin = CGPoint(x: screenVis.maxX - peek, y: 405)
                    let rescued = PatcherViewModel.resolvedLogWindowOrigin(
                        currentOrigin: sliverOrigin, logSize: logSize, isVisible: true,
                        mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis]
                    )
                    check(rescued == CGPoint(x: 530, y: 138), "M07 \(Int(peek))pt edge sliver rescues to (530, 138): \(String(describing: rescued))")
                }
                // Secondary monitor full placement stays untouched (both normal open & ⌘F)
                let leftScreen = CGRect(x: -1440, y: 0, width: 1440, height: 900)
                let keepSecondary = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: -1100, y: 405), logSize: logSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [leftScreen, screenVis],
                    requireSearchBarVisible: true
                )
                check(keepSecondary == nil, "M07 usable placement on secondary monitor stays untouched on ⌘F")
                // M07-B: On ⌘F (requireSearchBarVisible: true), left-pushed x=-420 (only right 200pt visible, search bar off-screen)
                // and top-pushed (only bottom 120pt visible, search bar above screen) MUST rescue; right-pushed x=1312 (left 200pt visible,
                // search bar visible) stays put!
                let fullLogSize = CGSize(width: 620, height: 422)
                let leftPushedKeepNormal = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: -420, y: 300), logSize: fullLogSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis],
                    requireSearchBarVisible: false
                )
                let leftPushedRescueFind = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: -420, y: 300), logSize: fullLogSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis],
                    requireSearchBarVisible: true
                )
                let topPushedRescueFind = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: 300, y: 780), logSize: fullLogSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis],
                    requireSearchBarVisible: true
                )
                let rightPushedKeepFind = PatcherViewModel.resolvedLogWindowOrigin(
                    currentOrigin: CGPoint(x: 1312, y: 300), logSize: fullLogSize, isVisible: true,
                    mainFrame: mainRight, hostVisibleFrame: screenVis, allVisibleFrames: [screenVis],
                    requireSearchBarVisible: true
                )
                check(leftPushedKeepNormal == nil && leftPushedRescueFind == CGPoint(x: 530, y: 138) &&
                      topPushedRescueFind == CGPoint(x: 530, y: 138) && rightPushedKeepFind == nil,
                      "M07-B ⌘F rescues off-screen search bar while preserving visible search bar placements")
            }

            // 26. R70: First received positive-wseq snapshot that is already stale (wage_ms >= 6000 or < 0) reports "后台暂未更新", NOT "首次扫描"
            do {
                for hasCard in [false, true] {
                    for wageMs in [-1, 6000, 6001, 7000] {
                        var ps = HelperProtocolSession(); ps.resetForHandshake()
                        _ = ps.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=930\tcaps=inst_v1", now: t0, monoNow: 100.0)
                        _ = ps.ingestLine("HELLO_OK\tproto=2\tepoch=930\tcaps=inst_v1", now: t0, monoNow: 100.1)
                        let cnt = hasCard ? 1 : 0
                        let unc = hasCard ? "active" : "idle"
                        let fst = hasCard ? "active" : "idle"
                        _ = ps.ingestLine("SNAP_BEGIN\tepoch=930\tseq=1\tcount=\(cnt)\tcap_trunc=0\twseq=2\twage_ms=\(wageMs)\tsip=1\tbnet=1\tgame=\(cnt)\tforever=\(cnt)\tretail=0\tprocs=\(cnt)\tuncensor=\(unc)\tfstate=\(fst)\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 100.2)
                        if hasCard {
                            _ = ps.ingestLine("INST\tepoch=930\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: t0, monoNow: 100.2)
                        }
                        _ = ps.ingestLine("SNAP_END\tepoch=930\tseq=1\tcount=\(cnt)", now: t0, monoNow: 100.2)
                        var dm = DaemonLifecycleSession(); _ = dm.applyReadyState(ps.state)
                        let ctl = dm.controlsState(installed: true)
                        let ui = dm.resolveConnectedDisplay(controls: ctl, timeZone: utc)
                        check(dm.isFirstPositiveSnapshotStale && dm.canExecuteTrayReconnect &&
                              ui.helperText == "后台常驻 · 暂未更新" &&
                              ui.statusText.contains("后台暂未更新") && !ui.statusText.contains("首次扫描") &&
                              ui.hintText.contains("暂未返回最新有效状态") && !ui.hintText.contains("首次进程扫描") &&
                              ui.trayAccessibilityDescription == "CN-WoW Patcher 后台暂未更新" &&
                              dm.lastKnownConnectedState == nil,
                              "R70 stale first positive wseq (card=\(hasCard), wage=\(wageMs)) reports 后台暂未更新 & keeps reconnect: \(ui)")

                        // Subsequent fresh wseq=3 recovers immediately to valid active or idle
                        _ = ps.ingestLine("SNAP_BEGIN\tepoch=930\tseq=2\tcount=\(cnt)\tcap_trunc=0\twseq=3\twage_ms=1\tsip=1\tbnet=1\tgame=\(cnt)\tforever=\(cnt)\tretail=0\tprocs=\(cnt)\tuncensor=\(unc)\tfstate=\(fst)\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0.addingTimeInterval(2), monoNow: 102.0)
                        if hasCard {
                            _ = ps.ingestLine("INST\tepoch=930\tseq=2\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: t0.addingTimeInterval(2), monoNow: 102.0)
                        }
                        _ = ps.ingestLine("SNAP_END\tepoch=930\tseq=2\tcount=\(cnt)", now: t0.addingTimeInterval(2), monoNow: 102.0)
                        _ = dm.applyReadyState(ps.state)
                        let uiRec = dm.resolveConnectedDisplay(controls: dm.controlsState(installed: true), timeZone: utc)
                        let expDesc = hasCard ? "CN-WoW Patcher 反和谐已生效" : "CN-WoW Patcher 等待游戏启动"
                        check(!dm.isFirstPositiveSnapshotStale && !dm.canExecuteTrayReconnect &&
                              uiRec.trayAccessibilityDescription == expDesc,
                              "R70 fresh wseq=3 recovery (card=\(hasCard), wage=\(wageMs)): \(uiRec.trayAccessibilityDescription)")
                    }
                    // Contrast: fresh 5999ms on first wseq=2 is NOT stale!
                    var psOk = HelperProtocolSession(); psOk.resetForHandshake()
                    _ = psOk.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=931\tcaps=inst_v1", now: t0, monoNow: 100.0)
                    _ = psOk.ingestLine("HELLO_OK\tproto=2\tepoch=931\tcaps=inst_v1", now: t0, monoNow: 100.1)
                    let cnt = hasCard ? 1 : 0
                    let unc = hasCard ? "active" : "idle"
                    let fst = hasCard ? "active" : "idle"
                    _ = psOk.ingestLine("SNAP_BEGIN\tepoch=931\tseq=1\tcount=\(cnt)\tcap_trunc=0\twseq=2\twage_ms=5999\tsip=1\tbnet=1\tgame=\(cnt)\tforever=\(cnt)\tretail=0\tprocs=\(cnt)\tuncensor=\(unc)\tfstate=\(fst)\trstate=idle\tenabled=1\tgear=fast\trpatch=0\tperm=0", now: t0, monoNow: 100.2)
                    if hasCard {
                        _ = psOk.ingestLine("INST\tepoch=931\tseq=1\tid=1\tflavor=forever\tstate=active\trestart=0\treason=none\tpersisted=1\tfirst=verified\trpatch=na\trcov=na\trstab=na\tlaunch_ts=1700000100\tconfirm_ts=1700000105", now: t0, monoNow: 100.2)
                    }
                    _ = psOk.ingestLine("SNAP_END\tepoch=931\tseq=1\tcount=\(cnt)", now: t0, monoNow: 100.2)
                    var dmOk = DaemonLifecycleSession(); _ = dmOk.applyReadyState(psOk.state)
                    let uiOk = dmOk.resolveConnectedDisplay(controls: dmOk.controlsState(installed: true), timeZone: utc)
                    let expOk = hasCard ? "CN-WoW Patcher 反和谐已生效" : "CN-WoW Patcher 等待游戏启动"
                    check(!dmOk.isFirstPositiveSnapshotStale && uiOk.trayAccessibilityDescription == expOk,
                          "R70 5999ms boundary (card=\(hasCard)) is fresh: \(uiOk.trayAccessibilityDescription)")
                }
            }

            // 27. R71: Manual reconnect failure warning log never recommends hidden Reinstall when requiresApproval or absent
            do {
                let wReq = DaemonLifecycleSession.reconnectFailureWarningLog(installed: true, registrationStatus: .requiresApproval)
                check(wReq.contains("无需重装") && !wReq.contains("可点击右下角「重装"),
                      "R71 requires_approval log never points to hidden reinstall: \(wReq)")
                let wAbs = DaemonLifecycleSession.reconnectFailureWarningLog(installed: false, registrationStatus: .notFound)
                check(wAbs.contains("安装后台服务") && !wAbs.contains("重装后台服务"),
                      "R71 absent files log points to install, not reinstall: \(wAbs)")
                let wEn = DaemonLifecycleSession.reconnectFailureWarningLog(installed: true, registrationStatus: .enabled)
                check(wEn.contains("重新连接后台服务失败"), "R71 enabled log reports failure cleanly: \(wEn)")
                for reg in [LegacyDaemonRegistrationStatus.notRegistered, .notFound, .unknown] {
                    let wOther = DaemonLifecycleSession.reconnectFailureWarningLog(installed: true, registrationStatus: reg)
                    check(wOther.contains("按控制面板当前提示") && !wOther.contains("可点击右下角「重装"),
                          "R71 \(reg.diagnosticLabel) log defers safely to panel: \(wOther)")
                }
            }

            // 28. R72 + Sibling #1 & #2: Verify timeout never contradicts requiresApproval / missing files / stale first frame;
            //     Battle.net CTA distinguishes stale positive-wseq first frame; !installed + requiresApproval stays aligned everywhere
            do {
                // R72-A: Deployed + disconnected + requiresApproval -> timeout warning states stage & defers to panel (no reinstall/uninstall), idempotent on 2nd fire
                var dmAppr = DaemonLifecycleSession()
                _ = dmAppr.beginInstall(openBattleNetOnReady: true)
                let ipAppr = dmAppr.applyInstallCompletion(ok: true, stderr: "")
                let warn1 = dmAppr.handleVerifyTimeout(expectedGen: ipAppr.verifyGen) ?? ""
                let warn2 = dmAppr.handleVerifyTimeout(expectedGen: ipAppr.verifyGen)
                check(warn1.contains("5 秒内未返回握手") && warn1.contains("按控制面板当前提示操作") &&
                      !warn1.contains("重装") && !warn1.contains("卸载") && warn2 == nil,
                      "R72-A approval timeout defers to panel and fires once: \(warn1)")
                let diagAppr = DiagnosticsBuilder.buildReport(
                    state: dmAppr.latestState, cachedLocalSIP: .allowed, daemonInstalled: true, macOSVersion: "15.5.0",
                    externalWoWDetected: false, recentLogs: [warn1], registrationStatus: .requiresApproval, now: t0, timeZone: utc
                )
                check(diagAppr.contains("无需重装") && !warn1.contains("重装"),
                      "R72-A exported report summary and timeout warning have zero contradiction")

                // R72-B & Sibling #1: Stale positive-wseq first frame (wage_ms=6000 & -1) -> timeout & Battle.net CTA never claim "首次扫描", late frame 0 auto-launch
                for wageMs in [6000, -1] {
                    var psStale = HelperProtocolSession(); psStale.resetForHandshake()
                    var dmStale = DaemonLifecycleSession()
                    _ = dmStale.beginInstall(openBattleNetOnReady: true)
                    let ipStale = dmStale.applyInstallCompletion(ok: true, stderr: "")
                    _ = psStale.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=940\tcaps=inst_v1", now: t0, monoNow: 100.0)
                    _ = psStale.ingestLine("HELLO_OK\tproto=2\tepoch=940\tcaps=inst_v1", now: t0, monoNow: 100.1)
                    _ = psStale.ingestLine("SNAP_BEGIN\tepoch=940\tseq=1\tcount=0\tcap_trunc=0\twseq=2\twage_ms=\(wageMs)\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 100.2)
                    if case .state(let stS) = psStale.ingestLine("SNAP_END\tepoch=940\tseq=1\tcount=0", now: t0, monoNow: 100.2).event {
                        _ = dmStale.applyReadyState(stS)
                    }
                    let warnS = dmStale.handleVerifyTimeout(expectedGen: ipStale.verifyGen) ?? ""
                    check(warnS.contains("未取得最新有效状态") && !warnS.contains("首次扫描") && !warnS.contains("重装") && !warnS.contains("卸载"),
                          "R72-B stale first frame (wage=\(wageMs)) timeout states stale wait: \(warnS)")
                    let ctaStale = dmStale.battleNetLaunchRecoveryPlan(installed: true, isSocketOpen: true, registrationStatus: .enabled)
                    check(ctaStale.kind == .waitInitialScan && ctaStale.alertTitle.contains("暂未返回最新状态") && !ctaStale.alertBody.contains("首次进程扫描"),
                          "R72/R70 sibling: Battle.net CTA avoids 首次扫描 on stale first frame (wage=\(wageMs)): \(ctaStale.alertTitle)")
                    // Late fresh frame after timeout must NOT auto-launch Battle.net
                    _ = psStale.ingestLine("SNAP_BEGIN\tepoch=940\tseq=2\tcount=0\tcap_trunc=0\twseq=3\twage_ms=2\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0.addingTimeInterval(7), monoNow: 107.0)
                    if case .state(let stLate) = psStale.ingestLine("SNAP_END\tepoch=940\tseq=2\tcount=0", now: t0.addingTimeInterval(7), monoNow: 107.0).event {
                        let latePlan = dmStale.applyReadyState(stLate)
                        check(!latePlan.shouldOpenBattleNet, "R72-B late fresh frame after timeout MUST NOT auto-open Battle.net")
                    }
                }

                // R72-C: negotiatingV2 sync timeout & true wseq=0 scan timeout never recommend uninstall/reinstall unconditionally
                do {
                    var psSync = HelperProtocolSession(); psSync.resetForHandshake()
                    var dmSync = DaemonLifecycleSession()
                    _ = dmSync.beginInstall(openBattleNetOnReady: false)
                    let ipSync = dmSync.applyInstallCompletion(ok: true, stderr: "")
                    _ = psSync.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=941\tcaps=inst_v1", now: t0, monoNow: 200.0)
                    _ = psSync.ingestLine("HELLO_OK\tproto=2\tepoch=941\tcaps=inst_v1", now: t0, monoNow: 200.1)
                    _ = dmSync.applyReadyState(psSync.state)
                    let warnSync = dmSync.handleVerifyTimeout(expectedGen: ipSync.verifyGen) ?? ""
                    check(warnSync.contains("未返回首份状态") && warnSync.contains("按控制面板当前提示操作") &&
                          !warnSync.contains("重装") && !warnSync.contains("卸载"),
                          "R72-C sync timeout defers safely to live panel even when files are absent: \(warnSync)")

                    // Genuine wseq=0 preserves 首次扫描 wording without hardcoding /卸载
                    var psZ = HelperProtocolSession(); psZ.resetForHandshake()
                    var dmZ = DaemonLifecycleSession()
                    _ = dmZ.beginInstall(openBattleNetOnReady: false)
                    let ipZ = dmZ.applyInstallCompletion(ok: true, stderr: "")
                    _ = psZ.ingestLine("READY\tpid=42\tsip=1\tdaemon=1\tver=\(kExpectedHelperVer)\tbuild=\(kExpectedHelperBuild)\tenabled=1\tproto=2\tepoch=942\tcaps=inst_v1", now: t0, monoNow: 300.0)
                    _ = psZ.ingestLine("HELLO_OK\tproto=2\tepoch=942\tcaps=inst_v1", now: t0, monoNow: 300.1)
                    _ = psZ.ingestLine("SNAP_BEGIN\tepoch=942\tseq=1\tcount=0\tcap_trunc=0\twseq=0\twage_ms=-1\tsip=1\tbnet=0\tgame=0\tforever=0\tretail=0\tprocs=0\tuncensor=idle\tfstate=idle\trstate=idle\tenabled=1\tgear=idle\trpatch=0\tperm=0", now: t0, monoNow: 300.2)
                    if case .state(let stZ) = psZ.ingestLine("SNAP_END\tepoch=942\tseq=1\tcount=0", now: t0, monoNow: 300.2).event {
                        _ = dmZ.applyReadyState(stZ)
                    }
                    let warnZ = dmZ.handleVerifyTimeout(expectedGen: ipZ.verifyGen) ?? ""
                    check(warnZ.contains("尚未完成首次扫描") && !warnZ.contains("/卸载"),
                          "R72-C genuine wseq=0 timeout preserves 首次扫描 without unconditional /卸载: \(warnZ)")
                }

                // Sibling #2: !installed && registrationStatus == .requiresApproval MUST stay consistent across indicators, hint, shortcut, summary & CTA
                do {
                    let dmNoFile = DaemonLifecycleSession()
                    let ctlNoFile = dmNoFile.controlsState(installed: false)
                    let indNoFile = dmNoFile.disconnectedIndicatorsState(cachedLocalSIP: .allowed, installed: false, registrationStatus: .requiresApproval)
                    let hintNoFile = dmNoFile.disconnectedHint(controls: ctlNoFile, cachedLocalSIP: .allowed, registrationStatus: .requiresApproval, bnetRunning: false)
                    let ctaNoFile = dmNoFile.battleNetLaunchRecoveryPlan(installed: false, isSocketOpen: false, registrationStatus: .requiresApproval)
                    let vmNoFile = PatcherViewModel()
                    vmNoFile.isSocketOpen = false
                    vmNoFile.controls = ctlNoFile
                    vmNoFile.registrationStatus = .requiresApproval
                    check(ctlNoFile.primaryAction == .install && !vmNoFile.showsApprovalShortcut &&
                          !indNoFile.statusText.contains("批准") && !indNoFile.helperText.contains("批准") &&
                          !hintNoFile.text.contains("无需重装") && ctaNoFile.kind == .installOrReinstallDaemon(installed: false),
                          "Sibling #2 !installed+requiresApproval is 100% aligned on install CTA")
                }
            }

            // 29. R73: Sanitize inner Chinese PID & task_for_pid(<pid>) across LOG & HIST while preserving counts/versions/timestamps/kr codes;
            //     plus disconnected Freshness last_confirmed_wseq vs last_received_wseq separation
            do {
                let templates = [
                    "PID 48763 二进制身份核验失败: 无法确认运行中客户端镜像身份: 无法附加到运行中进程 48763 校验镜像身份",
                    "PID 48763 二进制身份核验失败: 无法确认运行中客户端镜像身份: 未获取到运行中进程 48763 的主镜像基址",
                    "PID 48763 校准前镜像身份核验失败: 无法确认运行中客户端镜像身份: 无法附加到运行中进程 48763 校验镜像身份",
                    "PID 48763 校准前镜像身份核验失败: 无法确认运行中客户端镜像身份: 未获取到运行中进程 48763 的主镜像基址",
                    "反和谐失败 (PID 48763): 等待 5 秒仍未获取到进程 48763 的 __TEXT 基址",
                    "反和谐失败 (PID 48763): task_for_pid(48763) 失败: (os/kern) failure (kr=-5)"
                ]
                for wireKind in ["LOG", "HIST"] {
                    for tpl in templates {
                        var psLog = HelperProtocolSession(); psLog.resetForHandshake()
                        let res = psLog.ingestLine("\(wireKind)\t\(tpl)", now: t0, monoNow: 10.0)
                        var captured = ""
                        if case .log(let line, _) = res.event { captured = line }
                        let report = DiagnosticsBuilder.buildReport(
                            state: HelperState(), cachedLocalSIP: .allowed, daemonInstalled: true, macOSVersion: "15.5.0",
                            externalWoWDetected: false, recentLogs: [captured], now: t0, timeZone: utc
                        )
                        check(!captured.isEmpty && !report.contains("48763") && report.contains("PID=<redacted>"),
                              "R73 \(wireKind) redacts inner & outer 48763: \(captured)")
                        if tpl.contains("kr=-5") {
                            check(report.contains("task_for_pid(<redacted>)") && report.contains("(kr=-5)"),
                                  "R73 \(wireKind) redacts task_for_pid while preserving kr=-5")
                        }
                    }
                }
                // Ordinary numbers, counts, versions, timestamps, RVAs must NEVER be corrupted!
                let benign = "[17:24:31] 正式服载入界面 (PID 48763): g_LocaleDB 直达修改 2 处 → 12.0 (读取 13.2 KB / 13 节点, RVA 0x3d68668, 48763 毫秒, 1.5 秒, 3026)"
                let cleanBenign = DiagnosticsBuilder.sanitizeLogLine(benign)
                check(cleanBenign.contains("[17:24:31]") && cleanBenign.contains("PID=<redacted>") &&
                      cleanBenign.contains("修改 2 处 → 12.0") && cleanBenign.contains("13.2 KB / 13 节点") &&
                      cleanBenign.contains("0x3d68668") && cleanBenign.contains("48763 毫秒") && cleanBenign.contains("3026"),
                      "R73 preserves benign counts, versions, timestamps, RVAs & non-PID numbers: \(cleanBenign)")

                // R75: Disconnected Freshness separates last_confirmed_wseq from last_received_wseq AND preserves cross-reconnect lastConfirmedAt
                var stDisc = HelperState()
                stDisc.phase = .disconnected
                stDisc.lastValidSnapshotAt = nil // simulates reconnect + stale-only frame + disconnect
                stDisc.workerTickSeq = 9
                let repWseq = DiagnosticsBuilder.buildReport(
                    state: stDisc, cachedLocalSIP: .allowed, daemonInstalled: true, macOSVersion: "15.5.0",
                    externalWoWDetected: false, recentLogs: [], lastConfirmedWorkerSeq: 5, lastConfirmedAt: t0, now: t0, timeZone: utc
                )
                check(repWseq.contains("last_confirmed=2023-11-21 20:53:20 +0000 | last_confirmed_wseq=5 | last_received_wseq=9"),
                      "R75 Diagnostics preserves cross-reconnect last_confirmed timestamp alongside last_confirmed_wseq & last_received_wseq: \(repWseq)")
            }
        }

        vm.logEntries = [LogEntry(id: 1, text: "[系统] 测试日志")]
        let logHost = NSHostingView(rootView: LogWindowView(model: vm))
        logHost.frame = NSRect(x: 0, y: 0, width: 620, height: 390)
        logHost.layoutSubtreeIfNeeded()
        check(logHost.fittingSize.width >= 560, "LogWindowView renders cleanly: \(logHost.fittingSize)")
    }

    print("  [OK] R44/R47/R50/R52/R54 + M01-M06 (conflict vs write-fail, unified launch recovery, approval shortcut, offline hints, decoupled launch policy, visibleFrame clamp, LogEntry 205-wrap, ReconnectBackoff) passed")
}

@main
struct SwiftTestRunner {
    static func main() {
        print("=== Running Swift Unit Tests ===")
        testReadyAndUpgradeDetection()
        testStatusFormatterMatrix()
        testProtocolV2SnapshotsFreshnessAndR10R11R16()
        testDiagnosticsReleaseLinksAndExternalDrivePrecheck()
        testControlCenterViewModel()
        testVolumeContainmentAndRefreshOrdering()
        testStaleRecoveryAndSIPHints()
        testApprovalAndDropTiming()
        testPinnedServicePresentation()
        testWindowLabelsAndRetailMiss()
        testR25R26R27LifecycleAndBuildIdentity()
        testR18R19R21HardeningC22ToC36()
        testR32ToR36AndDesignHardenings()
        testR38ToR40AndR33R36Polish()
        testR38V2R41R42AndUnifiedGates()
        testR44R47R50AndMacNativeM01ToM06()
        testBattleNetLauncher()
        testDaemonScriptsSyntaxAndLockInvariant()
        testTransactionalUpgradeAndRollback()
        testRealUninstallScriptExecution()
        testHelperClientSecurityAndEofFraming()
        print("=== SWIFT TESTS: ALL PASSED ===")
    }
}
