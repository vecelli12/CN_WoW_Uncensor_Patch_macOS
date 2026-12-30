import Cocoa
import Foundation
import SwiftUI

// MARK: - Main Application Delegate (AppKit Window/Tray Shell + Locked-Dark SwiftUI Scheme C Control Center)
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuItemValidation, DaemonMaintenanceHost {
    private var mainWindow: NSWindow!
    private var hostingView: NSHostingView<ControlCenterView>!
    private var logWindow: NSWindow?
    private var statusItem: NSStatusItem!
    private var statusMenuInfoItem: NSMenuItem!
    private var statusMenuInstanceItems: [NSMenuItem] = []
    private var statusMenuBnetItem: NSMenuItem!
    private var statusMenuEnableItem: NSMenuItem!
    private var statusMenuLaunchMinItem: NSMenuItem!
    private var statusMenuHideDockItem: NSMenuItem!
    private var statusMenuReconnectItem: NSMenuItem!
    private var statusMenuDaemonItem: NSMenuItem!
    private var statusMenuUninstallItem: NSMenuItem!
    private var statusMenuDiskPermItem: NSMenuItem!
    private var statusMenuRevealHelperItem: NSMenuItem!
    private var statusMenuQuitItem: NSMenuItem!
    private var appMenuQuitItem: NSMenuItem?

    private let viewModel = PatcherViewModel()
    private let client = HelperClient()
    var daemonSession = DaemonLifecycleSession()
    var isHelperSocketOpen: Bool { client.isSocketOpen }
    func isDaemonInstalled() -> Bool { DaemonManager.isLaunchDaemonInstalled }
    func appendMaintenanceLog(_ message: String) { appendLog(message) }

    private var latestState: HelperState {
        get { daemonSession.latestState }
        set { daemonSession.latestState = newValue }
    }
    private var pendingDaemonVerify: Bool {
        get { daemonSession.pendingDaemonVerify }
        set { daemonSession.pendingDaemonVerify = newValue }
    }
    private var daemonVerifyGen: UInt64 {
        get { daemonSession.daemonVerifyGen }
        set { daemonSession.daemonVerifyGen = newValue }
    }
    private var daemonOpInProgress: Bool {
        get { daemonSession.daemonOpInProgress }
        set { daemonSession.daemonOpInProgress = newValue }
    }

    private var logEntries: [LogEntry] = []
    private var nextLogID: UInt64 = 0
    private var logLines: [String] { logEntries.map { $0.text } }

    private var cachedLocalSIP: SIPDebugStatus? = nil
    private var probingLocalSIP = false
    private var didAutoExpandSIPGuide = false
    private var uncensorEnabled = true
    private var toggleSession = ToggleFeedbackSession() // R38/R50: confirmation-driven toggle feedback state machine
    private var reconnectBackoff = ReconnectBackoff()   // M06: exponential idle reconnect backoff
    private var isLaunchingBattleNet = false            // R34: coalesces concurrent Battle.net launch attempts
    private var pollTimer: Timer?
    private var wakeObserver: NSObjectProtocol?
    private let externalDrivePrecheck = ExternalDrivePrecheck()
    private var mountObserver: NSObjectProtocol?
    private var unmountObserver: NSObjectProtocol?

    private var bundledHelperPath: String {
        let bundled = Bundle.main.bundlePath + "/Contents/Helpers/cnwow-helper"
        if FileManager.default.isExecutableFile(atPath: bundled) { return bundled }
        return "/Applications/CN-WoW Patcher.app/Contents/Helpers/cnwow-helper"
    }

    private var hideDockIcon: Bool {
        get { UserDefaults.standard.bool(forKey: kHideDockKey) }
        set {
            UserDefaults.standard.set(newValue, forKey: kHideDockKey)
            applyDockPolicy()
        }
    }

    private var launchMinimized: Bool {
        get { UserDefaults.standard.bool(forKey: kLaunchMinimizedKey) }
        set {
            UserDefaults.standard.set(newValue, forKey: kLaunchMinimizedKey)
            statusMenuLaunchMinItem?.state = newValue ? .on : .off
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.appearance = NSAppearance(named: .darkAqua)
        applyDockPolicy()
        wireViewModelActions()
        buildMainMenu()
        buildMainWindow()
        buildStatusItem()

        client.onState = { [weak self] st in self?.applyState(st) }
        client.onLog = { [weak self] line, isHistory in self?.appendLog(line, isHistory: isHistory) }
        // HelperClient delivers .disconnected before onDisconnect. Handle the
        // transition once in applyState, where the previous phase is still available.

        probeLocalSIPOnce()
        probeExternalWoWVolumesAsync()
        refreshRegistrationStatus()
        refreshLocalIndicators()

        if client.connect() {
            appendLog("[系统] 正在与后台服务握手…")
        } else {
            reconnectBackoff.recordFailure(monoNow: ProcessInfo.processInfo.systemUptime)
        }

        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            guard let self = self else { return }
            if self.client.isConnected {
                self.client.sendPingAndCheckFreshness()
                // A silent helper may not emit more state callbacks while Battle.net starts or exits.
                if self.latestState.isStaleAfterScan {
                    self.refreshBattleNetIndicator(self.latestState)
                }
            } else if !self.client.isSocketOpen && !self.daemonOpInProgress {
                let mono = ProcessInfo.processInfo.systemUptime
                guard self.reconnectBackoff.shouldAttempt(monoNow: mono) else { return }
                if self.client.connect() {
                    self.appendLog("[系统] 已重新连接到后台服务，正在握手…")
                } else {
                    self.reconnectBackoff.recordFailure(monoNow: mono)
                    self.daemonSession.handleReconnectAttemptFailed()
                    self.refreshRegistrationStatus()
                    self.refreshLocalIndicators()
                }
            }
        }
        pollTimer?.tolerance = 0.4

        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            guard let self = self else { return }
            self.reconnectBackoff.reset()
            self.refreshRegistrationStatus()
            self.client.markWakeFromSleep()
        }
        mountObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didMountNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.probeExternalWoWVolumesAsync()
        }
        unmountObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didUnmountNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.probeExternalWoWVolumesAsync()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        guard !client.isConnected && !client.isSocketOpen else { return }
        let prevReg = viewModel.registrationStatus
        let freshReg = DaemonManager.queryLegacyDaemonRegistrationStatus()
        observeRegistration(freshReg)
        if !daemonOpInProgress && reconnectBackoff.takeApprovalRetry(status: freshReg) {
            if client.connect() {
                appendLog("[系统] 检测到系统已批准后台服务，正在自动连接…")
                return
            }
            reconnectBackoff.recordFailure(monoNow: ProcessInfo.processInfo.systemUptime)
            appendLog("[系统] 系统已批准后台服务，服务尚未就绪，稍后将自动重试")
        }
        if freshReg != prevReg {
            refreshLocalIndicators()
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender == mainWindow {
            mainWindow.orderOut(nil)
            return false
        }
        return true
    }

    func windowDidChangeScreen(_ notification: Notification) {
        resizeMainWindowToFit()
    }

    func windowDidChangeBackingProperties(_ notification: Notification) {
        resizeMainWindowToFit()
    }

    private func applyDockPolicy() {
        let policy: NSApplication.ActivationPolicy = hideDockIcon ? .accessory : .regular
        NSApp.setActivationPolicy(policy)
        statusMenuHideDockItem?.state = hideDockIcon ? .on : .off
    }

    private func observeRegistration(_ status: LegacyDaemonRegistrationStatus) {
        if !daemonOpInProgress { reconnectBackoff.observeRegistration(status) }
        viewModel.registrationStatus = status
    }

    private func refreshRegistrationStatus() {
        observeRegistration(DaemonManager.queryLegacyDaemonRegistrationStatus())
    }

    private func wireViewModelActions() {
        viewModel.onToggleEnable = { [weak self] next in self?.applyUserToggleEnable(next) }
        viewModel.onToggleFlip = { [weak self] in self?.onUserToggleFlip() }
        viewModel.onOpenBattleNet = { [weak self] in self?.onOpenBattleNet() }
        viewModel.onToggleDaemon = { [weak self] in self?.onToggleDaemon() }
        viewModel.onOpenLoginItems = { [weak self] in self?.onOpenLoginItemsSettings() }
        viewModel.onOpenReleasesPage = { [weak self] in self?.onOpenReleasesPage() }
        viewModel.onOpenLogWindow = { [weak self] in self?.onOpenLogWindow() }
        viewModel.onOpenFullDiskAccess = { [weak self] in self?.onOpenFullDiskAccess() }
        viewModel.onRevealHelperInFinder = { [weak self] in self?.onRevealHelperInFinder() }
        viewModel.onCopyDiagnostics = { [weak self] in self?.buildSanitizedDiagnosticsReport() ?? "" }
        viewModel.onClearLogs = { [weak self] in
            guard let self = self else { return }
            self.logEntries.removeAll()
            self.viewModel.logEntries = []
            self.viewModel.logLines = []
        }
        viewModel.onLayoutSizeChanged = { [weak self] in self?.resizeMainWindowToFit() }
    }

    // MARK: - Build Standard macOS Main Menu (M02)
    private func buildMainMenu() {
        let mainMenu = NSMenu()

        // 1. Application Menu
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: "CN-WoW Patcher")
        appMenu.addItem(withTitle: "关于 CN-WoW Patcher", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        let relItem = NSMenuItem(title: "打开发布页", action: #selector(onOpenReleasesPage), keyEquivalent: "")
        relItem.target = self
        appMenu.addItem(relItem)
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 CN-WoW Patcher", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = appMenu.addItem(withTitle: "隐藏其他", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(withTitle: "显示全部", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        let quitItem = NSMenuItem(title: "退出界面", action: #selector(onQuitApp), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(quitItem)
        appMenuQuitItem = quitItem
        appItem.submenu = appMenu
        mainMenu.addItem(appItem)

        // 2. Standard Edit Menu (M02: Undo/Redo/Cut/Copy/Paste/Delete/Select All/Find)
        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "复制", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "删除", action: #selector(NSText.delete(_:)), keyEquivalent: "")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenu.addItem(.separator())
        let findItem = NSMenuItem(title: "在日志中查找…", action: #selector(onFindInLogs), keyEquivalent: "f")
        findItem.target = self
        editMenu.addItem(findItem)
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)

        // 3. Standard Window Menu (M02: Main Panel, Log ⌘L, Minimize ⌘M, Close ⌘W)
        let windowItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        let showMainItem = NSMenuItem(title: "显示控制面板", action: #selector(showMainWindow), keyEquivalent: "")
        showMainItem.target = self
        windowMenu.addItem(showMainItem)
        let logMenuItem = NSMenuItem(title: "查看运行日志与诊断…", action: #selector(onOpenLogWindow), keyEquivalent: "l")
        logMenuItem.target = self
        windowMenu.addItem(logMenuItem)
        windowMenu.addItem(.separator())
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "关闭窗口", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowItem.submenu = windowMenu
        mainMenu.addItem(windowItem)
        NSApp.windowsMenu = windowMenu

        NSApp.mainMenu = mainMenu
    }

    private func buildMainWindow() {
        mainWindow = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 444, height: 356),
            styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        mainWindow.title = "CN-WoW Patcher  \(kAppVersion)  (macOS)"
        mainWindow.titleVisibility = .hidden
        mainWindow.titlebarAppearsTransparent = true
        mainWindow.isOpaque = false
        mainWindow.backgroundColor = .clear
        mainWindow.isMovableByWindowBackground = true
        mainWindow.isReleasedWhenClosed = false
        mainWindow.delegate = self

        let visualEffect = NSVisualEffectView(frame: mainWindow.contentView!.bounds)
        visualEffect.autoresizingMask = [.width, .height]
        visualEffect.material = .hudWindow
        visualEffect.blendingMode = .behindWindow
        visualEffect.state = .active

        // Scheme A Deep Tinted Obsidian veil directly over NSVisualEffectView(.hudWindow):
        // fills 100% of the native window mask across resizes while preventing gray washout on pure white backgrounds.
        let obsidianTint = ObsidianGlassTintView(frame: visualEffect.bounds)
        obsidianTint.autoresizingMask = [.width, .height]
        visualEffect.addSubview(obsidianTint)

        let tbH = max(28, ceil(mainWindow.frame.height - mainWindow.contentLayoutRect.height))
        viewModel.titlebarHeight = tbH

        hostingView = NSHostingView(rootView: ControlCenterView(model: viewModel))
        hostingView.safeAreaRegions = []
        hostingView.translatesAutoresizingMaskIntoConstraints = false
        visualEffect.addSubview(hostingView)
        NSLayoutConstraint.activate([
            hostingView.topAnchor.constraint(equalTo: visualEffect.topAnchor),
            hostingView.bottomAnchor.constraint(equalTo: visualEffect.bottomAnchor),
            hostingView.leadingAnchor.constraint(equalTo: visualEffect.leadingAnchor),
            hostingView.trailingAnchor.constraint(equalTo: visualEffect.trailingAnchor)
        ])

        mainWindow.contentView = visualEffect
        updateDaemonButtonTitle()
        resizeMainWindowToFit(centerWindow: true)

        // M02: Decoupled launch-window visibility (independent of Dock icon preference)
        if AppLaunchWindowPolicy.shouldShowMainWindowOnLaunch(hideDockIcon: hideDockIcon, launchMinimized: launchMinimized) {
            NSApp.activate(ignoringOtherApps: true)
            mainWindow.makeKeyAndOrderFront(nil)
        }
    }

    private func resizeMainWindowToFit(centerWindow: Bool = false) {
        DispatchQueue.main.async { [weak self] in
            guard let self = self, let win = self.mainWindow, let host = self.hostingView else { return }
            let visFrame = (win.screen ?? NSScreen.main)?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
            let screenCap = min(680, max(360, floor(visFrame.height - 80)))
            if abs(self.viewModel.maxWindowHeight - screenCap) > 1.0 {
                self.viewModel.maxWindowHeight = screenCap
            }
            host.layoutSubtreeIfNeeded()
            let fit = host.fittingSize
            let targetH = min(max(ceil(fit.height), 290), screenCap)
            let targetW: CGFloat = 444
            let targetFrame = WindowGeometry.clampedFrame(
                currentFrame: win.frame,
                targetContentSize: NSSize(width: targetW, height: targetH),
                frameForContent: { win.frameRect(forContentRect: $0) },
                visibleFrame: visFrame
            )
            let changed = abs(targetFrame.height - win.frame.height) > 1.0 ||
                          abs(targetFrame.width - win.frame.width) > 1.0 ||
                          abs(targetFrame.origin.x - win.frame.origin.x) > 1.0 ||
                          abs(targetFrame.origin.y - win.frame.origin.y) > 1.0
            if changed {
                let shouldAnimate = !centerWindow && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
                win.setFrame(targetFrame, display: true, animate: shouldAnimate)
            }
            if centerWindow {
                win.center()
            }
        }
    }

    private func menuIcon(_ symbolName: String) -> NSImage? {
        let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil)
        img?.isTemplate = true
        return img
    }

    private func buildStatusItem() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let btn = statusItem.button {
            btn.image = makeTrayImage(mode: .ready, accessibilityDescription: "CN-WoW Patcher")
            btn.toolTip = "CN-WoW Patcher \(kAppVersion)"
        }
        let menu = NSMenu()
        statusMenuInfoItem = NSMenuItem(title: "CN-WoW Patcher · 等待启动", action: nil, keyEquivalent: "")
        statusMenuInfoItem.isEnabled = false
        menu.addItem(statusMenuInfoItem)
        menu.addItem(.separator())

        statusMenuBnetItem = NSMenuItem(title: "打开战网", action: #selector(onOpenBattleNet), keyEquivalent: "")
        statusMenuBnetItem.target = self
        statusMenuBnetItem.image = menuIcon("play.circle")
        menu.addItem(statusMenuBnetItem)

        statusMenuEnableItem = NSMenuItem(title: "启用反和谐", action: #selector(onMenuToggleEnable), keyEquivalent: "")
        statusMenuEnableItem.target = self
        statusMenuEnableItem.state = .on
        statusMenuEnableItem.image = menuIcon("shield.checkered")
        menu.addItem(statusMenuEnableItem)

        menu.addItem(.separator())
        let showItem = NSMenuItem(title: "显示控制面板", action: #selector(showMainWindow), keyEquivalent: "")
        showItem.target = self
        showItem.image = menuIcon("macwindow")
        menu.addItem(showItem)

        let logItem = NSMenuItem(title: "查看运行日志与诊断", action: #selector(onOpenLogWindow), keyEquivalent: "l")
        logItem.target = self
        logItem.image = menuIcon("doc.text")
        menu.addItem(logItem)

        menu.addItem(.separator())
        statusMenuLaunchMinItem = NSMenuItem(title: "启动时自动最小化到菜单栏", action: #selector(onToggleLaunchMinimized), keyEquivalent: "")
        statusMenuLaunchMinItem.target = self
        statusMenuLaunchMinItem.state = launchMinimized ? .on : .off
        menu.addItem(statusMenuLaunchMinItem)

        statusMenuHideDockItem = NSMenuItem(title: "隐藏 Dock 图标（仅菜单栏运行）", action: #selector(onToggleHideDock), keyEquivalent: "")
        statusMenuHideDockItem.target = self
        statusMenuHideDockItem.state = hideDockIcon ? .on : .off
        menu.addItem(statusMenuHideDockItem)

        let relItem = NSMenuItem(title: "打开发布页", action: #selector(onOpenReleasesPage), keyEquivalent: "")
        relItem.target = self
        relItem.image = menuIcon("arrow.up.right.square")
        menu.addItem(relItem)

        menu.addItem(.separator())
        statusMenuReconnectItem = NSMenuItem(title: "重新连接后台", action: #selector(onReconnectDaemon), keyEquivalent: "")
        statusMenuReconnectItem.target = self
        statusMenuReconnectItem.image = menuIcon("arrow.clockwise")
        statusMenuReconnectItem.isHidden = true
        menu.addItem(statusMenuReconnectItem)

        statusMenuDaemonItem = NSMenuItem(title: "安装后台服务", action: #selector(onToggleDaemon), keyEquivalent: "")
        statusMenuDaemonItem.target = self
        menu.addItem(statusMenuDaemonItem)

        statusMenuUninstallItem = NSMenuItem(title: "卸载后台服务", action: #selector(onUninstallDaemonOnly), keyEquivalent: "")
        statusMenuUninstallItem.target = self
        statusMenuUninstallItem.isHidden = true
        menu.addItem(statusMenuUninstallItem)

        statusMenuDiskPermItem = NSMenuItem(title: "打开完全磁盘访问权限设置…", action: #selector(onOpenFullDiskAccess), keyEquivalent: "")
        statusMenuDiskPermItem.target = self
        statusMenuDiskPermItem.isHidden = true
        menu.addItem(statusMenuDiskPermItem)

        statusMenuRevealHelperItem = NSMenuItem(title: "在 Finder 中定位后台文件…", action: #selector(onRevealHelperInFinder), keyEquivalent: "")
        statusMenuRevealHelperItem.target = self
        statusMenuRevealHelperItem.isHidden = true
        menu.addItem(statusMenuRevealHelperItem)

        menu.addItem(.separator())
        statusMenuQuitItem = NSMenuItem(title: "退出界面", action: #selector(onQuitApp), keyEquivalent: "q")
        statusMenuQuitItem.target = self
        menu.addItem(statusMenuQuitItem)

        statusItem.menu = menu
        updateDaemonButtonTitle()
    }

    /// T1 refined vector linear shield + W glyph with transparent-cutout corner status dot for Dark & Light Retina menu bars.
    /// R69: Keep the 3 visual TrayMode styles while binding accessibilityDescription to the actual state (never assume idle).
    private func makeTrayImage(mode: TrayMode, accessibilityDescription: String? = nil) -> NSImage {
        let sz = NSSize(width: 18, height: 18)
        let img = NSImage(size: sz, flipped: false) { _ in
            let inkAlpha: CGFloat = (mode == .paused) ? 0.56 : 0.94
            let ink = NSColor.labelColor.withAlphaComponent(inkAlpha)

            // Crisp heraldic shield outline
            let shield = NSBezierPath()
            shield.move(to: NSPoint(x: 9.0, y: 16.6))
            shield.line(to: NSPoint(x: 15.1, y: 14.1))
            shield.line(to: NSPoint(x: 15.1, y: 9.0))
            shield.curve(to: NSPoint(x: 9.0, y: 1.7), controlPoint1: NSPoint(x: 15.1, y: 5.1), controlPoint2: NSPoint(x: 12.1, y: 2.9))
            shield.curve(to: NSPoint(x: 2.9, y: 9.0), controlPoint1: NSPoint(x: 5.9, y: 2.9), controlPoint2: NSPoint(x: 2.9, y: 5.1))
            shield.line(to: NSPoint(x: 2.9, y: 14.1))
            shield.close()

            NSColor.labelColor.withAlphaComponent(mode == .paused ? 0.08 : 0.13).setFill()
            shield.fill()
            ink.setStroke()
            shield.lineWidth = 1.35
            shield.lineJoinStyle = .round
            shield.stroke()

            // Crisp vector W inside shield
            let wPath = NSBezierPath()
            wPath.move(to: NSPoint(x: 5.6, y: 11.7))
            wPath.line(to: NSPoint(x: 6.95, y: 6.7))
            wPath.line(to: NSPoint(x: 9.0, y: 10.2))
            wPath.line(to: NSPoint(x: 11.05, y: 6.7))
            wPath.line(to: NSPoint(x: 12.4, y: 11.7))
            wPath.lineWidth = 1.45
            wPath.lineCapStyle = .round
            wPath.lineJoinStyle = .round
            ink.setStroke()
            wPath.stroke()

            // Clean transparent cutout ring around corner status dot (adapts cleanly to Dark & Light macOS menu bars)
            let dotRect = NSRect(x: 12.0, y: 1.3, width: 5.0, height: 5.0)
            if let ctx = NSGraphicsContext.current {
                ctx.saveGraphicsState()
                ctx.compositingOperation = .copy
                NSColor.clear.setFill()
                NSBezierPath(ovalIn: dotRect.insetBy(dx: -1.0, dy: -1.0)).fill()
                ctx.restoreGraphicsState()
            }

            let dotColor: NSColor
            switch mode {
            case .active: dotColor = NSColor(srgbRed: 0x35/255.0, green: 0xD4/255.0, blue: 0x7E/255.0, alpha: 1.0)
            case .ready:  dotColor = NSColor(srgbRed: 0x38/255.0, green: 0xA3/255.0, blue: 0xFF/255.0, alpha: 1.0)
            case .paused: dotColor = NSColor(srgbRed: 0x8E/255.0, green: 0x95/255.0, blue: 0xA2/255.0, alpha: 0.85)
            }
            dotColor.setFill()
            NSBezierPath(ovalIn: dotRect).fill()
            return true
        }
        img.isTemplate = false
        if let desc = accessibilityDescription, !desc.isEmpty {
            img.accessibilityDescription = desc
        } else {
            switch mode {
            case .active: img.accessibilityDescription = "CN-WoW Patcher 反和谐已生效"
            case .ready:  img.accessibilityDescription = "CN-WoW Patcher"
            case .paused: img.accessibilityDescription = "CN-WoW Patcher 已暂停或未连接"
            }
        }
        return img
    }

    // MARK: - Local Environment Probes
    private func probeLocalSIPOnce() {
        guard cachedLocalSIP == nil, !probingLocalSIP else { return }
        probingLocalSIP = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/csrutil")
            p.arguments = ["status"]
            let pipe = Pipe()
            p.standardOutput = pipe
            p.standardError = pipe
            var status: SIPDebugStatus = .unknown
            do {
                try p.run()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                let text = String(data: data, encoding: .utf8) ?? ""
                status = DaemonManager.parseLocalSIPStatus(exitCode: p.terminationStatus, output: text)
            } catch {
                status = .unknown
            }
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.probingLocalSIP = false
                self.cachedLocalSIP = status
                if status == .restricted && !self.didAutoExpandSIPGuide {
                    self.didAutoExpandSIPGuide = true
                    self.viewModel.showSIPGuide = true
                } else if status == .allowed {
                    self.didAutoExpandSIPGuide = false
                    self.viewModel.showSIPGuide = false
                }
                if !self.client.isSocketOpen {
                    self.refreshLocalIndicators()
                }
            }
        }
    }

    private func probeExternalWoWVolumesAsync() {
        externalDrivePrecheck.refresh(update: { [weak self] vols in
            guard let self = self, self.viewModel.externalWoWVolumes != vols else { return }
            self.viewModel.externalWoWVolumes = vols
            self.statusMenuRevealHelperItem?.isHidden = vols.isEmpty && !self.latestState.hasPermDenied
            self.resizeMainWindowToFit()
        })
    }

    private func isBattleNetRunningLocally() -> Bool {
        BattleNetLauncher.runningApplication() != nil
    }

    // MARK: - State & Indicators Rendering
    private func refreshBattleNetIndicator(_ st: HelperState) {
        let running = st.effectiveBattleNetRunning(local: isBattleNetRunningLocally())
        statusMenuBnetItem?.title = running ? "切换到战网" : "打开战网"
        if viewModel.bnetRunning != running { viewModel.bnetRunning = running }
    }

    private func refreshLocalIndicators() {
        refreshDaemonUI()
    }

    func renderDisconnectedLocalIndicators() {
        let installed = isDaemonInstalled()
        let regStatus = DaemonManager.queryLegacyDaemonRegistrationStatus()
        let ctl = daemonSession.controlsState(installed: installed)
        let ind = daemonSession.disconnectedIndicatorsState(
            cachedLocalSIP: cachedLocalSIP,
            installed: installed,
            registrationStatus: regStatus
        )
        if ind.needsSIPProbe {
            probeLocalSIPOnce()
        }
        let bnet = isBattleNetRunningLocally()
        let hint = daemonSession.disconnectedHint(
            controls: ctl,
            cachedLocalSIP: cachedLocalSIP,
            registrationStatus: regStatus,
            bnetRunning: bnet
        )

        toggleSession.handleDisconnect()
        viewModel.isSocketOpen = false
        observeRegistration(regStatus)
        var disconnectedState = daemonSession.latestState
        if let knownEn = daemonSession.lastConfirmedEnabled {
            disconnectedState.enabled = knownEn
        }
        viewModel.state = disconnectedState
        viewModel.lastKnownToggleEnabled = daemonSession.lastConfirmedEnabled
        viewModel.togglePendingLabel = nil
        viewModel.toggleFeedback = nil
        viewModel.sipText = ind.sipText
        viewModel.sipTone = ind.sipTone
        viewModel.helperText = ind.helperText
        viewModel.helperTone = .orange
        viewModel.bnetRunning = bnet
        viewModel.statusText = ind.statusText
        viewModel.statusTone = ind.statusTone
        viewModel.statusPulse = daemonOpInProgress || pendingDaemonVerify
        viewModel.showPermActions = false
        viewModel.instanceCards = []
        viewModel.hintText = hint.text
        viewModel.hintTone = hint.tone

        if let lastSt = daemonSession.lastKnownConnectedState {
            viewModel.lastKnownCards = PatcherViewModel.buildHistoricalCards(from: lastSt)
            viewModel.lastKnownCapTruncated = lastSt.capTruncated
            if let ts = daemonSession.lastKnownSnapshotAt {
                let fmt = DateFormatter()
                fmt.locale = Locale(identifier: "en_US_POSIX")
                fmt.dateFormat = "HH:mm"
                viewModel.lastKnownUpdatedTime = fmt.string(from: ts)
            } else {
                viewModel.lastKnownUpdatedTime = nil
            }
        } else {
            viewModel.lastKnownCards = []
            viewModel.lastKnownUpdatedTime = nil
            viewModel.lastKnownCapTruncated = false
        }

        statusMenuEnableItem?.isEnabled = false
        statusMenuEnableItem?.state = (daemonSession.lastConfirmedEnabled ?? daemonSession.latestState.enabled) ? .on : .off
        statusMenuBnetItem?.title = bnet ? "切换到战网" : "打开战网"
        let quitTitle = installed ? "退出界面（后台可能仍在运行）" : "退出界面"
        statusMenuQuitItem?.title = quitTitle
        appMenuQuitItem?.title = quitTitle
        statusMenuDiskPermItem?.isHidden = true
        statusMenuRevealHelperItem?.isHidden = viewModel.externalWoWVolumes.isEmpty
        let discTrayDesc: String
        if daemonSession.daemonOpInProgress {
            discTrayDesc = "CN-WoW Patcher 后台维护中"
        } else if daemonSession.pendingDaemonVerify {
            discTrayDesc = "CN-WoW Patcher 后台校验中"
        } else if installed && regStatus == .requiresApproval {
            discTrayDesc = "CN-WoW Patcher 等待系统批准"
        } else {
            discTrayDesc = "CN-WoW Patcher 后台未连接"
        }
        statusItem.button?.image = makeTrayImage(mode: .paused, accessibilityDescription: discTrayDesc)
        statusMenuInfoItem.title = ind.menuInfoTitle
        updateTrayInstanceItems(HelperState())
        resizeMainWindowToFit()
    }

    private func updateTrayInstanceItems(_ st: HelperState) {
        guard let menu = statusItem?.menu, let infoItem = statusMenuInfoItem else { return }
        for item in statusMenuInstanceItems {
            menu.removeItem(item)
        }
        statusMenuInstanceItems.removeAll()
        guard st.phase == .ready else { return }
        var lines: [String] = []
        if st.hasInstanceSnapshots && !st.instances.isEmpty && st.negotiationState != .negotiatingV2 {
            lines = StatusFormatter.formatInstanceLines(st)
        } else if st.isLegacySummaryOnly && st.gameRunning {
            lines = ["仅有总体状态（当前为旧版后台，更新后可查看逐窗口状态）"]
        }
        guard !lines.isEmpty else { return }
        let baseIdx = menu.index(of: infoItem)
        guard baseIdx >= 0 else { return }
        for (offset, text) in lines.enumerated() {
            let item = NSMenuItem(title: "  · \(text)", action: nil, keyEquivalent: "")
            item.isEnabled = false
            menu.insertItem(item, at: baseIdx + 1 + offset)
            statusMenuInstanceItems.append(item)
        }
    }

    private func applyState(_ st: HelperState) {
        if st.phase == .disconnected {
            reconnectBackoff.connectionDropped(from: latestState.phase, monoNow: ProcessInfo.processInfo.systemUptime)
            daemonSession.handleDisconnect()
            toggleSession.handleDisconnect()
            appendLog("[系统] 与后台服务断开连接")
            refreshLocalIndicators()
            return
        }
        let installed = isDaemonInstalled()
        let canControl = st.isControlsEnabled
        statusMenuEnableItem?.isEnabled = canControl
        let quitTitle = st.isConnected ? "退出界面（后台继续运行）" : (installed ? "退出界面（后台可能仍在运行）" : "退出界面")
        statusMenuQuitItem?.title = quitTitle
        appMenuQuitItem?.title = quitTitle

        if st.phase == .handshaking {
            latestState = st
            let tfPlan = toggleSession.applyAuthoritativeState(st)
            let disp = StatusFormatter.format(st)
            let hint = StatusFormatter.bottomHint(st)
            viewModel.isSocketOpen = true
            var hsDisplay = st
            if let knownEn = daemonSession.lastConfirmedEnabled {
                hsDisplay.enabled = knownEn
            }
            viewModel.state = hsDisplay
            viewModel.lastKnownToggleEnabled = daemonSession.lastConfirmedEnabled
            viewModel.togglePendingLabel = toggleSession.pendingShortLabel
            viewModel.toggleFeedback = tfPlan.bannerText
            viewModel.helperText = "后台服务：握手中…"
            viewModel.helperTone = .orange
            viewModel.statusText = disp.text
            viewModel.statusTone = disp.tone
            viewModel.statusPulse = true
            viewModel.instanceCards = []
            viewModel.hintText = hint.text
            viewModel.hintTone = hint.tone
            statusItem.button?.image = makeTrayImage(
                mode: disp.trayMode,
                accessibilityDescription: StatusFormatter.trayAccessibilityDescription(for: st, display: disp)
            )
            statusMenuInfoItem.title = disp.menuTitle
            updateTrayInstanceItems(st)
            updateDaemonButtonTitle()
            resizeMainWindowToFit()
            return
        }

        if st.phase == .ready {
            reconnectBackoff.reset()
            cachedLocalSIP = st.sipStatus
            if st.sipStatus == .allowed {
                didAutoExpandSIPGuide = false
                if viewModel.showSIPGuide {
                    viewModel.showSIPGuide = false
                }
            } else if st.sipStatus == .restricted && !didAutoExpandSIPGuide {
                didAutoExpandSIPGuide = true
                viewModel.showSIPGuide = true
            }
            let readyPlan = daemonSession.applyReadyState(st)
            viewModel.lastKnownToggleEnabled = daemonSession.lastConfirmedEnabled ?? st.enabled
            viewModel.lastKnownCapTruncated = daemonSession.lastKnownConnectedState?.capTruncated ?? false
            for msg in readyPlan.logs { appendLog(msg) }
            if readyPlan.shouldOpenBattleNet {
                client.sendCommand("WAKE")
                launchBattleNetNow(isManualTrigger: false)
            }
        }

        let tfPlan = toggleSession.applyAuthoritativeState(st)
        for cmd in tfPlan.outgoingCommands {
            client.sendCommand(cmd)
        }
        viewModel.togglePendingLabel = toggleSession.pendingShortLabel
        if let pendingSeq = tfPlan.schedulePendingTimeoutSeq {
            // R50: Immediately clear stale feedback before scheduling the new 150ms delayed pending banner.
            viewModel.toggleFeedback = nil
            scheduleTogglePendingBannerIfStillWaiting(expectedSeq: pendingSeq)
            scheduleTogglePendingTimeout(expectedSeq: pendingSeq)
        } else if toggleSession.pendingShortLabel == nil {
            viewModel.toggleFeedback = tfPlan.bannerText
        }
        if let dismissSeq = tfPlan.scheduleAutoDismissSeq {
            scheduleToggleAutoDismiss(expectedSeq: dismissSeq, delay: 5.5)
        }

        uncensorEnabled = st.enabled
        statusMenuEnableItem?.state = st.enabled ? .on : .off
        // R42: Use local Battle.net detection until the helper has completed an authoritative process scan.
        refreshBattleNetIndicator(st)

        let sipText: String
        let sipTone: StatusTone
        switch st.sipStatus {
        case .allowed:    sipText = "SIP 调试：已放行"; sipTone = .green
        case .restricted: sipText = "SIP 调试：未放行"; sipTone = .red
        case .unknown:    sipText = "SIP 状态：检测失败"; sipTone = .orange
        }

        let cards = PatcherViewModel.buildInstanceCards(from: st)

        viewModel.isSocketOpen = true
        viewModel.state = st
        viewModel.sipText = sipText
        viewModel.sipTone = sipTone
        viewModel.showPermActions = st.hasPermDenied
        viewModel.instanceCards = cards

        statusMenuDiskPermItem?.isHidden = !st.hasPermDenied
        statusMenuRevealHelperItem?.isHidden = !st.hasPermDenied && viewModel.externalWoWVolumes.isEmpty
        updateTrayInstanceItems(st)
        // Single-commit connected UI update (helperText, statusText, hintText, menuTitle & tray icon) via resolveConnectedDisplay.
        updateDaemonButtonTitle()
        resizeMainWindowToFit()
    }

    // MARK: - LaunchDaemon Lifecycle Actions
    func applyDaemonControls(_ ctl: DaemonControlsState) {
        let installed = isDaemonInstalled()
        viewModel.controls = ctl
        let canReconnect = daemonSession.canExecuteManualReconnect(installed: installed)
        statusMenuDaemonItem?.title = ctl.menuDaemonTitle
        statusMenuDaemonItem?.isEnabled = ctl.menuDaemonEnabled
        statusMenuUninstallItem?.isHidden = ctl.menuUninstallHidden
        statusMenuUninstallItem?.isEnabled = ctl.menuUninstallEnabled
        statusMenuReconnectItem?.isHidden = !canReconnect
        statusMenuReconnectItem?.isEnabled = canReconnect

        guard daemonSession.latestState.isConnected else { return }

        // R68 + R69 + R70: Resolve the complete connected presentation once via the shared pure model
        // and commit through PatcherViewModel.applyConnectedDisplay (single commit, zero duplicate icon writes).
        let ui = daemonSession.resolveConnectedDisplay(controls: ctl)
        viewModel.applyConnectedDisplay(ui)
        statusMenuInfoItem.title = ui.menuTitle
        statusItem.button?.image = makeTrayImage(
            mode: ui.trayMode,
            accessibilityDescription: ui.trayAccessibilityDescription
        )
    }

    @objc private func onReconnectDaemon() {
        let installed = isDaemonInstalled()
        guard daemonSession.canExecuteManualReconnect(installed: installed) else { return }
        reconnectBackoff.reset()
        appendLog("[系统] 正在重新连接后台服务…")
        client.disconnect()
        daemonSession.handleDisconnect()
        toggleSession.handleDisconnect()
        refreshRegistrationStatus()
        refreshLocalIndicators()
        if client.connect() {
            appendLog("[系统] 已发起重新连接，等待后台握手与首份状态…")
        } else {
            reconnectBackoff.recordFailure(monoNow: ProcessInfo.processInfo.systemUptime)
            daemonSession.handleReconnectAttemptFailed()
            refreshRegistrationStatus()
            let installedAfter = isDaemonInstalled()
            appendLog(DaemonLifecycleSession.reconnectFailureWarningLog(
                installed: installedAfter,
                registrationStatus: viewModel.registrationStatus
            ))
            refreshLocalIndicators()
        }
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        if menuItem === statusMenuReconnectItem {
            let canReconnect = daemonSession.canExecuteManualReconnect(installed: isDaemonInstalled())
            menuItem.isHidden = !canReconnect
            return canReconnect
        }
        return validateTrayMenuItem(
            menuItem,
            enableItem: statusMenuEnableItem,
            daemonItem: statusMenuDaemonItem,
            uninstallItem: statusMenuUninstallItem,
            reconnectItem: nil
        )
    }

    private func updateDaemonButtonTitle() {
        applyDaemonControls(daemonSession.controlsState(installed: DaemonManager.isLaunchDaemonInstalled))
    }

    @objc private func onOpenLoginItemsSettings() {
        DaemonManager.openLoginItemsSettings()
        appendLog("[提示] 已请求打开「系统设置 → 通用 → 登录项」，请确认允许 \(kLaunchDaemonLabel) 在后台运行（如未自动跳转请手动前往系统设置）")
    }

    @objc private func onOpenFullDiskAccess() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"),
           NSWorkspace.shared.open(url) {
            appendLog("[提示] 已打开「完全磁盘访问权限」，请勾选 \(kLaunchDaemonLabel)（也可点击「在 Finder 定位后台」直接拖入）")
        } else {
            appendLog("[提示] 未能自动跳转到系统设置，请手动打开「系统设置 → 隐私与安全性 → 完全磁盘访问权限」并添加 \(kPrivilegedHelperPath)")
        }
    }

    @objc private func onRevealHelperInFinder() {
        let fm = FileManager.default
        if fm.fileExists(atPath: kPrivilegedHelperPath) {
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: kPrivilegedHelperPath)])
            appendLog("[提示] 已在 Finder 中定位 \(kPrivilegedHelperPath)，可直接拖入「完全磁盘访问权限」列表")
        } else if NSWorkspace.shared.open(URL(fileURLWithPath: kPrivilegedHelperDir)) {
            appendLog("[提示] 后台程序尚未安装，已打开 \(kPrivilegedHelperDir)")
        } else {
            appendLog("[提示] 未找到 \(kPrivilegedHelperPath)，请先安装后台服务")
        }
    }

    /// M03: Explicit pre-uninstall impact explanation before entering macOS admin authorization.
    private func confirmAndUninstallDaemon() {
        guard daemonSession.canStartUninstall else {
            let reason = daemonSession.isProtectedNonReplaceableConnected
                ? "[提示] 当前后台服务版本较新、无法识别或协议不兼容，已只读保护，请核对并使用配套版本"
                : "[提示] 后台服务维护、握手校验或状态同步正在进行中，请稍候…"
            appendLog(reason)
            return
        }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "确定卸载后台服务？"
        alert.informativeText = "卸载后会停止常驻后台守护并移除系统服务配置，后续新启动的游戏将不再自动生效。\n\n您的游戏客户端文件、版本偏移缓存和界面偏好不会被删除；如需再次使用，随时可重新安装。"
        alert.addButton(withTitle: "卸载后台服务")
        alert.addButton(withTitle: "取消")
        guard alert.runModal() == .alertFirstButtonReturn else {
            appendLog("[系统] 已取消卸载后台服务")
            return
        }
        performUninstallDaemon()
    }

    @objc private func onUninstallDaemonOnly() {
        confirmAndUninstallDaemon()
    }

    private func performUninstallDaemon() {
        guard daemonSession.beginUninstall() else {
            let reason = daemonSession.isProtectedNonReplaceableConnected
                ? "[提示] 当前后台服务版本较新、无法识别或协议不兼容，已只读保护，请核对并使用配套版本"
                : "[提示] 后台服务维护、握手校验或状态同步正在进行中，请稍候…"
            appendLog(reason)
            return
        }
        reconnectBackoff.reset()
        updateDaemonButtonTitle()
        refreshLocalIndicators()

        let cmd = DaemonManager.makeUninstallScript()
        DaemonManager.runAdminScript(cmd) { [weak self] ok, err in
            guard let self = self else { return }
            let plan = self.daemonSession.applyUninstallCompletion(ok: ok, stderr: err)
            if plan.shouldDisconnectAndClearState {
                self.client.disconnect()
                self.toggleSession.handleDisconnect()
                self.latestState = HelperState()
            }
            self.reconnectBackoff.reset()
            self.refreshRegistrationStatus()
            for msg in plan.logs { self.appendLog(msg) }
            self.updateDaemonButtonTitle()
            self.refreshLocalIndicators()
        }
    }

    private func installOrUpdateDaemon(openBattleNetOnReady: Bool = false) {
        guard daemonSession.beginInstall(openBattleNetOnReady: openBattleNetOnReady) else {
            let reason = daemonSession.isProtectedNonReplaceableConnected
                ? "[提示] 当前后台服务版本较新、无法识别或协议不兼容，已只读保护，请核对并使用配套版本"
                : "[提示] 后台服务维护、握手校验或状态同步正在进行中，请稍候…"
            appendLog(reason)
            return
        }
        reconnectBackoff.reset()
        updateDaemonButtonTitle()
        refreshLocalIndicators()

        let cmd = DaemonManager.makeInstallScript(srcBin: bundledHelperPath)
        DaemonManager.runAdminScript(cmd) { [weak self] ok, err in
            guard let self = self else { return }
            let plan = self.daemonSession.applyInstallCompletion(ok: ok, stderr: err)
            if plan.shouldVerifyHandshake {
                self.client.disconnect()
                self.toggleSession.handleDisconnect()
                self.daemonSession.latestState = HelperState()
            } else if case .incompleteRecovery = plan.outcome {
                self.client.disconnect()
                self.toggleSession.handleDisconnect()
            }
            self.reconnectBackoff.reset()
            self.refreshRegistrationStatus()
            for msg in plan.logs { self.appendLog(msg) }
            self.updateDaemonButtonTitle()
            self.refreshLocalIndicators()

            if plan.shouldVerifyHandshake {
                let expectedGen = plan.verifyGen
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                    guard let self = self, self.daemonVerifyGen == expectedGen, !self.client.isSocketOpen else { return }
                    _ = self.client.connect()
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 5.0) { [weak self] in
                    self?.handleScheduledVerifyTimeout(expectedGen: expectedGen)
                }
            } else if plan.shouldReconnectOnly {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
                    guard let self = self, !self.daemonOpInProgress, !self.client.isSocketOpen else { return }
                    _ = self.client.connect()
                }
            }
        }
    }

    @objc private func onToggleDaemon() {
        let installed = DaemonManager.isLaunchDaemonInstalled
        if latestState.isConnected && !client.isConnected {
            daemonSession.handleReconnectAttemptFailed()
            updateDaemonButtonTitle()
            refreshLocalIndicators()
        }
        switch daemonSession.controlsState(installed: installed).primaryAction {
        case .busy:
            appendLog("[提示] 后台服务维护、握手校验或状态同步正在进行中，请稍候…")
        case .newerDaemon:
            appendLog("[提示] 当前后台服务版本较新、无法识别或协议不兼容，请核对并使用配套版本维护")
        case .uninstall:
            confirmAndUninstallDaemon()
        case .install, .update, .reinstall:
            installOrUpdateDaemon()
        }
    }

    // MARK: - User Actions
    private func scheduleToggleAutoDismiss(expectedSeq: UInt64, delay: TimeInterval) {
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self = self else { return }
            if self.toggleSession.handleAutoDismiss(expectedSeq: expectedSeq) {
                self.viewModel.toggleFeedback = self.toggleSession.bannerText
                self.resizeMainWindowToFit()
            }
        }
    }

    private func scheduleTogglePendingBannerIfStillWaiting(expectedSeq: UInt64) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            guard let self = self, self.toggleSession.isPending(seq: expectedSeq) else { return }
            self.viewModel.toggleFeedback = self.toggleSession.bannerText
        }
    }

    private func scheduleTogglePendingTimeout(expectedSeq: UInt64) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) { [weak self] in
            guard let self = self else { return }
            if let tmoPlan = self.toggleSession.handlePendingTimeout(expectedSeq: expectedSeq, currentState: self.latestState) {
                self.viewModel.togglePendingLabel = self.toggleSession.pendingShortLabel
                self.viewModel.toggleFeedback = tmoPlan.bannerText
                if let dismissSeq = tmoPlan.scheduleAutoDismissSeq {
                    self.scheduleToggleAutoDismiss(expectedSeq: dismissSeq, delay: 3.5)
                }
            }
        }
    }

    private func applyUserToggleEnable(_ next: Bool) {
        guard let plan = toggleSession.beginToggle(target: next, currentState: latestState) else { return }
        // R38 & R50: Never optimistically flip daemon-confirmed switch, AND immediately clear any stale prior banner
        // before scheduling the 150ms delayed pending banner so reverse clicks never show contradictory text!
        for cmd in plan.commands {
            client.sendCommand(cmd)
        }
        viewModel.toggleFeedback = nil
        viewModel.togglePendingLabel = toggleSession.pendingShortLabel
        scheduleTogglePendingBannerIfStillWaiting(expectedSeq: plan.pendingSeq)
        scheduleTogglePendingTimeout(expectedSeq: plan.pendingSeq)
    }

    private func onUserToggleFlip() {
        let next = toggleSession.nextToggleTarget(confirmedEnabled: latestState.enabled)
        applyUserToggleEnable(next)
    }

    @objc private func onMenuToggleEnable() {
        onUserToggleFlip()
    }

    @objc private func onOpenReleasesPage() {
        if let url = URL(string: ReleaseLinks.releasesPageURL), NSWorkspace.shared.open(url) {
            appendLog("[系统] 已在浏览器打开发布页：\(ReleaseLinks.releasesPageURL)")
        } else {
            appendLog("[提示] 未能自动打开浏览器，请手动访问：\(ReleaseLinks.releasesPageURL)")
        }
    }

    @objc private func onOpenBattleNet() {
        let regStatus = DaemonManager.queryLegacyDaemonRegistrationStatus()
        observeRegistration(regStatus)
        let plan = daemonSession.battleNetLaunchRecoveryPlan(
            installed: isDaemonInstalled(),
            isSocketOpen: client.isSocketOpen,
            registrationStatus: regStatus
        )
        if plan.kind == .proceedDirect {
            if latestState.isControlsEnabled {
                client.sendCommand("WAKE")
            }
            launchBattleNetNow(isManualTrigger: true)
            return
        }

        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = plan.alertTitle
        alert.informativeText = plan.alertBody
        alert.addButton(withTitle: plan.primaryButtonTitle)
        if let secondary = plan.secondaryButtonTitle {
            alert.addButton(withTitle: secondary)
        }
        if plan.hasCancelButton {
            alert.addButton(withTitle: "取消")
        }

        let resp = alert.runModal()
        if resp == .alertSecondButtonReturn, plan.secondaryButtonTitle != nil {
            launchBattleNetNow(isManualTrigger: true)
            return
        }
        guard resp == .alertFirstButtonReturn else { return }

        // Re-validate state after modal returns so stale recovery intents cancel cleanly (R54).
        let freshReg = DaemonManager.queryLegacyDaemonRegistrationStatus()
        observeRegistration(freshReg)
        let freshPlan = daemonSession.battleNetLaunchRecoveryPlan(
            installed: isDaemonInstalled(),
            isSocketOpen: client.isSocketOpen,
            registrationStatus: freshReg
        )
        switch plan.kind {
        case .waitDeploying, .waitHandshaking, .waitInitialScan, .proceedDirect:
            return
        case .openLoginItemsApproval:
            guard freshPlan.kind == .openLoginItemsApproval else {
                appendLog("[提示] 后台批准状态已变化，请核对后再操作")
                refreshLocalIndicators()
                return
            }
            onOpenLoginItemsSettings()
        case .reconnectApprovedDaemon, .reconnectStaleDaemon:
            guard freshPlan.kind == plan.kind else {
                appendLog("[提示] 后台状态已变化，请核对后再操作")
                refreshLocalIndicators()
                return
            }
            onReconnectDaemon()
        case .syncTimedOutRepair, .installOrReinstallDaemon:
            guard freshPlan.kind == plan.kind else {
                appendLog("[提示] 弹窗期间连接或批准状态已变化，已取消自动安装（请以当前界面状态为准）")
                refreshLocalIndicators()
                return
            }
            let latestAction = daemonSession.controlsState(installed: isDaemonInstalled()).primaryAction
            guard latestAction == .install || latestAction == .update || latestAction == .reinstall else {
                appendLog("[提示] 弹窗期间后台状态已变化，已取消自动安装（请以当前界面状态为准）")
                updateDaemonButtonTitle()
                return
            }
            installOrUpdateDaemon(openBattleNetOnReady: true)
        }
    }

    private func launchBattleNetNow(isManualTrigger: Bool) {
        guard !isLaunchingBattleNet else {
            if !isManualTrigger {
                appendLog("[战网] 已有战网启动请求进行中，已合并本次安装后的自动打开（若启动失败可点击「打开战网」手动重试）")
            }
            return
        }
        isLaunchingBattleNet = true
        let capturedTxId = daemonSession.installTxId
        BattleNetLauncher.openBattleNet { [weak self] wasRunning, pid, error in
            guard let self = self else { return }
            self.isLaunchingBattleNet = false
            if let error = error {
                self.appendLog("[错误] 打开战网失败: \(error)")
            } else if let pid = pid {
                if isManualTrigger {
                    self.daemonSession.recordManualBattleNetLaunch(succeeded: true, capturedTxId: capturedTxId)
                }
                let action = wasRunning ? "已切换到战网客户端" : "已启动战网客户端"
                self.appendLog("[战网] \(action) (PID \(pid))")
            } else {
                self.appendLog("[提示] 未检测到 Battle.net.app")
                NSApp.activate(ignoringOtherApps: true)
                let alert = NSAlert()
                alert.messageText = "未找到战网客户端（Battle.net.app）"
                alert.informativeText = "请确认已安装暴雪战网客户端（通常位于「应用程序」文件夹），或手动打开战网后启动游戏。"
                alert.runModal()
            }
        }
    }

    @objc private func showMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        mainWindow.makeKeyAndOrderFront(nil)
        resizeMainWindowToFit()
    }

    @objc private func onToggleLaunchMinimized() {
        launchMinimized.toggle()
        appendLog(launchMinimized
            ? "[界面] 已设为启动时自动最小化到菜单栏"
            : "[界面] 已设为启动时显示控制面板")
    }

    @objc private func onToggleHideDock() {
        hideDockIcon.toggle()
        appendLog(hideDockIcon
            ? "[界面] 已隐藏 Dock 图标（随时可从菜单栏图标打开主窗口）"
            : "[界面] 已恢复 Dock 图标显示")
        if !hideDockIcon {
            showMainWindow()
        }
    }

    // MARK: - Log & Anonymized Diagnostics Window
    private func buildSanitizedDiagnosticsReport() -> String {
        let osVer = ProcessInfo.processInfo.operatingSystemVersion
        let osStr = "\(osVer.majorVersion).\(osVer.minorVersion).\(osVer.patchVersion)"
        let installed = isDaemonInstalled()
        let ctl = daemonSession.controlsState(installed: installed)
        let repairTitle: String?
        switch ctl.primaryAction {
        case .install, .update, .reinstall:
            repairTitle = ctl.buttonTitle
        default:
            repairTitle = nil
        }
        return DiagnosticsBuilder.buildReport(
            state: latestState,
            cachedLocalSIP: cachedLocalSIP,
            daemonInstalled: installed,
            macOSVersion: osStr,
            externalWoWDetected: !viewModel.externalWoWVolumes.isEmpty,
            recentLogs: logLines,
            localBattleNetRunning: isBattleNetRunningLocally(),
            lastSeenHelperVersion: daemonSession.lastSeenHelperVersion,
            lastSeenHelperBuildState: daemonSession.hasSeenReadyDaemon ? daemonSession.lastSeenHelperBuildState : nil,
            lastSeenVersionRelation: daemonSession.hasSeenReadyDaemon ? daemonSession.lastSeenVersionRelation : nil,
            registrationStatus: DaemonManager.queryLegacyDaemonRegistrationStatus(),
            isMaintenanceOperating: daemonSession.daemonOpInProgress,
            isMaintenanceVerifying: daemonSession.pendingDaemonVerify,
            isNegotiationSyncTimedOut: daemonSession.isNegotiationSyncTimedOut,
            repairActionTitle: repairTitle,
            lastConfirmedWorkerSeq: daemonSession.lastKnownConnectedState?.workerTickSeq,
            lastConfirmedAt: daemonSession.lastKnownSnapshotAt
        )
    }

    @objc private func onOpenLogWindow() {
        openLogWindow(requireSearchBarVisible: false)
    }

    private func openLogWindow(requireSearchBarVisible: Bool) {
        if logWindow == nil {
            let win = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 620, height: 390),
                styleMask: [.titled, .closable, .resizable, .miniaturizable],
                backing: .buffered,
                defer: false
            )
            win.title = "CN-WoW Patcher · 运行日志与脱敏诊断"
            win.backgroundColor = NSColor(red: 0x10/255.0, green: 0x12/255.0, blue: 0x18/255.0, alpha: 1.0)
            win.isReleasedWhenClosed = false
            win.contentView = NSHostingView(rootView: LogWindowView(model: viewModel))
            logWindow = win
        }
        if let lw = logWindow {
            // M07: Preserve user's placement when the log window is already visible and reachable on any screen;
            // reposition beside the main panel only on first open, reopen from hidden, off-screen recovery, or ⌘F when the search bar itself lies off-screen.
            if let pt = PatcherViewModel.resolvedLogWindowOrigin(
                currentOrigin: lw.frame.origin,
                logSize: lw.frame.size,
                isVisible: lw.isVisible,
                mainFrame: mainWindow.frame,
                hostVisibleFrame: (mainWindow.screen ?? NSScreen.main)?.visibleFrame,
                allVisibleFrames: NSScreen.screens.map(\.visibleFrame),
                requireSearchBarVisible: requireSearchBarVisible
            ) {
                lw.setFrameOrigin(pt)
            }
            NSApp.activate(ignoringOtherApps: true)
            lw.makeKeyAndOrderFront(nil)
        }
    }

    @objc private func onFindInLogs() {
        openLogWindow(requireSearchBarVisible: true)
        DispatchQueue.main.async {
            NotificationCenter.default.post(name: .cnwowFocusLogSearch, object: nil)
        }
    }

    private func appendLog(_ line: String, isHistory: Bool = false) {
        if isHistory && logEntries.contains(where: { $0.text == line }) { return }
        nextLogID &+= 1
        logEntries.append(LogEntry(id: nextLogID, text: line))
        if logEntries.count > 200 {
            logEntries.removeFirst(logEntries.count - 200)
        }
        viewModel.logEntries = logEntries
        viewModel.logLines = logLines
    }

    @objc private func onQuitApp() {
        client.disconnect()
        NSApp.terminate(nil)
    }
}

// MARK: - Entry Point
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()
