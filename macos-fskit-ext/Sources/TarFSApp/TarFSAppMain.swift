import AppKit
import Combine
import Foundation
#if canImport(TarFSAppCore)
import TarFSAppCore
#endif

@main
@MainActor
final class TarFSAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    static func main() {
        let app = NSApplication.shared
        let delegate = TarFSAppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        app.run()
    }

    private let viewModel = TarFSAppViewModel()
    private var mainWindow: NSWindow?
    private var splitController: TarFSMainSplitViewController?
    private var settingsController: TarFSSettingsWindowController?
    private var statusItem: NSStatusItem?
    private let daemonSupervisor = DaemonSupervisor()
    private var isQuitting = false

    private var statusMenuHeaderItem: NSMenuItem?
    private var activeMountsMenuItem: NSMenuItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenuBar()
        ensureDaemonRunning()
        setupStatusBarItem()
        viewModel.startPolling()

        if !viewModel.userConfig.startup.startMinimized || viewModel.isFirstRun {
            showMainWindow()
        } else {
            NSApp.setActivationPolicy(.accessory)
        }

        if viewModel.userConfig.startup.autoUnlockOnLaunch {
            Task { @MainActor [weak self] in
                await self?.performAutoUnlockOnLaunch()
            }
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag {
            showMainWindow()
        }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if isQuitting {
            return .terminateNow
        }
        Task { @MainActor [weak self] in
            await self?.runCleanQuitSequence()
        }
        return .terminateLater
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender === mainWindow {
            minimizeToStatusBar()
            return false
        }
        return true
    }

    // MARK: - App Menu Bar (⌘, / ⌘Q)

    private func setupMainMenuBar() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Open TarFS Window", action: #selector(openWindowAction), keyEquivalent: "o")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "Settings…", action: #selector(openSettingsAction), keyEquivalent: ",")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "Hide TarFS", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(withTitle: "Quit TarFS", action: #selector(quitAction), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        NSApp.mainMenu = mainMenu
    }

    // MARK: - Status Bar Menu

    private func setupStatusBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.image = NSImage(systemSymbolName: "lock.shield", accessibilityDescription: "TarFS")
        item.button?.toolTip = "TarFS"

        let menu = NSMenu()
        menu.delegate = self

        let header = NSMenuItem(title: "TarFS: Connecting…", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        self.statusMenuHeaderItem = header

        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Open TarFS Window", action: #selector(openWindowAction), keyEquivalent: "")

        let mountsItem = NSMenuItem(title: "Active Mounts", action: nil, keyEquivalent: "")
        mountsItem.submenu = NSMenu()
        menu.addItem(mountsItem)
        self.activeMountsMenuItem = mountsItem

        menu.addItem(withTitle: "Unmount All", action: #selector(unmountAllAction), keyEquivalent: "")
        menu.addItem(withTitle: "Sync All Mounts", action: #selector(syncAllAction), keyEquivalent: "")
        menu.addItem(NSMenuItem.separator())

        let settingsItem = NSMenuItem(title: "Settings…", action: #selector(openSettingsAction), keyEquivalent: ",")
        menu.addItem(settingsItem)
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Quit TarFS", action: #selector(quitAction), keyEquivalent: "q")

        item.menu = menu
        self.statusItem = item
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        let dot = viewModel.daemonConnected ? "●" : "○"
        let conflicts = viewModel.totalConflictCount
        let conflictSuffix = conflicts > 0 ? "  ⚠ \(conflicts) conflict(s)" : ""
        statusMenuHeaderItem?.title = "TarFS: \(dot) \(viewModel.daemonStatusText)\(conflictSuffix)"

        guard let mountsSubmenu = activeMountsMenuItem?.submenu else { return }
        mountsSubmenu.removeAllItems()

        let active = viewModel.activeMountedViews
        if active.isEmpty {
            let noneItem = NSMenuItem(title: "(No active mounts)", action: nil, keyEquivalent: "")
            noneItem.isEnabled = false
            mountsSubmenu.addItem(noneItem)
        } else {
            for v in active {
                let mp = v.mountPoint ?? "-"
                let label = v.dirtyCount > 0 ? "\(v.viewName) — \(mp) • \(v.dirtyCount) dirty" : "\(v.viewName) — \(mp)"
                let viewItem = NSMenuItem(title: label, action: nil, keyEquivalent: "")
                let perMountMenu = NSMenu()

                let headerItem = NSMenuItem(title: "\(v.viewName) — \(mp)", action: nil, keyEquivalent: "")
                headerItem.isEnabled = false
                perMountMenu.addItem(headerItem)
                perMountMenu.addItem(NSMenuItem.separator())

                let reveal = NSMenuItem(title: "Reveal in Finder", action: #selector(revealMountFromMenu(_:)), keyEquivalent: "")
                reveal.representedObject = mp
                perMountMenu.addItem(reveal)

                let sync = NSMenuItem(title: "Sync Mount", action: #selector(syncMountFromMenu(_:)), keyEquivalent: "")
                sync.representedObject = v.viewName
                perMountMenu.addItem(sync)

                let unmount = NSMenuItem(title: "Unmount", action: #selector(unmountFromMenu(_:)), keyEquivalent: "")
                unmount.representedObject = v.viewName
                perMountMenu.addItem(unmount)

                viewItem.submenu = perMountMenu
                mountsSubmenu.addItem(viewItem)
            }
            mountsSubmenu.addItem(NSMenuItem.separator())
            mountsSubmenu.addItem(withTitle: "Unmount All", action: #selector(unmountAllAction), keyEquivalent: "")
        }
    }

    // MARK: - Window & Daemon Lifecycle

    private func showMainWindow() {
        NSApp.setActivationPolicy(.regular)
        if mainWindow == nil {
            let split = TarFSMainSplitViewController(viewModel: viewModel)
            let win = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1000, height: 660),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            win.title = "TarFS"
            win.titleVisibility = .hidden
            win.titlebarAppearsTransparent = true
            win.minSize = NSSize(width: 820, height: 540)
            win.contentViewController = split
            win.delegate = self
            win.center()
            self.splitController = split
            self.mainWindow = win
        }
        mainWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func minimizeToStatusBar() {
        mainWindow?.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
    }

    private func ensureDaemonRunning() {
        let bundleURL = Bundle.main.bundleURL
        let candidates = [
            bundleURL.appendingPathComponent("Contents/MacOS/tarfsd").path,
            "/usr/local/bin/tarfsd",
            "/opt/homebrew/bin/tarfsd",
        ]
        guard let daemonBin = candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) else {
            viewModel.setFeedback("tarfsd binary not found in app bundle or standard PATH; connect to an external daemon or reinstall TarFS.", error: true)
            return
        }
        let bindAddr = viewModel.userConfig.daemon.bindAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveBind = bindAddr.isEmpty ? "127.0.0.1:7860" : bindAddr

        do {
            _ = try daemonSupervisor.launchTarfsd(
                executableURL: URL(fileURLWithPath: daemonBin),
                bindAddress: effectiveBind,
                runtimeDir: viewModel.runtimeDir
            ) { [weak self] _, diagnosticMessage in
                self?.viewModel.setFeedback(diagnosticMessage, error: true)
            }
        } catch {
            viewModel.setFeedback("Failed to launch tarfsd at \(daemonBin): \(error.localizedDescription)", error: true)
        }
    }

    private func performAutoUnlockOnLaunch() async {
        // Wait briefly for daemon startup
        for _ in 0..<10 {
            await viewModel.refreshStatus()
            if viewModel.daemonConnected { break }
            try? await Task.sleep(nanoseconds: 300_000_000)
        }
        guard viewModel.daemonConnected else { return }
        for saved in viewModel.userConfig.vaults where saved.autoUnlock {
            guard let pass = TarFSKeychainHelper.readSecret(account: "vault:\(saved.vaultDir)"), !pass.isEmpty else {
                continue
            }
            if saved.autoMount {
                let backend = viewModel.effectiveBackend(for: saved.mountBackend)
                _ = await viewModel.unlockAndMountVault(
                    vaultDir: saved.vaultDir,
                    cacheDir: saved.cacheDir,
                    viewName: saved.activeView,
                    mountPoint: saved.mountPoint,
                    backend: backend,
                    readOnly: saved.readOnly,
                    passphrase: pass
                )
            } else {
                _ = await viewModel.unlockVault(vaultDir: saved.vaultDir, cacheDir: saved.cacheDir, passphrase: pass)
            }
        }
    }

    private func runCleanQuitSequence() async {
        var shouldSnapshot = true
        if viewModel.hasDirtyActiveMounts() {
            let totalDirty = viewModel.activeMountedViews.reduce(0) { $0 + $1.dirtyCount }
            let dialog = TarFSCleanQuitDialogController(dirtyFileCount: totalDirty)
            let choice = dialog.runModalChoice()
            switch choice {
            case .cancel:
                NSApp.reply(toApplicationShouldTerminate: false)
                return
            case .snapshotAndQuit:
                shouldSnapshot = true
            case .unmountWithoutSnapshotAndQuit:
                shouldSnapshot = false
            }
        }

        isQuitting = true
        viewModel.stopPolling()

        if !viewModel.activeMountedViews.isEmpty {
            _ = await viewModel.unmountAllMounts(snapshotBeforeUnmount: shouldSnapshot)
        }

        await daemonSupervisor.stopDaemon(graceSeconds: 5.0)

        NSApp.reply(toApplicationShouldTerminate: true)
    }

    // MARK: - Actions

    @objc private func openWindowAction() {
        showMainWindow()
    }

    @objc private func openSettingsAction() {
        NSApp.setActivationPolicy(.regular)
        if settingsController == nil {
            settingsController = TarFSSettingsWindowController(viewModel: viewModel)
        }
        settingsController?.refreshAndShow()
    }

    @objc private func syncAllAction() {
        Task { await viewModel.syncAllMounts() }
    }

    @objc private func unmountAllAction() {
        Task { await viewModel.unmountAllMounts() }
    }

    @objc private func revealMountFromMenu(_ sender: NSMenuItem) {
        if let path = sender.representedObject as? String {
            viewModel.revealInFinder(path)
        }
    }

    @objc private func syncMountFromMenu(_ sender: NSMenuItem) {
        if let viewName = sender.representedObject as? String {
            Task { await viewModel.syncMount(viewName: viewName) }
        }
    }

    @objc private func unmountFromMenu(_ sender: NSMenuItem) {
        if let viewName = sender.representedObject as? String {
            Task { await viewModel.unmountView(viewName: viewName) }
        }
    }

    @objc private func quitAction() {
        NSApp.terminate(nil)
    }
}
