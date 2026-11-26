import AppKit
import Foundation

// MARK: - Settings Window (⌘,)

@MainActor
public final class TarFSSettingsWindowController: NSWindowController {
    private let viewModel: TarFSAppViewModel
    private let tabView = NSTabView()

    // General
    private let configPathField = NSTextField()
    private let launchAtLoginCheck = NSButton(checkboxWithTitle: "Launch TarFS at login", target: nil, action: nil)
    private let startMinimizedCheck = NSButton(checkboxWithTitle: "Start minimized to menu bar", target: nil, action: nil)
    private let autoUnlockCheck = NSButton(checkboxWithTitle: "Auto-unlock saved vaults on launch (via Touch ID / Keychain)", target: nil, action: nil)
    private let touchIdMountEditCheck = NSButton(checkboxWithTitle: "Require Touch ID before changing mount points or unmounting", target: nil, action: nil)

    // Daemon & Network
    private let bindAddressField = NSTextField()
    private let runtimeDirField = NSTextField()
    private let cacheEvictionField = NSTextField()
    private let daemonStatusLabel = NSTextField(labelWithString: "")

    // Extensions
    private let extOutputView = NSTextView()

    public init(viewModel: TarFSAppViewModel) {
        self.viewModel = viewModel
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 620, height: 470),
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        win.title = "TarFS Settings"
        win.center()
        super.init(window: win)
        setupUI()
        loadFromViewModel()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public func refreshAndShow() {
        loadFromViewModel()
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }

        let headerIcon = NSImageView()
        if let sym = NSImage(systemSymbolName: "gearshape.fill", accessibilityDescription: "Settings") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 18, weight: .semibold)
            headerIcon.image = sym.withSymbolConfiguration(cfg)
        }
        headerIcon.contentTintColor = .systemBlue
        headerIcon.translatesAutoresizingMaskIntoConstraints = false
        headerIcon.widthAnchor.constraint(equalToConstant: 22).isActive = true
        headerIcon.heightAnchor.constraint(equalToConstant: 22).isActive = true

        let headerTitle = NSTextField(labelWithString: "Settings")
        headerTitle.font = .boldSystemFont(ofSize: 16)

        let headerRow = NSStackView(views: [headerIcon, headerTitle])
        headerRow.orientation = .horizontal
        headerRow.alignment = .centerY
        headerRow.spacing = 8
        headerRow.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(headerRow)

        tabView.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(tabView)

        let saveBtn = NSButton(title: "Save Settings", target: self, action: #selector(saveSettingsTapped))
        saveBtn.bezelStyle = .rounded
        saveBtn.bezelColor = .controlAccentColor
        saveBtn.contentTintColor = .white
        saveBtn.keyEquivalent = "\r"
        saveBtn.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(saveBtn)

        let closeBtn = NSButton(title: "Close", target: self, action: #selector(closeTapped))
        closeBtn.bezelStyle = .rounded
        closeBtn.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(closeBtn)

        NSLayoutConstraint.activate([
            headerRow.topAnchor.constraint(equalTo: contentView.topAnchor, constant: 14),
            headerRow.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 18),

            tabView.topAnchor.constraint(equalTo: headerRow.bottomAnchor, constant: 8),
            tabView.leadingAnchor.constraint(equalTo: contentView.leadingAnchor, constant: 16),
            tabView.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            tabView.bottomAnchor.constraint(equalTo: saveBtn.topAnchor, constant: -12),

            saveBtn.trailingAnchor.constraint(equalTo: contentView.trailingAnchor, constant: -16),
            saveBtn.bottomAnchor.constraint(equalTo: contentView.bottomAnchor, constant: -14),

            closeBtn.trailingAnchor.constraint(equalTo: saveBtn.leadingAnchor, constant: -8),
            closeBtn.bottomAnchor.constraint(equalTo: saveBtn.bottomAnchor),
        ])

        tabView.addTabViewItem(buildGeneralTab())
        tabView.addTabViewItem(buildDaemonTab())
        tabView.addTabViewItem(buildExtensionsTab())
    }

    private func buildGeneralTab() -> NSTabViewItem {
        let item = NSTabViewItem(identifier: "general")
        item.label = "General"
        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 12
        root.edgeInsets = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)

        let cfgHeader = NSTextField(labelWithString: "Config File Location:")
        cfgHeader.font = .boldSystemFont(ofSize: 13)
        root.addArrangedSubview(cfgHeader)

        configPathField.isEditable = false
        configPathField.isSelectable = true
        configPathField.lineBreakMode = .byTruncatingMiddle
        configPathField.widthAnchor.constraint(equalToConstant: 290).isActive = true

        let chooseBtn = NSButton(title: "Choose…", target: self, action: #selector(chooseConfigLocation))
        chooseBtn.bezelStyle = .rounded
        let resetBtn = NSButton(title: "Reset Default", target: self, action: #selector(resetConfigLocation))
        resetBtn.bezelStyle = .rounded
        let revealBtn = NSButton(title: "Reveal", target: self, action: #selector(revealConfigLocation))
        revealBtn.bezelStyle = .rounded

        let pathRow = NSStackView(views: [configPathField, chooseBtn, resetBtn, revealBtn])
        pathRow.spacing = 6
        root.addArrangedSubview(pathRow)

        let startupHeader = NSTextField(labelWithString: "Startup & Security")
        startupHeader.font = .boldSystemFont(ofSize: 13)
        root.addArrangedSubview(startupHeader)

        root.addArrangedSubview(launchAtLoginCheck)
        root.addArrangedSubview(startMinimizedCheck)
        root.addArrangedSubview(autoUnlockCheck)
        root.addArrangedSubview(touchIdMountEditCheck)

        let note = NSTextField(wrappingLabelWithString: "Note: Vault passphrases, S3 secret keys, and OAuth tokens are never stored in config.json; they remain in macOS Keychain or external CLI tools.")
        note.font = .systemFont(ofSize: 11)
        note.textColor = .secondaryLabelColor
        note.widthAnchor.constraint(equalToConstant: 540).isActive = true
        root.addArrangedSubview(note)

        item.view = root
        return item
    }

    private func buildDaemonTab() -> NSTabViewItem {
        let item = NSTabViewItem(identifier: "daemon")
        item.label = "Daemon & Network"
        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 10
        root.edgeInsets = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)

        let header = NSTextField(labelWithString: "tarfsd Loopback & Cache Settings")
        header.font = .boldSystemFont(ofSize: 13)
        root.addArrangedSubview(header)

        bindAddressField.placeholderString = "127.0.0.1:7860"
        bindAddressField.widthAnchor.constraint(equalToConstant: 240).isActive = true
        root.addArrangedSubview(labeledRow("Bind Address:", control: bindAddressField))

        runtimeDirField.placeholderString = "~/Library/Application Support/tarfsd"
        runtimeDirField.widthAnchor.constraint(equalToConstant: 360).isActive = true
        let browseRt = NSButton(title: "Browse…", target: self, action: #selector(browseRuntimeDir))
        browseRt.bezelStyle = .rounded
        let rtRow = NSStackView(views: [runtimeDirField, browseRt])
        rtRow.spacing = 8
        root.addArrangedSubview(labeledRow("Runtime Dir:", control: rtRow))

        cacheEvictionField.placeholderString = "4096"
        cacheEvictionField.widthAnchor.constraint(equalToConstant: 120).isActive = true
        root.addArrangedSubview(labeledRow("Cache Eviction (MB):", control: cacheEvictionField))

        daemonStatusLabel.font = .systemFont(ofSize: 12)
        daemonStatusLabel.textColor = .secondaryLabelColor
        root.addArrangedSubview(daemonStatusLabel)

        let openLogsBtn = NSButton(title: "Open Daemon Logs", target: self, action: #selector(openLogsTapped))
        openLogsBtn.bezelStyle = .rounded
        root.addArrangedSubview(openLogsBtn)

        item.view = root
        return item
    }

    private func buildExtensionsTab() -> NSTabViewItem {
        let item = NSTabViewItem(identifier: "extensions")
        item.label = "Extensions"
        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 10
        root.edgeInsets = NSEdgeInsets(top: 14, left: 14, bottom: 14, right: 14)

        let header = NSTextField(labelWithString: "macOS FSKit / File Provider / Finder Sync Registration")
        header.font = .boldSystemFont(ofSize: 13)
        root.addArrangedSubview(header)

        let checkBtn = NSButton(title: "Check Extension Registration", target: self, action: #selector(checkExtTapped))
        checkBtn.bezelStyle = .rounded
        let sysBtn = NSButton(title: "Open System Settings…", target: self, action: #selector(openSysSettingsTapped))
        sysBtn.bezelStyle = .rounded
        let row = NSStackView(views: [checkBtn, sysBtn])
        row.spacing = 8
        root.addArrangedSubview(row)

        extOutputView.isEditable = false
        extOutputView.isSelectable = true
        extOutputView.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        extOutputView.minSize = NSSize(width: 0, height: 250)
        extOutputView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        extOutputView.isVerticallyResizable = true
        extOutputView.isHorizontallyResizable = false
        extOutputView.autoresizingMask = [.width]
        extOutputView.textContainer?.containerSize = NSSize(width: 550, height: CGFloat.greatestFiniteMagnitude)
        extOutputView.textContainer?.widthTracksTextView = true
        extOutputView.frame = NSRect(x: 0, y: 0, width: 550, height: 250)
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.documentView = extOutputView
        scroll.borderType = .bezelBorder
        scroll.widthAnchor.constraint(equalToConstant: 550).isActive = true
        scroll.heightAnchor.constraint(equalToConstant: 250).isActive = true
        root.addArrangedSubview(scroll)

        item.view = root
        return item
    }

    private func labeledRow(_ title: String, control: NSView) -> NSView {
        let label = NSTextField(labelWithString: title)
        label.alignment = .right
        label.widthAnchor.constraint(equalToConstant: 140).isActive = true
        let row = NSStackView(views: [label, control])
        row.spacing = 8
        row.alignment = .centerY
        return row
    }

    private func loadFromViewModel() {
        configPathField.stringValue = viewModel.configStore.configFileURL.path
        let s = viewModel.userConfig.startup
        launchAtLoginCheck.state = s.launchAtLogin ? .on : .off
        startMinimizedCheck.state = s.startMinimized ? .on : .off
        autoUnlockCheck.state = s.autoUnlockOnLaunch ? .on : .off
        touchIdMountEditCheck.state = s.requireTouchIdForMountEdits ? .on : .off

        let d = viewModel.userConfig.daemon
        bindAddressField.stringValue = d.bindAddress
        runtimeDirField.stringValue = d.runtimeDir
        cacheEvictionField.stringValue = String(d.cacheEvictionThresholdMb)
        daemonStatusLabel.stringValue = "Current Status: \(viewModel.daemonStatusText) (\(viewModel.daemonAddress))"

        extOutputView.string = [
            "=== FSKit (com.apple.fskit.fsmodule) ===",
            viewModel.fskitRegistrationOutput,
            "",
            "=== File Provider (com.apple.fileprovider-nonui) ===",
            viewModel.fileProviderRegistrationOutput,
            "",
            "=== Finder Sync (com.apple.FinderSync) ===",
            viewModel.finderSyncRegistrationOutput,
        ].joined(separator: "\n")
    }

    @objc private func chooseConfigLocation() {
        let panel = NSSavePanel()
        panel.title = "Choose TarFS Config File Location"
        panel.nameFieldStringValue = "config.json"
        panel.canCreateDirectories = true
        panel.directoryURL = viewModel.configStore.configFileURL.deletingLastPathComponent()
        guard panel.runModal() == .OK, let newURL = panel.url else { return }

        var migrate = false
        if viewModel.configStore.configExists && newURL != viewModel.configStore.configFileURL {
            let alert = NSAlert()
            alert.messageText = "Migrate existing config.json?"
            alert.informativeText = "Copy current settings to \(newURL.path)?"
            alert.addButton(withTitle: "Migrate Config")
            alert.addButton(withTitle: "Switch Path Only")
            migrate = (alert.runModal() == .alertFirstButtonReturn)
        }
        do {
            try viewModel.configStore.setConfigFileURL(newURL, migrateExisting: migrate)
            viewModel.reloadConfigFromStore()
            configPathField.stringValue = viewModel.configStore.configFileURL.path
        } catch {
            let alert = NSAlert()
            alert.messageText = "Failed to change config path"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }

    @objc private func resetConfigLocation() {
        do {
            try viewModel.configStore.resetToDefaultPath(migrateExisting: true)
            viewModel.reloadConfigFromStore()
            configPathField.stringValue = viewModel.configStore.configFileURL.path
        } catch {
            let alert = NSAlert()
            alert.messageText = "Failed to reset config path"
            alert.informativeText = error.localizedDescription
            alert.runModal()
        }
    }

    @objc private func revealConfigLocation() {
        let url = viewModel.configStore.configFileURL
        if FileManager.default.fileExists(atPath: url.path) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        } else {
            NSWorkspace.shared.selectFile(nil, inFileViewerRootedAtPath: url.deletingLastPathComponent().path)
        }
    }

    @objc private func browseRuntimeDir() {
        if let picked = viewModel.pickDirectory(title: "Choose tarfsd Runtime Directory", initialPath: runtimeDirField.stringValue) {
            runtimeDirField.stringValue = picked
        }
    }

    @objc private func openLogsTapped() {
        viewModel.openDaemonLogs()
    }

    @objc private func checkExtTapped() {
        viewModel.checkExtensions()
        loadFromViewModel()
    }

    @objc private func openSysSettingsTapped() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func saveSettingsTapped() {
        viewModel.userConfig.startup.launchAtLogin = (launchAtLoginCheck.state == .on)
        viewModel.userConfig.startup.startMinimized = (startMinimizedCheck.state == .on)
        viewModel.userConfig.startup.autoUnlockOnLaunch = (autoUnlockCheck.state == .on)
        viewModel.userConfig.startup.requireTouchIdForMountEdits = (touchIdMountEditCheck.state == .on)

        let bind = bindAddressField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        viewModel.userConfig.daemon.bindAddress = bind.isEmpty ? "127.0.0.1:7860" : bind
        viewModel.userConfig.daemon.runtimeDir = runtimeDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if let mb = Int(cacheEvictionField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)), mb > 0 {
            viewModel.userConfig.daemon.cacheEvictionThresholdMb = mb
        }
        viewModel.saveUserConfig()
        window?.close()
    }

    @objc private func closeTapped() {
        window?.close()
    }
}

// MARK: - Vault Authentication Gate Sheet

@MainActor
final class TarFSVaultAuthSheetController: NSWindowController, NSTextFieldDelegate {
    private enum MountWizardStep: Int {
        case unlock = 1
        case selectView = 2
        case mountOptions = 3
    }

    private let viewModel: TarFSAppViewModel
    private let vaultItem: DiscoveredVaultItem
    private let onUnlockedAndMounted: (() -> Void)?
    private var wizardStep: MountWizardStep
    private var resolvedVaultId: String?
    private let preselectedView: String?
    private let preselectedMountPoint: String?
    private var userEditedMountPoint: Bool = false

    private let headerIcon = NSImageView()
    private let titleLabel = NSTextField(labelWithString: "")
    private let stepIndicatorLabel = NSTextField(labelWithString: "")
    private let methodPopup = NSPopUpButton()
    private let passphraseField = NSSecureTextField()
    private let enrollKeychainCheck = NSButton(checkboxWithTitle: "Save to macOS Keychain for Touch ID unlock", target: nil, action: nil)
    private let opRefField = NSTextField()
    private let customCliField = NSTextField()
    private let rememberMethodCheck = NSButton(checkboxWithTitle: "Remember preferred auth method for this vault", target: nil, action: nil)
    private let touchIdCard = NSView()
    private var passphraseRow: NSView?
    private var opRefRow: NSView?
    private var customCliRow: NSView?
    private let mountPointField = NSTextField()
    private let backendPopup = NSPopUpButton()
    private let readOnlyCheck = NSButton(checkboxWithTitle: "Mount read-only", target: nil, action: nil)
    private let errorLabel = NSTextField(wrappingLabelWithString: "")
    private let resyncButton = NSButton(title: "Re-pull from Cloud & Mount", target: nil, action: nil)
    private let mergeRemoteButton = NSButton(title: "Merge Remote & Mount", target: nil, action: nil)
    private let viewPopup = NSPopUpButton()
    private let backButton = NSButton(title: "← Back", target: nil, action: nil)
    private let actionButton = NSButton(title: "Unlock →", target: nil, action: nil)
    private let formStack = NSStackView()
    private let authStack = NSStackView()
    private let selectViewStack = NSStackView()
    private let mountOptionsStack = NSStackView()
    private let progressStack = NSStackView()
    private let progressSpinner = NSProgressIndicator()
    private let progressBar = NSProgressIndicator()
    private let progressStatusLabel = NSTextField(labelWithString: "")
    private var mountTask: Task<Void, Never>?

    init(
        viewModel: TarFSAppViewModel,
        vaultItem: DiscoveredVaultItem,
        preselectedView: String? = nil,
        preselectedMountPoint: String? = nil,
        onUnlockedAndMounted: (() -> Void)? = nil
    ) {
        self.viewModel = viewModel
        self.vaultItem = vaultItem
        self.preselectedView = preselectedView
        self.preselectedMountPoint = preselectedMountPoint
        self.onUnlockedAndMounted = onUnlockedAndMounted
        self.wizardStep = vaultItem.isUnlocked ? .selectView : .unlock
        self.resolvedVaultId = vaultItem.liveVault?.vaultId
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 500, height: vaultItem.isUnlocked ? 255 : 330),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        win.minSize = NSSize(width: 500, height: 200)
        win.maxSize = NSSize(width: 500, height: 520)
        super.init(window: win)
        setupUI()
        populateDefaults()
        applyPhaseUI()
        if vaultItem.isUnlocked {
            let vid = resolvedVaultId
            Task { @MainActor [weak self] in
                guard let self = self, let vid = vid else { return }
                let fetched = await self.viewModel.fetchAvailableViews(vaultId: vid)
                if !fetched.isEmpty {
                    self.populateMountViews(fetched)
                }
            }
        }
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }
        contentView.widthAnchor.constraint(equalToConstant: 500).isActive = true

        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 10
        root.edgeInsets = NSEdgeInsets(top: 16, left: 18, bottom: 16, right: 18)
        root.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(root)

        headerIcon.contentTintColor = .systemBlue
        headerIcon.translatesAutoresizingMaskIntoConstraints = false
        headerIcon.widthAnchor.constraint(equalToConstant: 24).isActive = true
        headerIcon.heightAnchor.constraint(equalToConstant: 24).isActive = true

        titleLabel.font = .boldSystemFont(ofSize: 15)
        titleLabel.lineBreakMode = .byTruncatingTail
        titleLabel.maximumNumberOfLines = 1
        titleLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let pathLabel = NSTextField(labelWithString: vaultItem.vaultDir)
        pathLabel.font = .systemFont(ofSize: 11)
        pathLabel.textColor = .secondaryLabelColor
        pathLabel.lineBreakMode = .byTruncatingMiddle
        pathLabel.maximumNumberOfLines = 1
        pathLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        pathLabel.widthAnchor.constraint(lessThanOrEqualToConstant: 428).isActive = true

        let titleCol = NSStackView(views: [titleLabel, pathLabel])
        titleCol.orientation = .vertical
        titleCol.alignment = .leading
        titleCol.spacing = 2

        stepIndicatorLabel.font = .systemFont(ofSize: 11, weight: .semibold)
        stepIndicatorLabel.textColor = .controlAccentColor
        stepIndicatorLabel.alignment = .right
        stepIndicatorLabel.setContentHuggingPriority(.required, for: .horizontal)

        let headerSpacer = NSView()
        headerSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let headerRow = NSStackView(views: [headerIcon, titleCol, headerSpacer, stepIndicatorLabel])
        headerRow.orientation = .horizontal
        headerRow.alignment = .centerY
        headerRow.spacing = 10
        root.addArrangedSubview(headerRow)

        let headerDivider = NSBox()
        headerDivider.boxType = .separator
        headerDivider.widthAnchor.constraint(equalToConstant: 464).isActive = true
        root.addArrangedSubview(headerDivider)

        formStack.orientation = .vertical
        formStack.alignment = .leading
        formStack.spacing = 10

        authStack.orientation = .vertical
        authStack.alignment = .leading
        authStack.spacing = 10

        for m in VaultAuthMethod.allCases {
            methodPopup.addItem(withTitle: m.displayName)
        }
        methodPopup.target = self
        methodPopup.action = #selector(methodChanged)
        methodPopup.widthAnchor.constraint(equalToConstant: 310).isActive = true
        authStack.addArrangedSubview(labeledRow("Auth Method:", control: methodPopup))

        passphraseField.placeholderString = "Vault Slot 0 Passphrase"
        passphraseField.widthAnchor.constraint(equalToConstant: 310).isActive = true
        let pRow = labeledRow("Passphrase:", control: passphraseField)
        self.passphraseRow = pRow
        authStack.addArrangedSubview(pRow)
        authStack.addArrangedSubview(enrollKeychainCheck)

        // Touch ID visual prompt card (shown when macOS Keychain Touch ID is selected)
        touchIdCard.wantsLayer = true
        touchIdCard.layer?.cornerRadius = 10
        touchIdCard.layer?.backgroundColor = NSColor.quaternaryLabelColor.withAlphaComponent(0.18).cgColor
        touchIdCard.layer?.borderWidth = 1
        touchIdCard.layer?.borderColor = NSColor.separatorColor.cgColor
        touchIdCard.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            touchIdCard.widthAnchor.constraint(equalToConstant: 464),
            touchIdCard.heightAnchor.constraint(equalToConstant: 108),
        ])

        let fingerprintIcon = NSImageView()
        if let sym = NSImage(systemSymbolName: "touchid", accessibilityDescription: "Touch ID") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 38, weight: .regular)
            fingerprintIcon.image = sym.withSymbolConfiguration(cfg)
        }
        fingerprintIcon.contentTintColor = .systemPink
        fingerprintIcon.translatesAutoresizingMaskIntoConstraints = false

        let touchIdCaption = NSTextField(labelWithString: "Touch ID to unlock")
        touchIdCaption.font = .systemFont(ofSize: 12.5, weight: .medium)
        touchIdCaption.textColor = .secondaryLabelColor
        touchIdCaption.translatesAutoresizingMaskIntoConstraints = false

        let touchIdInner = NSStackView(views: [fingerprintIcon, touchIdCaption])
        touchIdInner.orientation = .vertical
        touchIdInner.alignment = .centerX
        touchIdInner.spacing = 8
        touchIdInner.translatesAutoresizingMaskIntoConstraints = false
        touchIdCard.addSubview(touchIdInner)
        NSLayoutConstraint.activate([
            touchIdInner.centerXAnchor.constraint(equalTo: touchIdCard.centerXAnchor),
            touchIdInner.centerYAnchor.constraint(equalTo: touchIdCard.centerYAnchor),
        ])
        authStack.addArrangedSubview(touchIdCard)

        opRefField.placeholderString = "op://Private/TarFS Vault/passphrase"
        opRefField.widthAnchor.constraint(equalToConstant: 310).isActive = true
        let oRow = labeledRow("1Password Ref:", control: opRefField)
        self.opRefRow = oRow
        authStack.addArrangedSubview(oRow)

        customCliField.placeholderString = "security find-generic-password -w -s tarfs"
        customCliField.widthAnchor.constraint(equalToConstant: 310).isActive = true
        let cRow = labeledRow("Custom CLI:", control: customCliField)
        self.customCliRow = cRow
        authStack.addArrangedSubview(cRow)
        authStack.addArrangedSubview(rememberMethodCheck)
        formStack.addArrangedSubview(authStack)

        selectViewStack.orientation = .vertical
        selectViewStack.alignment = .leading
        selectViewStack.spacing = 10

        viewPopup.widthAnchor.constraint(equalToConstant: 240).isActive = true
        viewPopup.target = self
        viewPopup.action = #selector(viewSelectionChanged)
        selectViewStack.addArrangedSubview(labeledRow("View:", control: viewPopup))
        formStack.addArrangedSubview(selectViewStack)

        mountOptionsStack.orientation = .vertical
        mountOptionsStack.alignment = .leading
        mountOptionsStack.spacing = 10

        mountPointField.widthAnchor.constraint(equalToConstant: 240).isActive = true
        mountPointField.delegate = self
        let browseBtn = NSButton(title: "Browse…", target: self, action: #selector(browseMount))
        browseBtn.bezelStyle = .rounded
        let mpRow = NSStackView(views: [mountPointField, browseBtn])
        mpRow.spacing = 6
        mountOptionsStack.addArrangedSubview(labeledRow("Mount Point:", control: mpRow))

        backendPopup.autoenablesItems = false
        for b in TarFSMountBackendOption.allCases {
            let supported = viewModel.isBackendSupported(b)
            let title = supported ? b.label : "\(b.label) (Unavailable)"
            backendPopup.addItem(withTitle: title)
            if let item = backendPopup.lastItem {
                item.isEnabled = supported
            }
        }
        mountOptionsStack.addArrangedSubview(labeledRow("Backend:", control: backendPopup))
        mountOptionsStack.addArrangedSubview(readOnlyCheck)
        formStack.addArrangedSubview(mountOptionsStack)
        root.addArrangedSubview(formStack)

        progressStack.orientation = .vertical
        progressStack.alignment = .leading
        progressStack.spacing = 10
        progressStack.isHidden = true

        progressSpinner.style = .spinning
        progressSpinner.controlSize = .regular
        progressStatusLabel.font = .systemFont(ofSize: 13, weight: .medium)
        progressStatusLabel.lineBreakMode = .byTruncatingTail
        progressStatusLabel.maximumNumberOfLines = 1
        progressStatusLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        progressStatusLabel.widthAnchor.constraint(equalToConstant: 430).isActive = true
        let statusRow = NSStackView(views: [progressSpinner, progressStatusLabel])
        statusRow.alignment = .centerY
        statusRow.spacing = 10
        progressStack.addArrangedSubview(statusRow)

        progressBar.style = .bar
        progressBar.isIndeterminate = false
        progressBar.minValue = 0
        progressBar.maxValue = 100
        progressBar.doubleValue = 0
        progressBar.widthAnchor.constraint(equalToConstant: 464).isActive = true
        progressStack.addArrangedSubview(progressBar)
        root.addArrangedSubview(progressStack)

        errorLabel.textColor = .systemRed
        errorLabel.font = .systemFont(ofSize: 11)
        errorLabel.isSelectable = true
        errorLabel.maximumNumberOfLines = 3
        errorLabel.lineBreakMode = .byTruncatingTail
        errorLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        errorLabel.widthAnchor.constraint(equalToConstant: 464).isActive = true
        root.addArrangedSubview(errorLabel)

        backButton.target = self
        backButton.action = #selector(backTapped)
        backButton.bezelStyle = .rounded
        backButton.isHidden = true

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(cancelTapped))
        cancelBtn.bezelStyle = .rounded
        resyncButton.target = self
        resyncButton.action = #selector(resyncAndMountTapped)
        resyncButton.bezelStyle = .rounded
        resyncButton.isHidden = true
        mergeRemoteButton.target = self
        mergeRemoteButton.action = #selector(mergeRemoteAndMountTapped)
        mergeRemoteButton.bezelStyle = .rounded
        mergeRemoteButton.isHidden = true
        actionButton.target = self
        actionButton.action = #selector(submitTapped)
        actionButton.bezelStyle = .rounded
        actionButton.bezelColor = .controlAccentColor
        actionButton.contentTintColor = .white
        actionButton.keyEquivalent = "\r"

        let btnSpacer = NSView()
        btnSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let btnRow = NSStackView(views: [backButton, btnSpacer, cancelBtn, mergeRemoteButton, resyncButton, actionButton])
        btnRow.spacing = 8
        btnRow.widthAnchor.constraint(equalToConstant: 464).isActive = true
        root.addArrangedSubview(btnRow)

        NSLayoutConstraint.activate([
            root.topAnchor.constraint(equalTo: contentView.topAnchor),
            root.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
            root.trailingAnchor.constraint(equalTo: contentView.trailingAnchor),
            root.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
        ])
    }

    private func labeledRow(_ title: String, control: NSView) -> NSView {
        let lbl = NSTextField(labelWithString: title)
        lbl.alignment = .right
        lbl.widthAnchor.constraint(equalToConstant: 115).isActive = true
        let row = NSStackView(views: [lbl, control])
        row.spacing = 8
        row.alignment = .centerY
        return row
    }

    private func populateDefaults() {
        let saved = vaultItem.savedConfig
        let hasKeychain = TarFSKeychainHelper.hasSecret(account: "vault:\(vaultItem.vaultDir)")
        let defaultMethod = saved?.preferredAuthMethod ?? (hasKeychain ? .keychainTouchId : .passphrase)
        if let idx = VaultAuthMethod.allCases.firstIndex(of: defaultMethod) {
            methodPopup.selectItem(at: idx)
        }
        enrollKeychainCheck.state = .on
        rememberMethodCheck.state = .on
        opRefField.stringValue = saved?.opItemRef ?? ""
        customCliField.stringValue = saved?.customCliCmd ?? ""
        populateMountViews()
        updateMountPointForSelectedView()
        let effectiveBackend = viewModel.effectiveBackend(for: saved?.mountBackend)
        if let bIdx = TarFSMountBackendOption.allCases.firstIndex(of: effectiveBackend) {
            backendPopup.selectItem(at: bIdx)
        }
        readOnlyCheck.state = (saved?.readOnly ?? false) ? .on : .off
        updateVisibilityForMethod()
    }

    private func updateMountPointForSelectedView() {
        if let pre = preselectedMountPoint, !pre.isEmpty {
            mountPointField.stringValue = pre
            return
        }
        guard !userEditedMountPoint else { return }
        let chosenView = (viewPopup.titleOfSelectedItem ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let viewName = chosenView.isEmpty || chosenView.hasPrefix("(") ? "main" : chosenView
        mountPointField.stringValue = viewModel.preferredMountPoint(forVaultDir: vaultItem.vaultDir, viewName: viewName)
    }

    private func populateMountViews(_ remoteViews: [String]? = nil) {
        let savedView = preselectedView ?? vaultItem.savedConfig?.activeView
        let vid = resolvedVaultId ?? vaultItem.liveVault?.vaultId
        let alreadyMounted = Set(
            viewModel.views
                .filter { (vid == nil || $0.vaultId == vid) && $0.mountPoint != nil }
                .map { $0.viewName }
        )
        var knownViews = remoteViews ?? viewModel.views
            .filter { vid == nil || $0.vaultId == vid }
            .map { $0.viewName }
        if knownViews.isEmpty {
            knownViews = ["main"]
        }
        let unmountedViews = Array(Set(knownViews).subtracting(alreadyMounted)).sorted()
        viewPopup.removeAllItems()
        if unmountedViews.isEmpty {
            viewPopup.addItem(withTitle: "(All views already mounted)")
            viewPopup.isEnabled = false
            if wizardStep != .unlock {
                actionButton.isEnabled = false
            }
        } else {
            viewPopup.isEnabled = true
            actionButton.isEnabled = true
            for v in unmountedViews {
                viewPopup.addItem(withTitle: v)
            }
            if let saved = savedView, let idx = unmountedViews.firstIndex(of: saved) {
                viewPopup.selectItem(at: idx)
            } else if let mainIdx = unmountedViews.firstIndex(of: "main") {
                viewPopup.selectItem(at: mainIdx)
            }
        }
        updateMountPointForSelectedView()
    }

    private func applyPhaseUI() {
        authStack.isHidden = (wizardStep != .unlock)
        selectViewStack.isHidden = (wizardStep != .selectView)
        mountOptionsStack.isHidden = (wizardStep != .mountOptions)
        backButton.isHidden = (wizardStep != .mountOptions)

        let symName = (wizardStep == .unlock) ? "lock.fill" : "lock.open.fill"
        if let sym = NSImage(systemSymbolName: symName, accessibilityDescription: nil) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 18, weight: .semibold)
            headerIcon.image = sym.withSymbolConfiguration(cfg)
        }
        switch wizardStep {
        case .unlock:
            stepIndicatorLabel.stringValue = "Step 1 of 3"
            window?.title = "Unlock '\(vaultItem.name)'"
            titleLabel.stringValue = "Unlock Vault: \(vaultItem.name)"
            actionButton.title = "Unlock →"
            actionButton.isEnabled = true
        case .selectView:
            stepIndicatorLabel.stringValue = "Step 2 of 3"
            window?.title = "Select View — '\(vaultItem.name)'"
            titleLabel.stringValue = "Select View: \(vaultItem.name)"
            actionButton.title = "Next →"
            actionButton.isEnabled = viewPopup.isEnabled
        case .mountOptions:
            stepIndicatorLabel.stringValue = "Step 3 of 3"
            window?.title = "Mount '\(vaultItem.name)'"
            titleLabel.stringValue = "Mount Location: \(vaultItem.name)"
            actionButton.title = "Mount"
            actionButton.isEnabled = viewPopup.isEnabled
            updateMountPointForSelectedView()
        }
        resizeWindowToFit(width: 500)
    }

    @objc private func viewSelectionChanged() {
        updateMountPointForSelectedView()
    }

    func controlTextDidChange(_ obj: Notification) {
        if (obj.object as? NSTextField) === mountPointField {
            userEditedMountPoint = true
        }
    }

    private func resizeWindowToFit(width: CGFloat) {
        guard let win = window, let contentView = win.contentView else { return }
        contentView.layoutSubtreeIfNeeded()
        let fitting = contentView.fittingSize
        var frame = win.frameRect(forContentRect: NSRect(x: 0, y: 0, width: width, height: max(180, fitting.height)))
        frame.origin.x = win.frame.origin.x
        frame.origin.y = win.frame.maxY - frame.height
        win.setFrame(frame, display: true, animate: false)
    }

    @objc private func methodChanged() {
        updateVisibilityForMethod()
        resizeWindowToFit(width: 500)
    }

    private func selectedMethod() -> VaultAuthMethod {
        let idx = max(0, methodPopup.indexOfSelectedItem)
        return VaultAuthMethod.allCases[min(idx, VaultAuthMethod.allCases.count - 1)]
    }

    private func updateVisibilityForMethod() {
        let m = selectedMethod()
        passphraseRow?.isHidden = (m != .passphrase)
        passphraseField.isEnabled = (m == .passphrase)
        enrollKeychainCheck.isHidden = (m != .passphrase && m != .keychainTouchId)
        enrollKeychainCheck.isEnabled = (m == .passphrase || m == .keychainTouchId)
        touchIdCard.isHidden = (m != .keychainTouchId)
        opRefRow?.isHidden = (m != .onePassword)
        opRefField.isEnabled = (m == .onePassword)
        customCliRow?.isHidden = (m != .customCli)
        customCliField.isEnabled = (m == .customCli)
    }

    @objc private func browseMount() {
        if let picked = viewModel.pickDirectory(title: "Choose Mount Point", initialPath: mountPointField.stringValue) {
            userEditedMountPoint = true
            mountPointField.stringValue = picked
        }
    }

    @objc private func backTapped() {
        if wizardStep == .mountOptions {
            wizardStep = .selectView
            applyPhaseUI()
        }
    }

    private func setBusyState(_ busy: Bool) {
        formStack.isHidden = busy
        progressStack.isHidden = !busy
        actionButton.isHidden = busy
        actionButton.isEnabled = !busy
        if busy {
            progressSpinner.startAnimation(nil)
        } else {
            progressSpinner.stopAnimation(nil)
            progressBar.doubleValue = 0
        }
        resizeWindowToFit(width: 500)
    }

    private func updateProgress(_ percent: Double, status: String) {
        let clamped = max(0, min(100, percent))
        progressBar.doubleValue = clamped
        progressStatusLabel.stringValue = "\(status) \(Int(clamped))%"
    }

    @objc func cancelTapped() {
        let vm = viewModel
        let capturedTaskId = vm.activeTaskId
        if let taskId = capturedTaskId, !taskId.isEmpty {
            Task { @MainActor in
                _ = await vm.cancelTask(id: taskId)
            }
        }
        mountTask?.cancel()
        mountTask = nil
        if let parent = window?.sheetParent, let win = window {
            parent.endSheet(win, returnCode: .cancel)
        }
        window?.close()
    }

    @objc private func submitTapped() {
        errorLabel.stringValue = ""
        resyncButton.isHidden = true
        mergeRemoteButton.isHidden = true
        switch wizardStep {
        case .unlock:
            runUnlockPhase()
        case .selectView:
            wizardStep = .mountOptions
            applyPhaseUI()
        case .mountOptions:
            runMountPhase()
        }
    }

    @objc private func mergeRemoteAndMountTapped() {
        errorLabel.stringValue = ""
        resyncButton.isHidden = true
        mergeRemoteButton.isHidden = true
        let viewName = (viewPopup.titleOfSelectedItem ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let targetView = viewName.isEmpty ? "main" : viewName
        let targetVid = resolvedVaultId ?? vaultItem.liveVault?.vaultId
        setBusyState(true)
        updateProgress(10, status: "Merging remote changes into '\(targetView)'…")
        mountTask = Task { @MainActor [weak self] in
            guard let self = self else { return }
            let ok = await self.viewModel.mergeRemoteForView(viewName: targetView, vaultId: targetVid)
            if Task.isCancelled { return }
            if ok {
                self.runMountPhase()
            } else {
                self.setBusyState(false)
                self.errorLabel.stringValue = self.viewModel.lastMessage
                self.updateSyncRecoveryButtons(for: self.viewModel.lastMessage)
                self.resizeWindowToFit(width: 500)
            }
        }
    }

    private func updateSyncRecoveryButtons(for msg: String) {
        let lower = msg.lowercased()
        let isDiverged = lower.contains("diverged") || lower.contains("out of sync")
        let isStale = lower.contains("no longer exists on remote provider")
        resyncButton.isHidden = !(isDiverged || isStale)
        mergeRemoteButton.isHidden = !isDiverged
    }

    @objc private func resyncAndMountTapped() {
        errorLabel.stringValue = ""
        resyncButton.isHidden = true
        let viewName = (viewPopup.titleOfSelectedItem ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let targetView = viewName.isEmpty ? "main" : viewName
        let targetVid = resolvedVaultId ?? vaultItem.liveVault?.vaultId
        setBusyState(true)
        updateProgress(10, status: "Re-pulling '\(targetView)' head…")
        mountTask = Task { @MainActor [weak self] in
            guard let self = self else { return }
            let ok = await self.viewModel.resyncViewHead(viewName: targetView, vaultId: targetVid)
            if Task.isCancelled { return }
            if ok {
                self.runMountPhase()
            } else {
                self.setBusyState(false)
                self.errorLabel.stringValue = self.viewModel.lastMessage
                self.updateSyncRecoveryButtons(for: self.viewModel.lastMessage)
                self.resizeWindowToFit(width: 500)
            }
        }
    }

    private func runUnlockPhase() {
        let method = selectedMethod()
        let manualPass = passphraseField.stringValue
        let enroll = (enrollKeychainCheck.state == .on)
        let opRef = opRefField.stringValue
        let customCmd = customCliField.stringValue
        let remember = (rememberMethodCheck.state == .on)

        setBusyState(true)
        updateProgress(10, status: "Authenticating…")

        mountTask = Task { @MainActor [weak self] in
            guard let self = self else { return }
            let cacheDir = self.vaultItem.savedConfig?.cacheDir ?? self.viewModel.defaultCacheDir(forVaultDir: self.vaultItem.vaultDir)
            let authResult = await self.viewModel.resolveAuthPassphrase(
                vaultDir: self.vaultItem.vaultDir,
                method: method,
                manualPassphrase: manualPass,
                enrollTouchId: enroll,
                opItemRef: opRef,
                customCliCmd: customCmd
            )
            if Task.isCancelled { return }
            let pass: String
            switch authResult {
            case .failure(let err):
                self.setBusyState(false)
                self.errorLabel.stringValue = err.localizedDescription
                return
            case .success(let p):
                pass = p
            }

            self.updateProgress(20, status: "Unlocking vault…")
            let unlocked = await self.viewModel.unlockVault(
                vaultDir: self.vaultItem.vaultDir,
                cacheDir: cacheDir,
                passphrase: pass,
                onProgress: { [weak self] pct, stage in
                    let label = stage.isEmpty ? "Unlocking vault…" : stage
                    self?.updateProgress(pct, status: label)
                }
            )
            if Task.isCancelled { return }

            if unlocked {
                self.updateProgress(100, status: "Unlocked")
                let expVault = (self.vaultItem.vaultDir as NSString).expandingTildeInPath
                self.resolvedVaultId = self.viewModel.lastUnlockedVaultId
                    ?? self.viewModel.vaults.first(where: { $0.vaultDir == expVault && !$0.locked })?.vaultId
                if remember {
                    var saved = self.vaultItem.savedConfig ?? SavedVaultConfig(
                        vaultId: self.resolvedVaultId ?? self.vaultItem.name,
                        vaultDir: self.vaultItem.vaultDir,
                        cacheDir: cacheDir,
                        mountPoint: self.viewModel.defaultMountPoint(forVaultDir: self.vaultItem.vaultDir),
                        mountBackend: self.viewModel.effectiveBackend(for: nil).rawValue,
                        activeView: "main",
                        preferredAuthMethod: method,
                        opItemRef: opRef,
                        customCliCmd: customCmd,
                        readOnly: false,
                        autoUnlock: false,
                        autoMount: false
                    )
                    saved.preferredAuthMethod = method
                    saved.opItemRef = opRef.isEmpty ? saved.opItemRef : opRef
                    saved.customCliCmd = customCmd.isEmpty ? saved.customCliCmd : customCmd
                    self.viewModel.upsertSavedVault(saved)
                }
                self.wizardStep = .selectView
                let fetched = await self.viewModel.fetchAvailableViews(vaultId: self.resolvedVaultId)
                self.populateMountViews(fetched.isEmpty ? nil : fetched)
                self.setBusyState(false)
                self.applyPhaseUI()
            } else {
                self.setBusyState(false)
                self.errorLabel.stringValue = self.viewModel.lastMessage
                self.updateSyncRecoveryButtons(for: self.viewModel.lastMessage)
                self.resizeWindowToFit(width: 500)
            }
        }
    }

    private func runMountPhase() {
        let mp = mountPointField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let backendIdx = max(0, backendPopup.indexOfSelectedItem)
        let selectedBackend = TarFSMountBackendOption.allCases[min(backendIdx, TarFSMountBackendOption.allCases.count - 1)]
        let backend = viewModel.isBackendSupported(selectedBackend)
            ? selectedBackend
            : viewModel.effectiveBackend(for: selectedBackend.rawValue)
        let ro = (readOnlyCheck.state == .on)
        let rawView = (viewPopup.titleOfSelectedItem ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let viewName = rawView.isEmpty ? "main" : rawView

        setBusyState(true)
        updateProgress(10, status: "Preparing mount…")

        mountTask = Task { @MainActor [weak self] in
            guard let self = self else { return }
            let cacheDir = self.vaultItem.savedConfig?.cacheDir ?? self.viewModel.defaultCacheDir(forVaultDir: self.vaultItem.vaultDir)
            let expandedMp = (mp as NSString).expandingTildeInPath
            try? FileManager.default.createDirectory(atPath: expandedMp, withIntermediateDirectories: true)
            let targetVid = self.resolvedVaultId ?? self.vaultItem.liveVault?.vaultId

            self.updateProgress(15, status: "Mounting '\(viewName)'…")
            let ok = await self.viewModel.mountView(
                viewName: viewName,
                mountPoint: expandedMp,
                backend: backend,
                readOnly: ro,
                vaultId: targetVid,
                onProgress: { [weak self] pct, stage in
                    let label = stage.isEmpty ? "Mounting '\(viewName)'…" : stage
                    self?.updateProgress(pct, status: label)
                }
            )
            if Task.isCancelled { return }

            if ok {
                self.updateProgress(100, status: "Mounted '\(viewName)'")
                var saved = self.vaultItem.savedConfig ?? SavedVaultConfig(
                    vaultId: self.resolvedVaultId ?? self.vaultItem.liveVault?.vaultId ?? self.vaultItem.name,
                    vaultDir: self.vaultItem.vaultDir,
                    cacheDir: cacheDir,
                    mountPoint: mp,
                    mountBackend: backend.rawValue,
                    activeView: viewName,
                    preferredAuthMethod: self.selectedMethod(),
                    opItemRef: self.opRefField.stringValue,
                    customCliCmd: self.customCliField.stringValue,
                    readOnly: ro,
                    autoUnlock: false,
                    autoMount: false
                )
                saved.mountPoint = mp
                saved.mountBackend = backend.rawValue
                saved.activeView = viewName
                saved.readOnly = ro
                self.viewModel.upsertSavedVault(saved)
                self.mountTask = nil
                self.window?.sheetParent?.endSheet(self.window!, returnCode: .OK)
                self.window?.close()
                self.onUnlockedAndMounted?()
            } else {
                self.setBusyState(false)
                self.errorLabel.stringValue = self.viewModel.lastMessage
                self.updateSyncRecoveryButtons(for: self.viewModel.lastMessage)
                self.resizeWindowToFit(width: 500)
            }
        }
    }
}

// MARK: - Edit Mount Config Sheet

@MainActor
final class TarFSEditMountSheetController: NSWindowController {
    private let viewModel: TarFSAppViewModel
    private let vaultItem: DiscoveredVaultItem
    private let mountPointField = NSTextField()
    private let cacheDirField = NSTextField()
    private let backendPopup = NSPopUpButton()
    private let viewNameField = NSTextField()
    private let readOnlyCheck = NSButton(checkboxWithTitle: "Mount read-only", target: nil, action: nil)
    private let autoUnlockCheck = NSButton(checkboxWithTitle: "Auto-unlock on launch", target: nil, action: nil)
    private let autoMountCheck = NSButton(checkboxWithTitle: "Auto-mount on unlock", target: nil, action: nil)

    init(viewModel: TarFSAppViewModel, vaultItem: DiscoveredVaultItem) {
        self.viewModel = viewModel
        self.vaultItem = vaultItem
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 500, height: 320),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        win.title = "Edit Mount Config — \(vaultItem.name)"
        super.init(window: win)
        setupUI()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }
        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 10
        root.edgeInsets = NSEdgeInsets(top: 16, left: 18, bottom: 16, right: 18)
        root.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(root)

        let saved = vaultItem.savedConfig
        mountPointField.stringValue = saved?.mountPoint ?? viewModel.defaultMountPoint(forVaultDir: vaultItem.vaultDir)
        mountPointField.widthAnchor.constraint(equalToConstant: 240).isActive = true
        let browseMp = NSButton(title: "Browse…", target: self, action: #selector(browseMountPoint))
        browseMp.bezelStyle = .rounded
        root.addArrangedSubview(labeledRow("Mount Point:", control: NSStackView(views: [mountPointField, browseMp])))

        cacheDirField.stringValue = saved?.cacheDir ?? viewModel.defaultCacheDir(forVaultDir: vaultItem.vaultDir)
        cacheDirField.widthAnchor.constraint(equalToConstant: 240).isActive = true
        let browseCache = NSButton(title: "Browse…", target: self, action: #selector(browseCacheDir))
        browseCache.bezelStyle = .rounded
        root.addArrangedSubview(labeledRow("Local Cache Dir:", control: NSStackView(views: [cacheDirField, browseCache])))

        viewNameField.stringValue = saved?.activeView ?? "main"
        viewNameField.widthAnchor.constraint(equalToConstant: 180).isActive = true
        root.addArrangedSubview(labeledRow("Default View:", control: viewNameField))

        backendPopup.autoenablesItems = false
        for b in TarFSMountBackendOption.allCases {
            let supported = viewModel.isBackendSupported(b)
            let title = supported ? b.label : "\(b.label) (Unavailable)"
            backendPopup.addItem(withTitle: title)
            if let item = backendPopup.lastItem {
                item.isEnabled = supported
            }
        }
        let effectiveBackend = viewModel.effectiveBackend(for: saved?.mountBackend)
        if let idx = TarFSMountBackendOption.allCases.firstIndex(of: effectiveBackend) {
            backendPopup.selectItem(at: idx)
        }
        root.addArrangedSubview(labeledRow("Backend:", control: backendPopup))

        readOnlyCheck.state = (saved?.readOnly ?? false) ? .on : .off
        autoUnlockCheck.state = (saved?.autoUnlock ?? false) ? .on : .off
        autoMountCheck.state = (saved?.autoMount ?? false) ? .on : .off
        root.addArrangedSubview(readOnlyCheck)
        root.addArrangedSubview(autoUnlockCheck)
        root.addArrangedSubview(autoMountCheck)

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(cancelTapped))
        cancelBtn.bezelStyle = .rounded
        let saveBtn = NSButton(title: "Save", target: self, action: #selector(saveTapped))
        saveBtn.bezelStyle = .rounded
        saveBtn.keyEquivalent = "\r"
        root.addArrangedSubview(NSStackView(views: [cancelBtn, saveBtn]))

        NSLayoutConstraint.activate([
            root.topAnchor.constraint(equalTo: contentView.topAnchor),
            root.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
            root.trailingAnchor.constraint(equalTo: contentView.trailingAnchor),
            root.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
        ])
    }

    private func labeledRow(_ title: String, control: NSView) -> NSView {
        let lbl = NSTextField(labelWithString: title)
        lbl.alignment = .right
        lbl.widthAnchor.constraint(equalToConstant: 120).isActive = true
        let row = NSStackView(views: [lbl, control])
        row.spacing = 8
        row.alignment = .centerY
        return row
    }

    @objc private func browseMountPoint() {
        if let picked = viewModel.pickDirectory(title: "Choose Mount Point", initialPath: mountPointField.stringValue) {
            mountPointField.stringValue = picked
        }
    }

    @objc private func browseCacheDir() {
        if let picked = viewModel.pickDirectory(title: "Choose Cache Dir", initialPath: cacheDirField.stringValue) {
            cacheDirField.stringValue = picked
        }
    }

    @objc private func cancelTapped() {
        window?.sheetParent?.endSheet(window!, returnCode: .cancel)
        window?.close()
    }

    @objc private func saveTapped() {
        let idx = max(0, backendPopup.indexOfSelectedItem)
        let selectedBackend = TarFSMountBackendOption.allCases[min(idx, TarFSMountBackendOption.allCases.count - 1)]
        let backend = viewModel.isBackendSupported(selectedBackend)
            ? selectedBackend
            : viewModel.effectiveBackend(for: selectedBackend.rawValue)
        let existing = vaultItem.savedConfig
        let updated = SavedVaultConfig(
            vaultId: existing?.vaultId ?? vaultItem.liveVault?.vaultId ?? vaultItem.name,
            vaultDir: vaultItem.vaultDir,
            cacheDir: cacheDirField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            mountPoint: mountPointField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            mountBackend: backend.rawValue,
            activeView: viewNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            preferredAuthMethod: existing?.preferredAuthMethod ?? .passphrase,
            opItemRef: existing?.opItemRef ?? "",
            customCliCmd: existing?.customCliCmd ?? "",
            readOnly: readOnlyCheck.state == .on,
            autoUnlock: autoUnlockCheck.state == .on,
            autoMount: autoMountCheck.state == .on
        )
        viewModel.upsertSavedVault(updated)
        window?.sheetParent?.endSheet(window!, returnCode: .OK)
        window?.close()
    }
}

// MARK: - New Vault Sheet

@MainActor
final class TarFSNewVaultSheetController: NSWindowController, NSTextFieldDelegate {
    private let viewModel: TarFSAppViewModel
    private let cloudVaultNameField = NSTextField()
    private let vaultDirField = NSTextField()
    private let mountPointField = NSTextField()
    private let passphraseField = NSSecureTextField()
    private let enrollKeychainCheck = NSButton(checkboxWithTitle: "Save passphrase to macOS Keychain", target: nil, action: nil)
    private let errorLabel = NSTextField(wrappingLabelWithString: "")
    private var createButton: NSButton?

    public init(viewModel: TarFSAppViewModel) {
        self.viewModel = viewModel
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 520, height: 315),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        win.title = "Create New Vault"
        super.init(window: win)
        setupUI()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func defaultVaultDir(forName sanitizedName: String) -> String {
        viewModel.defaultVaultDir(vaultName: sanitizedName)
    }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }
        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 10
        root.edgeInsets = NSEdgeInsets(top: 16, left: 18, bottom: 16, right: 18)
        root.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(root)

        let plusIcon = NSImageView()
        if let sym = NSImage(systemSymbolName: "plus.square.fill", accessibilityDescription: "Create New Vault") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 18, weight: .semibold)
            plusIcon.image = sym.withSymbolConfiguration(cfg)
        }
        plusIcon.contentTintColor = .systemBlue
        plusIcon.translatesAutoresizingMaskIntoConstraints = false
        plusIcon.widthAnchor.constraint(equalToConstant: 22).isActive = true
        plusIcon.heightAnchor.constraint(equalToConstant: 22).isActive = true

        let headerTitle = NSTextField(labelWithString: "Create New Vault")
        headerTitle.font = .boldSystemFont(ofSize: 15)

        let headerRow = NSStackView(views: [plusIcon, headerTitle])
        headerRow.orientation = .horizontal
        headerRow.alignment = .centerY
        headerRow.spacing = 8
        root.addArrangedSubview(headerRow)

        let headerDivider = NSBox()
        headerDivider.boxType = .separator
        headerDivider.widthAnchor.constraint(equalToConstant: 484).isActive = true
        root.addArrangedSubview(headerDivider)

        let defaultName = "PersonalVault"
        cloudVaultNameField.stringValue = defaultName
        cloudVaultNameField.placeholderString = "PersonalVault"
        cloudVaultNameField.widthAnchor.constraint(equalToConstant: 270).isActive = true
        cloudVaultNameField.delegate = self
        root.addArrangedSubview(labeledRow("Vault Name:", control: cloudVaultNameField))

        let defaultVault = defaultVaultDir(forName: defaultName)
        vaultDirField.stringValue = defaultVault
        vaultDirField.delegate = self
        vaultDirField.widthAnchor.constraint(equalToConstant: 270).isActive = true
        let browseVault = NSButton(title: "Browse…", target: self, action: #selector(browseVaultDir))
        browseVault.bezelStyle = .rounded
        root.addArrangedSubview(labeledRow("Vault Dir:", control: NSStackView(views: [vaultDirField, browseVault])))

        mountPointField.stringValue = viewModel.defaultMountPoint(forVaultDir: defaultVault)
        mountPointField.widthAnchor.constraint(equalToConstant: 270).isActive = true
        root.addArrangedSubview(labeledRow("Mount Point:", control: mountPointField))

        passphraseField.placeholderString = "New Slot 0 Passphrase"
        passphraseField.widthAnchor.constraint(equalToConstant: 270).isActive = true
        root.addArrangedSubview(labeledRow("Passphrase:", control: passphraseField))

        enrollKeychainCheck.state = .on
        root.addArrangedSubview(labeledRow("", control: enrollKeychainCheck))

        errorLabel.textColor = .systemRed
        errorLabel.font = .systemFont(ofSize: 11)
        errorLabel.isSelectable = true
        root.addArrangedSubview(errorLabel)

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(cancelTapped))
        cancelBtn.bezelStyle = .rounded
        let createBtn = NSButton(title: "Create Vault", target: self, action: #selector(createTapped))
        createBtn.bezelStyle = .rounded
        createBtn.bezelColor = .controlAccentColor
        createBtn.contentTintColor = .white
        createBtn.keyEquivalent = "\r"
        self.createButton = createBtn
        let btnSpacer = NSView()
        btnSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let btnRow = NSStackView(views: [btnSpacer, cancelBtn, createBtn])
        btnRow.spacing = 8
        btnRow.widthAnchor.constraint(equalToConstant: 484).isActive = true
        root.addArrangedSubview(btnRow)

        NSLayoutConstraint.activate([
            root.topAnchor.constraint(equalTo: contentView.topAnchor),
            root.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
            root.trailingAnchor.constraint(equalTo: contentView.trailingAnchor),
            root.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
        ])
    }

    private func labeledRow(_ title: String, control: NSView) -> NSView {
        let lbl = NSTextField(labelWithString: title)
        lbl.alignment = .right
        lbl.widthAnchor.constraint(equalToConstant: 110).isActive = true
        let row = NSStackView(views: [lbl, control])
        row.spacing = 8
        row.alignment = .centerY
        return row
    }

    func controlTextDidChange(_ obj: Notification) {
        if (obj.object as? NSTextField) === vaultDirField {
            let expanded = viewModel.expandPath(vaultDirField.stringValue)
            guard !expanded.isEmpty else { return }
            mountPointField.stringValue = viewModel.defaultMountPoint(forVaultDir: expanded)
            return
        }
        guard (obj.object as? NSTextField) === cloudVaultNameField else { return }
        let raw = cloudVaultNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let sanitized = raw.replacingOccurrences(of: "/", with: "_")
        guard !sanitized.isEmpty else { return }
        let targetDir = defaultVaultDir(forName: sanitized)
        vaultDirField.stringValue = targetDir
        mountPointField.stringValue = viewModel.defaultMountPoint(forVaultDir: targetDir)
    }

    @objc private func browseVaultDir() {
        if let picked = viewModel.pickDirectory(title: "Choose New Vault Directory", initialPath: vaultDirField.stringValue) {
            vaultDirField.stringValue = picked
            mountPointField.stringValue = viewModel.defaultMountPoint(forVaultDir: picked)
        }
    }

    @objc private func cancelTapped() {
        window?.sheetParent?.endSheet(window!, returnCode: .cancel)
        window?.close()
    }

    @objc private func createTapped() {
        errorLabel.stringValue = ""
        let vDir = viewModel.expandPath(vaultDirField.stringValue)
        let cDir = viewModel.defaultCacheDir(forVaultDir: vDir)
        let mDir = viewModel.expandPath(mountPointField.stringValue)
        let pass = passphraseField.stringValue
        guard !vDir.isEmpty, !pass.isEmpty else {
            errorLabel.stringValue = "Vault directory and passphrase are required."
            return
        }
        createButton?.isEnabled = false
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            defer { self.createButton?.isEnabled = true }
            let ok = await self.viewModel.initVault(vaultDir: vDir, cacheDir: cDir, passphrase: pass)
            if ok {
                if self.enrollKeychainCheck.state == .on {
                    _ = TarFSKeychainHelper.storeSecret(pass, account: "vault:\(vDir)")
                }
                let saved = SavedVaultConfig(
                    vaultId: URL(fileURLWithPath: vDir).lastPathComponent,
                    vaultDir: vDir,
                    cacheDir: cDir,
                    mountPoint: mDir,
                    mountBackend: self.viewModel.effectiveBackend(for: nil).rawValue,
                    activeView: "main",
                    preferredAuthMethod: self.enrollKeychainCheck.state == .on ? .keychainTouchId : .passphrase,
                    opItemRef: "",
                    customCliCmd: "",
                    readOnly: false,
                    autoUnlock: false,
                    autoMount: false
                )
                self.viewModel.upsertSavedVault(saved)
                self.window?.sheetParent?.endSheet(self.window!, returnCode: .OK)
                self.window?.close()
            } else {
                self.errorLabel.stringValue = self.viewModel.lastMessage
            }
        }
    }
}

// MARK: - Clean Quit Uncommitted Changes Dialog

public enum TarFSCleanQuitChoice {
    case snapshotAndQuit
    case unmountWithoutSnapshotAndQuit
    case cancel
}

@MainActor
public final class TarFSCleanQuitDialogController: NSWindowController {
    private let dirtyFileCount: Int
    private var choice: TarFSCleanQuitChoice = .cancel

    public init(dirtyFileCount: Int) {
        self.dirtyFileCount = max(1, dirtyFileCount)
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 340, height: 270),
            styleMask: [.titled],
            backing: .buffered,
            defer: false
        )
        win.title = "Uncommitted Changes"
        win.center()
        super.init(window: win)
        setupUI()
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public func runModalChoice() -> TarFSCleanQuitChoice {
        guard let win = window else { return .cancel }
        NSApp.activate(ignoringOtherApps: true)
        win.center()
        NSApp.runModal(for: win)
        win.orderOut(nil)
        return choice
    }

    private func setupUI() {
        guard let contentView = window?.contentView else { return }

        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .centerX
        root.spacing = 12
        root.edgeInsets = NSEdgeInsets(top: 22, left: 24, bottom: 20, right: 24)
        root.translatesAutoresizingMaskIntoConstraints = false
        contentView.addSubview(root)

        let warnIcon = NSImageView()
        if let sym = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: "Warning") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 38, weight: .semibold)
            warnIcon.image = sym.withSymbolConfiguration(cfg)
        }
        warnIcon.contentTintColor = .systemYellow
        warnIcon.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            warnIcon.widthAnchor.constraint(equalToConstant: 46),
            warnIcon.heightAnchor.constraint(equalToConstant: 42),
        ])
        root.addArrangedSubview(warnIcon)

        let titleLbl = NSTextField(wrappingLabelWithString: "Uncommitted Changes\nin Mounted Vaults")
        titleLbl.font = .boldSystemFont(ofSize: 15)
        titleLbl.alignment = .center
        titleLbl.widthAnchor.constraint(equalToConstant: 280).isActive = true
        root.addArrangedSubview(titleLbl)

        let noun = dirtyFileCount == 1 ? "dirty file" : "dirty files"
        let infoLbl = NSTextField(wrappingLabelWithString: "You have \(dirtyFileCount) \(noun) in active mounts.\nHow would you like to proceed?")
        infoLbl.font = .systemFont(ofSize: 12.5)
        infoLbl.textColor = .secondaryLabelColor
        infoLbl.alignment = .center
        infoLbl.isSelectable = true
        infoLbl.widthAnchor.constraint(equalToConstant: 280).isActive = true
        root.addArrangedSubview(infoLbl)

        let snapQuitBtn = NSButton(title: "Snapshot & Quit", target: self, action: #selector(snapshotAndQuitTapped))
        snapQuitBtn.bezelStyle = .rounded
        snapQuitBtn.bezelColor = .controlAccentColor
        snapQuitBtn.contentTintColor = .white
        snapQuitBtn.keyEquivalent = "\r"
        snapQuitBtn.widthAnchor.constraint(equalToConstant: 276).isActive = true

        let unmountQuitBtn = NSButton(title: "Unmount Without Snapshot & Quit", target: self, action: #selector(unmountWithoutSnapshotTapped))
        unmountQuitBtn.bezelStyle = .rounded
        unmountQuitBtn.widthAnchor.constraint(equalToConstant: 276).isActive = true

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(cancelTapped))
        cancelBtn.bezelStyle = .rounded
        cancelBtn.keyEquivalent = "\u{1b}"
        cancelBtn.widthAnchor.constraint(equalToConstant: 276).isActive = true

        let btnStack = NSStackView(views: [snapQuitBtn, unmountQuitBtn, cancelBtn])
        btnStack.orientation = .vertical
        btnStack.alignment = .centerX
        btnStack.spacing = 8
        root.addArrangedSubview(btnStack)

        NSLayoutConstraint.activate([
            root.topAnchor.constraint(equalTo: contentView.topAnchor),
            root.leadingAnchor.constraint(equalTo: contentView.leadingAnchor),
            root.trailingAnchor.constraint(equalTo: contentView.trailingAnchor),
            root.bottomAnchor.constraint(equalTo: contentView.bottomAnchor),
        ])
    }

    @objc private func snapshotAndQuitTapped() {
        choice = .snapshotAndQuit
        NSApp.stopModal()
    }

    @objc private func unmountWithoutSnapshotTapped() {
        choice = .unmountWithoutSnapshotAndQuit
        NSApp.stopModal()
    }

    @objc private func cancelTapped() {
        choice = .cancel
        NSApp.stopModal()
    }
}
