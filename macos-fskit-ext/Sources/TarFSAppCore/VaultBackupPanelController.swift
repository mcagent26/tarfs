import AppKit
import Combine
import Foundation

@MainActor
final class VaultBackupPanelController: NSViewController, NSTextFieldDelegate {
    private enum BackupStep: Int {
        case selectSource = 1
        case chooseDestination = 2
        case verifyAndExport = 3
    }

    private enum RestoreStep: Int {
        case locateBackup = 1
        case chooseMode = 2
        case reviewAndOpen = 3
    }

    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()

    private let modeSegment = NSSegmentedControl(
        labels: ["Create Verified Backup", "Restore / Import Backup Vault"],
        trackingMode: .selectOne,
        target: nil,
        action: nil
    )

    // MARK: - Workflow A (Create Verified Backup)
    private var backupCardBox = NSView()
    private let backupStepLabel = NSTextField(labelWithString: "Step 1 of 3 — Select Source Vault & View")
    private let backupStep1View = NSStackView()
    private let backupStep2View = NSStackView()
    private let backupStep3View = NSStackView()

    private let sourceVaultPopup = NSPopUpButton()
    private let sourceVaultValueLabel = PanelUI.makeSelectableValueLabel("-")
    private let sourceHeadValueLabel = PanelUI.makeSelectableValueLabel("-")
    private let sourceDirtyValueLabel = PanelUI.makeSelectableValueLabel("-")
    private let backupNoVaultPrompt = NSTextField(wrappingLabelWithString: "No unlocked or mounted vaults available. Unlock or mount a vault in Vaults & Mounts first.")

    private let destCandidatesPopup = NSPopUpButton()
    private var destCandidates: [TarFSAppViewModel.BackupDestinationCandidate] = []
    private var selectedBackupParentDir: String = ""
    private let previewParentLabel = PanelUI.makeSelectableValueLabel("-")
    private let previewTargetDirLabel = PanelUI.makeSelectableValueLabel("-")
    private let previewFreeSpaceLabel = PanelUI.makeSelectableValueLabel("-")

    private let verifySourceLabel = PanelUI.makeSelectableValueLabel("-")
    private let verifyTargetDirLabel = PanelUI.makeSelectableValueLabel("-")
    private let verifyIntegrityLabel = PanelUI.makeSelectableValueLabel("Per-View DAG & Blob Closure Cryptographic Verification")
    private let backupProgressBar: NSProgressIndicator = {
        let p = NSProgressIndicator()
        p.isIndeterminate = false
        p.minValue = 0
        p.maxValue = 100
        p.doubleValue = 0
        p.isHidden = true
        return p
    }()
    private let backupProgressLabel = NSTextField(labelWithString: "")
    private let backupCallout = StatusCalloutView()
    private let revealBackupBtn = NSButton(title: "Reveal Backup in Finder", target: nil, action: nil)
    private var lastCreatedBackupDir: String = ""

    private let backupBackBtn = NSButton(title: "← Back", target: nil, action: nil)
    private let backupNextBtn = PanelUI.primaryButton(title: "Next →", target: nil, action: nil)
    private let runBackupBtn = PanelUI.primaryButton(title: "Run Verified Backup", target: nil, action: nil)

    private var currentBackupStep: BackupStep = .selectSource

    // MARK: - Workflow B (Restore / Import Backup Vault)
    private var restoreCardBox = NSView()
    private let restoreStepLabel = NSTextField(labelWithString: "Step 1 of 3 — Locate Backup or Existing Vault")
    private let restoreStep1View = NSStackView()
    private let restoreStep2View = NSStackView()
    private let restoreStep3View = NSStackView()

    private let discoveredBackupsPopup = NSPopUpButton()
    private var discoveredBackupDirs: [String] = []
    private var selectedBackupDir: String = ""
    private var inspectedBackup: TarFSAppViewModel.BackupInspectionInfo?
    private var inspectTask: Task<Void, Never>?
    private let inspectNameLabel = PanelUI.makeSelectableValueLabel("-")
    private let inspectLocationLabel = PanelUI.makeSelectableValueLabel("-")
    private let inspectManifestLabel = PanelUI.makeSelectableValueLabel("-")

    private let restoreMountRadio = NSButton(radioButtonWithTitle: "Mount Backup Directly in Finder (Browse & Recover Files Locally — Read-Only)", target: nil, action: nil)
    private let restoreCloudRadio = NSButton(radioButtonWithTitle: "Restore Vault to Active Cloud Drive", target: nil, action: nil)
    private let restoreCloudOptionsStack = NSStackView()
    private let restoreVaultNameField = NSTextField()
    private let restoreUseKeychainCheck = NSButton(checkboxWithTitle: "Unlock using macOS Keychain", target: nil, action: nil)
    private let restorePassphraseField = NSSecureTextField()

    private let reviewSourceLabel = PanelUI.makeSelectableValueLabel("-")
    private let reviewModeLabel = PanelUI.makeSelectableValueLabel("-")
    private let reviewTargetLabel = PanelUI.makeSelectableValueLabel("-")
    private let restoreProgressBar: NSProgressIndicator = {
        let p = NSProgressIndicator()
        p.isIndeterminate = false
        p.minValue = 0
        p.maxValue = 100
        p.doubleValue = 0
        p.isHidden = true
        return p
    }()
    private let restoreProgressLabel = NSTextField(labelWithString: "")
    private let restoreCallout = StatusCalloutView()

    private let restoreBackBtn = NSButton(title: "← Back", target: nil, action: nil)
    private let restoreNextBtn = PanelUI.primaryButton(title: "Next →", target: nil, action: nil)
    private let runRestoreBtn = PanelUI.primaryButton(title: "Restore & Open in Vaults & Mounts →", target: nil, action: nil)

    private var currentRestoreStep: RestoreStep = .locateBackup

    private static let dateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        return f
    }()

    private static let byteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .file
        return f
    }()

    init(viewModel: TarFSAppViewModel) {
        self.viewModel = viewModel
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        let (scroll, stack) = PanelUI.makeScrollableRoot()
        self.view = scroll

        stack.addArrangedSubview(PanelUI.panelHeader(
            title: "Vault Backup",
            iconName: "archivebox.fill",
            iconColor: .systemBlue,
            helpTitle: "Verified Vault Backup & Guided Restore",
            helpBody: """
            • Vault-Wide Per-View DAG Tracing: TarFS traces every view in the vault (heads/*) down its ancestor DAG and cross-layer blob_layer_id references, verifying shared layers once and excluding compacted/orphaned garbage .tar files.
            • Self-Contained Vault Backup: Each backup directory is a complete, encrypted TarFS vault (tarfs.vault + layers/ + heads/ + backups/).
            • Mount Directly vs. Restore to Cloud: Mounting a backup directly opens it read-only in Finder for quick file recovery without touching your Cloud Drive. Restoring to Cloud Drive uploads the verified vault into your configured Cloud Drive.
            """
        ))

        modeSegment.selectedSegment = 0
        modeSegment.controlSize = .large
        modeSegment.selectedSegmentBezelColor = .controlAccentColor
        modeSegment.target = self
        modeSegment.action = #selector(modeSegmentChanged)
        stack.addArrangedSubview(modeSegment)

        buildBackupCard(into: stack)
        buildRestoreCard(into: stack)

        applyModeAndSteps()

        Publishers.CombineLatest4(viewModel.$discoveredVaults, viewModel.$selectedVaultId, viewModel.$views, viewModel.$dirtyEntries)
            .receive(on: RunLoop.main)
            .sink { [weak self] _, _, _, _ in
                self?.refreshSourceVaultUI()
            }
            .store(in: &cancellables)

        viewModel.$isBusy
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.updateActionButtonsEnabled()
            }
            .store(in: &cancellables)
    }

    override func viewWillAppear() {
        super.viewWillAppear()
        refreshSourceVaultUI()
        refreshBackupDestinations()
        refreshDiscoveredBackups()
    }

    // MARK: - Build Workflow A UI

    private func buildBackupCard(into rootStack: NSStackView) {
        let (box, card) = PanelUI.card()
        backupCardBox = box

        backupStepLabel.font = .boldSystemFont(ofSize: 13)
        backupStepLabel.textColor = .controlAccentColor
        card.addArrangedSubview(backupStepLabel)

        let div = NSBox()
        div.boxType = .separator
        card.addArrangedSubview(div)
        div.widthAnchor.constraint(equalTo: card.widthAnchor, constant: -36).isActive = true

        // Step 1
        backupStep1View.orientation = .vertical
        backupStep1View.alignment = .leading
        backupStep1View.spacing = 10
        sourceVaultPopup.target = self
        sourceVaultPopup.action = #selector(sourceVaultChanged)
        sourceVaultPopup.widthAnchor.constraint(equalToConstant: 280).isActive = true
        backupStep1View.addArrangedSubview(PanelUI.labeledRow("Source Vault / View:", control: sourceVaultPopup, width: 150))
        backupStep1View.addArrangedSubview(PanelUI.keyValueRow("Vault & View:", valueLabel: sourceVaultValueLabel, keyWidth: 150))
        backupStep1View.addArrangedSubview(PanelUI.keyValueRow("Current Head Layer:", valueLabel: sourceHeadValueLabel, keyWidth: 150))
        backupStep1View.addArrangedSubview(PanelUI.keyValueRow("Uncommitted Changes:", valueLabel: sourceDirtyValueLabel, keyWidth: 150))

        backupNoVaultPrompt.font = .systemFont(ofSize: 12, weight: .medium)
        backupNoVaultPrompt.textColor = .systemOrange
        backupNoVaultPrompt.isSelectable = true
        backupNoVaultPrompt.isHidden = true
        backupStep1View.addArrangedSubview(backupNoVaultPrompt)
        card.addArrangedSubview(backupStep1View)

        // Step 2
        backupStep2View.orientation = .vertical
        backupStep2View.alignment = .leading
        backupStep2View.spacing = 10
        destCandidatesPopup.target = self
        destCandidatesPopup.action = #selector(destCandidateChanged)
        destCandidatesPopup.widthAnchor.constraint(equalToConstant: 320).isActive = true
        let chooseDestBtn = NSButton(title: "Choose Destination Folder…", target: self, action: #selector(chooseBackupDestTapped))
        chooseDestBtn.bezelStyle = .rounded
        backupStep2View.addArrangedSubview(PanelUI.labeledRow("Detected Backup Locations:", control: NSStackView(views: [destCandidatesPopup, chooseDestBtn]), width: 170))
        backupStep2View.addArrangedSubview(PanelUI.keyValueRow("Destination Drive / Folder:", valueLabel: previewParentLabel, keyWidth: 170))
        backupStep2View.addArrangedSubview(PanelUI.keyValueRow("Backup Vault Directory:", valueLabel: previewTargetDirLabel, keyWidth: 170))
        backupStep2View.addArrangedSubview(PanelUI.keyValueRow("Available Free Space:", valueLabel: previewFreeSpaceLabel, keyWidth: 170))
        card.addArrangedSubview(backupStep2View)

        // Step 3
        backupStep3View.orientation = .vertical
        backupStep3View.alignment = .leading
        backupStep3View.spacing = 10
        backupStep3View.addArrangedSubview(PanelUI.keyValueRow("Source Vault / View:", valueLabel: verifySourceLabel, keyWidth: 150))
        backupStep3View.addArrangedSubview(PanelUI.keyValueRow("Target Backup Folder:", valueLabel: verifyTargetDirLabel, keyWidth: 150))
        backupStep3View.addArrangedSubview(PanelUI.keyValueRow("Integrity Check:", valueLabel: verifyIntegrityLabel, keyWidth: 150))

        backupProgressBar.widthAnchor.constraint(equalToConstant: 420).isActive = true
        backupProgressLabel.font = .systemFont(ofSize: 11.5)
        backupProgressLabel.textColor = .secondaryLabelColor
        backupProgressLabel.isSelectable = true
        backupProgressLabel.isHidden = true
        backupStep3View.addArrangedSubview(backupProgressBar)
        backupStep3View.addArrangedSubview(backupProgressLabel)

        backupCallout.widthAnchor.constraint(equalToConstant: 540).isActive = true
        backupStep3View.addArrangedSubview(backupCallout)

        revealBackupBtn.bezelStyle = .rounded
        revealBackupBtn.target = self
        revealBackupBtn.action = #selector(revealBackupTapped)
        revealBackupBtn.isHidden = true
        backupStep3View.addArrangedSubview(revealBackupBtn)
        card.addArrangedSubview(backupStep3View)

        // Footer
        backupBackBtn.bezelStyle = .rounded
        backupBackBtn.target = self
        backupBackBtn.action = #selector(backupBackTapped)
        backupNextBtn.target = self
        backupNextBtn.action = #selector(backupNextTapped)
        runBackupBtn.target = self
        runBackupBtn.action = #selector(runVerifiedBackupTapped)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let footer = NSStackView(views: [spacer, backupBackBtn, backupNextBtn, runBackupBtn])
        footer.orientation = .horizontal
        footer.spacing = 10
        card.addArrangedSubview(footer)
        footer.widthAnchor.constraint(equalTo: card.widthAnchor, constant: -36).isActive = true

        rootStack.addArrangedSubview(backupCardBox)
    }

    // MARK: - Build Workflow B UI

    private func buildRestoreCard(into rootStack: NSStackView) {
        let (box, card) = PanelUI.card()
        restoreCardBox = box

        restoreStepLabel.font = .boldSystemFont(ofSize: 13)
        restoreStepLabel.textColor = .controlAccentColor
        card.addArrangedSubview(restoreStepLabel)

        let div = NSBox()
        div.boxType = .separator
        card.addArrangedSubview(div)
        div.widthAnchor.constraint(equalTo: card.widthAnchor, constant: -36).isActive = true

        // Step 1
        restoreStep1View.orientation = .vertical
        restoreStep1View.alignment = .leading
        restoreStep1View.spacing = 10
        discoveredBackupsPopup.target = self
        discoveredBackupsPopup.action = #selector(discoveredBackupPicked)
        discoveredBackupsPopup.widthAnchor.constraint(equalToConstant: 320).isActive = true
        let pickBackupBtn = NSButton(title: "Select Backup Vault Folder…", target: self, action: #selector(pickBackupFolderTapped))
        pickBackupBtn.bezelStyle = .rounded
        restoreStep1View.addArrangedSubview(PanelUI.labeledRow("Discovered Local Backups:", control: NSStackView(views: [discoveredBackupsPopup, pickBackupBtn]), width: 165))
        restoreStep1View.addArrangedSubview(PanelUI.keyValueRow("Backup Vault Name:", valueLabel: inspectNameLabel, keyWidth: 165))
        restoreStep1View.addArrangedSubview(PanelUI.keyValueRow("Source Location:", valueLabel: inspectLocationLabel, keyWidth: 165))
        restoreStep1View.addArrangedSubview(PanelUI.keyValueRow("Latest Backup Manifest:", valueLabel: inspectManifestLabel, keyWidth: 165))
        card.addArrangedSubview(restoreStep1View)

        // Step 2
        restoreStep2View.orientation = .vertical
        restoreStep2View.alignment = .leading
        restoreStep2View.spacing = 10
        restoreMountRadio.target = self
        restoreMountRadio.action = #selector(restoreModeRadioChanged)
        restoreMountRadio.state = .on
        restoreCloudRadio.target = self
        restoreCloudRadio.action = #selector(restoreModeRadioChanged)
        restoreStep2View.addArrangedSubview(restoreMountRadio)
        restoreStep2View.addArrangedSubview(restoreCloudRadio)

        restoreCloudOptionsStack.orientation = .vertical
        restoreCloudOptionsStack.alignment = .leading
        restoreCloudOptionsStack.spacing = 8
        restoreCloudOptionsStack.edgeInsets = NSEdgeInsets(top: 4, left: 22, bottom: 4, right: 0)
        restoreVaultNameField.delegate = self
        restoreVaultNameField.widthAnchor.constraint(equalToConstant: 260).isActive = true
        restoreUseKeychainCheck.state = .on
        restoreUseKeychainCheck.target = self
        restoreUseKeychainCheck.action = #selector(restoreKeychainToggled)
        restorePassphraseField.delegate = self
        restorePassphraseField.isEnabled = false
        restorePassphraseField.placeholderString = "Passphrase (optional if saved in Keychain)"
        restorePassphraseField.widthAnchor.constraint(equalToConstant: 260).isActive = true
        restoreCloudOptionsStack.addArrangedSubview(PanelUI.labeledRow("Target Vault Name:", control: restoreVaultNameField, width: 140))
        restoreCloudOptionsStack.addArrangedSubview(PanelUI.labeledRow("", control: restoreUseKeychainCheck, width: 140))
        restoreCloudOptionsStack.addArrangedSubview(PanelUI.labeledRow("Passphrase:", control: restorePassphraseField, width: 140))
        restoreCloudOptionsStack.isHidden = true
        restoreStep2View.addArrangedSubview(restoreCloudOptionsStack)
        card.addArrangedSubview(restoreStep2View)

        // Step 3
        restoreStep3View.orientation = .vertical
        restoreStep3View.alignment = .leading
        restoreStep3View.spacing = 10
        restoreStep3View.addArrangedSubview(PanelUI.keyValueRow("Source Backup:", valueLabel: reviewSourceLabel, keyWidth: 175))
        restoreStep3View.addArrangedSubview(PanelUI.keyValueRow("Restore Mode:", valueLabel: reviewModeLabel, keyWidth: 175))
        restoreStep3View.addArrangedSubview(PanelUI.keyValueRow("Target Vault Name / Dest:", valueLabel: reviewTargetLabel, keyWidth: 175))

        restoreProgressBar.widthAnchor.constraint(equalToConstant: 420).isActive = true
        restoreProgressLabel.font = .systemFont(ofSize: 11.5)
        restoreProgressLabel.textColor = .secondaryLabelColor
        restoreProgressLabel.isSelectable = true
        restoreProgressLabel.isHidden = true
        restoreStep3View.addArrangedSubview(restoreProgressBar)
        restoreStep3View.addArrangedSubview(restoreProgressLabel)

        restoreCallout.widthAnchor.constraint(equalToConstant: 540).isActive = true
        restoreStep3View.addArrangedSubview(restoreCallout)
        card.addArrangedSubview(restoreStep3View)

        // Footer
        restoreBackBtn.bezelStyle = .rounded
        restoreBackBtn.target = self
        restoreBackBtn.action = #selector(restoreBackTapped)
        restoreNextBtn.target = self
        restoreNextBtn.action = #selector(restoreNextTapped)
        runRestoreBtn.target = self
        runRestoreBtn.action = #selector(runRestoreTapped)

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let footer = NSStackView(views: [spacer, restoreBackBtn, restoreNextBtn, runRestoreBtn])
        footer.orientation = .horizontal
        footer.spacing = 10
        card.addArrangedSubview(footer)
        footer.widthAnchor.constraint(equalTo: card.widthAnchor, constant: -36).isActive = true

        rootStack.addArrangedSubview(restoreCardBox)
    }

    // MARK: - State & Updates

    private func applyModeAndSteps() {
        let isBackupMode = (modeSegment.selectedSegment == 0)
        backupCardBox.isHidden = !isBackupMode
        restoreCardBox.isHidden = isBackupMode

        backupStep1View.isHidden = (currentBackupStep != .selectSource)
        backupStep2View.isHidden = (currentBackupStep != .chooseDestination)
        backupStep3View.isHidden = (currentBackupStep != .verifyAndExport)
        backupBackBtn.isHidden = (currentBackupStep == .selectSource)
        backupNextBtn.isHidden = (currentBackupStep == .verifyAndExport)
        runBackupBtn.isHidden = (currentBackupStep != .verifyAndExport)

        switch currentBackupStep {
        case .selectSource:
            backupStepLabel.stringValue = "Step 1 of 3 — Select Source Vault & View"
        case .chooseDestination:
            backupStepLabel.stringValue = "Step 2 of 3 — Choose Backup Destination"
            updateBackupDestinationPreview()
        case .verifyAndExport:
            backupStepLabel.stringValue = "Step 3 of 3 — Verify Integrity & Export Backup"
            updateBackupVerifySummary()
        }

        restoreStep1View.isHidden = (currentRestoreStep != .locateBackup)
        restoreStep2View.isHidden = (currentRestoreStep != .chooseMode)
        restoreStep3View.isHidden = (currentRestoreStep != .reviewAndOpen)
        restoreBackBtn.isHidden = (currentRestoreStep == .locateBackup)
        restoreNextBtn.isHidden = (currentRestoreStep == .reviewAndOpen)
        runRestoreBtn.isHidden = (currentRestoreStep != .reviewAndOpen)

        switch currentRestoreStep {
        case .locateBackup:
            restoreStepLabel.stringValue = "Step 1 of 3 — Locate Backup or Existing Vault"
        case .chooseMode:
            restoreStepLabel.stringValue = "Step 2 of 3 — Choose How to Restore"
        case .reviewAndOpen:
            restoreStepLabel.stringValue = "Step 3 of 3 — Review & Open Restored Vault"
            updateRestoreReviewSummary()
        }

        updateActionButtonsEnabled()
    }

    private func updateActionButtonsEnabled() {
        let hasSelectableVault = !viewModel.selectableMountedVaults.isEmpty
        let busy = viewModel.isBusy
        backupNextBtn.isEnabled = !busy && (currentBackupStep != .selectSource || hasSelectableVault)
        runBackupBtn.isEnabled = !busy && hasSelectableVault && !resolvedBackupTargetDir().isEmpty

        let useKeychain = (restoreUseKeychainCheck.state == .on)
        restorePassphraseField.isEnabled = !useKeychain && !busy
        let restoreAuthValid = (restoreMountRadio.state == .on)
            || useKeychain
            || !restorePassphraseField.stringValue.isEmpty
        restoreNextBtn.isEnabled = !busy
            && !selectedBackupDir.isEmpty
            && (currentRestoreStep != .chooseMode || restoreAuthValid)
        runRestoreBtn.isEnabled = !busy && !selectedBackupDir.isEmpty && restoreAuthValid
    }

    func controlTextDidChange(_ obj: Notification) {
        updateRestoreReviewSummary()
        updateActionButtonsEnabled()
    }

    private func selectedSourceInfo() -> (vaultName: String, vaultId: String, viewName: String, headLayer: String, dirtyCount: Int)? {
        guard let target = VaultSelectorHelper.selectedTarget(from: sourceVaultPopup, viewModel: viewModel) else {
            return nil
        }
        let vaultItem = viewModel.discoveredVaults.first(where: { $0.liveVault?.vaultId == target.vaultId })
        let vaultName = vaultItem?.name ?? target.vaultId
        let viewSummary = viewModel.views.first(where: { $0.vaultId == target.vaultId && $0.viewName == target.viewName })
        let head = viewModel.layers.first(where: { $0.headViews.contains(target.viewName) })?.layerId
            ?? viewModel.layers.first?.layerId
            ?? "(latest head)"
        let dirty = viewSummary?.dirtyCount ?? viewModel.dirtyEntries.count
        return (vaultName, target.vaultId, target.viewName, head, dirty)
    }

    private func refreshSourceVaultUI() {
        VaultSelectorHelper.syncVaultPopup(sourceVaultPopup, viewModel: viewModel)
        if let info = selectedSourceInfo() {
            backupNoVaultPrompt.isHidden = true
            sourceVaultValueLabel.stringValue = "\(info.vaultName) / \(info.viewName) (exports all vault views & reachable DAG layers)"
            sourceHeadValueLabel.stringValue = info.headLayer
            sourceDirtyValueLabel.stringValue = info.dirtyCount > 0
                ? "\(info.dirtyCount) dirty file(s) (will be auto-snapshotted)"
                : "Clean (ready for backup)"
        } else {
            backupNoVaultPrompt.isHidden = false
            sourceVaultValueLabel.stringValue = "(none)"
            sourceHeadValueLabel.stringValue = "-"
            sourceDirtyValueLabel.stringValue = "-"
        }
        updateBackupDestinationPreview()
        updateBackupVerifySummary()
        updateActionButtonsEnabled()
    }

    private func refreshBackupDestinations() {
        destCandidates = viewModel.scanBackupDestinations()
        destCandidatesPopup.removeAllItems()
        for c in destCandidates {
            destCandidatesPopup.addItem(withTitle: c.label)
        }
        if selectedBackupParentDir.isEmpty, let first = destCandidates.first {
            selectedBackupParentDir = first.path
        }
        updateBackupDestinationPreview()
    }

    private func resolvedBackupTargetDir() -> String {
        guard !selectedBackupParentDir.isEmpty else { return "" }
        let vaultName = selectedSourceInfo()?.vaultName ?? "TarFSVault"
        let dateStr = Self.dateFormatter.string(from: Date())
        return (selectedBackupParentDir as NSString).appendingPathComponent("\(vaultName)-Backup-\(dateStr)")
    }

    private func updateBackupDestinationPreview() {
        let parent = selectedBackupParentDir.isEmpty ? "(not selected)" : selectedBackupParentDir
        let target = resolvedBackupTargetDir()
        previewParentLabel.stringValue = parent
        previewTargetDirLabel.stringValue = target.isEmpty ? "-" : "\(target)/"
        if let matched = destCandidates.first(where: { $0.path == selectedBackupParentDir }),
           let free = matched.freeBytes {
            previewFreeSpaceLabel.stringValue = Self.byteFormatter.string(fromByteCount: free)
        } else if !selectedBackupParentDir.isEmpty,
                  let attrs = try? FileManager.default.attributesOfFileSystem(forPath: selectedBackupParentDir),
                  let free = (attrs[.systemFreeSize] as? NSNumber)?.int64Value {
            previewFreeSpaceLabel.stringValue = Self.byteFormatter.string(fromByteCount: free)
        } else {
            previewFreeSpaceLabel.stringValue = "-"
        }
    }

    private func updateBackupVerifySummary() {
        if let info = selectedSourceInfo() {
            verifySourceLabel.stringValue = "\(info.vaultName) / \(info.viewName) (all vault views traced)"
        } else {
            verifySourceLabel.stringValue = "-"
        }
        let target = resolvedBackupTargetDir()
        verifyTargetDirLabel.stringValue = target.isEmpty ? "-" : "\(target)/"
    }

    private func refreshDiscoveredBackups() {
        discoveredBackupDirs = viewModel.scanLocalBackupVaults()
        discoveredBackupsPopup.removeAllItems()
        if discoveredBackupDirs.isEmpty {
            discoveredBackupsPopup.addItem(withTitle: "(No local backups found in ~/Backups or /Volumes)")
            discoveredBackupsPopup.isEnabled = false
        } else {
            discoveredBackupsPopup.isEnabled = true
            for dir in discoveredBackupDirs {
                discoveredBackupsPopup.addItem(withTitle: "\(URL(fileURLWithPath: dir).lastPathComponent) — \(dir)")
            }
            if selectedBackupDir.isEmpty, let first = discoveredBackupDirs.first {
                selectAndInspectBackup(dir: first)
            }
        }
    }

    private func selectAndInspectBackup(dir: String) {
        inspectTask?.cancel()
        selectedBackupDir = viewModel.expandPath(dir)
        let requestedDir = selectedBackupDir
        let folderName = URL(fileURLWithPath: selectedBackupDir).lastPathComponent
        inspectNameLabel.stringValue = folderName
        inspectLocationLabel.stringValue = selectedBackupDir
        inspectManifestLabel.stringValue = "Inspecting backup…"
        if restoreVaultNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            restoreVaultNameField.stringValue = "\(folderName)-Restored"
        }
        updateActionButtonsEnabled()

        inspectTask = Task { @MainActor [weak self] in
            guard let self = self else { return }
            let info = await self.viewModel.inspectBackup(backupDir: requestedDir)
            guard !Task.isCancelled, self.selectedBackupDir == requestedDir else { return }
            self.inspectedBackup = info
            if let info = info {
                if let ts = info.untrustedManifestTimestamp, let cnt = info.untrustedManifestLayerCount {
                    self.inspectManifestLabel.stringValue = "\(ts) • \(cnt) layers (\(info.views.count) view(s))"
                } else {
                    self.inspectManifestLabel.stringValue = "Standard TarFS Vault (\(info.layerCount) layers, \(info.views.count) view(s))"
                }
            } else {
                self.inspectManifestLabel.stringValue = "Unable to inspect backup directory"
            }
            self.updateRestoreReviewSummary()
        }
    }

    private func updateRestoreReviewSummary() {
        let folderName = selectedBackupDir.isEmpty ? "-" : URL(fileURLWithPath: selectedBackupDir).lastPathComponent
        reviewSourceLabel.stringValue = selectedBackupDir.isEmpty ? "-" : "\(folderName) (\(selectedBackupDir))"
        if restoreMountRadio.state == .on {
            reviewModeLabel.stringValue = "Mount Backup Directly in Finder (Read-Only)"
            reviewTargetLabel.stringValue = selectedBackupDir.isEmpty ? "-" : selectedBackupDir
        } else {
            let name = restoreVaultNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            let finalName = name.isEmpty ? "\(folderName)-Restored" : name
            reviewModeLabel.stringValue = "Restore Vault to Active Cloud Drive"
            reviewTargetLabel.stringValue = viewModel.defaultVaultDir(vaultName: finalName)
        }
    }

    // MARK: - Actions

    @objc private func modeSegmentChanged() {
        applyModeAndSteps()
    }

    @objc private func sourceVaultChanged() {
        _ = VaultSelectorHelper.applySelection(from: sourceVaultPopup, viewModel: viewModel)
        refreshSourceVaultUI()
    }

    @objc private func destCandidateChanged() {
        let idx = destCandidatesPopup.indexOfSelectedItem
        guard idx >= 0, idx < destCandidates.count else { return }
        selectedBackupParentDir = destCandidates[idx].path
        updateBackupDestinationPreview()
        updateActionButtonsEnabled()
    }

    @objc private func chooseBackupDestTapped() {
        if let dir = viewModel.pickDirectory(title: "Choose Backup Destination Parent Folder", initialPath: selectedBackupParentDir) {
            selectedBackupParentDir = dir
            updateBackupDestinationPreview()
            updateActionButtonsEnabled()
        }
    }

    @objc private func backupBackTapped() {
        if currentBackupStep == .verifyAndExport {
            currentBackupStep = .chooseDestination
        } else if currentBackupStep == .chooseDestination {
            currentBackupStep = .selectSource
        }
        applyModeAndSteps()
    }

    @objc private func backupNextTapped() {
        if currentBackupStep == .selectSource {
            currentBackupStep = .chooseDestination
        } else if currentBackupStep == .chooseDestination {
            currentBackupStep = .verifyAndExport
        }
        applyModeAndSteps()
    }

    @objc private func runVerifiedBackupTapped() {
        guard let info = selectedSourceInfo() else { return }
        let targetDir = resolvedBackupTargetDir()
        guard !targetDir.isEmpty else { return }

        backupProgressBar.isHidden = false
        backupProgressBar.doubleValue = 5
        backupProgressLabel.isHidden = false
        backupProgressLabel.stringValue = "Starting verified backup…"
        revealBackupBtn.isHidden = true

        Task { @MainActor [weak self] in
            guard let self = self else { return }
            let result = await self.viewModel.createBackup(
                viewName: info.viewName,
                destination: targetDir,
                vaultId: info.vaultId,
                onProgress: { pct, msg in
                    self.backupProgressBar.doubleValue = pct
                    self.backupProgressLabel.stringValue = msg
                }
            )
            self.backupProgressBar.isHidden = true
            if let res = result {
                self.lastCreatedBackupDir = res.backupDir
                self.backupProgressLabel.stringValue = "Verified \(res.verifiedLayers) layer(s)"
                let manifestInfo = res.manifestPath.map { "\nManifest: \($0)" } ?? ""
                self.backupCallout.show("Verified backup complete: \(res.verifiedLayers) layer(s) verified.\(manifestInfo)", style: .success)
                self.revealBackupBtn.isHidden = false
                self.refreshDiscoveredBackups()
            } else {
                self.backupProgressLabel.isHidden = true
                self.backupCallout.show(self.viewModel.lastMessage, style: .error)
            }
        }
    }

    @objc private func revealBackupTapped() {
        guard !lastCreatedBackupDir.isEmpty else { return }
        viewModel.revealInFinder(lastCreatedBackupDir)
    }

    @objc private func discoveredBackupPicked() {
        let idx = discoveredBackupsPopup.indexOfSelectedItem
        guard idx >= 0, idx < discoveredBackupDirs.count else { return }
        selectAndInspectBackup(dir: discoveredBackupDirs[idx])
    }

    @objc private func pickBackupFolderTapped() {
        if let dir = viewModel.pickDirectory(title: "Select Backup Vault Folder") {
            selectAndInspectBackup(dir: dir)
        }
    }

    @objc private func restoreModeRadioChanged(_ sender: NSButton) {
        if sender === restoreMountRadio {
            restoreMountRadio.state = .on
            restoreCloudRadio.state = .off
            restoreCloudOptionsStack.isHidden = true
        } else {
            restoreMountRadio.state = .off
            restoreCloudRadio.state = .on
            restoreCloudOptionsStack.isHidden = false
        }
        updateRestoreReviewSummary()
        updateActionButtonsEnabled()
    }

    @objc private func restoreKeychainToggled() {
        updateActionButtonsEnabled()
    }

    @objc private func restoreBackTapped() {
        if currentRestoreStep == .reviewAndOpen {
            currentRestoreStep = .chooseMode
        } else if currentRestoreStep == .chooseMode {
            currentRestoreStep = .locateBackup
        }
        applyModeAndSteps()
    }

    @objc private func restoreNextTapped() {
        if currentRestoreStep == .locateBackup {
            currentRestoreStep = .chooseMode
        } else if currentRestoreStep == .chooseMode {
            currentRestoreStep = .reviewAndOpen
        }
        applyModeAndSteps()
    }

    @objc private func runRestoreTapped() {
        guard !selectedBackupDir.isEmpty else { return }
        if restoreMountRadio.state == .on {
            viewModel.mountBackupDirectly(backupDir: selectedBackupDir)
            return
        }

        let folderName = URL(fileURLWithPath: selectedBackupDir).lastPathComponent
        let rawName = restoreVaultNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetName = rawName.isEmpty ? "\(folderName)-Restored" : rawName
        let useKc = (restoreUseKeychainCheck.state == .on)
        let pass = restorePassphraseField.stringValue
        guard useKc || !pass.isEmpty else {
            restoreCallout.show("Passphrase is required when macOS Keychain unlock is unchecked.", style: .warning)
            return
        }

        restoreProgressBar.isHidden = false
        restoreProgressBar.doubleValue = 10
        restoreProgressLabel.isHidden = false
        restoreProgressLabel.stringValue = "Restoring verified backup to Cloud Drive…"

        Task { @MainActor [weak self] in
            guard let self = self else { return }
            let restoredDir = await self.viewModel.restoreBackupToCloud(
                backupDir: self.selectedBackupDir,
                targetVaultName: targetName,
                passphrase: pass.isEmpty ? nil : pass,
                useKeychain: useKc,
                onProgress: { pct, msg in
                    self.restoreProgressBar.doubleValue = pct
                    self.restoreProgressLabel.stringValue = msg
                }
            )
            self.restoreProgressBar.isHidden = true
            if let dir = restoredDir {
                self.restoreProgressLabel.stringValue = "Restored to \(dir)"
                self.restoreCallout.show("Restored verified backup to \(dir)", style: .success)
            } else {
                self.restoreProgressLabel.isHidden = true
                self.restoreCallout.show(self.viewModel.lastMessage, style: .error)
            }
        }
    }
}
