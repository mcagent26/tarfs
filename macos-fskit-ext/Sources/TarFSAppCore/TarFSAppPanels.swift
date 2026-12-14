import AppKit
import Combine
import Foundation

// MARK: - Shared Panel Helpers

private final class FlippedDocumentView: NSView {
    override var isFlipped: Bool { true }
}

final class CardView: NSView {
    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.cornerRadius = 12
        layer?.borderWidth = 1
        layer?.borderColor = NSColor.separatorColor.cgColor
        layer?.backgroundColor = NSColor.controlBackgroundColor.withAlphaComponent(0.78).cgColor
    }
}

@MainActor
final class StatusCalloutView: NSView {
    enum Style {
        case success
        case warning
        case error
        case info
    }

    private let iconView = NSImageView()
    private let textLabel = NSTextField(wrappingLabelWithString: "")
    private var currentStyle: Style = .info

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        translatesAutoresizingMaskIntoConstraints = false

        iconView.translatesAutoresizingMaskIntoConstraints = false
        textLabel.font = .systemFont(ofSize: 12.5, weight: .medium)
        textLabel.isSelectable = true
        textLabel.translatesAutoresizingMaskIntoConstraints = false

        addSubview(iconView)
        addSubview(textLabel)

        NSLayoutConstraint.activate([
            heightAnchor.constraint(greaterThanOrEqualToConstant: 38),
            iconView.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            iconView.centerYAnchor.constraint(equalTo: centerYAnchor),
            iconView.widthAnchor.constraint(equalToConstant: 18),
            iconView.heightAnchor.constraint(equalToConstant: 18),

            textLabel.leadingAnchor.constraint(equalTo: iconView.trailingAnchor, constant: 8),
            textLabel.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            textLabel.topAnchor.constraint(equalTo: topAnchor, constant: 10),
            textLabel.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -10),
        ])
        isHidden = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override var wantsUpdateLayer: Bool { true }

    override func updateLayer() {
        layer?.cornerRadius = 8
        let baseColor: NSColor
        switch currentStyle {
        case .success: baseColor = .systemGreen
        case .warning: baseColor = .systemOrange
        case .error: baseColor = .systemRed
        case .info: baseColor = .systemBlue
        }
        layer?.backgroundColor = baseColor.withAlphaComponent(0.14).cgColor
        layer?.borderWidth = 1
        layer?.borderColor = baseColor.withAlphaComponent(0.28).cgColor
    }

    func show(_ message: String, style: Style) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            isHidden = true
            return
        }
        currentStyle = style
        textLabel.stringValue = trimmed
        let symbolName: String
        let tint: NSColor
        switch style {
        case .success:
            symbolName = "checkmark.circle.fill"
            tint = .systemGreen
        case .warning:
            symbolName = "exclamationmark.triangle.fill"
            tint = .systemOrange
        case .error:
            symbolName = "exclamationmark.triangle.fill"
            tint = .systemRed
        case .info:
            symbolName = "info.circle.fill"
            tint = .systemBlue
        }
        if let sym = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 15, weight: .semibold)
            iconView.image = sym.withSymbolConfiguration(cfg)
        }
        iconView.contentTintColor = tint
        textLabel.textColor = .labelColor
        isHidden = false
        needsDisplay = true
    }
}

@MainActor
final class TarFSInfoPopoverButton: NSButton {
    var popoverTitle: String
    var popoverBody: String
    private var activePopover: NSPopover?

    init(
        symbolName: String = "questionmark.circle",
        tintColor: NSColor = .secondaryLabelColor,
        accessibilityLabel: String = "Help",
        popoverTitle: String,
        popoverBody: String
    ) {
        self.popoverTitle = popoverTitle
        self.popoverBody = popoverBody
        super.init(frame: .zero)
        self.bezelStyle = .inline
        self.isBordered = false
        self.imagePosition = .imageOnly
        self.toolTip = accessibilityLabel
        self.setAccessibilityLabel(accessibilityLabel)
        let cfg = NSImage.SymbolConfiguration(pointSize: 16, weight: .medium)
        self.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: accessibilityLabel)?
            .withSymbolConfiguration(cfg)
        self.contentTintColor = tintColor
        self.target = self
        self.action = #selector(togglePopover)
        self.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            self.widthAnchor.constraint(equalToConstant: 22),
            self.heightAnchor.constraint(equalToConstant: 22),
        ])
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    func updateIcon(symbolName: String, tintColor: NSColor, tooltip: String) {
        let cfg = NSImage.SymbolConfiguration(pointSize: 16, weight: .medium)
        self.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: tooltip)?
            .withSymbolConfiguration(cfg)
        self.contentTintColor = tintColor
        self.toolTip = tooltip
        self.setAccessibilityLabel(tooltip)
    }

    @objc func togglePopover() {
        if let pop = activePopover, pop.isShown {
            pop.close()
            activePopover = nil
            return
        }
        let vc = NSViewController()
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 16, bottom: 14, right: 16)
        stack.translatesAutoresizingMaskIntoConstraints = false

        let titleLbl = NSTextField(labelWithString: popoverTitle)
        titleLbl.font = .boldSystemFont(ofSize: 13.5)
        titleLbl.isSelectable = true
        stack.addArrangedSubview(titleLbl)

        let bodyLbl = NSTextField(wrappingLabelWithString: popoverBody)
        bodyLbl.font = .systemFont(ofSize: 12)
        bodyLbl.textColor = .labelColor
        bodyLbl.isSelectable = true
        bodyLbl.preferredMaxLayoutWidth = 360
        stack.addArrangedSubview(bodyLbl)

        let container = NSView(frame: NSRect(x: 0, y: 0, width: 392, height: 10))
        container.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: container.topAnchor),
            stack.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: container.bottomAnchor),
            container.widthAnchor.constraint(equalToConstant: 392),
        ])
        vc.view = container
        let fitting = container.fittingSize
        vc.preferredContentSize = NSSize(width: 392, height: max(90, fitting.height))

        let pop = NSPopover()
        pop.behavior = .transient
        pop.contentViewController = vc
        pop.show(relativeTo: bounds, of: self, preferredEdge: .minY)
        activePopover = pop
    }
}

@MainActor
enum PanelUI {
    static func makeScrollableRoot() -> (NSScrollView, NSStackView) {
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 16
        stack.edgeInsets = NSEdgeInsets(top: 24, left: 28, bottom: 26, right: 28)
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.setHuggingPriority(.required, for: .vertical)

        let docView = FlippedDocumentView()
        docView.translatesAutoresizingMaskIntoConstraints = false
        docView.addSubview(stack)

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.documentView = docView

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: docView.topAnchor),
            stack.leadingAnchor.constraint(equalTo: docView.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: docView.trailingAnchor),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: docView.bottomAnchor),
            docView.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
            docView.heightAnchor.constraint(greaterThanOrEqualTo: scroll.contentView.heightAnchor),
        ])
        return (scroll, stack)
    }

    static func makeScrollableTextView(_ textView: NSTextView, width: CGFloat = 560, height: CGFloat) -> NSScrollView {
        textView.isEditable = false
        textView.isSelectable = true
        textView.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        textView.minSize = NSSize(width: 0, height: height)
        textView.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        textView.isVerticallyResizable = true
        textView.isHorizontallyResizable = false
        textView.autoresizingMask = [.width]
        textView.textContainer?.containerSize = NSSize(width: width, height: CGFloat.greatestFiniteMagnitude)
        textView.textContainer?.widthTracksTextView = true
        textView.frame = NSRect(x: 0, y: 0, width: width, height: height)

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.documentView = textView
        scroll.widthAnchor.constraint(equalToConstant: width).isActive = true
        scroll.heightAnchor.constraint(equalToConstant: height).isActive = true
        return scroll
    }

    static func heading(
        _ title: String,
        subtitle: String? = nil,
        iconName: String? = nil,
        iconColor: NSColor = .systemBlue
    ) -> NSView {
        let col = NSStackView()
        col.orientation = .vertical
        col.alignment = .leading
        col.spacing = 4
        col.setHuggingPriority(.required, for: .vertical)

        let lbl = NSTextField(labelWithString: title)
        lbl.font = .boldSystemFont(ofSize: 22)
        lbl.setContentCompressionResistancePriority(.required, for: .vertical)
        col.addArrangedSubview(lbl)

        if let subtitle = subtitle {
            let sub = NSTextField(wrappingLabelWithString: subtitle)
            sub.font = .systemFont(ofSize: 13)
            sub.textColor = .secondaryLabelColor
            sub.setContentCompressionResistancePriority(.required, for: .vertical)
            col.addArrangedSubview(sub)
        }

        guard let iconName = iconName,
              let sym = NSImage(systemSymbolName: iconName, accessibilityDescription: title) else {
            return col
        }

        let iconView = NSImageView()
        let cfg = NSImage.SymbolConfiguration(pointSize: 34, weight: .semibold)
        iconView.image = sym.withSymbolConfiguration(cfg)
        iconView.contentTintColor = iconColor
        iconView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            iconView.widthAnchor.constraint(equalToConstant: 46),
            iconView.heightAnchor.constraint(equalToConstant: 44),
        ])

        let row = NSStackView(views: [iconView, col])
        row.orientation = .horizontal
        row.alignment = .centerY
        row.spacing = 14
        row.setHuggingPriority(.required, for: .vertical)
        return row
    }

    static func primaryButton(title: String, target: AnyObject?, action: Selector?) -> NSButton {
        let btn = NSButton(title: title, target: target, action: action)
        btn.bezelStyle = .rounded
        btn.bezelColor = .controlAccentColor
        btn.contentTintColor = .white
        return btn
    }

    static func card(title: String? = nil) -> (NSView, NSStackView) {
        let box = CardView()
        box.translatesAutoresizingMaskIntoConstraints = false
        box.setContentCompressionResistancePriority(.required, for: .vertical)

        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 16, left: 18, bottom: 16, right: 18)
        stack.translatesAutoresizingMaskIntoConstraints = false
        stack.setHuggingPriority(.required, for: .vertical)
        box.addSubview(stack)

        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: box.topAnchor),
            stack.leadingAnchor.constraint(equalTo: box.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: box.trailingAnchor),
            stack.bottomAnchor.constraint(equalTo: box.bottomAnchor),
            box.widthAnchor.constraint(greaterThanOrEqualToConstant: 600),
        ])

        if let title = title {
            let hdr = NSTextField(labelWithString: title)
            hdr.font = .boldSystemFont(ofSize: 14)
            stack.addArrangedSubview(hdr)
        }
        return (box, stack)
    }

    static func labeledRow(_ label: String, control: NSView, width: CGFloat = 135) -> NSView {
        let lbl = NSTextField(labelWithString: label)
        lbl.alignment = .right
        lbl.font = .systemFont(ofSize: 12)
        lbl.widthAnchor.constraint(equalToConstant: width).isActive = true
        lbl.setContentCompressionResistancePriority(.required, for: .horizontal)
        control.setContentCompressionResistancePriority(.required, for: .horizontal)
        control.setContentCompressionResistancePriority(.required, for: .vertical)
        let row = NSStackView(views: [lbl, control])
        row.spacing = 8
        row.alignment = .centerY
        row.setHuggingPriority(.required, for: .vertical)
        row.setContentCompressionResistancePriority(.required, for: .vertical)
        return row
    }

    static func badge(_ text: String, color: NSColor) -> NSTextField {
        let lbl = NSTextField(labelWithString: "  \(text)  ")
        lbl.font = .systemFont(ofSize: 11, weight: .medium)
        lbl.textColor = color
        lbl.wantsLayer = true
        lbl.layer?.backgroundColor = color.withAlphaComponent(0.14).cgColor
        lbl.layer?.cornerRadius = 4
        return lbl
    }

    static func panelHeader(
        title: String,
        iconName: String,
        iconColor: NSColor = .systemBlue,
        helpTitle: String,
        helpBody: String
    ) -> NSView {
        let left = heading(title, subtitle: nil, iconName: iconName, iconColor: iconColor)
        let helpBtn = TarFSInfoPopoverButton(
            symbolName: "questionmark.circle",
            tintColor: .secondaryLabelColor,
            accessibilityLabel: "About \(title)",
            popoverTitle: helpTitle,
            popoverBody: helpBody
        )
        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let bar = NSStackView(views: [left, spacer, helpBtn])
        bar.orientation = .horizontal
        bar.alignment = .centerY
        bar.spacing = 12
        bar.translatesAutoresizingMaskIntoConstraints = false
        bar.setHuggingPriority(.required, for: .vertical)
        bar.widthAnchor.constraint(greaterThanOrEqualToConstant: 600).isActive = true
        return bar
    }

    static func cornerIconButton(
        symbolName: String,
        tooltip: String,
        target: AnyObject?,
        action: Selector?
    ) -> NSButton {
        let btn = NSButton()
        btn.bezelStyle = .inline
        btn.isBordered = false
        btn.imagePosition = .imageOnly
        btn.toolTip = tooltip
        btn.setAccessibilityLabel(tooltip)
        let cfg = NSImage.SymbolConfiguration(pointSize: 14, weight: .medium)
        btn.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: tooltip)?
            .withSymbolConfiguration(cfg)
        btn.contentTintColor = .secondaryLabelColor
        btn.target = target
        btn.action = action
        btn.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            btn.widthAnchor.constraint(equalToConstant: 24),
            btn.heightAnchor.constraint(equalToConstant: 24),
        ])
        return btn
    }

    static func cardWithHeader(title: String, trailingViews: [NSView]) -> (NSView, NSStackView) {
        let (box, stack) = card(title: nil)
        let hdr = NSTextField(labelWithString: title)
        hdr.font = .boldSystemFont(ofSize: 14)
        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        var rowViews: [NSView] = [hdr, spacer]
        rowViews.append(contentsOf: trailingViews)
        let headerRow = NSStackView(views: rowViews)
        headerRow.orientation = .horizontal
        headerRow.alignment = .centerY
        headerRow.spacing = 8
        headerRow.translatesAutoresizingMaskIntoConstraints = false
        stack.addArrangedSubview(headerRow)
        headerRow.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -36).isActive = true
        return (box, stack)
    }

    static func makeSelectableValueLabel(_ initial: String = "") -> NSTextField {
        let lbl = NSTextField(wrappingLabelWithString: initial)
        lbl.font = .systemFont(ofSize: 12.5)
        lbl.textColor = .labelColor
        lbl.isSelectable = true
        lbl.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        return lbl
    }

    static func keyValueRow(_ key: String, valueLabel: NSTextField, keyWidth: CGFloat = 135) -> NSView {
        let keyLbl = NSTextField(labelWithString: key)
        keyLbl.font = .boldSystemFont(ofSize: 12.5)
        keyLbl.textColor = .labelColor
        keyLbl.alignment = .left
        keyLbl.widthAnchor.constraint(equalToConstant: keyWidth).isActive = true
        keyLbl.setContentCompressionResistancePriority(.required, for: .horizontal)

        let row = NSStackView(views: [keyLbl, valueLabel])
        row.orientation = .horizontal
        row.alignment = .firstBaseline
        row.spacing = 10
        row.setHuggingPriority(.required, for: .vertical)
        return row
    }
}

// MARK: - 1. Cloud Drive Panel

@MainActor
final class CloudDrivePanelController: NSViewController {
    private enum WizardStep: Int {
        case chooseMode = 1
        case configureConnection = 2
        case verifyAndSave = 3
    }

    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()
    private var isWizardActive: Bool = false
    private var currentStep: WizardStep = .chooseMode

    // Returning user summary card
    private var summaryCardBox = NSView()
    private let summaryDetailsStack = NSStackView()
    private lazy var summaryTestIconBtn = PanelUI.cornerIconButton(
        symbolName: "arrow.triangle.2.circlepath",
        tooltip: "Test Connection",
        target: self,
        action: #selector(summaryTestConnectionTapped)
    )
    private let summaryTestSpinner: NSProgressIndicator = {
        let p = NSProgressIndicator()
        p.style = .spinning
        p.controlSize = .small
        p.isDisplayedWhenStopped = false
        return p
    }()
    private let summaryStatusIconBtn = TarFSInfoPopoverButton(
        symbolName: "questionmark.circle",
        tintColor: .secondaryLabelColor,
        accessibilityLabel: "Connection Status",
        popoverTitle: "Connection Status",
        popoverBody: "Not tested yet. Click the Test Connection icon to verify storage access."
    )

    // Guided 3-step wizard card
    private var wizardCardBox = NSView()
    private let stepIndicatorLabel = NSTextField(labelWithString: "Step 1 of 3 — Choose Storage Mode")
    private let step1View = NSStackView()
    private let step2View = NSStackView()
    private let step3View = NSStackView()

    private let modeSegment = NSSegmentedControl(labels: ["Mode A: Local Cloud Sync Folder", "Mode B: Direct Cloud API"], trackingMode: .selectOne, target: nil, action: nil)

    // Mode A
    private var modeACard = NSView()
    private let detectedFoldersPopup = NSPopUpButton()
    private let syncFolderField = NSTextField()

    // Mode B
    private var modeBCard = NSView()
    private let providerPopup = NSPopUpButton()
    private let namespaceField = NSTextField()
    private let accountLabelField = NSTextField()
    private let oauthClientIdField = NSTextField()
    private let oauthClientSecretField = NSSecureTextField()
    private let oauthTokenField = NSSecureTextField()
    private let s3EndpointField = NSTextField()
    private let s3RegionField = NSTextField()
    private let s3BucketField = NSTextField()
    private let s3PrefixField = NSTextField()
    private let s3AccessKeyField = NSTextField()
    private let s3SecretKeyField = NSSecureTextField()
    private let s3FieldsStack = NSStackView()
    private let oauthFieldsStack = NSStackView()

    // Step 3 Summary & Corner Status
    private let verifyDetailsStack = NSStackView()
    private lazy var wizardTestIconBtn = PanelUI.cornerIconButton(
        symbolName: "arrow.triangle.2.circlepath",
        tooltip: "Test Connection",
        target: self,
        action: #selector(testConnectionTapped)
    )
    private let wizardTestSpinner: NSProgressIndicator = {
        let p = NSProgressIndicator()
        p.style = .spinning
        p.controlSize = .small
        p.isDisplayedWhenStopped = false
        return p
    }()
    private let wizardStatusIconBtn = TarFSInfoPopoverButton(
        symbolName: "questionmark.circle",
        tintColor: .secondaryLabelColor,
        accessibilityLabel: "Connection Status",
        popoverTitle: "Connection Status",
        popoverBody: "Not tested yet. Click the Test Connection icon to verify storage access."
    )

    // Footer buttons
    private let cancelWizardBtn = NSButton(title: "Cancel", target: nil, action: nil)
    private let backBtn = NSButton(title: "← Back", target: nil, action: nil)
    private let nextBtn = PanelUI.primaryButton(title: "Next →", target: nil, action: nil)
    private let saveContinueBtn = PanelUI.primaryButton(title: "Save & Continue to Vaults →", target: nil, action: nil)

    private let statusCallout = StatusCalloutView()

    init(viewModel: TarFSAppViewModel) {
        self.viewModel = viewModel
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private func hasActiveConfiguredCloud() -> Bool {
        if viewModel.isFirstRun { return false }
        let c = viewModel.userConfig.cloudDrive
        if c.mode == .syncFolder {
            return !c.syncFolderPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return !c.provider.isEmpty
    }

    override func loadView() {
        let (scroll, stack) = PanelUI.makeScrollableRoot()
        self.view = scroll

        stack.addArrangedSubview(PanelUI.panelHeader(
            title: "Cloud Drive",
            iconName: "icloud.fill",
            iconColor: .systemBlue,
            helpTitle: "Cloud Drive Storage Modes",
            helpBody: """
            • Mode A (Local Cloud Sync Folder): Stores encrypted vault layers in a desktop sync client folder (e.g. ~/Google Drive/My Drive/TarFS/<vault>/ or ~/OneDrive).
            • Mode B (Direct Cloud API): Connects directly to Google Drive API v3, Microsoft OneDrive, or S3 / R2 / MinIO without local desktop sync duplication.
            • Credentials (OAuth tokens & S3 secret keys) are stored in macOS Keychain, never in config.json.
            • Click the top-right Test Connection icon to verify storage access, and click the Status icon for full diagnostics.
            """
        ))

        // 1. Returning User Summary Card
        let (sumBox, sumStack) = PanelUI.cardWithHeader(
            title: "Active Cloud Storage Configuration",
            trailingViews: [summaryTestSpinner, summaryTestIconBtn, summaryStatusIconBtn]
        )
        summaryCardBox = sumBox

        summaryDetailsStack.orientation = .vertical
        summaryDetailsStack.alignment = .leading
        summaryDetailsStack.spacing = 6
        sumStack.addArrangedSubview(summaryDetailsStack)

        let reconfigBtn = PanelUI.primaryButton(title: "Reconfigure…", target: self, action: #selector(reconfigureTapped))
        let sumSpacer = NSView()
        sumSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let sumActions = NSStackView(views: [sumSpacer, reconfigBtn])
        sumActions.spacing = 10
        sumStack.addArrangedSubview(sumActions)
        sumActions.widthAnchor.constraint(equalTo: sumStack.widthAnchor, constant: -36).isActive = true

        stack.addArrangedSubview(summaryCardBox)

        // 2. Guided 3-Step Wizard Card
        let (wizBox, mainCardStack) = PanelUI.card()
        wizardCardBox = wizBox

        stepIndicatorLabel.font = .boldSystemFont(ofSize: 13)
        stepIndicatorLabel.textColor = .controlAccentColor
        let wizHdrSpacer = NSView()
        wizHdrSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let wizHdrRow = NSStackView(views: [stepIndicatorLabel, wizHdrSpacer, wizardTestSpinner, wizardTestIconBtn, wizardStatusIconBtn])
        wizHdrRow.orientation = .horizontal
        wizHdrRow.alignment = .centerY
        wizHdrRow.spacing = 8
        mainCardStack.addArrangedSubview(wizHdrRow)
        wizHdrRow.widthAnchor.constraint(equalTo: mainCardStack.widthAnchor, constant: -36).isActive = true

        let div = NSBox()
        div.boxType = .separator
        mainCardStack.addArrangedSubview(div)
        div.widthAnchor.constraint(equalTo: mainCardStack.widthAnchor, constant: -36).isActive = true

        // Step 1: Choose Storage Mode
        step1View.orientation = .vertical
        step1View.alignment = .leading
        step1View.spacing = 12
        let step1Desc = NSTextField(wrappingLabelWithString: "Choose how TarFS stores your encrypted vault layers. Mode A and Mode B are mutually exclusive.")
        step1Desc.font = .systemFont(ofSize: 12)
        step1Desc.textColor = .secondaryLabelColor
        step1Desc.widthAnchor.constraint(equalToConstant: 520).isActive = true
        step1View.addArrangedSubview(step1Desc)

        modeSegment.controlSize = .large
        modeSegment.selectedSegmentBezelColor = .controlAccentColor
        modeSegment.target = self
        modeSegment.action = #selector(modeChanged)
        step1View.addArrangedSubview(modeSegment)
        mainCardStack.addArrangedSubview(step1View)

        // Step 2: Configure Connection
        step2View.orientation = .vertical
        step2View.alignment = .leading
        step2View.spacing = 12

        // Mode A Section inside Step 2
        let stackA = NSStackView()
        stackA.orientation = .vertical
        stackA.alignment = .leading
        stackA.spacing = 12
        stackA.setHuggingPriority(.required, for: .vertical)
        let hdrA = NSTextField(labelWithString: "Mode A — Local Cloud Sync Folder (vaults stored under <path>/TarFS/<vault>)")
        hdrA.font = .boldSystemFont(ofSize: 13)
        stackA.addArrangedSubview(hdrA)
        modeACard = stackA

        let scanBtn = NSButton(title: "Scan Sync Folders", target: self, action: #selector(scanFoldersTapped))
        scanBtn.bezelStyle = .rounded
        detectedFoldersPopup.target = self
        detectedFoldersPopup.action = #selector(detectedFolderPicked)
        detectedFoldersPopup.widthAnchor.constraint(equalToConstant: 310).isActive = true
        stackA.addArrangedSubview(PanelUI.labeledRow("Detected Folders:", control: NSStackView(views: [detectedFoldersPopup, scanBtn])))

        syncFolderField.placeholderString = "~/Library/CloudStorage/GoogleDrive-.../My Drive"
        syncFolderField.widthAnchor.constraint(equalToConstant: 330).isActive = true
        let browseSync = NSButton(title: "Browse…", target: self, action: #selector(browseSyncFolder))
        browseSync.bezelStyle = .rounded
        stackA.addArrangedSubview(PanelUI.labeledRow("Sync Folder Path:", control: NSStackView(views: [syncFolderField, browseSync])))
        step2View.addArrangedSubview(modeACard)

        // Mode B Section inside Step 2
        let stackB = NSStackView()
        stackB.orientation = .vertical
        stackB.alignment = .leading
        stackB.spacing = 12
        stackB.setHuggingPriority(.required, for: .vertical)
        let hdrB = NSTextField(labelWithString: "Mode B — Direct Cloud API Credentials (Secrets stored in Keychain)")
        hdrB.font = .boldSystemFont(ofSize: 13)
        stackB.addArrangedSubview(hdrB)
        modeBCard = stackB

        providerPopup.addItems(withTitles: ["s3 (S3 / R2 / MinIO)", "gdrive (Google Drive)", "onedrive (OneDrive)"])
        providerPopup.target = self
        providerPopup.action = #selector(providerChanged)
        stackB.addArrangedSubview(PanelUI.labeledRow("Provider:", control: providerPopup))

        oauthFieldsStack.orientation = .vertical
        oauthFieldsStack.alignment = .leading
        oauthFieldsStack.spacing = 8
        oauthFieldsStack.setHuggingPriority(.required, for: .vertical)
        for f in [namespaceField, accountLabelField, oauthClientIdField, oauthClientSecretField, oauthTokenField] {
            f.setContentCompressionResistancePriority(.required, for: .horizontal)
            f.setContentCompressionResistancePriority(.required, for: .vertical)
        }
        namespaceField.placeholderString = "TarFS"
        namespaceField.widthAnchor.constraint(equalToConstant: 280).isActive = true
        accountLabelField.placeholderString = "personal@example.com"
        accountLabelField.widthAnchor.constraint(equalToConstant: 280).isActive = true
        oauthClientIdField.placeholderString = "Optional OAuth Client ID (for PKCE & refresh)"
        oauthClientIdField.widthAnchor.constraint(equalToConstant: 280).isActive = true
        oauthClientSecretField.placeholderString = "Stored in macOS Keychain (leave blank if already saved)"
        oauthClientSecretField.widthAnchor.constraint(equalToConstant: 280).isActive = true
        oauthTokenField.placeholderString = "Stored in macOS Keychain (leave blank if already saved)"
        oauthTokenField.widthAnchor.constraint(equalToConstant: 260).isActive = true
        let signInBtn = NSButton(title: "Sign In in Browser…", target: self, action: #selector(signInWithBrowserTapped))
        signInBtn.bezelStyle = .rounded
        let copyLinkBtn = NSButton(title: "Copy Sign-In Link", target: self, action: #selector(copySignInLinkTapped))
        copyLinkBtn.bezelStyle = .rounded
        oauthFieldsStack.addArrangedSubview(PanelUI.labeledRow("Remote Folder:", control: namespaceField))
        oauthFieldsStack.addArrangedSubview(PanelUI.labeledRow("Account Label:", control: accountLabelField))
        oauthFieldsStack.addArrangedSubview(PanelUI.labeledRow("OAuth Client ID:", control: oauthClientIdField))
        oauthFieldsStack.addArrangedSubview(PanelUI.labeledRow("OAuth Client Secret:", control: oauthClientSecretField))
        oauthFieldsStack.addArrangedSubview(PanelUI.labeledRow("OAuth Token:", control: NSStackView(views: [oauthTokenField, signInBtn, copyLinkBtn])))
        stackB.addArrangedSubview(oauthFieldsStack)

        s3FieldsStack.orientation = .vertical
        s3FieldsStack.alignment = .leading
        s3FieldsStack.spacing = 8
        s3FieldsStack.setHuggingPriority(.required, for: .vertical)
        for f in [s3EndpointField, s3RegionField, s3BucketField, s3PrefixField, s3AccessKeyField, s3SecretKeyField] {
            f.widthAnchor.constraint(equalToConstant: 280).isActive = true
            f.setContentCompressionResistancePriority(.required, for: .horizontal)
            f.setContentCompressionResistancePriority(.required, for: .vertical)
        }
        s3EndpointField.placeholderString = "https://s3.amazonaws.com or https://<id>.r2.cloudflarestorage.com"
        s3RegionField.placeholderString = "us-east-1"
        s3BucketField.placeholderString = "my-tarfs-vaults"
        s3PrefixField.placeholderString = "vaults/"
        s3AccessKeyField.placeholderString = "AKIA..."
        s3SecretKeyField.placeholderString = "Stored in macOS Keychain"
        s3FieldsStack.addArrangedSubview(PanelUI.labeledRow("S3 Endpoint:", control: s3EndpointField))
        s3FieldsStack.addArrangedSubview(PanelUI.labeledRow("Region:", control: s3RegionField))
        s3FieldsStack.addArrangedSubview(PanelUI.labeledRow("Bucket:", control: s3BucketField))
        s3FieldsStack.addArrangedSubview(PanelUI.labeledRow("Prefix:", control: s3PrefixField))
        s3FieldsStack.addArrangedSubview(PanelUI.labeledRow("Access Key ID:", control: s3AccessKeyField))
        s3FieldsStack.addArrangedSubview(PanelUI.labeledRow("Secret Access Key:", control: s3SecretKeyField))
        stackB.addArrangedSubview(s3FieldsStack)
        step2View.addArrangedSubview(modeBCard)
        mainCardStack.addArrangedSubview(step2View)

        // Step 3: Verify & Save
        step3View.orientation = .vertical
        step3View.alignment = .leading
        step3View.spacing = 10
        verifyDetailsStack.orientation = .vertical
        verifyDetailsStack.alignment = .leading
        verifyDetailsStack.spacing = 6
        step3View.addArrangedSubview(verifyDetailsStack)

        step3View.addArrangedSubview(statusCallout)
        statusCallout.widthAnchor.constraint(equalTo: step3View.widthAnchor).isActive = true
        mainCardStack.addArrangedSubview(step3View)

        // Right-aligned Action Row inside Wizard Card
        cancelWizardBtn.target = self
        cancelWizardBtn.action = #selector(cancelWizardTapped)
        cancelWizardBtn.bezelStyle = .rounded

        backBtn.target = self
        backBtn.action = #selector(wizardBackTapped)
        backBtn.bezelStyle = .rounded

        nextBtn.target = self
        nextBtn.action = #selector(wizardNextTapped)

        saveContinueBtn.target = self
        saveContinueBtn.action = #selector(saveAndContinueTapped)
        saveContinueBtn.keyEquivalent = "\r"

        let spacer = NSView()
        spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let actionRow = NSStackView(views: [cancelWizardBtn, spacer, backBtn, nextBtn, saveContinueBtn])
        actionRow.orientation = .horizontal
        actionRow.spacing = 10
        actionRow.translatesAutoresizingMaskIntoConstraints = false
        mainCardStack.addArrangedSubview(actionRow)
        actionRow.widthAnchor.constraint(equalTo: mainCardStack.widthAnchor, constant: -36).isActive = true

        stack.addArrangedSubview(wizardCardBox)

        isWizardActive = !hasActiveConfiguredCloud()
        currentStep = .chooseMode
        loadFromConfig()
        applyWizardState()

        viewModel.$views
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.refreshSummaryAndGateState()
            }
            .store(in: &cancellables)
    }

    private func loadFromConfig() {
        let c = viewModel.userConfig.cloudDrive
        modeSegment.selectedSegment = (c.mode == .syncFolder) ? 0 : 1
        syncFolderField.stringValue = c.syncFolderPath
        if c.provider == "gdrive" || c.provider == "google_drive" {
            providerPopup.selectItem(at: 1)
        } else if c.provider == "onedrive" || c.provider == "one_drive" {
            providerPopup.selectItem(at: 2)
        } else {
            providerPopup.selectItem(at: 0)
        }
        namespaceField.stringValue = c.namespace
        accountLabelField.stringValue = c.accountLabel
        oauthClientIdField.stringValue = c.oauthClientId ?? ""
        s3EndpointField.stringValue = c.s3Endpoint
        s3RegionField.stringValue = c.s3Region
        s3BucketField.stringValue = c.s3Bucket
        s3PrefixField.stringValue = c.s3Prefix
        s3AccessKeyField.stringValue = c.s3AccessKeyId
        refreshDetectedFoldersPopup()
        updateModeVisibility()
        refreshSummaryAndGateState()
    }

    private func buildCandidateCloudConfig() -> CloudDriveConfig {
        var c = viewModel.userConfig.cloudDrive
        c.mode = (modeSegment.selectedSegment == 0) ? .syncFolder : .directApi
        c.syncFolderPath = syncFolderField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        switch providerPopup.indexOfSelectedItem {
        case 1: c.provider = "gdrive"
        case 2: c.provider = "onedrive"
        default: c.provider = "s3"
        }
        c.namespace = namespaceField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        c.accountLabel = accountLabelField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let cid = oauthClientIdField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        c.oauthClientId = cid.isEmpty ? nil : cid
        c.s3Endpoint = s3EndpointField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        c.s3Region = s3RegionField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        c.s3Bucket = s3BucketField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        c.s3Prefix = s3PrefixField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        c.s3AccessKeyId = s3AccessKeyField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if c.provider == "s3" {
            c.namespace = TarFSAppViewModel.effectiveNamespace(for: c)
        }
        return c
    }

    private func applyWizardState() {
        summaryCardBox.isHidden = isWizardActive
        wizardCardBox.isHidden = !isWizardActive

        step1View.isHidden = (currentStep != .chooseMode)
        step2View.isHidden = (currentStep != .configureConnection)
        step3View.isHidden = (currentStep != .verifyAndSave)

        cancelWizardBtn.isHidden = !hasActiveConfiguredCloud()
        backBtn.isHidden = (currentStep == .chooseMode)
        nextBtn.isHidden = (currentStep == .verifyAndSave)
        wizardTestIconBtn.isHidden = (currentStep != .verifyAndSave)
        wizardStatusIconBtn.isHidden = (currentStep != .verifyAndSave)
        saveContinueBtn.isHidden = (currentStep != .verifyAndSave)

        switch currentStep {
        case .chooseMode:
            stepIndicatorLabel.stringValue = "Step 1 of 3 — Choose Storage Mode"
        case .configureConnection:
            stepIndicatorLabel.stringValue = "Step 2 of 3 — Configure Connection"
        case .verifyAndSave:
            stepIndicatorLabel.stringValue = "Step 3 of 3 — Verify & Save"
            nextBtn.title = "Next →"
            updateVerifySummary()
        }
        if currentStep == .configureConnection {
            nextBtn.title = "Next: Verify & Save →"
        } else if currentStep == .chooseMode {
            nextBtn.title = "Next →"
        }
        refreshSummaryAndGateState()
    }

    private func inferSyncClientName(for path: String) -> String {
        let lower = path.lowercased()
        if lower.contains("google") { return "Google Drive" }
        if lower.contains("onedrive") { return "OneDrive" }
        if lower.contains("dropbox") { return "Dropbox" }
        if lower.contains("icloud") { return "iCloud Drive" }
        if let matched = viewModel.detectedSyncFolders.first(where: { $0.path == path }) {
            return matched.clientName
        }
        return "Local Sync Folder"
    }

    private func populateConfigRows(into stack: NSStackView, for config: CloudDriveConfig) {
        for sub in stack.arrangedSubviews {
            stack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }
        var rows: [(String, String)] = []
        if config.mode == .syncFolder {
            let expanded = viewModel.expandPath(config.syncFolderPath)
            let displayPath = config.syncFolderPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                ? "(not selected)"
                : config.syncFolderPath
            rows.append(("Storage Mode:", "Mode A — Local Cloud Sync Folder"))
            rows.append(("Sync Client:", inferSyncClientName(for: expanded)))
            rows.append(("Sync Folder Path:", displayPath))
            rows.append(("Vault Layout:", expanded.isEmpty ? "<syncFolder>/TarFS/<vault_name>/" : "\(displayPath)/TarFS/<vault_name>/"))
        } else if config.provider == "s3" {
            let effPrefix = TarFSAppViewModel.effectiveNamespace(for: config)
            rows.append(("Storage Mode:", "Mode B — Direct Cloud API"))
            rows.append(("Provider:", "S3 / R2 / MinIO"))
            rows.append(("Endpoint:", config.s3Endpoint.isEmpty ? "(none)" : config.s3Endpoint))
            rows.append(("Region:", config.s3Region.isEmpty ? "us-east-1" : config.s3Region))
            rows.append(("Bucket:", config.s3Bucket.isEmpty ? "(none)" : config.s3Bucket))
            rows.append(("Prefix:", effPrefix))
        } else {
            let providerLabel: String
            switch config.provider {
            case "gdrive", "google_drive": providerLabel = "Google Drive (API v3)"
            case "onedrive", "one_drive": providerLabel = "Microsoft OneDrive (Graph API)"
            default: providerLabel = config.provider
            }
            rows.append(("Storage Mode:", "Mode B — Direct Cloud API"))
            rows.append(("Provider:", providerLabel))
            rows.append(("Remote Folder:", config.namespace.isEmpty ? "TarFS" : config.namespace))
            rows.append(("Account Label:", config.accountLabel.isEmpty ? "(default)" : config.accountLabel))
        }
        for (key, value) in rows {
            let valLbl = PanelUI.makeSelectableValueLabel(value)
            stack.addArrangedSubview(PanelUI.keyValueRow(key, valueLabel: valLbl, keyWidth: 140))
        }
    }

    private func updateVerifySummary() {
        let c = buildCandidateCloudConfig()
        populateConfigRows(into: verifyDetailsStack, for: c)
    }

    private func refreshSummaryAndGateState() {
        populateConfigRows(into: summaryDetailsStack, for: viewModel.userConfig.cloudDrive)
        saveContinueBtn.isEnabled = true
    }

    private func refreshDetectedFoldersPopup() {
        detectedFoldersPopup.removeAllItems()
        let folders = viewModel.detectedSyncFolders
        if folders.isEmpty {
            detectedFoldersPopup.addItem(withTitle: "(No local cloud folders detected)")
        } else {
            for f in folders {
                detectedFoldersPopup.addItem(withTitle: "\(f.clientName) — \(f.path)")
            }
        }
    }

    private func applyUIToConfig() {
        let c = buildCandidateCloudConfig()
        viewModel.userConfig.cloudDrive = c

        let s3Sec = s3SecretKeyField.stringValue
        if !s3Sec.isEmpty {
            _ = TarFSKeychainHelper.storeSecret(s3Sec, account: "cloud:s3:secret_key")
        }
        let tok = oauthTokenField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if !tok.isEmpty && !tok.hasPrefix("ya29.") {
            _ = TarFSKeychainHelper.storeSecret(tok, account: "cloud:\(c.provider):token")
            let csec = oauthClientSecretField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !csec.isEmpty {
                _ = TarFSKeychainHelper.storeSecret(csec, account: "cloud:\(c.provider):client_secret")
            }
        }
    }

    private func updateModeVisibility() {
        let isModeA = (modeSegment.selectedSegment == 0)
        modeACard.isHidden = !isModeA
        modeBCard.isHidden = isModeA
        let isS3 = (providerPopup.indexOfSelectedItem == 0)
        s3FieldsStack.isHidden = !isS3
        oauthFieldsStack.isHidden = isS3
    }

    @objc private func modeChanged() {
        updateModeVisibility()
    }

    @objc private func providerChanged() {
        updateModeVisibility()
    }

    @objc private func reconfigureTapped() {
        isWizardActive = true
        currentStep = .chooseMode
        loadFromConfig()
        applyWizardState()
    }

    @objc private func cancelWizardTapped() {
        isWizardActive = false
        loadFromConfig()
        applyWizardState()
    }

    @objc private func wizardBackTapped() {
        if currentStep == .verifyAndSave {
            currentStep = .configureConnection
        } else if currentStep == .configureConnection {
            currentStep = .chooseMode
        }
        applyWizardState()
    }

    @objc private func wizardNextTapped() {
        if currentStep == .chooseMode {
            currentStep = .configureConnection
        } else if currentStep == .configureConnection {
            currentStep = .verifyAndSave
        }
        applyWizardState()
    }

    private func updateConnectionStatusButtons(
        statusButton: TarFSInfoPopoverButton,
        ok: Bool,
        message: String
    ) {
        let timestamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        if ok {
            statusButton.updateIcon(
                symbolName: "checkmark.circle.fill",
                tintColor: .systemGreen,
                tooltip: "Connection Verified"
            )
            statusButton.popoverTitle = "Connection Verified"
            statusButton.popoverBody = "Status: Connected\nChecked: \(timestamp)\n\n\(message)"
        } else {
            statusButton.updateIcon(
                symbolName: "exclamationmark.triangle.fill",
                tintColor: .systemRed,
                tooltip: "Connection Failed"
            )
            statusButton.popoverTitle = "Connection Failed"
            statusButton.popoverBody = "Status: Error\nChecked: \(timestamp)\n\n\(message)"
        }
    }

    @objc private func summaryTestConnectionTapped() {
        summaryTestIconBtn.isEnabled = false
        summaryTestSpinner.startAnimation(nil)
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            defer {
                self.summaryTestSpinner.stopAnimation(nil)
                self.summaryTestIconBtn.isEnabled = true
            }
            let (ok, msg) = await self.viewModel.testCloudDriveConnection()
            self.updateConnectionStatusButtons(statusButton: self.summaryStatusIconBtn, ok: ok, message: msg)
        }
    }

    private func effectiveOAuthClientSecret(provider: String) -> String? {
        let typed = oauthClientSecretField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if !typed.isEmpty {
            return typed
        }
        return TarFSKeychainHelper.readSecret(account: "cloud:\(provider):client_secret")
    }

    private func handleOAuthResult(_ result: OAuthSignInResult, provider: String, clientSecretUsed: String?) {
        let refreshTok = (result.refreshToken ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !refreshTok.isEmpty else {
            oauthTokenField.stringValue = result.accessToken
            statusCallout.show(
                "Warning: \(provider) returned only a temporary 1-hour access token (not saved to Keychain). Revoke app access and sign in again for a refresh token.",
                style: .warning
            )
            viewModel.setFeedback("Temporary 1-hour access token kept in memory only (not saved to Keychain).", error: true)
            return
        }

        let storedToken = TarFSKeychainHelper.storeSecret(refreshTok, account: "cloud:\(provider):token")
        var storedClientSecret = true
        if let csec = clientSecretUsed?.trimmingCharacters(in: .whitespacesAndNewlines), !csec.isEmpty {
            storedClientSecret = TarFSKeychainHelper.storeSecret(csec, account: "cloud:\(provider):client_secret")
            if storedClientSecret {
                oauthClientSecretField.stringValue = ""
            }
        }
        if storedToken && storedClientSecret {
            oauthTokenField.stringValue = ""
            statusCallout.show("Signed in to \(provider); refresh token saved in macOS Keychain.", style: .success)
            viewModel.setFeedback("OAuth sign-in succeeded for \(provider) (refresh token saved).")
        } else {
            oauthTokenField.stringValue = refreshTok
            statusCallout.show("Signed in, but Keychain save failed; refresh token placed in field.", style: .warning)
            viewModel.setFeedback("OAuth sign-in succeeded for \(provider), but Keychain save failed.", error: true)
        }
    }

    @objc private func signInWithBrowserTapped() {
        applyUIToConfig()
        let provider = viewModel.userConfig.cloudDrive.provider
        let clientSecretUsed = effectiveOAuthClientSecret(provider: provider)
        statusCallout.show("Opening browser sign-in for \(provider)…", style: .info)
        let oauthClient = TarFSOAuthClient(anchorWindow: view.window)
        Task {
            do {
                let result = try await oauthClient.signIn(
                    provider: provider,
                    clientIdOverride: viewModel.userConfig.cloudDrive.oauthClientId,
                    clientSecretOverride: clientSecretUsed
                )
                handleOAuthResult(result, provider: provider, clientSecretUsed: clientSecretUsed)
            } catch {
                statusCallout.show(error.localizedDescription, style: .error)
                viewModel.setFeedback("OAuth sign-in failed: \(error.localizedDescription)", error: true)
            }
        }
    }

    @objc private func copySignInLinkTapped() {
        applyUIToConfig()
        let provider = viewModel.userConfig.cloudDrive.provider
        let clientIdOverride = viewModel.userConfig.cloudDrive.oauthClientId
        let clientSecretUsed = effectiveOAuthClientSecret(provider: provider)
        statusCallout.show("Starting local sign-in listener…", style: .info)
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            do {
                let authURL = try await TarFSOAuthClient.prepareLoopbackSignIn(
                    provider: provider,
                    clientIdOverride: clientIdOverride,
                    clientSecretOverride: clientSecretUsed
                ) { [weak self] outcome in
                    guard let self = self else { return }
                    switch outcome {
                    case .success(let result):
                        self.handleOAuthResult(result, provider: provider, clientSecretUsed: clientSecretUsed)
                    case .failure(let error):
                        self.statusCallout.show(error.localizedDescription, style: .error)
                        self.viewModel.setFeedback("OAuth sign-in failed: \(error.localizedDescription)", error: true)
                    }
                }
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.setString(authURL.absoluteString, forType: .string)
                self.statusCallout.show("Sign-in link copied to clipboard. Open it in your preferred browser to complete sign-in.", style: .info)
            } catch {
                self.statusCallout.show(error.localizedDescription, style: .error)
                self.viewModel.setFeedback("OAuth sign-in failed: \(error.localizedDescription)", error: true)
            }
        }
    }

    @objc private func scanFoldersTapped() {
        _ = viewModel.scanSyncFolders()
        refreshDetectedFoldersPopup()
        if let first = viewModel.detectedSyncFolders.first, syncFolderField.stringValue.isEmpty {
            syncFolderField.stringValue = first.path
        }
    }

    @objc private func detectedFolderPicked() {
        let idx = detectedFoldersPopup.indexOfSelectedItem
        guard idx >= 0, idx < viewModel.detectedSyncFolders.count else { return }
        let picked = viewModel.detectedSyncFolders[idx]
        syncFolderField.stringValue = picked.path
    }

    @objc private func browseSyncFolder() {
        if let picked = viewModel.pickDirectory(title: "Choose Cloud Sync Folder", initialPath: syncFolderField.stringValue) {
            syncFolderField.stringValue = picked
        }
    }

    @objc private func testConnectionTapped() {
        applyUIToConfig()
        wizardTestIconBtn.isEnabled = false
        wizardTestSpinner.startAnimation(nil)
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            defer {
                self.wizardTestSpinner.stopAnimation(nil)
                self.wizardTestIconBtn.isEnabled = true
            }
            let (ok, msg) = await self.viewModel.testCloudDriveConnection(
                s3SecretKey: self.s3SecretKeyField.stringValue,
                apiToken: self.oauthTokenField.stringValue
            )
            self.updateConnectionStatusButtons(statusButton: self.wizardStatusIconBtn, ok: ok, message: msg)
            let displayMsg = ok ? "Connection successful! Ready to proceed. (\(msg))" : msg
            self.statusCallout.show(displayMsg, style: ok ? .success : .error)
        }
    }

    @objc private func saveAndContinueTapped() {
        let candidate = buildCandidateCloudConfig()
        if viewModel.requiresUnmountBeforeCloudChange(newConfig: candidate) {
            let count = viewModel.activeMountedViews.count
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "Active Mounts Must Be Unmounted"
            alert.informativeText = "Switching Cloud Drive configuration requires unmounting \(count) active mount(s). Would you like to unmount all active mounts and save the new configuration?"
            let unmountSaveBtn = alert.addButton(withTitle: "Unmount All & Save")
            unmountSaveBtn.hasDestructiveAction = false
            alert.addButton(withTitle: "Cancel")

            let proceed: (NSApplication.ModalResponse) -> Void = { [weak self] response in
                guard let self = self, response == .alertFirstButtonReturn else { return }
                Task { @MainActor [weak self] in
                    guard let self = self else { return }
                    let unmounted = await self.viewModel.unmountAllMounts()
                    guard unmounted else {
                        self.statusCallout.show("Failed to unmount all active mounts. Please resolve before switching Cloud Drive.", style: .error)
                        return
                    }
                    self.performSaveAndContinue(candidate: candidate)
                }
            }

            if let win = view.window {
                alert.beginSheetModal(for: win, completionHandler: proceed)
            } else {
                proceed(alert.runModal())
            }
            return
        }
        performSaveAndContinue(candidate: candidate)
    }

    private func performSaveAndContinue(candidate: CloudDriveConfig) {
        let targetChanged = (candidate.mode != viewModel.userConfig.cloudDrive.mode)
            || (candidate.provider != viewModel.userConfig.cloudDrive.provider)
            || (TarFSAppViewModel.effectiveNamespace(for: candidate) != TarFSAppViewModel.effectiveNamespace(for: viewModel.userConfig.cloudDrive))
            || (candidate.provider == "s3" && (candidate.s3Bucket != viewModel.userConfig.cloudDrive.s3Bucket || candidate.s3Endpoint != viewModel.userConfig.cloudDrive.s3Endpoint))
            || (viewModel.expandPath(candidate.syncFolderPath) != viewModel.expandPath(viewModel.userConfig.cloudDrive.syncFolderPath))
        applyUIToConfig()
        viewModel.saveUserConfig()
        if targetChanged {
            viewModel.clearSessionVaultDiscovery()
        }
        let s3Sec = s3SecretKeyField.stringValue
        let apiTok = oauthTokenField.stringValue
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            if self.viewModel.userConfig.cloudDrive.mode == .directApi {
                let (ok, msg) = await self.viewModel.configureCloudDriveOnDaemon(
                    s3SecretKey: s3Sec,
                    apiToken: apiTok
                )
                if !ok {
                    self.statusCallout.show("Saved locally, but daemon sync warned: \(msg)", style: .warning)
                    return
                }
                self.statusCallout.show("Connection successful! Ready to proceed.", style: .success)
            } else {
                self.statusCallout.show("Connection successful! Saved Cloud Drive configuration.", style: .success)
            }
            await self.viewModel.scanForVaults()
            self.isWizardActive = false
            self.applyWizardState()
            self.viewModel.onNavigateToSection?(.mountVaults)
        }
    }
}

// MARK: - 2. Mount Vaults Panel

@MainActor
final class MountVaultsPanelController: NSViewController {
    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()
    private let mountsStack = NSStackView()
    private let vaultsStack = NSStackView()
    private let summaryLabel = NSTextField(labelWithString: "")
    private var unmountAllBtn: NSButton?
    private var activeSheetController: NSWindowController?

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
            title: "Vaults & Mounts",
            iconName: "externaldrive.fill.badge.checkmark",
            iconColor: .systemBlue,
            helpTitle: "Vault Discovery, Unlock & Mounts",
            helpBody: """
            • Vaults in your configured Cloud Drive are discovered automatically. Use the corner refresh icon in Available Vaults to rescan, or use Vault Backup to import/restore external backup vaults.
            • 2-Step Unlock & Mount: Click Unlock… or Mount View… on a vault card to authenticate (Touch ID / Keychain, Passphrase, 1Password CLI, or Custom CLI) and configure mount backend (FSKit, File Provider, or Local Projection) plus Advanced Options.
            • Detached Mounts: If a previous mount closed unexpectedly or diverged from the cloud head, recovery actions appear under Active & Detached Mounts.
            """
        ))

        let newVaultBtn = PanelUI.primaryButton(title: "+ New Vault", target: self, action: #selector(newVaultTapped))
        let unmountBtn = NSButton(title: "Unmount All", target: self, action: #selector(unmountAllTapped))
        unmountBtn.bezelStyle = .rounded
        unmountBtn.isHidden = viewModel.activeMountedViews.isEmpty
        self.unmountAllBtn = unmountBtn

        let toolbar = NSStackView(views: [newVaultBtn, unmountBtn])
        toolbar.spacing = 8
        stack.addArrangedSubview(toolbar)

        summaryLabel.font = .systemFont(ofSize: 12)
        summaryLabel.textColor = .secondaryLabelColor
        summaryLabel.isSelectable = true
        stack.addArrangedSubview(summaryLabel)

        let mountsHeader = NSTextField(labelWithString: "Active & Detached Mounts")
        mountsHeader.font = .boldSystemFont(ofSize: 13)
        stack.addArrangedSubview(mountsHeader)

        mountsStack.orientation = .vertical
        mountsStack.alignment = .leading
        mountsStack.spacing = 10
        stack.addArrangedSubview(mountsStack)

        let vaultsHeader = NSTextField(labelWithString: "Available Vaults")
        vaultsHeader.font = .boldSystemFont(ofSize: 13)
        let rescanIconBtn = PanelUI.cornerIconButton(
            symbolName: "arrow.clockwise",
            tooltip: "Rescan Vaults",
            target: self,
            action: #selector(rescanTapped)
        )
        let vaultsHdrSpacer = NSView()
        vaultsHdrSpacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
        let vaultsHdrRow = NSStackView(views: [vaultsHeader, vaultsHdrSpacer, rescanIconBtn])
        vaultsHdrRow.orientation = .horizontal
        vaultsHdrRow.alignment = .centerY
        vaultsHdrRow.translatesAutoresizingMaskIntoConstraints = false
        stack.addArrangedSubview(vaultsHdrRow)
        vaultsHdrRow.widthAnchor.constraint(greaterThanOrEqualToConstant: 600).isActive = true

        vaultsStack.orientation = .vertical
        vaultsStack.alignment = .leading
        vaultsStack.spacing = 10
        stack.addArrangedSubview(vaultsStack)

        Publishers.CombineLatest3(viewModel.$discoveredVaults, viewModel.$detachedMounts, viewModel.$isBusy)
            .receive(on: RunLoop.main)
            .sink { [weak self] items, detached, _ in
                self?.unmountAllBtn?.isHidden = self?.viewModel.activeMountedViews.isEmpty ?? true
                self?.renderMountsAndVaults(vaults: items, detached: detached)
            }
            .store(in: &cancellables)

        viewModel.$pendingUnlockVaultDir
            .receive(on: RunLoop.main)
            .sink { [weak self] pendingDir in
                guard let self = self, let dir = pendingDir, !dir.isEmpty else { return }
                self.openPendingUnlockSheetIfReady(vaultDir: dir)
            }
            .store(in: &cancellables)
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        if let dir = viewModel.pendingUnlockVaultDir, !dir.isEmpty {
            openPendingUnlockSheetIfReady(vaultDir: dir)
        }
    }

    private func openPendingUnlockSheetIfReady(vaultDir: String) {
        guard let parentWindow = view.window else { return }
        let normTarget = viewModel.expandPath(vaultDir)
        let name = URL(fileURLWithPath: normTarget).lastPathComponent
        let item = viewModel.discoveredVaults.first(where: { viewModel.expandPath($0.vaultDir) == normTarget })
            ?? DiscoveredVaultItem(
                id: normTarget,
                vaultDir: normTarget,
                name: name,
                savedConfig: nil,
                liveVault: nil,
                mountedViews: []
            )
        viewModel.pendingUnlockVaultDir = nil
        let sheet = TarFSVaultAuthSheetController(viewModel: viewModel, vaultItem: item)
        activeSheetController = sheet
        if let sheetWin = sheet.window {
            parentWindow.beginSheet(sheetWin) { [weak self] _ in
                self?.activeSheetController = nil
            }
        }
    }

    private func renderMountsAndVaults(vaults items: [DiscoveredVaultItem], detached: [DetachedMountItem]) {
        for sub in mountsStack.arrangedSubviews {
            mountsStack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }
        for sub in vaultsStack.arrangedSubviews {
            vaultsStack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }
        let activeMounts = viewModel.activeMountedViews
        let baseSummary = "\(activeMounts.count) active mount(s) • \(detached.count) detached • \(items.count) vault(s)"
        if let activeOp = viewModel.activeOperation {
            summaryLabel.stringValue = "\(baseSummary) • \(activeOp)"
        } else {
            summaryLabel.stringValue = baseSummary
        }

        if activeMounts.isEmpty && detached.isEmpty {
            let empty = NSTextField(wrappingLabelWithString: "No active or detached mounts.")
            empty.textColor = .secondaryLabelColor
            mountsStack.addArrangedSubview(empty)
        } else {
            for mv in activeMounts {
                mountsStack.addArrangedSubview(buildActiveMountCard(mv))
            }
            for dm in detached {
                mountsStack.addArrangedSubview(buildDetachedMountCard(dm))
            }
        }

        if items.isEmpty {
            let empty = NSTextField(wrappingLabelWithString: "No TarFS vaults found yet. Click '+ New Vault' or 'Add Existing Vault…', or configure Cloud Drive.")
            empty.textColor = .secondaryLabelColor
            vaultsStack.addArrangedSubview(empty)
            return
        }

        for item in items {
            vaultsStack.addArrangedSubview(buildVaultCard(item))
        }
    }

    private func buildActiveMountCard(_ mv: DaemonViewSummary) -> NSView {
        let (box, cardStack) = PanelUI.card()
        let vaultName = viewModel.discoveredVaults.first(where: { $0.liveVault?.vaultId == mv.vaultId })?.name ?? mv.vaultId
        let headerRow = NSStackView()
        headerRow.spacing = 8
        headerRow.alignment = .centerY

        let titleLbl = NSTextField(labelWithString: "\(vaultName) / \(mv.viewName)")
        titleLbl.font = .boldSystemFont(ofSize: 14)
        headerRow.addArrangedSubview(titleLbl)
        headerRow.addArrangedSubview(PanelUI.badge("Mounted", color: .systemGreen))
        if mv.dirtyCount > 0 {
            headerRow.addArrangedSubview(PanelUI.badge("\(mv.dirtyCount) dirty", color: .systemYellow))
        }
        if mv.conflictCount > 0 {
            headerRow.addArrangedSubview(PanelUI.badge("\(mv.conflictCount) conflict(s)", color: .systemRed))
        }
        cardStack.addArrangedSubview(headerRow)

        let mp = mv.mountPoint ?? "-"
        let backendStr = mv.backend ?? "projection"
        let mpLbl = NSTextField(labelWithString: "Mount Point: \(mp)  (\(backendStr))")
        mpLbl.font = .systemFont(ofSize: 11)
        mpLbl.textColor = .secondaryLabelColor
        cardStack.addArrangedSubview(mpLbl)

        let actions = NSStackView()
        actions.spacing = 8

        let revealBtn = NSButton(title: "Reveal in Finder", target: self, action: #selector(revealVaultMount(_:)))
        revealBtn.bezelStyle = .rounded
        revealBtn.identifier = NSUserInterfaceItemIdentifier(mp)

        let mountActionId = "\(mv.vaultId)|\(mv.viewName)"
        let syncBtn = NSButton(title: "Sync Now", target: self, action: #selector(syncVaultMount(_:)))
        syncBtn.bezelStyle = .rounded
        syncBtn.identifier = NSUserInterfaceItemIdentifier(mountActionId)
        syncBtn.isEnabled = !viewModel.isBusy

        let unmountBtn = NSButton(title: "Unmount", target: self, action: #selector(unmountVaultMount(_:)))
        unmountBtn.bezelStyle = .rounded
        unmountBtn.identifier = NSUserInterfaceItemIdentifier(mountActionId)
        unmountBtn.isEnabled = !viewModel.isBusy

        actions.addArrangedSubview(revealBtn)
        actions.addArrangedSubview(syncBtn)
        actions.addArrangedSubview(unmountBtn)
        cardStack.addArrangedSubview(actions)
        return box
    }

    private func buildDetachedMountCard(_ dm: DetachedMountItem) -> NSView {
        let (box, cardStack) = PanelUI.card()
        let headerRow = NSStackView()
        headerRow.spacing = 8
        headerRow.alignment = .centerY

        let titleLbl = NSTextField(labelWithString: "\(dm.vaultName) / \(dm.viewName)")
        titleLbl.font = .boldSystemFont(ofSize: 14)
        headerRow.addArrangedSubview(titleLbl)
        headerRow.addArrangedSubview(PanelUI.badge("Detached", color: .systemOrange))
        if dm.locked {
            headerRow.addArrangedSubview(PanelUI.badge("Locked", color: .systemGray))
        }
        if dm.hasStash {
            headerRow.addArrangedSubview(PanelUI.badge("Encrypted Stash", color: .systemBlue))
        }
        if dm.dirtyCount > 0 {
            headerRow.addArrangedSubview(PanelUI.badge("\(dm.dirtyCount) dirty", color: .systemYellow))
        }
        let isDiverged = dm.reason.localizedCaseInsensitiveContains("diverged")
        if isDiverged {
            headerRow.addArrangedSubview(PanelUI.badge("Diverged", color: .systemRed))
        } else if dm.remoteHeadMissing {
            headerRow.addArrangedSubview(PanelUI.badge("Unpushed", color: .systemRed))
        }
        cardStack.addArrangedSubview(headerRow)

        let mpDesc = dm.mountPoint ?? "(no mount directory)"
        let infoLbl = NSTextField(labelWithString: "Mount Point: \(mpDesc)  •  \(dm.reason)")
        infoLbl.font = .systemFont(ofSize: 11)
        infoLbl.textColor = .secondaryLabelColor
        cardStack.addArrangedSubview(infoLbl)

        let actions = NSStackView()
        actions.spacing = 8

        let recoverBtn = NSButton(title: "Recover / Reattach", target: self, action: #selector(recoverDetachedTapped(_:)))
        recoverBtn.bezelStyle = .rounded
        recoverBtn.identifier = NSUserInterfaceItemIdentifier(dm.id)
        recoverBtn.isEnabled = !viewModel.isBusy

        if isDiverged {
            let mergeBtn = NSButton(title: "Merge Remote", target: self, action: #selector(mergeRemoteDetachedTapped(_:)))
            mergeBtn.bezelStyle = .rounded
            mergeBtn.identifier = NSUserInterfaceItemIdentifier(dm.id)
            mergeBtn.isEnabled = !viewModel.isBusy && !dm.locked
            actions.addArrangedSubview(mergeBtn)
        }

        let saveAsBtn = NSButton(title: "Save as New View…", target: self, action: #selector(saveDetachedAsNewViewTapped(_:)))
        saveAsBtn.bezelStyle = .rounded
        saveAsBtn.identifier = NSUserInterfaceItemIdentifier(dm.id)
        saveAsBtn.isEnabled = !viewModel.isBusy && !dm.locked

        let discardBtn = NSButton(title: "Discard & Clean", target: self, action: #selector(discardDetachedTapped(_:)))
        discardBtn.bezelStyle = .rounded
        discardBtn.identifier = NSUserInterfaceItemIdentifier(dm.id)
        discardBtn.isEnabled = !viewModel.isBusy && !dm.locked

        actions.addArrangedSubview(recoverBtn)
        actions.addArrangedSubview(saveAsBtn)
        actions.addArrangedSubview(discardBtn)
        cardStack.addArrangedSubview(actions)
        return box
    }

    private func buildVaultCard(_ item: DiscoveredVaultItem) -> NSView {
        let (box, cardStack) = PanelUI.card()
        let headerRow = NSStackView()
        headerRow.spacing = 8
        headerRow.alignment = .centerY

        let nameLbl = NSTextField(labelWithString: item.name)
        nameLbl.font = .boldSystemFont(ofSize: 14)
        headerRow.addArrangedSubview(nameLbl)

        if item.isUnlocked {
            headerRow.addArrangedSubview(PanelUI.badge("Unlocked", color: .systemGreen))
        } else {
            headerRow.addArrangedSubview(PanelUI.badge("Locked", color: .systemOrange))
        }
        if !item.mountedViews.isEmpty {
            headerRow.addArrangedSubview(PanelUI.badge("\(item.mountedViews.count) mounted", color: .systemBlue))
        }
        cardStack.addArrangedSubview(headerRow)

        let dirLbl = NSTextField(labelWithString: "Vault: \(item.vaultDir)")
        dirLbl.font = .systemFont(ofSize: 11)
        dirLbl.textColor = .secondaryLabelColor
        cardStack.addArrangedSubview(dirLbl)

        let actions = NSStackView()
        actions.spacing = 8

        let mountBtn = NSButton(title: item.isUnlocked ? "Mount View…" : "Unlock…", target: self, action: #selector(unlockAndMountTapped(_:)))
        mountBtn.bezelStyle = .rounded
        mountBtn.identifier = NSUserInterfaceItemIdentifier(item.vaultDir)
        mountBtn.isEnabled = !viewModel.isBusy
        actions.addArrangedSubview(mountBtn)

        cardStack.addArrangedSubview(actions)
        return box
    }

    @objc private func newVaultTapped() {
        guard let parentWindow = view.window else { return }
        let sheet = TarFSNewVaultSheetController(viewModel: viewModel)
        activeSheetController = sheet
        if let sheetWin = sheet.window {
            parentWindow.beginSheet(sheetWin) { [weak self] _ in
                self?.activeSheetController = nil
            }
        }
    }

    @objc private func addExistingVaultTapped() {
        guard let dir = viewModel.pickDirectory(title: "Select Existing TarFS Vault Directory") else { return }
        viewModel.addSessionVaultDir(dir)
    }

    @objc private func rescanTapped() {
        Task {
            await viewModel.refreshStatus()
            await viewModel.scanForVaults()
        }
    }

    @objc private func unmountAllTapped() {
        Task {
            if viewModel.userConfig.startup.requireTouchIdForMountEdits {
                let ok = await TarFSKeychainHelper.authenticateOwner(reason: "Unmount all TarFS vaults")
                guard ok else { return }
            }
            await viewModel.unmountAllMounts()
        }
    }

    @objc private func unlockAndMountTapped(_ sender: NSButton) {
        guard let dir = sender.identifier?.rawValue,
              let item = viewModel.discoveredVaults.first(where: { $0.vaultDir == dir }),
              let parentWindow = view.window else { return }
        let sheet = TarFSVaultAuthSheetController(viewModel: viewModel, vaultItem: item)
        activeSheetController = sheet
        if let sheetWin = sheet.window {
            parentWindow.beginSheet(sheetWin) { [weak self] _ in
                self?.activeSheetController = nil
            }
        }
    }

    @objc private func editMountTapped(_ sender: NSButton) {
        guard let dir = sender.identifier?.rawValue,
              let item = viewModel.discoveredVaults.first(where: { $0.vaultDir == dir }),
              let parentWindow = view.window else { return }
        Task { @MainActor [weak self] in
            guard let self = self else { return }
            if self.viewModel.userConfig.startup.requireTouchIdForMountEdits {
                let ok = await TarFSKeychainHelper.authenticateOwner(reason: "Edit mount configuration for \(item.name)")
                guard ok else { return }
            }
            let sheet = TarFSEditMountSheetController(viewModel: self.viewModel, vaultItem: item)
            self.activeSheetController = sheet
            if let sheetWin = sheet.window {
                parentWindow.beginSheet(sheetWin) { [weak self] _ in
                    self?.activeSheetController = nil
                }
            }
        }
    }

    @objc private func revealVaultMount(_ sender: NSButton) {
        if let path = sender.identifier?.rawValue {
            viewModel.revealInFinder(path)
        }
    }

    private func parseMountActionId(_ raw: String?) -> (vaultId: String?, viewName: String)? {
        guard let raw = raw, !raw.isEmpty else { return nil }
        let parts = raw.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false)
        if parts.count == 2 {
            let vid = String(parts[0])
            return (vid.isEmpty ? nil : vid, String(parts[1]))
        }
        return (nil, raw)
    }

    @objc private func syncVaultMount(_ sender: NSButton) {
        if let parsed = parseMountActionId(sender.identifier?.rawValue) {
            Task { await viewModel.syncMount(viewName: parsed.viewName, vaultId: parsed.vaultId) }
        }
    }

    @objc private func unmountVaultMount(_ sender: NSButton) {
        if let parsed = parseMountActionId(sender.identifier?.rawValue) {
            Task {
                if viewModel.userConfig.startup.requireTouchIdForMountEdits {
                    let ok = await TarFSKeychainHelper.authenticateOwner(reason: "Unmount '\(parsed.viewName)'")
                    guard ok else { return }
                }
                await viewModel.unmountView(viewName: parsed.viewName, vaultId: parsed.vaultId)
            }
        }
    }

    @objc private func recoverDetachedTapped(_ sender: NSButton) {
        guard let dmId = sender.identifier?.rawValue,
              let dm = viewModel.detachedMounts.first(where: { $0.id == dmId }),
              let parentWindow = view.window else { return }
        if let vaultItem = viewModel.discoveredVaults.first(where: { $0.vaultDir == dm.vaultDir || $0.liveVault?.vaultId == dm.vaultId }) {
            let sheet = TarFSVaultAuthSheetController(
                viewModel: viewModel,
                vaultItem: vaultItem,
                preselectedView: dm.viewName,
                preselectedMountPoint: dm.mountPoint
            )
            parentWindow.beginSheet(sheet.window!) { _ in _ = sheet }
        }
    }

    @objc private func mergeRemoteDetachedTapped(_ sender: NSButton) {
        guard let id = sender.identifier?.rawValue,
              let dm = viewModel.detachedMounts.first(where: { $0.id == id }) else { return }
        Task { await self.viewModel.mergeRemoteForView(viewName: dm.viewName, vaultId: dm.vaultId) }
    }

    @objc private func saveDetachedAsNewViewTapped(_ sender: NSButton) {
        guard let dmId = sender.identifier?.rawValue,
              let dm = viewModel.detachedMounts.first(where: { $0.id == dmId }),
              let parentWindow = view.window else { return }
        let alert = NSAlert()
        alert.messageText = "Save Detached Work as New View"
        alert.informativeText = "Create a new view in '\(dm.vaultName)' preserving edits from '\(dm.viewName)'."
        alert.addButton(withTitle: "Save & Push")
        alert.addButton(withTitle: "Cancel")
        let input = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        input.stringValue = "\(dm.viewName)-recovered"
        alert.accessoryView = input
        alert.beginSheetModal(for: parentWindow) { [weak self] resp in
            guard let self = self, resp == .alertFirstButtonReturn else { return }
            let newName = input.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !newName.isEmpty else { return }
            Task { await self.viewModel.recoverDetachedAsNewView(dm, newViewName: newName) }
        }
    }

    @objc private func discardDetachedTapped(_ sender: NSButton) {
        guard let dmId = sender.identifier?.rawValue,
              let dm = viewModel.detachedMounts.first(where: { $0.id == dmId }),
              let parentWindow = view.window else { return }
        let alert = NSAlert()
        alert.messageText = "Discard Detached Mount State?"
        alert.informativeText = "This will permanently delete uncommitted local files/stash for '\(dm.vaultName)/\(dm.viewName)'."
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Discard & Clean")
        alert.addButton(withTitle: "Cancel")
        alert.beginSheetModal(for: parentWindow) { [weak self] resp in
            guard let self = self, resp == .alertFirstButtonReturn else { return }
            Task { await self.viewModel.discardDetachedMount(dm) }
        }
    }
}

// MARK: - 3. Views & Snapshots Panel

@MainActor
final class VaultViewSelection: NSObject {
    let vaultId: String
    let viewName: String
    init(vaultId: String, viewName: String) {
        self.vaultId = vaultId
        self.viewName = viewName
    }
}

@MainActor
enum VaultSelectorHelper {
    static func activeViewName(forVaultId vaultId: String?, viewModel: TarFSAppViewModel) -> String {
        let current = viewModel.selectedViewName
        if let vid = vaultId,
           let item = viewModel.discoveredVaults.first(where: { $0.liveVault?.vaultId == vid }) {
            let validNames = Set(
                item.mountedViews.map { $0.viewName }
                    + viewModel.views.filter { $0.vaultId == vid }.map { $0.viewName }
            )
            if !current.isEmpty && (validNames.isEmpty || validNames.contains(current)) {
                return current
            }
            return item.mountedViews.first?.viewName ?? item.savedConfig?.activeView ?? "main"
        }
        return current.isEmpty ? "main" : current
    }

    static func selectedTarget(from popup: NSPopUpButton, viewModel: TarFSAppViewModel) -> (vaultId: String, viewName: String)? {
        if let sel = popup.selectedItem?.representedObject as? VaultViewSelection {
            return (sel.vaultId, sel.viewName)
        }
        if let vid = viewModel.selectedVaultId {
            return (vid, activeViewName(forVaultId: vid, viewModel: viewModel))
        }
        return nil
    }

    static func applySelection(from popup: NSPopUpButton, viewModel: TarFSAppViewModel) -> (vaultId: String, viewName: String)? {
        guard let sel = popup.selectedItem?.representedObject as? VaultViewSelection else {
            return nil
        }
        viewModel.selectedVaultId = sel.vaultId
        viewModel.selectedViewName = sel.viewName
        return (sel.vaultId, sel.viewName)
    }

    static func syncVaultPopup(_ popup: NSPopUpButton, viewModel: TarFSAppViewModel) {
        popup.removeAllItems()
        let vaults = viewModel.selectableMountedVaults
        if vaults.isEmpty {
            popup.addItem(withTitle: "(No mounted vaults)")
            popup.isEnabled = false
            return
        }
        popup.isEnabled = true
        for item in vaults {
            guard let vid = item.liveVault?.vaultId else { continue }
            if !item.mountedViews.isEmpty {
                for mv in item.mountedViews {
                    popup.addItem(withTitle: "\(item.name) (\(mv.viewName))")
                    popup.lastItem?.representedObject = VaultViewSelection(vaultId: vid, viewName: mv.viewName)
                }
            } else {
                let fallbackView = item.savedConfig?.activeView ?? "main"
                popup.addItem(withTitle: "\(item.name) (unlocked · \(fallbackView))")
                popup.lastItem?.representedObject = VaultViewSelection(vaultId: vid, viewName: fallbackView)
            }
        }
        guard popup.numberOfItems > 0 else {
            popup.addItem(withTitle: "(No mounted vaults)")
            popup.isEnabled = false
            return
        }

        let targetId = viewModel.selectedVaultId
        let targetView = viewModel.selectedViewName
        if let targetId = targetId,
           let exactIdx = popup.itemArray.firstIndex(where: {
               guard let s = $0.representedObject as? VaultViewSelection else { return false }
               return s.vaultId == targetId && s.viewName == targetView
           }) {
            popup.selectItem(at: exactIdx)
        } else if let targetId = targetId,
                  let vaultIdx = popup.itemArray.firstIndex(where: {
                      ($0.representedObject as? VaultViewSelection)?.vaultId == targetId
                  }),
                  let sel = popup.item(at: vaultIdx)?.representedObject as? VaultViewSelection {
            popup.selectItem(at: vaultIdx)
            viewModel.selectedVaultId = sel.vaultId
            viewModel.selectedViewName = sel.viewName
        } else if let sel = popup.item(at: 0)?.representedObject as? VaultViewSelection {
            popup.selectItem(at: 0)
            viewModel.selectedVaultId = sel.vaultId
            viewModel.selectedViewName = sel.viewName
        }
    }

    static func filteredViewNames(from list: [DaemonViewSummary], vaultId: String?) -> [String] {
        let filtered = list.filter { vaultId == nil || $0.vaultId == vaultId }
        return filtered.isEmpty ? ["main"] : filtered.map { $0.viewName }
    }
}

@MainActor
final class ViewsSnapshotsPanelController: NSViewController {
    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()

    private let workspaceStack = NSStackView()
    private let unmountedPromptLabel = NSTextField(wrappingLabelWithString: "No active mounted views. Mount a vault in Vaults & Mounts to inspect changes and upload snapshots.")
    private let vaultPopup = NSPopUpButton()
    private let dirtyCountBadge = PanelUI.badge("Clean", color: .secondaryLabelColor)
    private lazy var syncRefreshIconBtn = PanelUI.cornerIconButton(
        symbolName: "arrow.clockwise",
        tooltip: "Sync Mount & Refresh Dirty List",
        target: self,
        action: #selector(syncMountTapped)
    )
    private let dirtyListView = NSTextView()
    private let snapshotLabelField = NSTextField()
    private lazy var snapUploadBtn = PanelUI.primaryButton(
        title: "Snapshot & Upload to Cloud",
        target: self,
        action: #selector(syncAndSnapshotTapped)
    )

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
            title: "Staging & Upload",
            iconName: "camera.viewfinder",
            iconColor: .systemBlue,
            helpTitle: "Staging & Cloud Snapshot Upload",
            helpBody: """
            • Copy-on-Write (upper/) Staging: Edits made inside a mounted TarFS view are staged locally in encrypted Copy-on-Write space until committed.
            • Sync & Refresh: Click the corner refresh icon in Dirty Staging to reconcile local mount changes and refresh the modified file list.
            • Snapshot & Upload: Packages dirty changes into an immutable encrypted .tar delta layer + .idx.enc index, updates the view head, and uploads to Cloud Drive with durability verification.
            """
        ))

        unmountedPromptLabel.font = .systemFont(ofSize: 12, weight: .medium)
        unmountedPromptLabel.textColor = .systemOrange
        unmountedPromptLabel.isSelectable = true
        unmountedPromptLabel.isHidden = true
        stack.addArrangedSubview(unmountedPromptLabel)

        workspaceStack.orientation = .vertical
        workspaceStack.alignment = .leading
        workspaceStack.spacing = 14
        stack.addArrangedSubview(workspaceStack)

        vaultPopup.target = self
        vaultPopup.action = #selector(vaultSelectionChanged)
        vaultPopup.widthAnchor.constraint(equalToConstant: 260).isActive = true
        workspaceStack.addArrangedSubview(PanelUI.labeledRow("Mounted View:", control: vaultPopup, width: 110))

        // Dirty Staging Card
        let (stageBox, stageStack) = PanelUI.cardWithHeader(
            title: "Dirty Staging",
            trailingViews: [dirtyCountBadge, syncRefreshIconBtn]
        )
        let dirtyScroll = PanelUI.makeScrollableTextView(dirtyListView, width: 560, height: 160)
        stageStack.addArrangedSubview(dirtyScroll)

        snapshotLabelField.placeholderString = "Snapshot label (optional)"
        snapshotLabelField.widthAnchor.constraint(equalToConstant: 340).isActive = true
        stageStack.addArrangedSubview(PanelUI.labeledRow("Label Snapshot:", control: snapshotLabelField))

        let opSpinner = NSProgressIndicator()
        opSpinner.style = .spinning
        opSpinner.controlSize = .small
        opSpinner.isDisplayedWhenStopped = false
        let opStatusLabel = NSTextField(labelWithString: "")
        opStatusLabel.font = .systemFont(ofSize: 11)
        opStatusLabel.textColor = .secondaryLabelColor
        opStatusLabel.isSelectable = true
        let actionRow = NSStackView(views: [snapUploadBtn, opSpinner, opStatusLabel])
        actionRow.alignment = .centerY
        actionRow.spacing = 8
        stageStack.addArrangedSubview(actionRow)
        workspaceStack.addArrangedSubview(stageBox)

        Publishers.CombineLatest4(viewModel.$isBusy, viewModel.$activeOperation, viewModel.$discoveredVaults, viewModel.$dirtyEntries)
            .receive(on: RunLoop.main)
            .sink { [weak self] busy, activeOp, _, entries in
                guard let self = self else { return }
                let hasMount = !self.viewModel.activeMountedViews.isEmpty
                self.unmountedPromptLabel.isHidden = hasMount
                self.workspaceStack.alphaValue = hasMount ? 1.0 : 0.45
                self.vaultPopup.isEnabled = hasMount && !busy
                self.syncRefreshIconBtn.isEnabled = hasMount && !busy
                self.snapshotLabelField.isEnabled = hasMount && !busy
                self.snapUploadBtn.isEnabled = hasMount && !busy && !entries.isEmpty
                self.snapUploadBtn.bezelColor = (hasMount && !entries.isEmpty) ? .controlAccentColor : nil
                if busy {
                    opSpinner.startAnimation(nil)
                    opStatusLabel.stringValue = activeOp ?? "Operation in progress…"
                } else {
                    opSpinner.stopAnimation(nil)
                    opStatusLabel.stringValue = ""
                }
            }
            .store(in: &cancellables)

        Publishers.CombineLatest3(viewModel.$discoveredVaults, viewModel.$selectedVaultId, viewModel.$views)
            .receive(on: RunLoop.main)
            .sink { [weak self] _, _, _ in
                guard let self = self else { return }
                VaultSelectorHelper.syncVaultPopup(self.vaultPopup, viewModel: self.viewModel)
            }
            .store(in: &cancellables)

        viewModel.$dirtyEntries
            .receive(on: RunLoop.main)
            .sink { [weak self] entries in
                self?.renderDirty(entries)
            }
            .store(in: &cancellables)
    }

    override func viewWillAppear() {
        super.viewWillAppear()
        VaultSelectorHelper.syncVaultPopup(vaultPopup, viewModel: viewModel)
        let activeView = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        Task { await viewModel.loadDirty(viewName: activeView, vaultId: viewModel.selectedVaultId) }
    }

    @objc private func vaultSelectionChanged() {
        if let target = VaultSelectorHelper.applySelection(from: vaultPopup, viewModel: viewModel) {
            Task { await viewModel.loadDirty(viewName: target.viewName, vaultId: target.vaultId) }
        }
    }

    private func renderDirty(_ entries: [DirtyEntryItem]) {
        if entries.isEmpty {
            dirtyCountBadge.stringValue = "  Clean  "
            dirtyCountBadge.textColor = .secondaryLabelColor
            dirtyCountBadge.layer?.backgroundColor = NSColor.secondaryLabelColor.withAlphaComponent(0.14).cgColor
            dirtyListView.string = "(Working staging area is clean)"
        } else {
            dirtyCountBadge.stringValue = "  \(entries.count) modified  "
            dirtyCountBadge.textColor = .systemOrange
            dirtyCountBadge.layer?.backgroundColor = NSColor.systemOrange.withAlphaComponent(0.14).cgColor
            dirtyListView.string = entries.map { "[\($0.status.uppercased())] \($0.path)" }.joined(separator: "\n")
        }
    }

    @objc private func syncMountTapped() {
        let activeView = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        Task { await viewModel.syncMount(viewName: activeView, vaultId: viewModel.selectedVaultId) }
    }

    @objc private func syncAndSnapshotTapped() {
        let msg = snapshotLabelField.stringValue
        let activeView = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        Task { await viewModel.syncAndSnapshot(viewName: activeView, message: msg, force: false, vaultId: viewModel.selectedVaultId) }
    }
}

// MARK: - 4. Merge & Conflicts Panel

@MainActor
final class MergeConflictsPanelController: NSViewController {
    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()

    private let workspaceStack = NSStackView()
    private let unmountedPromptLabel = NSTextField(wrappingLabelWithString: "No active mounted views. Mount a vault in Vaults & Mounts to merge views and resolve conflicts.")
    private let vaultPopup = NSPopUpButton()
    private let sourceViewPopup = NSPopUpButton()
    private let strategyPopup = NSPopUpButton()
    private let conflictsStack = NSStackView()
    private lazy var refreshIconBtn = PanelUI.cornerIconButton(
        symbolName: "arrow.clockwise",
        tooltip: "Refresh Views & Conflicts",
        target: self,
        action: #selector(refreshConflictsTapped)
    )
    private lazy var mergeBtn = PanelUI.primaryButton(title: "Run 3-Way Merge", target: self, action: #selector(runMergeTapped))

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
            title: "Merge & Conflicts",
            iconName: "arrow.triangle.merge",
            iconColor: .systemBlue,
            helpTitle: "3-Way LCA DAG Merge & Conflicts",
            helpBody: """
            • Lowest Common Ancestor (LCA) 3-Way Merge: Compares the target mounted view and source view against their common ancestor layer in the DAG.
            • Conflict Strategies: Choose manual (inspect & resolve each conflict below or in .tarfs/merge/), local, incoming, both, or newer.
            • Resolution: Use Keep Local, Keep Incoming, Keep Both, or Reveal in Finder on individual conflict cards.
            """
        ))

        unmountedPromptLabel.font = .systemFont(ofSize: 12, weight: .medium)
        unmountedPromptLabel.textColor = .systemOrange
        unmountedPromptLabel.isSelectable = true
        unmountedPromptLabel.isHidden = true
        stack.addArrangedSubview(unmountedPromptLabel)

        workspaceStack.orientation = .vertical
        workspaceStack.alignment = .leading
        workspaceStack.spacing = 14
        stack.addArrangedSubview(workspaceStack)

        let (mergeBox, mergeStack) = PanelUI.cardWithHeader(
            title: "3-Way View Merge",
            trailingViews: [refreshIconBtn]
        )
        vaultPopup.target = self
        vaultPopup.action = #selector(vaultSelectionChanged)
        vaultPopup.widthAnchor.constraint(equalToConstant: 240).isActive = true
        sourceViewPopup.widthAnchor.constraint(equalToConstant: 180).isActive = true
        strategyPopup.addItems(withTitles: ["manual", "local", "incoming", "both", "newer"])
        strategyPopup.widthAnchor.constraint(equalToConstant: 160).isActive = true

        mergeStack.addArrangedSubview(PanelUI.labeledRow("Target Mounted View:", control: vaultPopup, width: 150))
        mergeStack.addArrangedSubview(PanelUI.labeledRow("Source View:", control: sourceViewPopup, width: 150))
        mergeStack.addArrangedSubview(PanelUI.labeledRow("Conflict Strategy:", control: strategyPopup, width: 150))

        mergeStack.addArrangedSubview(mergeBtn)
        workspaceStack.addArrangedSubview(mergeBox)

        let conflictsHdr = NSTextField(labelWithString: "Conflict Resolver")
        conflictsHdr.font = .boldSystemFont(ofSize: 14)
        workspaceStack.addArrangedSubview(conflictsHdr)

        conflictsStack.orientation = .vertical
        conflictsStack.alignment = .leading
        conflictsStack.spacing = 10
        workspaceStack.addArrangedSubview(conflictsStack)

        Publishers.CombineLatest4(viewModel.$discoveredVaults, viewModel.$selectedVaultId, viewModel.$views, viewModel.$isBusy)
            .receive(on: RunLoop.main)
            .sink { [weak self] _, _, list, busy in
                guard let self = self else { return }
                let hasMount = !self.viewModel.activeMountedViews.isEmpty
                self.unmountedPromptLabel.isHidden = hasMount
                self.workspaceStack.alphaValue = hasMount ? 1.0 : 0.45
                VaultSelectorHelper.syncVaultPopup(self.vaultPopup, viewModel: self.viewModel)
                self.syncPopups(list)
                self.vaultPopup.isEnabled = hasMount && !busy
                self.sourceViewPopup.isEnabled = hasMount && !busy
                self.strategyPopup.isEnabled = hasMount && !busy
                self.refreshIconBtn.isEnabled = hasMount && !busy
                self.mergeBtn.isEnabled = hasMount && !busy
            }
            .store(in: &cancellables)

        viewModel.$conflicts
            .receive(on: RunLoop.main)
            .sink { [weak self] items in
                self?.renderConflicts(items)
            }
            .store(in: &cancellables)
    }

    override func viewWillAppear() {
        super.viewWillAppear()
        VaultSelectorHelper.syncVaultPopup(vaultPopup, viewModel: viewModel)
        syncPopups(viewModel.views)
        let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        Task { await viewModel.loadConflicts(viewName: target, vaultId: viewModel.selectedVaultId) }
    }

    private func syncPopups(_ list: [DaemonViewSummary]) {
        let names = VaultSelectorHelper.filteredViewNames(from: list, vaultId: viewModel.selectedVaultId)
        let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        sourceViewPopup.removeAllItems()
        sourceViewPopup.addItems(withTitles: names)
        if let otherIdx = names.firstIndex(where: { $0 != target }) {
            sourceViewPopup.selectItem(at: otherIdx)
        }
    }

    @objc private func vaultSelectionChanged() {
        if let target = VaultSelectorHelper.applySelection(from: vaultPopup, viewModel: viewModel) {
            syncPopups(viewModel.views)
            Task { await viewModel.loadConflicts(viewName: target.viewName, vaultId: target.vaultId) }
        }
    }

    private func renderConflicts(_ items: [ConflictEntryItem]) {
        for sub in conflictsStack.arrangedSubviews {
            conflictsStack.removeArrangedSubview(sub)
            sub.removeFromSuperview()
        }
        if items.isEmpty {
            let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
            let clean = NSTextField(labelWithString: "No unresolved conflicts on '\(target)'.")
            clean.textColor = .secondaryLabelColor
            conflictsStack.addArrangedSubview(clean)
            return
        }
        for c in items {
            let (box, card) = PanelUI.card()
            let pathLbl = NSTextField(labelWithString: c.path)
            pathLbl.font = .boldSystemFont(ofSize: 13)
            card.addArrangedSubview(pathLbl)

            let diffLbl = NSTextField(labelWithString: "Local: \(c.localSummary)   |   Incoming: \(c.incomingSummary)")
            diffLbl.font = .systemFont(ofSize: 11)
            diffLbl.textColor = .secondaryLabelColor
            card.addArrangedSubview(diffLbl)

            let keepLocal = NSButton(title: "Keep Local", target: self, action: #selector(resolveLocal(_:)))
            keepLocal.bezelStyle = .rounded
            keepLocal.identifier = NSUserInterfaceItemIdentifier(c.path)

            let keepIncoming = NSButton(title: "Keep Incoming", target: self, action: #selector(resolveIncoming(_:)))
            keepIncoming.bezelStyle = .rounded
            keepIncoming.identifier = NSUserInterfaceItemIdentifier(c.path)

            let keepBoth = NSButton(title: "Keep Both", target: self, action: #selector(resolveBoth(_:)))
            keepBoth.bezelStyle = .rounded
            keepBoth.identifier = NSUserInterfaceItemIdentifier(c.path)

            let revealBtn = NSButton(title: "Reveal in Finder", target: self, action: #selector(revealConflict(_:)))
            revealBtn.bezelStyle = .rounded
            revealBtn.identifier = NSUserInterfaceItemIdentifier(c.path)

            card.addArrangedSubview(NSStackView(views: [keepLocal, keepIncoming, keepBoth, revealBtn]))
            conflictsStack.addArrangedSubview(box)
        }
    }

    @objc private func runMergeTapped() {
        let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        let source = sourceViewPopup.selectedItem?.title ?? "main"
        let strategy = strategyPopup.selectedItem?.title ?? "manual"
        Task { await viewModel.mergeView(targetView: target, sourceView: source, strategy: strategy, vaultId: viewModel.selectedVaultId) }
    }

    @objc private func refreshConflictsTapped() {
        let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        Task { await viewModel.loadConflicts(viewName: target, vaultId: viewModel.selectedVaultId) }
    }

    @objc private func resolveLocal(_ sender: NSButton) {
        if let path = sender.identifier?.rawValue {
            let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
            Task { await viewModel.resolveConflict(viewName: target, path: path, strategy: "local", vaultId: viewModel.selectedVaultId) }
        }
    }

    @objc private func resolveIncoming(_ sender: NSButton) {
        if let path = sender.identifier?.rawValue {
            let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
            Task { await viewModel.resolveConflict(viewName: target, path: path, strategy: "incoming", vaultId: viewModel.selectedVaultId) }
        }
    }

    @objc private func resolveBoth(_ sender: NSButton) {
        if let path = sender.identifier?.rawValue {
            let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
            Task { await viewModel.resolveConflict(viewName: target, path: path, strategy: "both", vaultId: viewModel.selectedVaultId) }
        }
    }

    @objc private func revealConflict(_ sender: NSButton) {
        guard let rel = sender.identifier?.rawValue else { return }
        let target = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        if let mp = viewModel.views.first(where: {
            $0.viewName == target && (viewModel.selectedVaultId == nil || $0.vaultId == viewModel.selectedVaultId)
        })?.mountPoint {
            let full = (mp as NSString).appendingPathComponent(rel)
            viewModel.revealInFinder(full)
        }
    }
}

// MARK: - 5. History & Compaction Panel

@MainActor
final class HistoryCompactionPanelController: NSViewController, NSTableViewDataSource, NSTableViewDelegate {
    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()
    private let workspaceStack = NSStackView()
    private let unmountedPromptLabel = NSTextField(wrappingLabelWithString: "No unlocked or mounted vaults. Unlock or mount a vault in Vaults & Mounts to inspect snapshots and branch views.")
    private let vaultPopup = NSPopUpButton()
    private let tableView = NSTableView()
    private var displayedLayers: [LayerEntryItem] = []
    private lazy var refreshIconBtn = PanelUI.cornerIconButton(
        symbolName: "arrow.clockwise",
        tooltip: "Refresh Layer History",
        target: self,
        action: #selector(loadLayersTapped)
    )
    private let compactBtn = NSButton(title: "Compact Selected Layers", target: nil, action: nil)
    private let snapshotPopup = NSPopUpButton()
    private let cloneNameField = NSTextField()
    private let cloneBtn = NSButton(title: "+ Clone View", target: nil, action: nil)

    private static let isoParser: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let isoFallbackParser = ISO8601DateFormatter()
    private static let displayDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .short
        f.timeStyle = .medium
        return f
    }()
    private static let byteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .file
        return f
    }()
    private let deleteViewPopup = NSPopUpButton()
    private let deleteViewBtn = NSButton(title: "Delete View…", target: nil, action: nil)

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
            title: "Snapshots & Views",
            iconName: "clock.arrow.circlepath",
            iconColor: .systemBlue,
            helpTitle: "Immutable Layer DAG, View Cloning & Compaction",
            helpBody: """
            • Layer DAG Timeline: Displays immutable encrypted delta layers for the selected view. Click a row to pre-select it for cloning.
            • Zero-Re-Encryption Compaction: Select a contiguous chain of layers and click Compact Selected to fold deltas into a single layer without re-encrypting file blobs.
            • Branch Views: Clone a new independent Copy-on-Write view from any historical snapshot, or delete an unmounted view.
            • Local Cache Maintenance: Clean Local Cache is located in Extensions & Diagnostics and Settings → Daemon & Network.
            """
        ))

        unmountedPromptLabel.font = .systemFont(ofSize: 12, weight: .medium)
        unmountedPromptLabel.textColor = .systemOrange
        unmountedPromptLabel.isSelectable = true
        unmountedPromptLabel.isHidden = true
        stack.addArrangedSubview(unmountedPromptLabel)

        workspaceStack.orientation = .vertical
        workspaceStack.alignment = .leading
        workspaceStack.spacing = 14
        stack.addArrangedSubview(workspaceStack)

        vaultPopup.target = self
        vaultPopup.action = #selector(vaultSelectionChanged)
        vaultPopup.widthAnchor.constraint(equalToConstant: 240).isActive = true

        let (box, card) = PanelUI.cardWithHeader(
            title: "Layer DAG Timeline",
            trailingViews: [vaultPopup, refreshIconBtn]
        )

        configureTableView()
        let tableScroll = NSScrollView()
        tableScroll.hasVerticalScroller = true
        tableScroll.hasHorizontalScroller = true
        tableScroll.borderType = .bezelBorder
        tableScroll.documentView = tableView
        tableScroll.translatesAutoresizingMaskIntoConstraints = false
        tableScroll.widthAnchor.constraint(greaterThanOrEqualToConstant: 640).isActive = true
        tableScroll.heightAnchor.constraint(equalToConstant: 240).isActive = true
        card.addArrangedSubview(tableScroll)

        compactBtn.target = self
        compactBtn.action = #selector(compactTapped)
        compactBtn.bezelStyle = .rounded
        compactBtn.isEnabled = false
        card.addArrangedSubview(compactBtn)
        workspaceStack.addArrangedSubview(box)

        let (cloneBox, cloneCard) = PanelUI.card(title: "Branch Views (Clone & Delete)")
        let cloneHdr = NSTextField(labelWithString: "Clone View")
        cloneHdr.font = .boldSystemFont(ofSize: 12.5)
        cloneCard.addArrangedSubview(cloneHdr)
        snapshotPopup.widthAnchor.constraint(equalToConstant: 320).isActive = true
        cloneCard.addArrangedSubview(PanelUI.labeledRow("From Snapshot:", control: snapshotPopup))
        cloneNameField.placeholderString = "feature-view"
        cloneNameField.widthAnchor.constraint(equalToConstant: 200).isActive = true
        cloneBtn.target = self
        cloneBtn.action = #selector(cloneFromSnapshotTapped)
        cloneBtn.bezelStyle = .rounded
        cloneCard.addArrangedSubview(PanelUI.labeledRow("New View Name:", control: NSStackView(views: [cloneNameField, cloneBtn])))

        let branchDivider = NSBox()
        branchDivider.boxType = .separator
        cloneCard.addArrangedSubview(branchDivider)
        branchDivider.widthAnchor.constraint(equalTo: cloneCard.widthAnchor, constant: -36).isActive = true

        let deleteHdr = NSTextField(labelWithString: "Delete Unmounted View")
        deleteHdr.font = .boldSystemFont(ofSize: 12.5)
        cloneCard.addArrangedSubview(deleteHdr)
        deleteViewPopup.widthAnchor.constraint(equalToConstant: 200).isActive = true
        deleteViewBtn.target = self
        deleteViewBtn.action = #selector(deleteViewTapped)
        deleteViewBtn.bezelStyle = .rounded
        cloneCard.addArrangedSubview(PanelUI.labeledRow("Unmounted View:", control: NSStackView(views: [deleteViewPopup, deleteViewBtn])))
        workspaceStack.addArrangedSubview(cloneBox)

        Publishers.CombineLatest4(viewModel.$discoveredVaults, viewModel.$selectedVaultId, viewModel.$views, viewModel.$isBusy)
            .receive(on: RunLoop.main)
            .sink { [weak self] _, _, _, busy in
                guard let self = self else { return }
                let hasVault = !self.viewModel.selectableMountedVaults.isEmpty
                self.unmountedPromptLabel.isHidden = hasVault
                self.workspaceStack.alphaValue = hasVault ? 1.0 : 0.45
                VaultSelectorHelper.syncVaultPopup(self.vaultPopup, viewModel: self.viewModel)
                self.syncDeleteViewPopup()
                self.vaultPopup.isEnabled = hasVault && !busy
                self.refreshIconBtn.isEnabled = hasVault && !busy
                self.snapshotPopup.isEnabled = hasVault && !busy
                self.cloneNameField.isEnabled = hasVault && !busy
                self.cloneBtn.isEnabled = hasVault && !busy
                self.updateCompactButtonState()
            }
            .store(in: &cancellables)

        viewModel.$layers
            .receive(on: RunLoop.main)
            .sink { [weak self] layers in
                self?.renderLayers(layers)
            }
            .store(in: &cancellables)
    }

    private func configureTableView() {
        let columns: [(id: String, title: String, width: CGFloat)] = [
            ("date", "Date & Time", 140),
            ("view", "View", 85),
            ("label", "Label", 130),
            ("entries", "Entries", 60),
            ("size", "Size", 75),
            ("name", "Name", 155),
            ("parent", "Parent", 155),
        ]
        for spec in columns {
            let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier(spec.id))
            col.title = spec.title
            col.width = spec.width
            col.minWidth = 50
            col.sortDescriptorPrototype = NSSortDescriptor(key: spec.id, ascending: spec.id != "date")
            tableView.addTableColumn(col)
        }
        tableView.allowsMultipleSelection = true
        tableView.usesAlternatingRowBackgroundColors = true
        tableView.allowsColumnResizing = true
        tableView.rowHeight = 22
        tableView.dataSource = self
        tableView.delegate = self
    }

    override func viewWillAppear() {
        super.viewWillAppear()
        VaultSelectorHelper.syncVaultPopup(vaultPopup, viewModel: viewModel)
        let v = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        Task { await viewModel.loadLayers(viewName: v, vaultId: viewModel.selectedVaultId) }
    }

    private func renderLayers(_ items: [LayerEntryItem]) {
        snapshotPopup.removeAllItems()
        snapshotPopup.addItem(withTitle: "(Latest Head)")
        snapshotPopup.lastItem?.representedObject = ""
        for item in items {
            let suffix = item.label.isEmpty ? "\(item.entryCount) entries" : item.label
            snapshotPopup.addItem(withTitle: "\(item.layerId) (\(suffix))")
            snapshotPopup.lastItem?.representedObject = item.layerId
        }
        displayedLayers = items
        applySortDescriptors()
        tableView.deselectAll(nil)
        tableView.reloadData()
        updateCompactButtonState()
    }

    private func applySortDescriptors() {
        guard let descriptor = tableView.sortDescriptors.first, let key = descriptor.key else {
            return
        }
        let asc = descriptor.ascending
        displayedLayers.sort { a, b in
            let ordered: ComparisonResult
            switch key {
            case "date":
                ordered = a.createdAt.compare(b.createdAt)
            case "view":
                ordered = a.headViews.joined(separator: ", ").localizedStandardCompare(b.headViews.joined(separator: ", "))
            case "label":
                ordered = a.label.localizedStandardCompare(b.label)
            case "entries":
                ordered = a.entryCount == b.entryCount ? .orderedSame : (a.entryCount < b.entryCount ? .orderedAscending : .orderedDescending)
            case "size":
                let sa = a.tarSize ?? 0
                let sb = b.tarSize ?? 0
                ordered = sa == sb ? .orderedSame : (sa < sb ? .orderedAscending : .orderedDescending)
            case "name":
                ordered = a.layerId.localizedStandardCompare(b.layerId)
            case "parent":
                ordered = a.parentId.localizedStandardCompare(b.parentId)
            default:
                ordered = .orderedSame
            }
            if ordered == .orderedSame {
                return a.layerId < b.layerId
            }
            return asc ? (ordered == .orderedAscending) : (ordered == .orderedDescending)
        }
    }

    private func formattedDate(_ iso: String) -> String {
        if let d = Self.isoParser.date(from: iso) ?? Self.isoFallbackParser.date(from: iso) {
            return Self.displayDateFormatter.string(from: d)
        }
        return iso
    }

    private func updateCompactButtonState() {
        let hasVault = !viewModel.selectableMountedVaults.isEmpty
        let busy = viewModel.isBusy
        let count = tableView.selectedRowIndexes.count
        compactBtn.isEnabled = hasVault && !busy && count > 0
        compactBtn.title = count > 0 ? "Compact Selected (\(count))" : "Compact Selected Layers"
        refreshIconBtn.isEnabled = hasVault && !busy
        cloneBtn.isEnabled = hasVault && !busy
        vaultPopup.isEnabled = hasVault && !busy
        snapshotPopup.isEnabled = hasVault && !busy
        cloneNameField.isEnabled = hasVault && !busy
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        displayedLayers.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard row >= 0, row < displayedLayers.count, let colId = tableColumn?.identifier.rawValue else {
            return nil
        }
        let item = displayedLayers[row]
        let cellId = NSUserInterfaceItemIdentifier("LayerCell_\(colId)")
        let cell = (tableView.makeView(withIdentifier: cellId, owner: self) as? NSTableCellView) ?? {
            let v = NSTableCellView()
            v.identifier = cellId
            let tf = NSTextField(labelWithString: "")
            tf.lineBreakMode = .byTruncatingMiddle
            tf.translatesAutoresizingMaskIntoConstraints = false
            v.addSubview(tf)
            v.textField = tf
            NSLayoutConstraint.activate([
                tf.leadingAnchor.constraint(equalTo: v.leadingAnchor, constant: 4),
                tf.trailingAnchor.constraint(equalTo: v.trailingAnchor, constant: -4),
                tf.centerYAnchor.constraint(equalTo: v.centerYAnchor),
            ])
            return v
        }()
        let tf = cell.textField
        tf?.font = (colId == "name" || colId == "parent")
            ? .monospacedSystemFont(ofSize: 11, weight: .regular)
            : .systemFont(ofSize: 12)
        tf?.alignment = (colId == "entries" || colId == "size") ? .right : .left
        switch colId {
        case "date":
            tf?.stringValue = formattedDate(item.createdAt)
        case "view":
            tf?.stringValue = item.headViews.joined(separator: ", ")
        case "label":
            tf?.stringValue = item.label
        case "entries":
            tf?.stringValue = "\(item.entryCount)"
        case "size":
            if let sz = item.tarSize {
                tf?.stringValue = Self.byteFormatter.string(fromByteCount: Int64(sz))
            } else {
                tf?.stringValue = "—"
            }
        case "name":
            tf?.stringValue = item.layerId
        case "parent":
            tf?.stringValue = item.parentId
        default:
            tf?.stringValue = ""
        }
        return cell
    }

    func tableView(_ tableView: NSTableView, sortDescriptorsDidChange oldDescriptors: [NSSortDescriptor]) {
        applySortDescriptors()
        tableView.reloadData()
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        updateCompactButtonState()
        let selected = tableView.selectedRowIndexes
        if selected.count == 1, let row = selected.first, row < displayedLayers.count {
            let lid = displayedLayers[row].layerId
            if let idx = snapshotPopup.itemArray.firstIndex(where: { ($0.representedObject as? String) == lid }) {
                snapshotPopup.selectItem(at: idx)
            }
        }
    }

    @objc private func cloneFromSnapshotTapped() {
        let newName = cloneNameField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !newName.isEmpty else { return }
        let sourceView = VaultSelectorHelper.activeViewName(forVaultId: viewModel.selectedVaultId, viewModel: viewModel)
        let layerId = (snapshotPopup.selectedItem?.representedObject as? String) ?? ""
        Task {
            await viewModel.cloneView(
                fromView: sourceView,
                newView: newName,
                fromLayerId: layerId.isEmpty ? nil : layerId,
                vaultId: viewModel.selectedVaultId
            )
        }
    }

    @objc private func vaultSelectionChanged() {
        if let target = VaultSelectorHelper.applySelection(from: vaultPopup, viewModel: viewModel) {
            Task { await viewModel.loadLayers(viewName: target.viewName, vaultId: target.vaultId) }
        }
    }

    @objc private func loadLayersTapped() {
        let target = VaultSelectorHelper.selectedTarget(from: vaultPopup, viewModel: viewModel)
        let vid = target?.vaultId ?? viewModel.selectedVaultId
        let v = target?.viewName ?? VaultSelectorHelper.activeViewName(forVaultId: vid, viewModel: viewModel)
        Task { await viewModel.loadLayers(viewName: v, vaultId: vid) }
    }

    @objc private func compactTapped() {
        let selectedIds = tableView.selectedRowIndexes.compactMap { row -> String? in
            guard row >= 0, row < displayedLayers.count else { return nil }
            return displayedLayers[row].layerId
        }
        guard !selectedIds.isEmpty else { return }
        let target = VaultSelectorHelper.selectedTarget(from: vaultPopup, viewModel: viewModel)
        let vid = target?.vaultId ?? viewModel.selectedVaultId
        let v = target?.viewName ?? VaultSelectorHelper.activeViewName(forVaultId: vid, viewModel: viewModel)
        Task { await viewModel.compactView(viewName: v, layerIds: selectedIds, vaultId: vid) }
    }

    private func syncDeleteViewPopup() {
        let vid = viewModel.selectedVaultId
        let deletable = viewModel.views
            .filter { ($0.vaultId == vid || vid == nil) && $0.viewName != "main" && ($0.mountPoint == nil || $0.mountPoint!.isEmpty) }
            .map { $0.viewName }
            .sorted()
        let prev = deleteViewPopup.titleOfSelectedItem
        deleteViewPopup.removeAllItems()
        if deletable.isEmpty {
            deleteViewPopup.addItem(withTitle: "(No unmounted views)")
            deleteViewPopup.isEnabled = false
            deleteViewBtn.isEnabled = false
        } else {
            deleteViewPopup.addItems(withTitles: deletable)
            if let prev = prev, deletable.contains(prev) {
                deleteViewPopup.selectItem(withTitle: prev)
            }
            deleteViewPopup.isEnabled = !viewModel.isBusy
            deleteViewBtn.isEnabled = !viewModel.isBusy
        }
    }

    @objc private func deleteViewTapped() {
        guard deleteViewPopup.isEnabled,
              let viewName = deleteViewPopup.titleOfSelectedItem,
              !viewName.isEmpty,
              viewName != "main" else { return }
        let targetVid = viewModel.selectedVaultId
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Delete View '\(viewName)'?"
        alert.informativeText = "This permanently removes view '\(viewName)' locally and on the remote cloud drive, and prunes any layers referenced only by it."
        alert.addButton(withTitle: "Delete View")
        alert.addButton(withTitle: "Cancel")
        if alert.runModal() == .alertFirstButtonReturn {
            Task { await self.viewModel.deleteView(viewName: viewName, vaultId: targetVid) }
        }
    }
}

// MARK: - 6. Logs & Diagnostics Panel

@MainActor
final class LogsDiagnosticsPanelController: NSViewController {
    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()

    private let activityLogView = NSTextView()
    private let daemonStatusValueLabel = PanelUI.makeSelectableValueLabel()
    private let daemonEndpointValueLabel = PanelUI.makeSelectableValueLabel()
    private let mountSummaryValueLabel = PanelUI.makeSelectableValueLabel()
    private let runtimeDirValueLabel = PanelUI.makeSelectableValueLabel()
    private let leasesOutputView = NSTextView()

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
            title: "Logs & Diagnostics",
            iconName: "doc.text.magnifyingglass",
            iconColor: .systemBlue,
            helpTitle: "Activity Logs, Leases & Local Cache",
            helpBody: """
            • Activity & Error Log: Records timestamped user actions and errors in tarfs-app.log (automatically rotated at 1 MB). Click the Refresh icon to reload recent entries.
            • Daemon & Diagnostics: Inspect tarfsd connectivity, runtime directory, active mount leases, and open tarfsd.log.
            • Local Cache Maintenance: Clean Local Cache evicts verified remotely-durable cached .tar chunks and prunes stale Mode B mirror layers.
            """
        ))

        let refreshLogsBtn = PanelUI.cornerIconButton(
            symbolName: "arrow.clockwise",
            tooltip: "Reload Activity Logs",
            target: self,
            action: #selector(refreshLogsTapped)
        )
        let (logBox, logStack) = PanelUI.cardWithHeader(
            title: "Activity & Error Log",
            trailingViews: [refreshLogsBtn]
        )

        let logScroll = PanelUI.makeScrollableTextView(activityLogView, width: 560, height: 200)
        logStack.addArrangedSubview(logScroll)

        let logsBtn = NSButton(title: "View Daemon Logs", target: self, action: #selector(viewLogsTapped))
        logsBtn.bezelStyle = .rounded
        logStack.addArrangedSubview(logsBtn)
        stack.addArrangedSubview(logBox)

        let (daemonBox, daemonStack) = PanelUI.card(title: "Daemon & Diagnostics")
        let infoRows = NSStackView(views: [
            PanelUI.keyValueRow("Daemon Status:", valueLabel: daemonStatusValueLabel, keyWidth: 145),
            PanelUI.keyValueRow("Endpoint:", valueLabel: daemonEndpointValueLabel, keyWidth: 145),
            PanelUI.keyValueRow("Mounts / Status:", valueLabel: mountSummaryValueLabel, keyWidth: 145),
            PanelUI.keyValueRow("Runtime Directory:", valueLabel: runtimeDirValueLabel, keyWidth: 145),
        ])
        infoRows.orientation = .vertical
        infoRows.alignment = .leading
        infoRows.spacing = 6
        daemonStack.addArrangedSubview(infoRows)

        let leasesHeader = NSTextField(labelWithString: "Active Mount Leases")
        leasesHeader.font = .systemFont(ofSize: 12.5, weight: .semibold)
        daemonStack.addArrangedSubview(leasesHeader)

        let leaseScroll = PanelUI.makeScrollableTextView(leasesOutputView, width: 560, height: 110)
        daemonStack.addArrangedSubview(leaseScroll)

        let pruneBtn = NSButton(title: "Prune Stale Leases", target: self, action: #selector(pruneLeasesTapped))
        pruneBtn.bezelStyle = .rounded
        daemonStack.addArrangedSubview(pruneBtn)

        let cleanCacheBtn = NSButton(title: "Clean Local Cache", target: self, action: #selector(cleanCacheTapped))
        cleanCacheBtn.bezelStyle = .rounded
        daemonStack.addArrangedSubview(cleanCacheBtn)
        stack.addArrangedSubview(daemonBox)

        reloadActivityLog()

        Publishers.CombineLatest(viewModel.$daemonStatusText, viewModel.$views)
            .receive(on: RunLoop.main)
            .sink { [weak self] status, views in
                guard let self = self else { return }
                self.daemonStatusValueLabel.stringValue = status
                self.daemonEndpointValueLabel.stringValue = self.viewModel.daemonAddress
                self.runtimeDirValueLabel.stringValue = self.viewModel.runtimeDir.path

                let active = views.filter { $0.mountPoint != nil }
                let totalDirty = active.reduce(0) { $0 + $1.dirtyCount }
                let totalConflicts = self.viewModel.totalConflictCount
                self.mountSummaryValueLabel.stringValue = "\(active.count) active mount(s)  •  \(totalDirty) dirty  •  \(totalConflicts) conflict(s)"

                if active.isEmpty {
                    self.leasesOutputView.string = "(No active mount leases)"
                } else {
                    self.leasesOutputView.string = active.map { v in
                        "lease=\(v.mountId ?? "-")  view=\(v.viewName)  backend=\(v.backend ?? "projection")  dirty=\(v.dirtyCount)  path=\(v.mountPoint ?? "-")"
                    }.joined(separator: "\n")
                }
            }
            .store(in: &cancellables)
    }

    private func reloadActivityLog() {
        let content = viewModel.loadActivityLog()
        if content.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            activityLogView.string = "(No activity logged yet)"
        } else {
            activityLogView.string = content
            activityLogView.scrollToEndOfDocument(nil)
        }
    }

    @objc private func refreshLogsTapped() {
        reloadActivityLog()
    }

    @objc private func pruneLeasesTapped() {
        Task { await viewModel.pruneStaleLeases() }
    }

    @objc private func viewLogsTapped() {
        viewModel.openDaemonLogs()
    }

    @objc private func cleanCacheTapped() {
        Task { await viewModel.cleanCache() }
    }
}

// MARK: - 7. About Panel

@MainActor
final class AboutPanelController: NSViewController {
    private let viewModel: TarFSAppViewModel
    private var cancellables = Set<AnyCancellable>()

    private let appVersionLabel = PanelUI.makeSelectableValueLabel()
    private let gitCommitLabel = PanelUI.makeSelectableValueLabel()
    private let daemonVersionLabel = PanelUI.makeSelectableValueLabel()
    private let osVersionLabel = PanelUI.makeSelectableValueLabel()
    private let extOutputView = NSTextView()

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
            title: "About",
            iconName: "info.circle.fill",
            iconColor: .systemBlue,
            helpTitle: "TarFS Version & macOS Extensions",
            helpBody: """
            • TarFS Version: Displays the TarFS desktop app version, running tarfsd daemon version, and macOS version.
            • macOS System Extensions: Inspect ExtensionKit registration for FSKit, File Provider, and Finder Sync via pluginkit.
            """
        ))

        let (versionBox, versionStack) = PanelUI.card(title: "TarFS Version & Environment")
        let versionRows = NSStackView(views: [
            PanelUI.keyValueRow("Application Version:", valueLabel: appVersionLabel, keyWidth: 145),
            PanelUI.keyValueRow("Git Commit:", valueLabel: gitCommitLabel, keyWidth: 145),
            PanelUI.keyValueRow("Daemon Version:", valueLabel: daemonVersionLabel, keyWidth: 145),
            PanelUI.keyValueRow("macOS Version:", valueLabel: osVersionLabel, keyWidth: 145),
        ])
        versionRows.orientation = .vertical
        versionRows.alignment = .leading
        versionRows.spacing = 6
        versionStack.addArrangedSubview(versionRows)
        stack.addArrangedSubview(versionBox)

        let checkExtIconBtn = PanelUI.cornerIconButton(
            symbolName: "arrow.clockwise",
            tooltip: "Check Extension Registration",
            target: self,
            action: #selector(checkExtensionsTapped)
        )
        let (extBox, extStack) = PanelUI.cardWithHeader(
            title: "macOS System Extension Registration",
            trailingViews: [checkExtIconBtn]
        )

        let extScroll = PanelUI.makeScrollableTextView(extOutputView, width: 560, height: 140)
        extStack.addArrangedSubview(extScroll)

        let sysSettingsBtn = NSButton(title: "Open System Settings…", target: self, action: #selector(openSystemSettingsTapped))
        sysSettingsBtn.bezelStyle = .rounded
        extStack.addArrangedSubview(sysSettingsBtn)
        stack.addArrangedSubview(extBox)

        osVersionLabel.stringValue = ProcessInfo.processInfo.operatingSystemVersionString
        gitCommitLabel.stringValue = viewModel.gitBuildDisplay

        viewModel.$daemonVersion
            .receive(on: RunLoop.main)
            .sink { [weak self] daemonVer in
                guard let self = self else { return }
                self.appVersionLabel.stringValue = self.viewModel.appVersionDisplay
                self.daemonVersionLabel.stringValue = daemonVer
            }
            .store(in: &cancellables)

        Publishers.CombineLatest3(viewModel.$fskitRegistrationOutput, viewModel.$fileProviderRegistrationOutput, viewModel.$finderSyncRegistrationOutput)
            .receive(on: RunLoop.main)
            .sink { [weak self] fskit, fp, finder in
                self?.extOutputView.string = [
                    "FSKit (com.apple.fskit.fsmodule): \(fskit)",
                    "File Provider (com.apple.fileprovider-nonui): \(fp)",
                    "Finder Sync (com.apple.FinderSync): \(finder)",
                ].joined(separator: "\n\n")
            }
            .store(in: &cancellables)
    }

    @objc private func checkExtensionsTapped() {
        viewModel.checkExtensions()
    }

    @objc private func openSystemSettingsTapped() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }
}
