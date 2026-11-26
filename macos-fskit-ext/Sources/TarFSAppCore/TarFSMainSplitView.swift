import AppKit
import Combine
import Foundation

@MainActor
final class TarFSSidebarViewController: NSViewController, NSTableViewDataSource, NSTableViewDelegate {
    private let viewModel: TarFSAppViewModel
    private let tableView = NSTableView()
    private let onSelect: (TarFSOperationSection) -> Void
    private var isProgrammaticSelect = false
    private var cancellables = Set<AnyCancellable>()

    init(viewModel: TarFSAppViewModel, onSelect: @escaping (TarFSOperationSection) -> Void) {
        self.viewModel = viewModel
        self.onSelect = onSelect
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        let root = NSVisualEffectView()
        root.material = .sidebar
        root.blendingMode = .behindWindow
        root.state = .followsWindowActiveState

        // Brand Header ("🛡 TarFS") positioned below window traffic lights
        let brandBar = NSView()
        brandBar.translatesAutoresizingMaskIntoConstraints = false

        let shieldIcon = NSImageView()
        if let img = NSImage(systemSymbolName: "checkmark.shield.fill", accessibilityDescription: "TarFS") {
            let cfg = NSImage.SymbolConfiguration(pointSize: 19, weight: .semibold)
            shieldIcon.image = img.withSymbolConfiguration(cfg)
        }
        shieldIcon.contentTintColor = .systemBlue
        shieldIcon.translatesAutoresizingMaskIntoConstraints = false

        let brandLabel = NSTextField(labelWithString: "TarFS")
        brandLabel.font = .boldSystemFont(ofSize: 16)
        brandLabel.textColor = .labelColor
        brandLabel.translatesAutoresizingMaskIntoConstraints = false

        let brandDivider = NSBox()
        brandDivider.boxType = .separator
        brandDivider.translatesAutoresizingMaskIntoConstraints = false

        brandBar.addSubview(shieldIcon)
        brandBar.addSubview(brandLabel)
        root.addSubview(brandBar)
        root.addSubview(brandDivider)

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false

        let col = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("SidebarCol"))
        col.title = "Workflow"
        tableView.addTableColumn(col)
        tableView.headerView = nil
        tableView.style = .sourceList
        tableView.rowHeight = 38
        tableView.intercellSpacing = NSSize(width: 0, height: 4)
        tableView.dataSource = self
        tableView.delegate = self

        scroll.documentView = tableView
        root.addSubview(scroll)
        self.view = root

        NSLayoutConstraint.activate([
            brandBar.topAnchor.constraint(equalTo: root.topAnchor, constant: 34),
            brandBar.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 16),
            brandBar.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -12),
            brandBar.heightAnchor.constraint(equalToConstant: 34),

            shieldIcon.leadingAnchor.constraint(equalTo: brandBar.leadingAnchor, constant: 4),
            shieldIcon.centerYAnchor.constraint(equalTo: brandBar.centerYAnchor),
            shieldIcon.widthAnchor.constraint(equalToConstant: 22),
            shieldIcon.heightAnchor.constraint(equalToConstant: 22),

            brandLabel.leadingAnchor.constraint(equalTo: shieldIcon.trailingAnchor, constant: 8),
            brandLabel.centerYAnchor.constraint(equalTo: brandBar.centerYAnchor),

            brandDivider.topAnchor.constraint(equalTo: brandBar.bottomAnchor, constant: 6),
            brandDivider.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 14),
            brandDivider.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -14),

            scroll.topAnchor.constraint(equalTo: brandDivider.bottomAnchor, constant: 8),
            scroll.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])

        tableView.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)

        Publishers.CombineLatest3(viewModel.$discoveredVaults, viewModel.$views, viewModel.$conflicts)
            .receive(on: RunLoop.main)
            .sink { [weak self] _, _, _ in
                guard let self = self else { return }
                let selected = self.tableView.selectedRowIndexes
                self.tableView.reloadData()
                if !selected.isEmpty {
                    self.isProgrammaticSelect = true
                    self.tableView.selectRowIndexes(selected, byExtendingSelection: false)
                    self.isProgrammaticSelect = false
                }
            }
            .store(in: &cancellables)
    }

    public func selectSection(_ section: TarFSOperationSection) {
        isProgrammaticSelect = true
        tableView.selectRowIndexes(IndexSet(integer: section.rawValue), byExtendingSelection: false)
        isProgrammaticSelect = false
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        TarFSOperationSection.allCases.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard let section = TarFSOperationSection(rawValue: row) else { return nil }
        let cell = NSTableCellView()

        let img = NSImageView()
        if let sym = NSImage(systemSymbolName: section.systemImageName, accessibilityDescription: section.title) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 15, weight: .medium)
            img.image = sym.withSymbolConfiguration(cfg)
        }
        img.contentTintColor = (row == tableView.selectedRow) ? .controlAccentColor : .secondaryLabelColor
        img.translatesAutoresizingMaskIntoConstraints = false

        let txt = NSTextField(labelWithString: section.title)
        txt.font = .systemFont(ofSize: 13, weight: .medium)
        txt.lineBreakMode = .byTruncatingTail
        txt.translatesAutoresizingMaskIntoConstraints = false

        let statusIcon = NSImageView()
        statusIcon.translatesAutoresizingMaskIntoConstraints = false
        statusIcon.isHidden = true

        switch section {
        case .mountVaults:
            let hasActiveOrUnlocked = !viewModel.activeMountedViews.isEmpty
                || viewModel.discoveredVaults.contains(where: { $0.isUnlocked || $0.isMounted })
            if hasActiveOrUnlocked {
                statusIcon.image = NSImage(systemSymbolName: "checkmark.circle.fill", accessibilityDescription: "Mounted")
                statusIcon.contentTintColor = .systemGreen
                statusIcon.isHidden = false
            }
        case .mergeConflicts:
            if viewModel.totalConflictCount > 0 {
                statusIcon.image = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: "Conflicts")
                statusIcon.contentTintColor = .systemRed
                statusIcon.isHidden = false
            }
        default:
            break
        }

        cell.addSubview(img)
        cell.addSubview(txt)
        cell.addSubview(statusIcon)
        NSLayoutConstraint.activate([
            img.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 10),
            img.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
            img.widthAnchor.constraint(equalToConstant: 20),
            img.heightAnchor.constraint(equalToConstant: 20),

            txt.leadingAnchor.constraint(equalTo: img.trailingAnchor, constant: 10),
            txt.trailingAnchor.constraint(lessThanOrEqualTo: statusIcon.leadingAnchor, constant: -6),
            txt.centerYAnchor.constraint(equalTo: cell.centerYAnchor),

            statusIcon.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -10),
            statusIcon.centerYAnchor.constraint(equalTo: cell.centerYAnchor),
            statusIcon.widthAnchor.constraint(equalToConstant: 16),
            statusIcon.heightAnchor.constraint(equalToConstant: 16),
        ])
        return cell
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        guard !isProgrammaticSelect else { return }
        let row = tableView.selectedRow
        if let section = TarFSOperationSection(rawValue: row) {
            onSelect(section)
        }
    }
}

@MainActor
final class TarFSDetailContainerController: NSViewController {
    private let viewModel: TarFSAppViewModel
    private let contentArea = NSView()
    private var currentChild: NSViewController?

    private lazy var panels: [TarFSOperationSection: NSViewController] = [
        .cloudDrive: CloudDrivePanelController(viewModel: viewModel),
        .mountVaults: MountVaultsPanelController(viewModel: viewModel),
        .viewsSnapshots: ViewsSnapshotsPanelController(viewModel: viewModel),
        .mergeConflicts: MergeConflictsPanelController(viewModel: viewModel),
        .historyCompaction: HistoryCompactionPanelController(viewModel: viewModel),
        .vaultBackup: VaultBackupPanelController(viewModel: viewModel),
        .logsDiagnostics: LogsDiagnosticsPanelController(viewModel: viewModel),
        .about: AboutPanelController(viewModel: viewModel),
    ]

    init(viewModel: TarFSAppViewModel) {
        self.viewModel = viewModel
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        let root = NSView()
        self.view = root

        contentArea.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(contentArea)

        NSLayoutConstraint.activate([
            contentArea.topAnchor.constraint(equalTo: root.topAnchor),
            contentArea.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            contentArea.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            contentArea.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
    }

    func showSection(_ section: TarFSOperationSection) {
        guard let nextVC = panels[section] else { return }
        if currentChild === nextVC { return }
        currentChild?.view.removeFromSuperview()
        currentChild?.removeFromParent()

        addChild(nextVC)
        nextVC.view.translatesAutoresizingMaskIntoConstraints = false
        contentArea.addSubview(nextVC.view)
        NSLayoutConstraint.activate([
            nextVC.view.topAnchor.constraint(equalTo: contentArea.topAnchor),
            nextVC.view.leadingAnchor.constraint(equalTo: contentArea.leadingAnchor),
            nextVC.view.trailingAnchor.constraint(equalTo: contentArea.trailingAnchor),
            nextVC.view.bottomAnchor.constraint(equalTo: contentArea.bottomAnchor),
        ])
        currentChild = nextVC
    }
}

@MainActor
public final class TarFSMainSplitViewController: NSSplitViewController {
    private let viewModel: TarFSAppViewModel
    private lazy var sidebarVC = TarFSSidebarViewController(viewModel: viewModel) { [weak self] section in
        self?.detailVC.showSection(section)
    }
    private lazy var detailVC = TarFSDetailContainerController(viewModel: viewModel)

    public init(viewModel: TarFSAppViewModel) {
        self.viewModel = viewModel
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    public override func viewDidLoad() {
        super.viewDidLoad()
        let sidebarItem = NSSplitViewItem(sidebarWithViewController: sidebarVC)
        sidebarItem.minimumThickness = 215
        sidebarItem.maximumThickness = 260
        sidebarItem.canCollapse = false
        let detailItem = NSSplitViewItem(viewController: detailVC)
        addSplitViewItem(sidebarItem)
        addSplitViewItem(detailItem)

        viewModel.onNavigateToSection = { [weak self] section in
            self?.selectSection(section)
        }
        let initialSection: TarFSOperationSection = viewModel.isFirstRun ? .cloudDrive : .mountVaults
        selectSection(initialSection)
    }

    public func selectSection(_ section: TarFSOperationSection) {
        sidebarVC.selectSection(section)
        detailVC.showSection(section)
    }
}
