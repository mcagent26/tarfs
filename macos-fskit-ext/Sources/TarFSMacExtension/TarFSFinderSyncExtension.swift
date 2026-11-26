import Cocoa
import FinderSync

/// Badge identifier strings matching TarFS VFS synchronization status.
public enum TarFSBadgeIdentifier: String {
    case clean = "com.tarfs.badge.clean"
    case dirty = "com.tarfs.badge.dirty"
    case conflict = "com.tarfs.badge.conflict"
}

/// Native macOS Finder Sync Extension providing live badge icons, toolbar items,
/// and contextual menu actions for mounted TarFS views.
public class TarFSFinderSyncExtension: FIFinderSync {

    public var daemonClient: TarFSDaemonClient
    public var activeViews: [String: URL] = [:]

    public override init() {
        self.daemonClient = TarFSDaemonClient()
        super.init()

        setupBadges()

        // Set default observation folders if they exist (~/Mounts and ~/TarFS)
        let home = FileManager.default.homeDirectoryForCurrentUser
        for (idx, folderName) in ["Mounts", "TarFS"].enumerated() {
            let candidate = home.appendingPathComponent(folderName)
            if FileManager.default.fileExists(atPath: candidate.path) {
                trackMountPoint(candidate, viewName: idx == 0 ? "mounts" : "main")
            }
        }
    }

    /// Add a mount directory to be observed by FinderSync.
    public func trackMountPoint(_ url: URL, viewName: String) {
        activeViews[viewName] = url
        FIFinderSyncController.default().directoryURLs = Set(activeViews.values)
    }

    /// Remove a mount directory from FinderSync observation.
    public func untrackMountPoint(viewName: String) {
        activeViews.removeValue(forKey: viewName)
        FIFinderSyncController.default().directoryURLs = Set(activeViews.values)
    }

    // MARK: - Badge Configuration

    private func setupBadges() {
        let controller = FIFinderSyncController.default()

        // Create standard badge images programmatically
        let cleanImage = createBadgeImage(color: NSColor.systemGreen, label: "✓")
        let dirtyImage = createBadgeImage(color: NSColor.systemOrange, label: "●")
        let conflictImage = createBadgeImage(color: NSColor.systemRed, label: "!")

        controller.setBadgeImage(cleanImage, label: "Clean", forBadgeIdentifier: TarFSBadgeIdentifier.clean.rawValue)
        controller.setBadgeImage(dirtyImage, label: "Modified", forBadgeIdentifier: TarFSBadgeIdentifier.dirty.rawValue)
        controller.setBadgeImage(conflictImage, label: "Conflict", forBadgeIdentifier: TarFSBadgeIdentifier.conflict.rawValue)
    }

    private func createBadgeImage(color: NSColor, label: String) -> NSImage {
        let size = NSSize(width: 16, height: 16)
        let image = NSImage(size: size)
        image.lockFocus()

        let circlePath = NSBezierPath(ovalIn: NSRect(origin: .zero, size: size))
        color.setFill()
        circlePath.fill()

        let text = NSString(string: label)
        let font = NSFont.boldSystemFont(ofSize: 10)
        let attributes: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: NSColor.white
        ]
        let textSize = text.size(withAttributes: attributes)
        let textRect = NSRect(
            x: (size.width - textSize.width) / 2.0,
            y: (size.height - textSize.height) / 2.0 - 1.0,
            width: textSize.width,
            height: textSize.height
        )
        text.draw(in: textRect, withAttributes: attributes)

        image.unlockFocus()
        return image
    }

    // MARK: - FIFinderSync Overrides

    public override func requestBadgeIdentifier(for url: URL) {
        Task {
            guard let viewName = findViewName(for: url) else { return }
            let relPath = relativePath(for: url, in: viewName)

            do {
                let badge = try await daemonClient.queryBadge(viewName: viewName, itemPath: relPath)
                let badgeId: String
                switch badge {
                case "dirty":
                    badgeId = TarFSBadgeIdentifier.dirty.rawValue
                case "conflict":
                    badgeId = TarFSBadgeIdentifier.conflict.rawValue
                default:
                    badgeId = TarFSBadgeIdentifier.clean.rawValue
                }
                FIFinderSyncController.default().setBadgeIdentifier(badgeId, for: url)
            } catch {
                // If query fails, default to clean or omit badge
                FIFinderSyncController.default().setBadgeIdentifier(TarFSBadgeIdentifier.clean.rawValue, for: url)
            }
        }
    }

    public override var toolbarItemName: String {
        return "TarFS"
    }

    public override var toolbarItemToolTip: String {
        return "TarFS Encrypted Filesystem & Cloud Sync"
    }

    public override var toolbarItemImage: NSImage {
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size)
        img.lockFocus()
        NSColor.controlAccentColor.setFill()
        let rect = NSRect(x: 2, y: 2, width: 14, height: 14)
        NSBezierPath(roundedRect: rect, xRadius: 3, yRadius: 3).fill()
        img.unlockFocus()
        return img
    }

    public override func menu(for menuKind: FIMenuKind) -> NSMenu {
        let menu = NSMenu(title: "TarFS")

        // Contextual menu items
        menu.addItem(NSMenuItem(title: "Take TarFS Snapshot...", action: #selector(takeSnapshotAction(_:)), keyEquivalent: ""))
        menu.addItem(NSMenuItem(title: "Backup Vault to Cloud...", action: #selector(backupVaultAction(_:)), keyEquivalent: ""))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(NSMenuItem(title: "Clone Mount View...", action: #selector(cloneViewAction(_:)), keyEquivalent: ""))
        menu.addItem(NSMenuItem(title: "Merge Another View into This Mount...", action: #selector(mergeViewAction(_:)), keyEquivalent: ""))

        // Inspect targeted items
        if let target = FIFinderSyncController.default().targetedURL() {
            if let viewName = findViewName(for: target) {
                let relPath = relativePath(for: target, in: viewName)
                if relPath.contains(".tarfs/merge/") || target.lastPathComponent.contains(".incoming") {
                    menu.addItem(NSMenuItem.separator())
                    let headerItem = NSMenuItem(title: "Conflict Resolution Options:", action: nil, keyEquivalent: "")
                    headerItem.isEnabled = false
                    menu.addItem(headerItem)

                    menu.addItem(NSMenuItem(title: "Resolve: Keep Local Version", action: #selector(resolveConflictLocalAction(_:)), keyEquivalent: ""))
                    menu.addItem(NSMenuItem(title: "Resolve: Take Incoming Version", action: #selector(resolveConflictIncomingAction(_:)), keyEquivalent: ""))
                    menu.addItem(NSMenuItem(title: "Resolve: Keep Both Versions", action: #selector(resolveConflictBothAction(_:)), keyEquivalent: ""))
                }
            }
        }

        return menu
    }

    // MARK: - Action Handlers

    @objc public func takeSnapshotAction(_ sender: AnyObject?) {
        guard let target = FIFinderSyncController.default().targetedURL(),
              let viewName = findViewName(for: target) else { return }
        let relPath = relativePath(for: target, in: viewName)

        Task {
            let req = TarFSActionRequest(action: .snapshot, viewName: viewName, itemPath: relPath, parameter: "Finder Snapshot")
            _ = try? await daemonClient.performExtensionAction(req)
        }
    }

    @objc public func backupVaultAction(_ sender: AnyObject?) {
        guard let target = FIFinderSyncController.default().targetedURL(),
              let viewName = findViewName(for: target) else { return }

        Task {
            let req = TarFSActionRequest(action: .backup, viewName: viewName)
            _ = try? await daemonClient.performExtensionAction(req)
        }
    }

    @objc public func cloneViewAction(_ sender: AnyObject?) {
        guard let target = FIFinderSyncController.default().targetedURL(),
              let viewName = findViewName(for: target) else { return }

        let newViewName = "\(viewName)_copy_\(Int(Date().timeIntervalSince1970))"
        Task {
            let req = TarFSActionRequest(action: .cloneView, viewName: viewName, parameter: newViewName)
            _ = try? await daemonClient.performExtensionAction(req)
        }
    }

    @objc public func mergeViewAction(_ sender: AnyObject?) {
        guard let target = FIFinderSyncController.default().targetedURL(),
              let viewName = findViewName(for: target) else { return }

        Task {
            let req = TarFSActionRequest(action: .mergeView, viewName: viewName, parameter: "auto")
            _ = try? await daemonClient.performExtensionAction(req)
        }
    }

    @objc public func resolveConflictLocalAction(_ sender: AnyObject?) {
        resolveConflict(strategy: .resolveLocal)
    }

    @objc public func resolveConflictIncomingAction(_ sender: AnyObject?) {
        resolveConflict(strategy: .resolveIncoming)
    }

    @objc public func resolveConflictBothAction(_ sender: AnyObject?) {
        resolveConflict(strategy: .resolveBoth)
    }

    private func resolveConflict(strategy: TarFSExtensionAction) {
        guard let target = FIFinderSyncController.default().targetedURL(),
              let viewName = findViewName(for: target) else { return }
        let relPath = relativePath(for: target, in: viewName)

        Task {
            let req = TarFSActionRequest(action: strategy, viewName: viewName, itemPath: relPath)
            _ = try? await daemonClient.performExtensionAction(req)
        }
    }

    // MARK: - Helpers

    private func findViewName(for url: URL) -> String? {
        let targetPath = url.path
        for (viewName, mountURL) in activeViews {
            if targetPath.hasPrefix(mountURL.path) {
                return viewName
            }
        }
        return activeViews.keys.first
    }

    private func relativePath(for url: URL, in viewName: String) -> String {
        guard let mountURL = activeViews[viewName] else { return url.lastPathComponent }
        let mountPath = mountURL.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let filePath = url.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if filePath.hasPrefix(mountPath) {
            let sub = filePath.dropFirst(mountPath.count).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            return String(sub)
        }
        return url.lastPathComponent
    }
}
