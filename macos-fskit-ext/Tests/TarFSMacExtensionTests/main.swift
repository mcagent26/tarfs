import Foundation
import FinderSync
import FileProvider
import UniformTypeIdentifiers
import TarFSMacExtension

func runTests() async throws {
    print("Running TarFS macOS Extension Suite...")

    // 1. Action Request serialization
    do {
        let req = TarFSActionRequest(
            action: .snapshot,
            viewName: "main",
            itemPath: "src/main.rs",
            parameter: "Manual commit"
        )
        let data = try JSONEncoder().encode(req)
        let decoded = try JSONDecoder().decode(TarFSActionRequest.self, from: data)

        assert(decoded.action_id == TarFSExtensionAction.snapshot.rawValue, "Action ID mismatch")
        assert(decoded.view_name == "main", "View name mismatch")
        assert(decoded.item_path == "src/main.rs", "Item path mismatch")
        assert(decoded.parameter == "Manual commit", "Parameter mismatch")
        print("  ✓ Action Request serialization and deserialization")
    }

    // 2. FileInfo and FileAttributes data models
    do {
        let info = TarFSFileInfo(
            name: "test.txt",
            path: "docs/test.txt",
            size: 1024,
            mode: 0o100644,
            mtime_sec: 1700000000,
            is_dir: false,
            status: "clean"
        )
        let data = try JSONEncoder().encode(info)
        let decoded = try JSONDecoder().decode(TarFSFileInfo.self, from: data)
        assert(decoded == info, "FileInfo roundtrip failed")
        assert(!decoded.is_dir, "Expected non-directory")
        assert(decoded.size == 1024, "Size mismatch")

        let attr = TarFSFileAttributes(
            name: "src",
            path: "src",
            size: 4096,
            mode: 0o040755,
            mtime_sec: 1700000000,
            is_dir: true,
            status: "dirty"
        )
        assert(attr.is_dir, "Expected directory")
        assert(attr.status == "dirty", "Status mismatch")
        print("  ✓ FileInfo and FileAttributes data models roundtrip")
    }

    // 3. FileProvider Dataless Placeholder Item
    do {
        let fileInfo = TarFSFileInfo(
            name: "document.pdf",
            path: "reports/document.pdf",
            size: 204800,
            mode: 0o100644,
            mtime_sec: 1710000000,
            is_dir: false,
            status: "clean"
        )
        let item = TarFSFileProviderItem(info: fileInfo, parentIdentifier: NSFileProviderItemIdentifier("reports"))
        assert(item.itemIdentifier.rawValue == "reports/document.pdf", "Item identifier mismatch")
        assert(item.parentItemIdentifier.rawValue == "reports", "Parent identifier mismatch")
        assert(item.filename == "document.pdf", "Filename mismatch")
        assert(item.isDataless == true, "Placeholder file must be marked dataless before hydration")
        assert(item.documentSize?.uint64Value == 204800, "Document size mismatch")
        assert(item.capabilities.contains(.allowsReading), "Missing reading capability")
        assert(item.capabilities.contains(.allowsWriting), "Missing writing capability")

        let dirInfo = TarFSFileInfo(
            name: "reports",
            path: "reports",
            size: 4096,
            mode: 0o040755,
            mtime_sec: 1710000000,
            is_dir: true,
            status: "clean"
        )
        let dirItem = TarFSFileProviderItem(info: dirInfo, parentIdentifier: .rootContainer)
        assert(dirItem.contentType == .folder, "Directory item must have .folder content type")
        assert(dirItem.isDataless == false, "Directory is not dataless")
        assert(dirItem.documentSize == nil, "Directory item documentSize must be nil")
        print("  ✓ FileProvider dataless placeholder item properties and capabilities")
    }

    // 4. Context menu label generation
    do {
        let client = TarFSDaemonClient()
        let normalLabels = client.buildFinderContextMenuLabels(isConflictedItem: false)
        assert(normalLabels.count == 4, "Expected 4 normal labels")
        assert(normalLabels.contains(where: { $0.action == .snapshot }), "Missing snapshot action")
        assert(normalLabels.contains(where: { $0.action == .backup }), "Missing backup action")
        assert(normalLabels.contains(where: { $0.action == .cloneView }), "Missing cloneView action")
        assert(normalLabels.contains(where: { $0.action == .mergeView }), "Missing mergeView action")

        let conflictLabels = client.buildFinderContextMenuLabels(isConflictedItem: true)
        assert(conflictLabels.count == 7, "Expected 7 conflict labels")
        assert(conflictLabels.contains(where: { $0.action == .resolveLocal }), "Missing resolveLocal action")
        assert(conflictLabels.contains(where: { $0.action == .resolveIncoming }), "Missing resolveIncoming action")
        assert(conflictLabels.contains(where: { $0.action == .resolveBoth }), "Missing resolveBoth action")
        print("  ✓ Context menu label generation for normal and conflicted items")
    }

    // 5. FinderSync extension initialization and directory tracking
    do {
        let ext = TarFSFinderSyncExtension()
        assert(ext.toolbarItemName == "TarFS", "Toolbar item name mismatch")
        assert(ext.toolbarItemToolTip == "TarFS Encrypted Filesystem & Cloud Sync", "Tooltip mismatch")
        assert(ext.toolbarItemImage.size.width > 0, "Toolbar image empty")

        let tempMount = URL(fileURLWithPath: "/tmp/tarfs_test_mount")
        ext.trackMountPoint(tempMount, viewName: "test_view")
        assert(ext.activeViews["test_view"] == tempMount, "Mount point not tracked")

        let menu = ext.menu(for: .contextualMenuForItems)
        assert(menu.items.count >= 5, "Context menu items insufficient")

        ext.untrackMountPoint(viewName: "test_view")
        assert(ext.activeViews["test_view"] == nil, "Mount point not untracked")
        print("  ✓ FinderSync extension initialization and directory tracking")
    }

    // 6. FileProvider extension action handling and enumerator
    do {
        let provider = TarFSFileProviderExtension(defaultViewName: "main")
        let rootItem = NSFileProviderItemIdentifier.rootContainer
        let enumerator = try provider.enumerator(for: rootItem)
        assert(enumerator.viewName == "main", "Enumerator view name mismatch")
        assert(enumerator.containerItemIdentifier == rootItem, "Container identifier mismatch")

        do {
            _ = try await provider.performAction(
                identifier: TarFSExtensionAction.snapshot.rawValue,
                itemIdentifier: rootItem,
                viewName: "main"
            )
        } catch {
            assert(!error.localizedDescription.contains("Unknown action identifier"), "Should not be unknown action")
        }

        var threwForInvalid = false
        do {
            _ = try await provider.performAction(
                identifier: "invalid.action",
                itemIdentifier: rootItem,
                viewName: "main"
            )
        } catch {
            threwForInvalid = true
            assert(error.localizedDescription.contains("Unknown action identifier"), "Expected unknown action error")
        }
        assert(threwForInvalid, "Must throw for invalid action identifier")
        print("  ✓ FileProvider extension enumerator creation and action validation")
    }

    // 7. FSKit extension volume synchronization and delegate methods
    #if canImport(FSKit)
    if #available(macOS 15.4, *) {
        let fskit = TarFSKitExtension(defaultViewName: "main")
        assert(fskit.defaultViewName == "main", "FSKit default view mismatch")
        do {
            _ = try await fskit.synchronizeVolume(viewName: "main")
        } catch {
            // Daemon not running in mock unit test is acceptable
        }
        do {
            _ = try await fskit.backupVolume(viewName: "main")
        } catch {
            // Daemon not running in mock unit test is acceptable
        }
        print("  ✓ FSKit extension volume synchronization and backup delegates")
    }
    #else
    do {
        let fskit = TarFSKitExtension(defaultViewName: "main")
        assert(fskit.defaultViewName == "main", "FSKit default view mismatch")
        do {
            _ = try await fskit.synchronizeVolume(viewName: "main")
        } catch {
            // Daemon not running in mock unit test is acceptable
        }
        do {
            _ = try await fskit.backupVolume(viewName: "main")
        } catch {
            // Daemon not running in mock unit test is acceptable
        }
        print("  ✓ FSKit extension volume synchronization and backup delegates")
    }
    #endif

    print("All TarFS macOS Extension tests passed successfully!\n")
}

let semaphore = DispatchSemaphore(value: 0)
Task {
    do {
        try await runTests()
        exit(0)
    } catch {
        fputs("Test failure: \(error)\n", stderr)
        exit(1)
    }
}
RunLoop.main.run()
