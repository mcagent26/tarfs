//! Unit tests for `tarfs-mount`.

use crate::*;
use std::ffi::{ CStr, CString };
use std::fs;
use std::sync::Arc;
use tarfs_vfs::VaultManager;

#[test]
fn test_macos_extension_actions_and_local_mount_conflict_workflow() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mount_main_dir = tmp.path().join("mnt_main");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let bridge = MacOsExtensionBridge::new(mgr.clone());

    let main_view = mgr.open_view("main").unwrap();
    main_view
        .write_full_file("config.json", b"{\"port\": 8080}")
        .unwrap();

    let snap_resp = bridge
        .handle_action(ExtensionActionRequest {
            action_id: ACTION_SNAPSHOT.to_string(),
            view_name: "main".to_string(),
            item_path: None,
            parameter: Some("Base snapshot".to_string()),
        })
        .unwrap();
    assert!(snap_resp.ok);

    let clone_resp = bridge
        .handle_action(ExtensionActionRequest {
            action_id: ACTION_CLONE.to_string(),
            view_name: "main".to_string(),
            item_path: None,
            parameter: Some("laptop".to_string()),
        })
        .unwrap();
    assert!(clone_resp.ok);

    main_view
        .write_full_file("config.json", b"{\"port\": 9000}")
        .unwrap();
    main_view.snapshot("Main port 9000", false).unwrap();

    let laptop_view = mgr.open_view("laptop").unwrap();
    laptop_view
        .write_full_file("config.json", b"{\"port\": 7070}")
        .unwrap();
    laptop_view.snapshot("Laptop port 7070", false).unwrap();

    let merge_resp = bridge
        .handle_action(ExtensionActionRequest {
            action_id: ACTION_MERGE.to_string(),
            view_name: "main".to_string(),
            item_path: None,
            parameter: Some("laptop".to_string()),
        })
        .unwrap();
    assert!(merge_resp.ok);
    assert_eq!(merge_resp.badge_status.as_deref(), Some("conflict"));

    let mount_handle =
        LocalMountHandle::mount_local(main_view.clone(), mount_main_dir.clone()).unwrap();
    let incoming_on_disk = mount_main_dir.join(".tarfs/merge/incoming/config.json");
    assert!(incoming_on_disk.exists());
    assert_eq!(fs::read(&incoming_on_disk).unwrap(), b"{\"port\": 7070}");

    let resolve_resp = bridge
        .handle_action(ExtensionActionRequest {
            action_id: ACTION_RESOLVE_INCOMING.to_string(),
            view_name: "main".to_string(),
            item_path: Some("config.json".to_string()),
            parameter: None,
        })
        .unwrap();
    assert!(resolve_resp.ok);

    let backup_dest = tmp.path().join("cloud_backup");
    let backup_resp = bridge
        .handle_action(ExtensionActionRequest {
            action_id: ACTION_BACKUP.to_string(),
            view_name: "main".to_string(),
            item_path: None,
            parameter: Some(backup_dest.to_string_lossy().to_string()),
        })
        .unwrap();
    assert!(backup_resp.ok);
    assert!(backup_dest.join("tarfs.vault").exists());
    let _ = mount_handle;
}

#[test]
fn test_c_ffi_null_pointers_and_version() {
    unsafe {
        // Test version query
        let ver_ptr = tarfs_ffi_version();
        assert!(!ver_ptr.is_null());
        let ver_str = CStr::from_ptr(ver_ptr).to_str().unwrap();
        assert!(ver_str.starts_with("tarfs-mount"));
        tarfs_free_string(ver_ptr);

        // Safe free of NULL
        tarfs_free_string(std::ptr::null_mut());

        // Test NULL pointer arguments to invoke_extension_action
        let res_ptr = tarfs_ffi_invoke_extension_action(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        assert!(!res_ptr.is_null());
        let res_str = CStr::from_ptr(res_ptr).to_str().unwrap();
        let val: serde_json::Value = serde_json::from_str(res_str).unwrap();
        assert_eq!(val["ok"], false);
        assert!(val["message"].as_str().unwrap().contains("Null pointer"));
        tarfs_free_string(res_ptr);
    }
}

#[test]
fn test_c_ffi_malformed_json_and_unknown_action() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();

    let c_vault = CString::new(vault_dir.to_str().unwrap()).unwrap();
    let c_cache = CString::new(cache_dir.to_str().unwrap()).unwrap();
    let c_pass = CString::new("pass123").unwrap();
    let c_malformed = CString::new("{ not valid json }").unwrap();

    unsafe {
        let res_ptr = tarfs_ffi_invoke_extension_action(
            c_vault.as_ptr(),
            c_cache.as_ptr(),
            c_pass.as_ptr(),
            c_malformed.as_ptr(),
        );
        assert!(!res_ptr.is_null());
        let res_str = CStr::from_ptr(res_ptr).to_str().unwrap();
        let val: serde_json::Value = serde_json::from_str(res_str).unwrap();
        assert_eq!(val["ok"], false);
        assert!(val["message"].as_str().unwrap().contains("Malformed"));
        tarfs_free_string(res_ptr);

        let unknown_req = serde_json::json!({
            "action_id": "com.tarfs.action.unknown_action",
            "view_name": "main"
        });
        let c_unknown = CString::new(unknown_req.to_string()).unwrap();
        let res_ptr2 = tarfs_ffi_invoke_extension_action(
            c_vault.as_ptr(),
            c_cache.as_ptr(),
            c_pass.as_ptr(),
            c_unknown.as_ptr(),
        );
        assert!(!res_ptr2.is_null());
        let res_str2 = CStr::from_ptr(res_ptr2).to_str().unwrap();
        let val2: serde_json::Value = serde_json::from_str(res_str2).unwrap();
        assert_eq!(val2["ok"], false);
        assert!(val2["message"].as_str().unwrap().contains("Unsupported macOS extension action"));
        tarfs_free_string(res_ptr2);
    }
}

#[tokio::test]
async fn test_in_memory_duplex_ipc_ping_and_action() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let main_view = mgr.open_view("main").unwrap();
    main_view.write("hello.txt", 0, b"world").unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr.clone()));

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let bridge_clone = bridge.clone();
    let server_task = tokio::spawn(async move {
        let res = IpcServer::handle_connection(server_stream, bridge_clone).await;
        eprintln!("server finished with: {:?}", res);
    });

    let (client_read, mut client_write) = tokio::io::split(client_stream);
    use tokio::io::{ AsyncBufReadExt, AsyncWriteExt, BufReader };
    let mut client_reader = BufReader::new(client_read);

    // 1. Send Ping
    let ping_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping"
    });
    client_write
        .write_all(format!("{}\n", ping_req).as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    let mut resp_line = String::new();
    client_reader.read_line(&mut resp_line).await.unwrap();
    eprintln!("ping response: {}", resp_line);
    let resp: JsonRpcResponse = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp.result.unwrap()["pong"], true);

    // 2. Send Action (Snapshot)
    let action_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "action",
        "params": {
            "action_id": ACTION_SNAPSHOT,
            "view_name": "main",
            "item_path": null,
            "parameter": "Duplex Snapshot"
        }
    });
    client_write
        .write_all(format!("{}\n", action_req).as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    resp_line.clear();
    client_reader.read_line(&mut resp_line).await.unwrap();
    let resp2: JsonRpcResponse = serde_json::from_str(&resp_line).unwrap();
    let action_res: ExtensionActionResponse =
        serde_json::from_value(resp2.result.unwrap()).unwrap();
    assert!(action_res.ok);

    drop(client_write);
    drop(client_reader);
    let _ = server_task.await;
}

#[tokio::test]
#[ignore = "Live Unix socket connect requires unsandboxed host permissions"]
async fn test_unix_socket_ipc_ping_and_action() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let sock_dir = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = sock_dir.path().join("test_tarfs.sock");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let main_view = mgr.open_view("main").unwrap();
    main_view.write("hello.txt", 0, b"world").unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr.clone()));

    let server = IpcServer::new(socket_path.clone(), bridge);
    let mut handle = server.start().await.unwrap();

    let client = IpcClient::new(socket_path.clone());
    assert!(client.ping().await.unwrap());

    let action_req = ExtensionActionRequest {
        action_id: ACTION_SNAPSHOT.to_string(),
        view_name: "main".to_string(),
        item_path: None,
        parameter: Some("IPC Snapshot".to_string()),
    };
    let resp = client.invoke_action(action_req).await.unwrap();
    assert!(resp.ok);

    let badge = client.query_badge("main", ".tarfs/status.json").await.unwrap();
    assert_eq!(badge, "clean");

    handle.shutdown().await.unwrap();
    assert!(!socket_path.exists());
}
