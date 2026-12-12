//! IPC and C-FFI robustness test suite.
//!
//! Verifies null pointers, memory freeing, invalid UTF-8/JSON, oversized payloads,
//! unknown actions, disconnects, and concurrent calls without panic or memory unsafety.
#![allow(clippy::disallowed_methods)]

use std::ffi::{ CStr, CString };
use std::sync::Arc;
use tarfs_mount::*;
use tarfs_vfs::VaultManager;
use tokio::io::{ AsyncBufReadExt, AsyncWriteExt, BufReader };

#[test]
fn test_c_ffi_null_pointers_and_ownership() {
    unsafe {
        // Null pointers in all positions
        let ptr1 = tarfs_ffi_invoke_extension_action(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        assert!(!ptr1.is_null());
        let res1 = CStr::from_ptr(ptr1).to_str().unwrap();
        let val1: serde_json::Value = serde_json::from_str(res1).unwrap();
        assert_eq!(val1["ok"], false);
        tarfs_free_string(ptr1);

        // Safe free of NULL
        tarfs_free_string(std::ptr::null_mut());

        // Version query ownership
        let ver = tarfs_ffi_version();
        assert!(!ver.is_null());
        tarfs_free_string(ver);
    }
}

#[test]
fn test_c_ffi_oversized_payload_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass123", None).unwrap();

    let c_vault = CString::new(vault_dir.to_str().unwrap()).unwrap();
    let c_cache = CString::new(cache_dir.to_str().unwrap()).unwrap();
    let c_pass = CString::new("pass123").unwrap();

    // Create a payload string that exceeds MAX_FFI_STRING_LEN (16 MiB)
    let huge_param = "a".repeat(MAX_FFI_STRING_LEN + 1024);
    let huge_req = serde_json::json!({
        "action_id": ACTION_SNAPSHOT,
        "view_name": "main",
        "parameter": huge_param
    });
    let c_huge = CString::new(huge_req.to_string()).unwrap();

    unsafe {
        let res = tarfs_ffi_invoke_extension_action(
            c_vault.as_ptr(),
            c_cache.as_ptr(),
            c_pass.as_ptr(),
            c_huge.as_ptr(),
        );
        assert!(!res.is_null());
        let res_str = CStr::from_ptr(res).to_str().unwrap();
        let val: serde_json::Value = serde_json::from_str(res_str).unwrap();
        assert_eq!(val["ok"], false);
        assert!(val["message"].as_str().unwrap().contains("exceeds maximum bound"));
        tarfs_free_string(res);
    }
}

#[tokio::test]
async fn test_ipc_malformed_and_oversized_frames() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let bridge_clone = bridge.clone();
    let server_task = tokio::spawn(async move {
        let _ = IpcServer::handle_connection(server_stream, bridge_clone).await;
    });

    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut reader = BufReader::new(client_read);

    // 1. Malformed JSON
    client_write
        .write_all(b"this is not valid json at all\n")
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    let mut resp_line = String::new();
    reader.read_line(&mut resp_line).await.unwrap();
    let resp1: JsonRpcResponse = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp1.error.unwrap().code, -32700); // Parse error

    // 2. Unknown Method
    let unknown_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "nonexistent_rpc_method"
    });
    resp_line.clear();
    client_write
        .write_all(format!("{}\n", unknown_req).as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    reader.read_line(&mut resp_line).await.unwrap();
    let resp2: JsonRpcResponse = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp2.error.unwrap().code, -32601); // Method not found

    // 3. Missing Params for Action
    let missing_params_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "action"
    });
    resp_line.clear();
    client_write
        .write_all(format!("{}\n", missing_params_req).as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    reader.read_line(&mut resp_line).await.unwrap();
    let resp3: JsonRpcResponse = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp3.error.unwrap().code, -32602); // Invalid params

    // 4. Client disconnect test
    drop(client_write);
    drop(reader);
    let _ = server_task.await;
}

#[tokio::test]
async fn test_ipc_concurrent_connections() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "secret", None).unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));

    let mut tasks = Vec::new();
    for i in 0..10 {
        let bridge_clone = bridge.clone();
        tasks.push(tokio::spawn(async move {
            let (client_stream, server_stream) = tokio::io::duplex(32 * 1024);
            let s_handle = tokio::spawn(async move {
                let _ = IpcServer::handle_connection(server_stream, bridge_clone).await;
            });

            let (client_read, mut client_write) = tokio::io::split(client_stream);
            let mut reader = BufReader::new(client_read);

            let ping_req = serde_json::json!({
                "jsonrpc": "2.0",
                "id": i,
                "method": "ping"
            });
            client_write
                .write_all(format!("{}\n", ping_req).as_bytes())
                .await
                .unwrap();
            client_write.flush().await.unwrap();

            let mut resp = String::new();
            reader.read_line(&mut resp).await.unwrap();
            let parsed: JsonRpcResponse = serde_json::from_str(&resp).unwrap();
            assert_eq!(parsed.id.unwrap(), i);
            assert_eq!(parsed.result.unwrap()["pong"], true);

            drop(client_write);
            drop(reader);
            let _ = s_handle.await;
        }));
    }

    for t in tasks {
        t.await.unwrap();
    }
}

#[tokio::test]
async fn test_ipc_unterminated_oversized_frame_s4_10() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let s_handle = tokio::spawn(async move {
        let _ = IpcServer::handle_connection(server_stream, bridge).await;
    });

    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut reader = BufReader::new(client_read);

    // Stream an unterminated payload (no newline) exceeding MAX_IPC_FRAME_SIZE (1 MiB)
    let chunk = vec![b'x'; 32 * 1024];
    let total_to_send = MAX_IPC_FRAME_SIZE + 64 * 1024;
    let mut sent = 0;
    while sent < total_to_send {
        let n = (total_to_send - sent).min(chunk.len());
        if client_write.write_all(&chunk[..n]).await.is_err() {
            // Server may have closed early once limit was reached
            break;
        }
        sent += n;
    }
    let _ = client_write.flush().await;

    // Server must reject with -32600 Frame exceeds maximum bound
    let mut resp = String::new();
    let read_res = reader.read_line(&mut resp).await;
    assert!(read_res.is_ok());
    let parsed: JsonRpcResponse = serde_json::from_str(&resp).unwrap();
    assert_eq!(parsed.error.as_ref().unwrap().code, -32600);
    assert!(parsed.error.unwrap().message.contains("Frame exceeds maximum bound"));

    drop(client_write);
    drop(reader);
    let _ = s_handle.await;
}

#[tokio::test]
async fn test_ipc_socket_lifecycle_and_stale_cleanup_s4_12() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("test_lifecycle.sock");

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));

    // 1. Regular file at socket path must NOT be deleted
    let regular_file = tmp.path().join("not_a_socket.sock");
    std::fs::write(&regular_file, b"user content that must not be deleted").unwrap();
    let bad_server = IpcServer::new(regular_file.clone(), bridge.clone());
    let bad_res = bad_server.start().await;
    assert!(bad_res.is_err());
    assert!(bad_res.unwrap_err().to_string().contains("is not a socket"));
    assert_eq!(std::fs::read(&regular_file).unwrap(), b"user content that must not be deleted");

    // 2. Start initial live server
    let server1 = IpcServer::new(socket_path.clone(), bridge.clone());
    let mut handle1 = server1.start().await.unwrap();
    assert!(socket_path.exists());

    // 3. Second server starting on same socket must fail without unlinking the live socket
    let server2 = IpcServer::new(socket_path.clone(), bridge.clone());
    let err2 = server2.start().await.unwrap_err();
    assert!(
        err2.to_string().contains("another server holds active lock") ||
        err2.to_string().contains("active server is already reachable")
    );
    assert!(socket_path.exists());

    // 4. Shut down first server cleanly
    handle1.shutdown().await.unwrap();
    assert!(!socket_path.exists());

    // 5. Subsequent server can now start cleanly
    let server3 = IpcServer::new(socket_path.clone(), bridge.clone());
    let mut handle3 = server3.start().await.unwrap();
    assert!(socket_path.exists());
    handle3.shutdown().await.unwrap();
}

#[tokio::test]
async fn test_ipc_socket_permissions_fail_closed_s4_14() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("perm_test.sock");

    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");
    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass", None).unwrap();
    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));

    // 1. With simulated permission failure, server startup must fail closed
    let mut failing_server = IpcServer::new(socket_path.clone(), bridge.clone());
    failing_server.simulate_permission_failure_for_test(true);

    let err = failing_server.start().await.unwrap_err();
    let err_msg = format!("{err:#}");
    assert!(
        err_msg.contains("Failed to secure socket permissions"),
        "error must indicate failed socket permission enforcement: {err_msg}"
    );

    // 2. The socket file created during startup must be removed on failure
    assert!(
        !socket_path.exists(),
        "socket file must be removed when permissions cannot be secured"
    );

    // 3. Normal server startup succeeds and sets owner-only 0o600 permissions
    let valid_server = IpcServer::new(socket_path.clone(), bridge.clone());
    let mut handle = valid_server.start().await.unwrap();
    assert!(socket_path.exists(), "socket file must exist after successful start");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&socket_path).unwrap();
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "socket permissions must be owner-only 0o600"
        );
    }

    handle.shutdown().await.unwrap();
    assert!(!socket_path.exists());
}

#[tokio::test]
async fn test_ipc_duplex_readdir_getattr_read_chunk() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "testpass", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write("hello.txt", 0, b"Hello, TarFS on-demand world!").unwrap();
    view.write("sub/nested.txt", 0, b"Nested file content").unwrap();
    view.snapshot("initial commit", false).unwrap();

    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let bridge_clone = bridge.clone();
    let server_task = tokio::spawn(async move {
        let _ = IpcServer::handle_connection(server_stream, bridge_clone).await;
    });

    let (client_read, mut client_write) = tokio::io::split(client_stream);
    let mut reader = BufReader::new(client_read);

    // 1. readdir on root
    let readdir_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "readdir",
        "params": {
            "view_name": "main",
            "dir_path": ""
        }
    });
    client_write.write_all(format!("{}\n", readdir_req).as_bytes()).await.unwrap();
    client_write.flush().await.unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let resp: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    assert!(resp.error.is_none());
    let entries = resp.result.unwrap()["entries"].as_array().unwrap().clone();
    assert!(entries.iter().any(|i| i["name"] == "hello.txt"));
    assert!(entries.iter().any(|i| i["name"] == "sub"));

    // 2. readdir on subfolder
    let sub_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "readdir",
        "params": {
            "view_name": "main",
            "dir_path": "sub"
        }
    });
    client_write.write_all(format!("{}\n", sub_req).as_bytes()).await.unwrap();
    client_write.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let sub_resp: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    let sub_entries = sub_resp.result.unwrap()["entries"].as_array().unwrap().clone();
    assert_eq!(sub_entries.len(), 1);
    assert_eq!(sub_entries[0]["name"], "nested.txt");

    // 3. getattr
    let attr_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "getattr",
        "params": {
            "view_name": "main",
            "item_path": "hello.txt"
        }
    });
    client_write.write_all(format!("{}\n", attr_req).as_bytes()).await.unwrap();
    client_write.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let attr_resp: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    let attr = attr_resp.result.unwrap();
    assert_eq!(attr["name"], "hello.txt");
    assert_eq!(attr["size"], b"Hello, TarFS on-demand world!".len() as u64);
    assert_eq!(attr["is_dir"], false);

    // 4. read chunk
    let read_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "read",
        "params": {
            "view_name": "main",
            "item_path": "hello.txt",
            "offset": 7,
            "size": 5
        }
    });
    client_write.write_all(format!("{}\n", read_req).as_bytes()).await.unwrap();
    client_write.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let read_resp: JsonRpcResponse = serde_json::from_str(&line).unwrap();
    let hex_val = read_resp.result.unwrap()["hex"].as_str().unwrap().to_string();
    assert_eq!(hex_val, hex::encode(b"TarFS"));

    drop(client_write);
    drop(reader);
    let _ = server_task.await;
}

#[tokio::test]
#[ignore = "Live Unix socket connect requires unsandboxed host permissions"]
async fn test_ipc_readdir_getattr_read_chunk_live_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let socket_path = tmp.path().join("ipc_io.sock");
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir, cache_dir, "testpass", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write("hello.txt", 0, b"Hello, TarFS on-demand world!").unwrap();
    view.snapshot("initial commit", false).unwrap();

    let bridge = Arc::new(MacOsExtensionBridge::new(mgr));
    let server = IpcServer::new(socket_path.clone(), bridge);
    let mut handle = server.start().await.unwrap();

    let client = IpcClient::new(socket_path);
    let root_items = client.readdir("main", "").await.unwrap();
    assert!(root_items.iter().any(|i| i["name"] == "hello.txt"));

    handle.shutdown().await.unwrap();
}

#[test]
fn test_c_ffi_readdir_getattr_read_chunk() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let cache_dir = tmp.path().join("cache");

    let mgr = VaultManager::init_vault(vault_dir.clone(), cache_dir.clone(), "pass456", None).unwrap();
    let view = mgr.open_view("main").unwrap();
    view.write("doc.txt", 0, b"1234567890ABCDEF").unwrap();
    view.snapshot("snap", false).unwrap();
    drop(view);
    drop(mgr);

    let c_vault = CString::new(vault_dir.to_str().unwrap()).unwrap();
    let c_cache = CString::new(cache_dir.to_str().unwrap()).unwrap();
    let c_pass = CString::new("pass456").unwrap();
    let c_view = CString::new("main").unwrap();
    let c_dir = CString::new("").unwrap();
    let c_item = CString::new("doc.txt").unwrap();

    unsafe {
        // 1. NULL safety and wrong passphrase
        assert!(tarfs_ffi_open_vault(std::ptr::null(), c_cache.as_ptr(), c_pass.as_ptr()).is_null());
        let bad_pass = CString::new("wrong-pass").unwrap();
        assert!(tarfs_ffi_open_vault(c_vault.as_ptr(), c_cache.as_ptr(), bad_pass.as_ptr()).is_null());
        tarfs_ffi_close_vault(std::ptr::null_mut());

        let null_readdir = tarfs_ffi_readdir(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        assert!(!null_readdir.is_null());
        let null_readdir_str = CStr::from_ptr(null_readdir).to_str().unwrap();
        let val: serde_json::Value = serde_json::from_str(null_readdir_str).unwrap();
        assert_eq!(val["ok"], false);
        tarfs_free_string(null_readdir);

        // Open opaque unlocked vault session handle once (avoids repeated Argon2id)
        let handle = tarfs_ffi_open_vault(c_vault.as_ptr(), c_cache.as_ptr(), c_pass.as_ptr());
        assert!(!handle.is_null());

        // 2. C-FFI readdir
        let res_dir = tarfs_ffi_readdir(
            handle,
            c_view.as_ptr(),
            c_dir.as_ptr(),
        );
        assert!(!res_dir.is_null());
        let res_dir_str = CStr::from_ptr(res_dir).to_str().unwrap();
        let val_dir: serde_json::Value = serde_json::from_str(res_dir_str).unwrap();
        assert_eq!(val_dir["ok"], true);
        assert!(val_dir["entries"].as_array().unwrap().iter().any(|x| x["name"] == "doc.txt"));
        tarfs_free_string(res_dir);

        // 3. C-FFI getattr
        let res_attr = tarfs_ffi_getattr(
            handle,
            c_view.as_ptr(),
            c_item.as_ptr(),
        );
        assert!(!res_attr.is_null());
        let res_attr_str = CStr::from_ptr(res_attr).to_str().unwrap();
        let val_attr: serde_json::Value = serde_json::from_str(res_attr_str).unwrap();
        assert_eq!(val_attr["ok"], true);
        assert_eq!(val_attr["name"], "doc.txt");
        assert_eq!(val_attr["size"], 16);
        tarfs_free_string(res_attr);

        // 4. C-FFI read_chunk
        let mut out_len: usize = 0;
        let buf_ptr = tarfs_ffi_read_chunk(
            handle,
            c_view.as_ptr(),
            c_item.as_ptr(),
            0,
            65536,
            &mut out_len,
        );
        assert!(!buf_ptr.is_null());
        assert_eq!(out_len, 16);
        let slice = std::slice::from_raw_parts(buf_ptr, out_len);
        assert_eq!(slice, b"1234567890ABCDEF");
        tarfs_ffi_free_buffer(buf_ptr, out_len);

        // 5. C-FFI free buffer on NULL is safe
        tarfs_ffi_free_buffer(std::ptr::null_mut(), 0);

        // 6. Close opaque vault handle
        tarfs_ffi_close_vault(handle);
    }
}
