//! Zero-local-tar `--stream-mode` & non-blocking `upper_gen2` CoW overlay rotation E2E tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use tarfs_cloud::{MockTransport, S3Credentials, S3StorageProvider, TransportResponse};
use tarfs_vfs::{FilesystemRemoteStorageProvider, VaultManager};

fn count_tar_files(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tar"))
        .count()
}

#[test]
fn test_stream_mode_zero_local_tar_and_multi_client_merge() {
    let tmp = tempfile::tempdir().unwrap();
    let remote_dir = tmp.path().join("remote_stream");
    let provider = Arc::new(
        FilesystemRemoteStorageProvider::new(remote_dir).with_confirmed_durability(true),
    );
    let passphrase = "e2e-stream-mode-secret";

    // 1. Client A in zero-local-tar stream mode.
    let vault_a = tmp.path().join("vault_a");
    let cache_a = tmp.path().join("cache_a");
    let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a.clone(), passphrase, None).unwrap();
    mgr_a.set_remote_provider(provider.clone());
    mgr_a.set_stream_mode(true);
    let view_a = mgr_a.open_view("main").unwrap();

    let payload = vec![0x7Au8; 128 * 1024];
    view_a.write_full_file("stream_a.bin", &payload).unwrap();
    view_a.snapshot("stream A", false).unwrap();

    assert_eq!(count_tar_files(&vault_a.join("layers")), 0);
    assert_eq!(count_tar_files(&cache_a.join("layers")), 0);

    // 2. Client B in zero-local-tar stream mode pulls, reads via Range requests, and commits disjoint edit.
    let vault_b = tmp.path().join("vault_b");
    let cache_b = tmp.path().join("cache_b");
    fs::create_dir_all(&vault_b).unwrap();
    fs::create_dir_all(&cache_b).unwrap();
    fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
    let mgr_b = VaultManager::open_with_passphrase(vault_b.clone(), cache_b.clone(), passphrase).unwrap();
    mgr_b.set_remote_provider(provider.clone());
    mgr_b.set_stream_mode(true);
    let view_b = mgr_b.pull_view_from_provider("main", provider.as_ref()).unwrap();

    assert_eq!(view_b.read("stream_a.bin", 0, payload.len()).unwrap(), payload);
    assert_eq!(count_tar_files(&vault_b.join("layers")), 0);
    assert_eq!(count_tar_files(&cache_b.join("layers")), 0);

    view_b.write_full_file("stream_b.txt", b"from-stream-b\n").unwrap();
    view_b.snapshot("stream B", false).unwrap();

    // 3. Client A refreshes & merges Client B's commit in stream mode.
    for tip in mgr_a.refresh_remote_tips("main").unwrap() {
        view_a.merge_from_head(&tip, None).unwrap();
        assert!(view_a.conflicts().is_empty());
        view_a.snapshot("merge stream B", false).unwrap();
    }
    assert_eq!(view_a.read("stream_b.txt", 0, 64).unwrap(), b"from-stream-b\n");
    assert_eq!(count_tar_files(&vault_a.join("layers")), 0);
}

#[test]
fn test_nonblocking_upper_gen2_rotation_during_slow_snapshot_upload() {
    let tmp = tempfile::tempdir().unwrap();
    let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));

    let store_ref = store.clone();
    let gate_ref = gate.clone();
    let transport = MockTransport::new(move |req| {
        if req.method == "PUT" && req.url.ends_with(".tar") {
            let (lock, cv) = &*gate_ref;
            let mut state = lock.lock().unwrap();
            if !state.0 {
                state.0 = true;
                cv.notify_all();
                while !state.1 {
                    state = cv.wait(state).unwrap();
                }
            }
        }
        let path_and_query = req
            .url
            .split("://")
            .nth(1)
            .and_then(|s| s.find('/').map(|i| &s[i..]))
            .unwrap_or("/");
        if req.method == "GET" && path_and_query.contains("list-type=2") {
            let prefix = path_and_query
                .split('?')
                .nth(1)
                .and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("prefix="))
                        .map(|p| p.replace("%2F", "/"))
                })
                .unwrap_or_default();
            let map = store_ref.lock().unwrap();
            let mut contents = String::new();
            for k in map.keys() {
                if k.starts_with(&prefix) {
                    contents.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                }
            }
            let xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>{contents}</ListBucketResult>"#
            );
            return Ok(TransportResponse::new(200, xml.as_bytes().to_vec()));
        }
        let key = path_and_query
            .strip_prefix("/gen2-bucket/")
            .unwrap_or(path_and_query.trim_start_matches('/'))
            .to_string();
        let mut map = store_ref.lock().unwrap();
        match req.method.as_str() {
            "PUT" => {
                map.insert(key, req.body.to_vec());
                Ok(TransportResponse::new(200, Vec::new()))
            }
            "GET" => Ok(map
                .get(&key)
                .map(|b| TransportResponse::new(200, b.clone()))
                .unwrap_or_else(|| TransportResponse::new(404, Vec::new()))),
            "HEAD" => Ok(map
                .get(&key)
                .map(|b| {
                    TransportResponse::new(200, Vec::new())
                        .with_header("content-length", &b.len().to_string())
                })
                .unwrap_or_else(|| TransportResponse::new(404, Vec::new()))),
            _ => Ok(TransportResponse::new(200, Vec::new())),
        }
    });

    let creds = S3Credentials::new(
        "mock-key",
        "mock-secret",
        "us-east-1",
        Some("http://mock-s3.local".to_string()),
    );
    let provider = Arc::new(S3StorageProvider::with_transport(
        creds,
        "gen2-bucket",
        "TarFS/gen2",
        Arc::new(transport),
    ));

    let mgr = VaultManager::init_vault(
        tmp.path().join("vault"),
        tmp.path().join("cache"),
        "e2e-gen2-secret",
        None,
    )
    .unwrap();
    mgr.set_remote_provider(provider);
    let view = mgr.open_view("main").unwrap();

    // Seed gen1 payload.
    view.write_full_file("gen1.txt", b"committed-in-snap1\n")
        .unwrap();

    // Start non-blocking snapshot 1 on a background thread.
    let view_bg = view.clone();
    let snap_handle = std::thread::spawn(move || {
        view_bg
            .snapshot_nonblocking("slow snap 1", false, std::time::Duration::from_secs(2))
            .unwrap()
    });

    // Wait until snapshot 1 has frozen upper_gen1 and entered S3 PUT for `.tar`.
    {
        let (lock, cv) = &*gate;
        let mut state = lock.lock().unwrap();
        while !state.0 {
            state = cv.wait(state).unwrap();
        }
    }

    // Perform concurrent foreground writes while snapshot 1 is uploading -> lands in upper_gen2!
    view.write_full_file("gen2.txt", b"written-during-upload\n")
        .unwrap();

    // Unblock snapshot 1 upload.
    {
        let (lock, cv) = &*gate;
        let mut state = lock.lock().unwrap();
        state.1 = true;
        cv.notify_all();
    }

    let snap1 = snap_handle.join().unwrap();
    assert_eq!(snap1.files_committed, 1);

    // gen2.txt must remain dirty in upper_gen2 and commit cleanly in snapshot 2.
    assert!(view.dirty_count() >= 1);
    let snap2 = view.snapshot("snap 2 from upper_gen2", false).unwrap();
    assert_eq!(snap2.files_committed, 1);

    assert_eq!(
        view.read("gen1.txt", 0, 64).unwrap(),
        b"committed-in-snap1\n"
    );
    assert_eq!(
        view.read("gen2.txt", 0, 64).unwrap(),
        b"written-during-upload\n"
    );
}

#[test]
fn test_virtual_mount_ipc_chunk_streaming_and_cloud_range_cache_warming() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tarfs_mount::{IpcServer, JsonRpcResponse, MacOsExtensionBridge};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let tmp = tempfile::tempdir().unwrap();
        let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let range_requests = Arc::new(AtomicUsize::new(0));

        let store_ref = store.clone();
        let range_ref = range_requests.clone();
        let transport = MockTransport::new(move |req| {
            let mut map = store_ref.lock().unwrap();
            let path_and_query = req
                .url
                .split("://")
                .nth(1)
                .and_then(|s| s.find('/').map(|i| &s[i..]))
                .unwrap_or("/");

            if req.method == "GET" && path_and_query.contains("list-type=2") {
                let prefix = path_and_query
                    .split("prefix=")
                    .nth(1)
                    .map(|p| p.split('&').next().unwrap_or(""))
                    .unwrap_or("")
                    .replace("%2F", "/")
                    .replace("%2f", "/");
                let mut xml = String::from(
                    r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
                );
                for k in map.keys() {
                    if k.starts_with(&prefix) {
                        xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
                    }
                }
                xml.push_str("</ListBucketResult>");
                return Ok(TransportResponse::new(200, xml.into_bytes()));
            }

            let key = path_and_query
                .strip_prefix("/range-bucket/")
                .unwrap_or(path_and_query.trim_start_matches('/'))
                .split('?')
                .next()
                .unwrap_or("")
                .to_string();

            match req.method.as_str() {
                "PUT" => {
                    map.insert(key, req.body.to_vec());
                    Ok(TransportResponse::new(200, Vec::new()))
                }
                "GET" => {
                    if let Some(bytes) = map.get(&key) {
                        if let Some(range_val) = req
                            .headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                            .map(|(_, v)| v.as_str())
                        {
                            if let Some(spec) = range_val.strip_prefix("bytes=") {
                                range_ref.fetch_add(1, Ordering::SeqCst);
                                let parts: Vec<&str> = spec.split('-').collect();
                                if parts.len() == 2 {
                                    let start: usize = parts[0].parse().unwrap_or(0);
                                    let end: usize = parts[1]
                                        .parse()
                                        .unwrap_or(bytes.len().saturating_sub(1))
                                        .min(bytes.len().saturating_sub(1));
                                    if start <= end && start < bytes.len() {
                                        return Ok(
                                            TransportResponse::new(206, bytes[start..=end].to_vec())
                                        );
                                    }
                                }
                            }
                        }
                        Ok(TransportResponse::new(200, bytes.clone()))
                    } else {
                        Ok(TransportResponse::new(404, Vec::new()))
                    }
                }
                "HEAD" => Ok(map
                    .get(&key)
                    .map(|b| {
                        TransportResponse::new(200, Vec::new())
                            .with_header("content-length", &b.len().to_string())
                    })
                    .unwrap_or_else(|| TransportResponse::new(404, Vec::new()))),
                _ => Ok(TransportResponse::new(200, Vec::new())),
            }
        });

        let creds = S3Credentials::new(
            "mock-key",
            "mock-secret",
            "us-east-1",
            Some("http://mock-s3.local".to_string()),
        );
        let provider = Arc::new(S3StorageProvider::with_transport(
            creds,
            "range-bucket",
            "TarFS/range-vault",
            Arc::new(transport),
        ));
        let passphrase = "e2e-virtual-mount-range-secret";

        // 1. Client A commits a 128 KiB file (2 x 64 KiB chunks) in stream mode.
        let vault_a = tmp.path().join("vault_a");
        let cache_a = tmp.path().join("cache_a");
        let mgr_a = VaultManager::init_vault(vault_a.clone(), cache_a, passphrase, None).unwrap();
        mgr_a.set_remote_provider(provider.clone());
        mgr_a.set_stream_mode(true);
        let view_a = mgr_a.open_view("main").unwrap();
        let chunk0 = vec![0x41u8; 64 * 1024];
        let chunk1 = vec![0x42u8; 64 * 1024];
        let mut full_payload = chunk0.clone();
        full_payload.extend_from_slice(&chunk1);
        view_a
            .write_full_file("virtual_stream.bin", &full_payload)
            .unwrap();
        view_a.snapshot("stream 128k", false).unwrap();

        // 2. Client B opens in stream mode with on-demand chunk cache enabled and serves virtual mount IPC
        //    (simulating FSKit `FSItemRead` / FileProvider `fetchContents` 64 KiB chunk streaming).
        let vault_b = tmp.path().join("vault_b");
        let cache_b = tmp.path().join("cache_b");
        fs::create_dir_all(&vault_b).unwrap();
        fs::create_dir_all(&cache_b).unwrap();
        fs::copy(vault_a.join("tarfs.vault"), vault_b.join("tarfs.vault")).unwrap();
        let mgr_b = VaultManager::open_with_passphrase(vault_b, cache_b, passphrase).unwrap();
        mgr_b.set_remote_provider(provider.clone());
        mgr_b.set_stream_mode(true);
        mgr_b.tar_reader().set_chunk_cache_enabled(true);
        let _view_b = mgr_b
            .pull_view_from_provider("main", provider.as_ref())
            .unwrap();

        let bridge = Arc::new(MacOsExtensionBridge::new(mgr_b));
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let _ = IpcServer::handle_connection(server_stream, bridge).await;
        });

        let (client_read, mut client_write) = tokio::io::split(client_stream);
        let mut reader = BufReader::new(client_read);
        let mut line = String::new();

        // 3. Cold 64 KiB chunk 0 read over IPC -> triggers remote HTTP Range request.
        let before_cold = range_requests.load(Ordering::SeqCst);
        let read_c0 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "read",
            "params": {
                "view_name": "main",
                "item_path": "virtual_stream.bin",
                "offset": 0,
                "size": 65536
            }
        });
        client_write
            .write_all(format!("{read_c0}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let resp0: JsonRpcResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(
            resp0.result.unwrap()["hex"].as_str().unwrap(),
            hex::encode(&chunk0)
        );
        let after_cold = range_requests.load(Ordering::SeqCst);
        assert!(
            after_cold > before_cold,
            "cold 64 KiB chunk read must issue a remote HTTP Range request"
        );

        // 4. Warm 64 KiB chunk 0 read over IPC -> served from on-demand chunk cache (0 new Range requests!).
        client_write
            .write_all(format!("{read_c0}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let resp0_warm: JsonRpcResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(
            resp0_warm.result.unwrap()["hex"].as_str().unwrap(),
            hex::encode(&chunk0)
        );
        let after_warm = range_requests.load(Ordering::SeqCst);
        assert_eq!(
            after_warm, after_cold,
            "warm 64 KiB chunk read must hit the in-memory chunk cache without issuing a remote Range request"
        );

        // 5. Cold 64 KiB chunk 1 read (`offset: 65536`) -> issues Range request for second chunk.
        let read_c1 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "read",
            "params": {
                "view_name": "main",
                "item_path": "virtual_stream.bin",
                "offset": 65536,
                "size": 65536
            }
        });
        client_write
            .write_all(format!("{read_c1}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let resp1: JsonRpcResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(
            resp1.result.unwrap()["hex"].as_str().unwrap(),
            hex::encode(&chunk1)
        );
        assert!(range_requests.load(Ordering::SeqCst) > after_warm);

        drop(client_write);
        drop(reader);
        let _ = server_task.await;
    });
}
