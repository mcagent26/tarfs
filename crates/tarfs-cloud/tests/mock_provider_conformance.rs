//! Comprehensive mock provider conformance test suite for Google Drive, OneDrive, and S3.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tarfs_cloud::*;
use tarfs_tar::LayerRangeReader;
use tarfs_vfs::{MountRecord, RemoteStorageProvider, SubsumptionProof};

#[test]
fn test_s3_storage_provider_conformance() {
    #[derive(Default)]
    struct MockS3Storage {
        objects: Mutex<HashMap<String, Vec<u8>>>,
    }

    let storage = Arc::new(MockS3Storage::default());
    let st = storage.clone();

    let transport = Arc::new(MockTransport::new(move |req: TransportRequest| {
        let path = reqwest::Url::parse(&req.url)
            .map(|u| u.path().to_string())
            .unwrap_or_else(|_| req.url.clone());

        let query = reqwest::Url::parse(&req.url)
            .ok()
            .and_then(|u| u.query().map(|q| q.to_string()))
            .unwrap_or_default();

        let object_key = if let Some(stripped) = path.strip_prefix("/test-bucket/") {
            stripped.to_string()
        } else {
            path.trim_start_matches('/').to_string()
        };

        if (object_key.is_empty() || path == "/test-bucket") && query.contains("list-type=2") {
            let raw_prefix = query
                .split('&')
                .find(|p| p.starts_with("prefix="))
                .and_then(|p| p.strip_prefix("prefix="))
                .unwrap_or("");
            let prefix = simple_urldecode(raw_prefix);
            let objects = st.objects.lock().unwrap();
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult>\n");
            for (k, _) in objects.iter() {
                if k.starts_with(&prefix) {
                    xml.push_str(&format!("<Contents><Key>{}</Key></Contents>\n", k));
                }
            }
            xml.push_str("</ListBucketResult>");
            return Ok(TransportResponse::new(200, xml.into_bytes()));
        }

        match req.method.as_str() {
            "PUT" => {
                st.objects.lock().unwrap().insert(object_key, req.body.to_vec());
                Ok(TransportResponse::new(200, Vec::new()))
            }
            "HEAD" => {
                let objects = st.objects.lock().unwrap();
                if objects.contains_key(&object_key) {
                    Ok(TransportResponse::new(200, Vec::new()))
                } else {
                    Ok(TransportResponse::new(404, Vec::new()))
                }
            }
            "GET" => {
                let objects = st.objects.lock().unwrap();
                let data = match objects.get(&object_key) {
                    Some(d) => d.clone(),
                    None => return Ok(TransportResponse::new(404, Vec::new())),
                };

                if let Some(range) = req.headers.get("range") {
                    if let Some(spec) = range.strip_prefix("bytes=") {
                        if let Some((start, end)) = spec.split_once('-') {
                            let s_idx: usize = start.parse().unwrap_or(0);
                            let e_idx: usize = end.parse().unwrap_or(data.len() - 1);
                            let slice = data[s_idx..=(e_idx.min(data.len().saturating_sub(1)))].to_vec();
                            return Ok(TransportResponse::new(206, slice));
                        }
                    }
                }
                Ok(TransportResponse::new(200, data))
            }
            "DELETE" => {
                st.objects.lock().unwrap().remove(&object_key);
                Ok(TransportResponse::new(204, Vec::new()))
            }
            _ => Ok(TransportResponse::new(405, Vec::new())),
        }
    }));

    let creds = S3Credentials::new(
        "TEST_ACCESS_KEY",
        "TEST_SECRET_KEY",
        "us-east-1",
        Some("http://s3.example.com".to_string()),
    );

    let s3 = S3StorageProvider::with_transport(creds, "test-bucket", "vault-root", transport);

    // 1. Upload layer
    let layer_id = "20261111_layer_s3_test";
    let tar_payload = b"TAR_ARCHIVE_DATA_FOR_S3_TEST_0123456789";
    let idx_payload = b"IDX_PAYLOAD_FOR_S3";

    s3.upload_layer(layer_id, tar_payload, idx_payload).unwrap();

    // 2. Verify durability
    assert!(s3.verify_remote_durability(layer_id).unwrap());
    assert!(!s3.verify_remote_durability("nonexistent_layer").unwrap());

    // 3. Test Range read
    let range = s3.read_layer_range(layer_id, 4, 11).unwrap();
    assert_eq!(range, b"ARCHIVE_DAT");

    // 4. Publish view head
    s3.publish_view_head("main", "head_1", b"HEAD_DATA_1").unwrap();
    s3.publish_view_head("main", "head_2", b"HEAD_DATA_2").unwrap();

    let heads = s3.list_view_heads("main").unwrap();
    assert_eq!(heads, vec!["head_1", "head_2"]);

    let head1_bytes = s3.get_view_head_by_id("main", "head_1").unwrap().unwrap();
    assert_eq!(head1_bytes, b"HEAD_DATA_1");

    // 5. Mount registration and active check
    let mount = MountRecord::new("m_s3", "client_s3", "head_1", "2026-11-11T12:00:00Z", None);
    s3.register_mount("main", &mount).unwrap();

    let mounts = s3.list_mounts("main", false).unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].mount_id, "m_s3");

    // 6. Trimming protected by active mount
    let proof = SubsumptionProof::new("main", "head_1", "head_2");
    let trimmed = s3.trim_subsumed_head("main", "head_1", "head_2", &proof).unwrap();
    assert!(!trimmed, "active mount pointing to head_1 must protect it from trimming");

    // 7. Unmount and trim
    assert!(s3.remove_mount("main", "m_s3").unwrap());
    let trimmed_now = s3.trim_subsumed_head("main", "head_1", "head_2", &proof).unwrap();
    assert!(trimmed_now, "head_1 must be trimmed once unmounted and valid proof provided");
    assert!(s3.get_view_head_by_id("main", "head_1").unwrap().is_none());
    assert!(s3.get_view_head_by_id("main", "head_2").unwrap().is_some());
}

#[test]
fn test_onedrive_provider_conformance() {
    #[derive(Default)]
    struct MockOneDriveState {
        items: Mutex<HashMap<String, Vec<u8>>>,
        sessions: Mutex<HashMap<String, (String, Vec<u8>)>>,
        next_session: AtomicUsize,
    }

    let state = Arc::new(MockOneDriveState::default());
    let st = state.clone();

    let transport = Arc::new(MockTransport::new(move |req: TransportRequest| {
        let uri_path = reqwest::Url::parse(&req.url)
            .map(|u| u.path().to_string())
            .unwrap_or_else(|_| req.url.clone());

        if uri_path.starts_with("/upload_session/") {
            let sess_id = uri_path.strip_prefix("/upload_session/").unwrap().to_string();
            let mut sessions = st.sessions.lock().unwrap();
            if let Some((item_path, buffer)) = sessions.get_mut(&sess_id) {
                buffer.extend_from_slice(&req.body.to_vec());
                st.items.lock().unwrap().insert(item_path.clone(), buffer.clone());
            }
            return Ok(TransportResponse::new(200, Vec::new()));
        }

        let prefix = "/me/drive/root:/";
        if let Some(pos) = uri_path.find(prefix) {
            let rel = &uri_path[pos + prefix.len()..];
            if rel.ends_with(":/createUploadSession") {
                let item_path = rel.trim_end_matches(":/createUploadSession").to_string();
                let sess_id = format!("sess_{}", st.next_session.fetch_add(1, Ordering::SeqCst));
                st.sessions.lock().unwrap().insert(sess_id.clone(), (item_path, Vec::new()));
                let upload_url = format!("http://graph.microsoft.com/upload_session/{sess_id}");
                let resp_json = serde_json::json!({ "uploadUrl": upload_url });
                return Ok(TransportResponse::new(200, serde_json::to_vec(&resp_json).unwrap()));
            }

            if rel.ends_with(":/content") {
                let item_path = rel.trim_end_matches(":/content").to_string();
                if req.method == "PUT" {
                    st.items.lock().unwrap().insert(item_path, req.body.to_vec());
                    return Ok(TransportResponse::new(200, Vec::new()));
                } else if req.method == "GET" {
                    let items = st.items.lock().unwrap();
                    let data = match items.get(&item_path) {
                        Some(d) => d.clone(),
                        None => return Ok(TransportResponse::new(404, Vec::new())),
                    };

                    if let Some(range) = req.headers.get("range") {
                        if let Some(spec) = range.strip_prefix("bytes=") {
                            if let Some((start, end)) = spec.split_once('-') {
                                let s_idx: usize = start.parse().unwrap_or(0);
                                let e_idx: usize = end.parse().unwrap_or(data.len() - 1);
                                let slice = data[s_idx..=(e_idx.min(data.len().saturating_sub(1)))].to_vec();
                                return Ok(TransportResponse::new(206, slice));
                            }
                        }
                    }
                    return Ok(TransportResponse::new(200, data));
                }
            }

            if rel.ends_with(":/children") {
                let parent_prefix = rel.trim_end_matches(":/children").to_string();
                let items = st.items.lock().unwrap();
                let mut children = Vec::new();
                let prefix_slash = format!("{parent_prefix}/");

                for (k, _) in items.iter() {
                    if let Some(sub) = k.strip_prefix(&prefix_slash) {
                        if !sub.contains('/') {
                            children.push(serde_json::json!({ "name": sub }));
                        }
                    }
                }
                let resp_json = serde_json::json!({ "value": children });
                return Ok(TransportResponse::new(200, serde_json::to_vec(&resp_json).unwrap()));
            }

            if req.method == "DELETE" {
                st.items.lock().unwrap().remove(rel);
                return Ok(TransportResponse::new(204, Vec::new()));
            }
        }

        Ok(TransportResponse::new(404, Vec::new()))
    }));

    let auth = OAuthTokenManager::with_static_token("mock-onedrive-token");
    let onedrive = OneDriveProvider::with_transport(auth, "TarVault", transport);

    // 1. Upload layer
    let layer_id = "20261111_layer_onedrive_test";
    let tar_payload = b"ONEDRIVE_TAR_ARCHIVE_DATA_XYZ_987654321";
    let idx_payload = b"ONEDRIVE_IDX_DATA";

    onedrive.upload_layer(layer_id, tar_payload, idx_payload).unwrap();

    // 2. Verify durability
    assert!(onedrive.verify_remote_durability(layer_id).unwrap());
    assert!(!onedrive.verify_remote_durability("absent_layer").unwrap());

    // 3. Range read
    let range = onedrive.read_layer_range(layer_id, 9, 11).unwrap();
    assert_eq!(range, b"TAR_ARCHIVE");

    // 4. View heads
    onedrive.publish_view_head("main", "head_od_1", b"OD_HEAD_1").unwrap();
    onedrive.publish_view_head("main", "head_od_2", b"OD_HEAD_2").unwrap();

    let heads = onedrive.list_view_heads("main").unwrap();
    assert_eq!(heads, vec!["head_od_1", "head_od_2"]);

    // 5. Mount record
    let mount = MountRecord::new("m_od", "client_od", "head_od_1", "2026-11-11T12:00:00Z", None);
    onedrive.register_mount("main", &mount).unwrap();

    let mounts = onedrive.list_mounts("main", false).unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].mount_id, "m_od");

    // 6. Safe trimming
    let proof = SubsumptionProof::new("main", "head_od_1", "head_od_2");
    assert!(!onedrive.trim_subsumed_head("main", "head_od_1", "head_od_2", &proof).unwrap());

    assert!(onedrive.remove_mount("main", "m_od").unwrap());
    assert!(onedrive.trim_subsumed_head("main", "head_od_1", "head_od_2", &proof).unwrap());
    assert!(onedrive.get_view_head_by_id("main", "head_od_1").unwrap().is_none());
    assert!(onedrive.get_view_head_by_id("main", "head_od_2").unwrap().is_some());
}

#[test]
fn test_google_drive_provider_conformance() {
    #[derive(Default)]
    struct MockDriveState {
        files: Mutex<HashMap<String, (String, String, Vec<u8>)>>, // id -> (name, parent, content)
        next_id: AtomicUsize,
    }

    let state = Arc::new(MockDriveState::default());
    let st = state.clone();

    let transport = Arc::new(MockTransport::new(move |req: TransportRequest| {
        let uri = reqwest::Url::parse(&req.url)
            .map_err(|e| CloudError::InvalidInput(e.to_string()))?;
        let path = uri.path();
        let query = uri.query().unwrap_or("");

        // Resumable upload chunk PUT
        if path.starts_with("/upload_session/") {
            let id = path.strip_prefix("/upload_session/").unwrap();
            let mut files = st.files.lock().unwrap();
            if let Some((_, _, content)) = files.get_mut(id) {
                content.extend_from_slice(&req.body.to_vec());
            }
            return Ok(TransportResponse::new(200, Vec::new()));
        }

        // Upload endpoint
        if path.starts_with("/upload/") {
            let id = format!("fid_{}", st.next_id.fetch_add(1, Ordering::SeqCst));
            if query.contains("uploadType=resumable") {
                let json: serde_json::Value = serde_json::from_slice(&req.body.to_vec()).unwrap_or_default();
                let name = json["name"].as_str().unwrap_or("").to_string();
                let parent = json["parents"].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("").to_string();
                st.files.lock().unwrap().insert(id.clone(), (name, parent, Vec::new()));

                let session_url = format!("https://www.googleapis.com/upload_session/{id}");
                return Ok(TransportResponse::new(200, Vec::new()).with_header("location", &session_url));
            } else if query.contains("uploadType=multipart") {
                // Parse simple multipart to extract file name and parent
                let text = String::from_utf8_lossy(&req.body.to_vec()).into_owned();
                let id = format!("fid_{}", st.next_id.fetch_add(1, Ordering::SeqCst));

                let mut name = "uploaded_file".to_string();
                let mut parent = "".to_string();
                if let Some(json_start) = text.find("{\"") {
                    if let Some(json_end) = text[json_start..].find("\r\n--") {
                        if let Ok(meta) = serde_json::from_str::<serde_json::Value>(&text[json_start..json_start + json_end]) {
                            if let Some(n) = meta["name"].as_str() {
                                name = n.to_string();
                            }
                            if let Some(p) = meta["parents"].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()) {
                                parent = p.to_string();
                            }
                        }
                    }
                }

                // Extract binary payload after double CRLF
                let mut content = Vec::new();
                if let Some(sep) = text.find("\r\n\r\n") {
                    let after = &text[sep + 4..];
                    if let Some(sep2) = after.find("\r\n\r\n") {
                        let payload_part = &after[sep2 + 4..];
                        if let Some(end) = payload_part.rfind("\r\n--") {
                            content = payload_part[..end].as_bytes().to_vec();
                        }
                    }
                }

                st.files.lock().unwrap().insert(id.clone(), (name, parent, content));
                let resp_json = serde_json::json!({ "id": id });
                return Ok(TransportResponse::new(200, serde_json::to_vec(&resp_json).unwrap()));
            }
        }

        // Standard Drive API /files endpoints
        if path == "/drive/v3/files" {
            if req.method == "POST" {
                let id = format!("fid_{}", st.next_id.fetch_add(1, Ordering::SeqCst));
                let json: serde_json::Value = serde_json::from_slice(&req.body.to_vec()).unwrap_or_default();
                let name = json["name"].as_str().unwrap_or("").to_string();
                let parent = json["parents"].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("").to_string();
                st.files.lock().unwrap().insert(id.clone(), (name, parent, Vec::new()));
                let resp_json = serde_json::json!({ "id": id });
                return Ok(TransportResponse::new(200, serde_json::to_vec(&resp_json).unwrap()));
            } else if req.method == "GET" {
                let q = simple_urldecode(query);
                let files = st.files.lock().unwrap();
                let mut matches = Vec::new();

                for (id, (name, parent, content)) in files.iter() {
                    let mut ok = true;
                    if q.contains("in parents") {
                        if let Some(p_start) = q.find('\'') {
                            if let Some(p_end) = q[p_start + 1..].find('\'') {
                                let target_parent = &q[p_start + 1..p_start + 1 + p_end];
                                if parent != target_parent {
                                    ok = false;
                                }
                            }
                        }
                    }
                    if q.contains("name = '") {
                        if let Some(n_start) = q.find("name = '") {
                            let rest = &q[n_start + 8..];
                            if let Some(n_end) = rest.find('\'') {
                                let target_name = &rest[..n_end];
                                if name != target_name {
                                    ok = false;
                                }
                            }
                        }
                    }
                    if q.contains("name contains '.head'") && !name.ends_with(".head") {
                        ok = false;
                    }
                    if q.contains("name contains '.mount'") && !name.ends_with(".mount") {
                        ok = false;
                    }
                    if ok {
                        matches.push(serde_json::json!({
                            "id": id,
                            "name": name,
                            "size": content.len().to_string(),
                        }));
                    }
                }
                let resp_json = serde_json::json!({ "files": matches });
                return Ok(TransportResponse::new(200, serde_json::to_vec(&resp_json).unwrap()));
            }
        }

        if let Some(fid) = path.strip_prefix("/drive/v3/files/") {
            if req.method == "GET" {
                let files = st.files.lock().unwrap();
                let (_, _, content) = match files.get(fid) {
                    Some(f) => f.clone(),
                    None => return Ok(TransportResponse::new(404, Vec::new())),
                };

                if let Some(range) = req.headers.get("range") {
                    if let Some(bytes_spec) = range.strip_prefix("bytes=") {
                        if let Some((start, end)) = bytes_spec.split_once('-') {
                            let s_idx: usize = start.parse().unwrap_or(0);
                            let e_idx: usize = end.parse().unwrap_or(content.len() - 1);
                            let slice = content[s_idx..=(e_idx.min(content.len().saturating_sub(1)))].to_vec();
                            return Ok(TransportResponse::new(206, slice));
                        }
                    }
                }
                return Ok(TransportResponse::new(200, content));
            } else if req.method == "DELETE" {
                st.files.lock().unwrap().remove(fid);
                return Ok(TransportResponse::new(204, Vec::new()));
            }
        }

        Ok(TransportResponse::new(404, Vec::new()))
    }));

    let auth = OAuthTokenManager::with_static_token("mock-token");
    state.files.lock().unwrap().insert(
        "root_vault_folder".to_string(),
        ("my_test_vault".to_string(), "TarFS".to_string(), Vec::new()),
    );
    let provider = GoogleDriveProvider::with_transport(auth, "root_vault_folder", transport);

    // 1. Upload layer
    let layer_id = "20261111_layer_gdrive_test";
    let tar_payload = b"GDRIVE_TAR_ARCHIVE_DATA_HELLO_WORLD_123456789";
    let idx_payload = b"GDRIVE_INDEX_PAYLOAD";

    provider.upload_layer(layer_id, tar_payload, idx_payload).unwrap();

    // 2. Durability check
    assert!(provider.verify_remote_durability(layer_id).unwrap());
    assert!(!provider.verify_remote_durability("absent_layer").unwrap());

    // 3. Range read
    let range = provider.read_layer_range(layer_id, 0, 10).unwrap();
    assert_eq!(range, b"GDRIVE_TAR");

    // 4. View heads
    provider.publish_view_head("main", "head_gd_1", b"GD_HEAD_1").unwrap();
    provider.publish_view_head("main", "head_gd_2", b"GD_HEAD_2").unwrap();

    let heads = provider.list_view_heads("main").unwrap();
    assert_eq!(heads, vec!["head_gd_1", "head_gd_2"]);

    // 5. Mount record
    let mount = MountRecord::new("m_gd", "client_gd", "head_gd_1", "2026-11-11T12:00:00Z", None);
    provider.register_mount("main", &mount).unwrap();

    let mounts = provider.list_mounts("main", false).unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].mount_id, "m_gd");

    // 6. Safe trimming
    let proof = SubsumptionProof::new("main", "head_gd_1", "head_gd_2");
    assert!(!provider.trim_subsumed_head("main", "head_gd_1", "head_gd_2", &proof).unwrap());

    assert!(provider.remove_mount("main", "m_gd").unwrap());
    assert!(provider.trim_subsumed_head("main", "head_gd_1", "head_gd_2", &proof).unwrap());
    assert!(provider.get_view_head_by_id("main", "head_gd_1").unwrap().is_none());
    assert!(provider.get_view_head_by_id("main", "head_gd_2").unwrap().is_some());

    // 7. Single-instance vault header overwrite
    provider.upload_vault_header(b"VAULT_HEADER_V1").unwrap();
    provider.upload_vault_header(b"VAULT_HEADER_V2").unwrap();
    let header_bytes = provider.download_vault_header().unwrap().unwrap();
    assert_eq!(header_bytes, b"VAULT_HEADER_V2");

    let files = state.files.lock().unwrap();
    let vault_files_count = files.values().filter(|(name, parent, _)| name == "tarfs.vault" && parent == "root_vault_folder").count();
    assert_eq!(vault_files_count, 1, "There must be strictly 1 tarfs.vault file in the vault folder");
    drop(files);

    // 8. Delete vault teardown
    provider.delete_vault().unwrap();
    assert!(!state.files.lock().unwrap().contains_key("root_vault_folder"));
}

fn simple_urldecode(input: &str) -> String {
    let mut result = String::new();
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            let h1 = chars.next().unwrap_or('0');
            let h2 = chars.next().unwrap_or('0');
            let hex_str = format!("{h1}{h2}");
            if let Ok(byte) = u8::from_str_radix(&hex_str, 16) {
                result.push(byte as char);
            }
        } else if c == '+' {
            result.push(' ');
        } else {
            result.push(c);
        }
    }
    result
}

