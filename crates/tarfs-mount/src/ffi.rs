//! C-FFI Exports (`extern "C"`) for the Swift `macos-fskit-ext` App Extension.
//!
//! Enforces null-pointer safety, catch_unwind panic safety, bounds checking,
//! and secret zeroization.

use anyhow::{ anyhow, Result };
use std::ffi::{ CStr, CString };
use std::os::raw::c_char;
use std::path::PathBuf;
use tarfs_vfs::VaultManager;
use zeroize::Zeroizing;

use crate::extension::{ ExtensionActionRequest, ExtensionActionResponse, MacOsExtensionBridge };

/// Maximum allowed string length in bytes for any FFI argument (DoS prevention).
pub const MAX_FFI_STRING_LEN: usize = 16 * 1024 * 1024;

/// Safe helper to read a null-terminated C string with bounded length and UTF-8 verification.
unsafe fn safe_c_str(ptr: *const c_char, field_name: &str) -> Result<String> {
    if ptr.is_null() {
        return Err(anyhow!("EINVAL: Null pointer passed for '{field_name}'"));
    }
    let c_str = CStr::from_ptr(ptr);
    let bytes = c_str.to_bytes();
    if bytes.len() > MAX_FFI_STRING_LEN {
        return Err(anyhow!(
            "EINVAL: Input '{field_name}' length {} exceeds maximum bound of {} bytes",
            bytes.len(),
            MAX_FFI_STRING_LEN
        ));
    }
    let s = std::str::from_utf8(bytes)
        .map_err(|e| anyhow!("EINVAL: Invalid UTF-8 in '{field_name}': {e}"))?;
    Ok(s.to_string())
}

/// Execute a JSON-encoded `ExtensionActionRequest` via C-FFI and return a newly allocated
/// C string containing the JSON `ExtensionActionResponse`. Free with `tarfs_free_string`.
///
/// Guaranteed not to panic or dereference null pointers across the FFI boundary.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_invoke_extension_action(
    vault_dir_c: *const c_char,
    cache_dir_c: *const c_char,
    passphrase_c: *const c_char,
    request_json_c: *const c_char,
) -> *mut c_char {
    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = || -> Result<ExtensionActionResponse> {
            let vault_dir_str = safe_c_str(vault_dir_c, "vault_dir")?;
            let cache_dir_str = safe_c_str(cache_dir_c, "cache_dir")?;
            // Wrap in Zeroizing to ensure passphrase memory is cleared on both success and error paths
            let passphrase_str = Zeroizing::new(safe_c_str(passphrase_c, "passphrase")?);
            let request_json_str = safe_c_str(request_json_c, "request_json")?;

            let vault_dir = PathBuf::from(&vault_dir_str);
            let cache_dir = PathBuf::from(&cache_dir_str);

            let req: ExtensionActionRequest = serde_json::from_str(&request_json_str)
                .map_err(|e| anyhow!("EINVAL: Malformed ExtensionActionRequest JSON: {e}"))?;

            let mgr = VaultManager::open_with_passphrase(vault_dir, cache_dir, &passphrase_str)?;

            let bridge = MacOsExtensionBridge::new(mgr);
            bridge.handle_action(req)
        };

        match run() {
            Ok(resp) => serde_json::to_string(&resp).unwrap_or_else(|e| {
                serde_json::json!({
                    "ok": false,
                    "message": format!("Internal JSON serialization error: {e}"),
                    "badge_status": null,
                    "payload": null,
                })
                .to_string()
            }),
            Err(e) => serde_json::json!({
                "ok": false,
                "message": e.to_string(),
                "badge_status": null,
                "payload": null,
            })
            .to_string(),
        }
    }));

    let json_out = match unwind_result {
        Ok(json_str) => json_str,
        Err(_) => serde_json::json!({
            "ok": false,
            "message": "Internal panic during FFI execution",
            "badge_status": null,
            "payload": null,
        })
        .to_string(),
    };

    CString::new(json_out).unwrap_or_default().into_raw()
}

/// Free a C string returned by `tarfs_ffi_invoke_extension_action` or `tarfs_ffi_version`.
///
/// Safe against NULL pointers. Callers must manage pointer ownership and avoid double-freeing.
#[no_mangle]
pub unsafe extern "C" fn tarfs_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(CString::from_raw(ptr));
        }));
    }
}

/// Return the version of `tarfs-mount` as an allocated C string. Must be freed with `tarfs_free_string`.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_version() -> *mut c_char {
    let version = env!("CARGO_PKG_VERSION");
    let version_str = format!("tarfs-mount {version}");
    CString::new(version_str).unwrap_or_default().into_raw()
}

/// Opaque handle representing an unlocked TarFS vault session for C-FFI callers.
///
/// Created by `tarfs_ffi_open_vault` and freed by `tarfs_ffi_close_vault`.
/// Eliminates repeated Argon2id key derivation and keeps passphrases out of caller memory.
pub struct TarfsVaultHandle {
    bridge: MacOsExtensionBridge,
}

/// Unlock a TarFS vault once and return an opaque session handle.
/// Returns NULL on error or null pointers. Caller must free with `tarfs_ffi_close_vault`.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_open_vault(
    vault_dir_c: *const c_char,
    cache_dir_c: *const c_char,
    passphrase_c: *const c_char,
) -> *mut TarfsVaultHandle {
    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = || -> Result<TarfsVaultHandle> {
            let vault_dir_str = safe_c_str(vault_dir_c, "vault_dir")?;
            let cache_dir_str = safe_c_str(cache_dir_c, "cache_dir")?;
            let passphrase_str = Zeroizing::new(safe_c_str(passphrase_c, "passphrase")?);

            let mgr = VaultManager::open_with_passphrase(
                PathBuf::from(&vault_dir_str),
                PathBuf::from(&cache_dir_str),
                &passphrase_str,
            )?;
            Ok(TarfsVaultHandle {
                bridge: MacOsExtensionBridge::new(mgr),
            })
        };

        run()
    }));

    match unwind_result {
        Ok(Ok(handle)) => Box::into_raw(Box::new(handle)),
        _ => std::ptr::null_mut(),
    }
}

/// Close and free an opaque `TarfsVaultHandle` returned by `tarfs_ffi_open_vault`.
/// Safe against NULL pointers.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_close_vault(handle: *mut TarfsVaultHandle) {
    if !handle.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(Box::from_raw(handle));
        }));
    }
}

/// Read directory contents for a view via an unlocked `TarfsVaultHandle`.
/// Returns JSON string with array of entries. Caller must free with `tarfs_free_string`.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_readdir(
    handle: *const TarfsVaultHandle,
    view_name_c: *const c_char,
    dir_path_c: *const c_char,
) -> *mut c_char {
    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = || -> Result<String> {
            if handle.is_null() {
                return Err(anyhow!("EINVAL: Null pointer passed for 'handle'"));
            }
            let handle_ref = &*handle;
            let view_name = safe_c_str(view_name_c, "view_name")?;
            let dir_path = safe_c_str(dir_path_c, "dir_path")?;

            let entries = handle_ref.bridge.readdir(&view_name, &dir_path)?;
            let mapped: Vec<serde_json::Value> = entries
                .into_iter()
                .map(|e| {
                    serde_json::json!({
                        "name": e.name,
                        "path": e.path,
                        "kind": format!("{:?}", e.kind).to_lowercase(),
                        "is_dir": e.kind == tarfs_vfs::EntryKind::Directory,
                        "size": e.size,
                        "mode": e.mode,
                        "mtime": e.mtime_sec,
                    })
                })
                .collect();
            Ok(serde_json::to_string(&serde_json::json!({ "ok": true, "entries": mapped }))?)
        };

        match run() {
            Ok(json) => json,
            Err(e) => serde_json::json!({ "ok": false, "message": e.to_string() }).to_string(),
        }
    }));

    let json_out = unwind_result.unwrap_or_else(|_| {
        serde_json::json!({ "ok": false, "message": "Internal panic during FFI readdir" }).to_string()
    });
    CString::new(json_out).unwrap_or_default().into_raw()
}

/// Query attributes for an item path in a view via an unlocked `TarfsVaultHandle`.
/// Returns JSON string of attributes. Caller must free with `tarfs_free_string`.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_getattr(
    handle: *const TarfsVaultHandle,
    view_name_c: *const c_char,
    item_path_c: *const c_char,
) -> *mut c_char {
    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = || -> Result<String> {
            if handle.is_null() {
                return Err(anyhow!("EINVAL: Null pointer passed for 'handle'"));
            }
            let handle_ref = &*handle;
            let view_name = safe_c_str(view_name_c, "view_name")?;
            let item_path = safe_c_str(item_path_c, "item_path")?;

            let attr = handle_ref.bridge.getattr(&view_name, &item_path)?;
            Ok(serde_json::to_string(&serde_json::json!({
                "ok": true,
                "name": attr.name,
                "path": attr.path,
                "kind": format!("{:?}", attr.kind).to_lowercase(),
                "is_dir": attr.kind == tarfs_vfs::EntryKind::Directory,
                "size": attr.size,
                "mode": attr.mode,
                "mtime": attr.mtime_sec,
                "status": attr.status.as_str(),
            }))?)
        };

        match run() {
            Ok(json) => json,
            Err(e) => serde_json::json!({ "ok": false, "message": e.to_string() }).to_string(),
        }
    }));

    let json_out = unwind_result.unwrap_or_else(|_| {
        serde_json::json!({ "ok": false, "message": "Internal panic during FFI getattr" }).to_string()
    });
    CString::new(json_out).unwrap_or_default().into_raw()
}

/// Read on-demand decrypted chunk bytes via an unlocked `TarfsVaultHandle`.
/// Writes the number of bytes read to `out_len`.
/// Returns pointer to byte array allocated in Rust heap.
/// Must be freed with `tarfs_ffi_free_buffer(ptr, len)`.
/// Returns NULL on error or null pointers.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_read_chunk(
    handle: *const TarfsVaultHandle,
    view_name_c: *const c_char,
    item_path_c: *const c_char,
    offset: u64,
    size: usize,
    out_len: *mut usize,
) -> *mut u8 {
    if out_len.is_null() {
        return std::ptr::null_mut();
    }
    *out_len = 0;

    let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let run = || -> Result<Vec<u8>> {
            if handle.is_null() {
                return Err(anyhow!("EINVAL: Null pointer passed for 'handle'"));
            }
            let handle_ref = &*handle;
            let view_name = safe_c_str(view_name_c, "view_name")?;
            let item_path = safe_c_str(item_path_c, "item_path")?;

            let bounded_size = size.min(16 * 1024 * 1024);
            handle_ref.bridge.read_chunk(&view_name, &item_path, offset, bounded_size)
        };

        run()
    }));

    match unwind_result {
        Ok(Ok(bytes)) => {
            *out_len = bytes.len();
            let mut boxed = bytes.into_boxed_slice();
            let ptr = boxed.as_mut_ptr();
            std::mem::forget(boxed);
            ptr
        }
        _ => std::ptr::null_mut(),
    }
}

/// Free a byte buffer returned by `tarfs_ffi_read_chunk`.
#[no_mangle]
pub unsafe extern "C" fn tarfs_ffi_free_buffer(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let slice = std::slice::from_raw_parts_mut(ptr, len);
            drop(Box::from_raw(slice as *mut [u8]));
        }));
    }
}
