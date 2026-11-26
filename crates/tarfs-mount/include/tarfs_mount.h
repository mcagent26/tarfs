/**
 * @file tarfs_mount.h
 * @brief C-FFI Bridge for TarFS macOS Extension (`macos-fskit-ext`) and Native Mount Adapters.
 */

#ifndef TARFS_MOUNT_H
#define TARFS_MOUNT_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Execute a JSON-encoded ExtensionActionRequest via C-FFI.
 *
 * @param vault_dir Path to the TarFS vault directory (UTF-8, null-terminated).
 * @param cache_dir Path to the local cache directory (UTF-8, null-terminated).
 * @param passphrase Passphrase to unlock the vault (UTF-8, null-terminated).
 * @param request_json JSON string of ExtensionActionRequest (UTF-8, null-terminated).
 *
 * @return A newly allocated null-terminated C string containing the JSON ExtensionActionResponse.
 *         The caller MUST free this string using `tarfs_free_string`.
 *         Returns a valid JSON error response if any pointer is NULL or invalid UTF-8.
 */
char* tarfs_ffi_invoke_extension_action(
    const char* vault_dir,
    const char* cache_dir,
    const char* passphrase,
    const char* request_json
);

/**
 * Free a C string returned by `tarfs_ffi_invoke_extension_action` or `tarfs_ffi_version`.
 * Safe to call with a NULL pointer. Callers must manage pointer ownership and avoid double-freeing.
 *
 * @param ptr Pointer to string previously returned by tarfs-mount C-FFI.
 */
void tarfs_free_string(char* ptr);

/**
 * Get the version string of the tarfs-mount library.
 *
 * @return A newly allocated null-terminated C string. Must be freed with `tarfs_free_string`.
 */
char* tarfs_ffi_version(void);

/**
 * Opaque session handle representing an unlocked TarFS vault.
 * Eliminates repeated Argon2id key derivation and keeps passphrases out of caller memory.
 */
typedef struct TarfsVaultHandle TarfsVaultHandle;

/**
 * Unlock a TarFS vault once and return an opaque session handle.
 *
 * @param vault_dir Path to the TarFS vault directory (UTF-8, null-terminated).
 * @param cache_dir Path to the local cache directory (UTF-8, null-terminated).
 * @param passphrase Passphrase to unlock the vault (UTF-8, null-terminated).
 *
 * @return An opaque `TarfsVaultHandle*`, or NULL on error. Must be freed with `tarfs_ffi_close_vault`.
 */
TarfsVaultHandle* tarfs_ffi_open_vault(
    const char* vault_dir,
    const char* cache_dir,
    const char* passphrase
);

/**
 * Close and free an opaque `TarfsVaultHandle*`. Safe against NULL pointers.
 *
 * @param handle The handle returned by `tarfs_ffi_open_vault`.
 */
void tarfs_ffi_close_vault(TarfsVaultHandle* handle);

/**
 * Read directory contents for FSKit item enumeration.
 *
 * @param handle Unlocked vault handle from `tarfs_ffi_open_vault`.
 * @param view_name View identifier (UTF-8, null-terminated).
 * @param dir_path Directory relative path (UTF-8, null-terminated).
 *
 * @return A newly allocated null-terminated C string with JSON array of entries. Free with `tarfs_free_string`.
 */
char* tarfs_ffi_readdir(
    const TarfsVaultHandle* handle,
    const char* view_name,
    const char* dir_path
);

/**
 * Query attributes for an item path in a view for FSKit item lookup.
 *
 * @param handle Unlocked vault handle from `tarfs_ffi_open_vault`.
 * @param view_name View identifier (UTF-8, null-terminated).
 * @param item_path Relative file/directory path (UTF-8, null-terminated).
 *
 * @return A newly allocated null-terminated C string with JSON attributes. Free with `tarfs_free_string`.
 */
char* tarfs_ffi_getattr(
    const TarfsVaultHandle* handle,
    const char* view_name,
    const char* item_path
);

/**
 * Read on-demand decrypted chunk bytes directly from VFS.
 *
 * @param handle Unlocked vault handle from `tarfs_ffi_open_vault`.
 * @param view_name View identifier (UTF-8, null-terminated).
 * @param item_path Relative file path (UTF-8, null-terminated).
 * @param offset Byte offset to start reading from.
 * @param size Number of bytes to read (bounded by 16 MiB).
 * @param out_len Output pointer receiving the actual number of bytes read.
 *
 * @return A newly allocated heap buffer containing decrypted bytes, or NULL on error. Free with `tarfs_ffi_free_buffer`.
 */
unsigned char* tarfs_ffi_read_chunk(
    const TarfsVaultHandle* handle,
    const char* view_name,
    const char* item_path,
    unsigned long long offset,
    unsigned long size,
    unsigned long* out_len
);

/**
 * Free a buffer returned by `tarfs_ffi_read_chunk`.
 *
 * @param ptr Pointer previously returned by `tarfs_ffi_read_chunk`.
 * @param len Length in bytes previously returned in `out_len`.
 */
void tarfs_ffi_free_buffer(unsigned char* ptr, unsigned long len);

#ifdef __cplusplus
}
#endif

#endif /* TARFS_MOUNT_H */
