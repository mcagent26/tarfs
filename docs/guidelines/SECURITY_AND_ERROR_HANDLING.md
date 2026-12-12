# Security, Persistence & Error-Handling Guidelines

This document details low-level implementation invariants and pitfalls to avoid during the development of storage, cryptographic, VFS, and persistence code in TarFS. Refer to these rules whenever implementing or reviewing security-sensitive or crash-sensitive components.

---

## 1. Input Validation, Resource Bounds & Checked Arithmetic
- **Bound Untrusted Parameters**:
  - Always enforce explicit lower and upper bounds on all resource-controlling parameters (e.g., Argon2id memory/iteration costs, buffer/frame sizes, chunk counts, thread limits) before allocating memory or initiating computation to prevent Denial of Service (DoS).
- **Checked Arithmetic on Untrusted Offsets**:
  - Always use `checked_add`, `checked_mul`, and `checked_sub` when computing file offsets, buffer capacities, or slice boundaries from untrusted or on-disk metadata (`u64` / `usize`).
  - Malformed inputs must return an explicit `Err` (e.g., `TarFsError::CorruptArchive` or `TarFsError::InvalidLength`) rather than wrapping or causing arithmetic panics.

---

## 2. Secrets Handling, Memory Safety & Filesystem Permissions
- **Secrets Isolation**:
  - Never pass keys, passphrases, or tokens in subprocess command-line arguments (`argv`), URLs, `Debug` formatting, or error strings. Subprocess arguments are inspectable by other local users via `ps`.
  - Pipe secrets over `stdin` or secure IPC channels, and ensure in-memory secret buffers implement `Zeroize` / `ZeroizeOnDrop` to clear memory upon deallocation.
- **Strict File & Directory Permissions**:
  - Enforce owner-only permissions (`0o600`) on sensitive files (headers, keys, credentials, indexes) before and after atomic rename.
  - Apply `0o700` only to directories that TarFS itself newly creates. Never mutate permissions on pre-existing or shared caller-supplied parent directories (such as `/tmp`, the user's home directory, or a root mount point).

---

## 3. Crash-Safe Atomic Writes & Non-Destructive Rollbacks
- **Atomic Two-Phase Persistence**:
  - Persist critical metadata, headers, indexes, and head records by writing to a hidden collision-free sibling temporary file in the destination directory, calling `sync_all()`, atomically renaming (`rename`) over the target path, and executing `sync_dir()` on the parent directory.
- **Non-Destructive Rollbacks Across Multiple Stores**:
  - When updating or re-enrolling an existing slot/entry across two independent stores (e.g., on-disk `tarfs.vault` header + external OS keychain, or index + layer):
    - Never delete or overwrite the pre-existing active resource before the new state is durably committed in both places.
    - On failure rollback, only clean up newly staged resources (`<id>.staged.<uuid>`). Never delete a pre-existing resource that the on-disk state still references.

---

## 4. Collision-Free Staging Identifiers
- Never assume a fixed temporary suffix (such as `<id>.staged` or `.tmp`) is unused.
- Staging paths must incorporate random collision-resistant identifiers (e.g., `<id>.staged.<uuid>` or `.tmp.<uuid>`) and verify absence before creation to prevent races or collisions between concurrent processes.

---

## 5. Error Propagation & Observable Failures
- **Never Swallow Cleanup or Commit Errors**:
  - Do not ignore errors with `let _ = ...` or `if op().is_ok()` during multi-step commits, promotions, or post-commit cleanups.
  - Propagate every failure as an explicit, chained `Err` while leaving on-disk and external state recoverable.
- **Fail-Closed on Unsupported Capabilities**:
  - If a flag, platform attribute (e.g., `synchronizable: true` in CLI mode), or operation tier (e.g., rotating an `UnlockOnly` provider) is not supported by the backend, reject it up front with `UnsupportedOperation` before mutating state.
- **No Hardcoded Placeholders**:
  - Never hardcode placeholder timestamps, dummy UUIDs, or fake metadata in production constructors. Generate real values and validate their format upon deserialization.

---

## 6. Local-to-Remote Sync & Fail-Closed Consistency
- **Local Filesystem Is a Cache of Remote State**:
  - Newly created or consolidated `.tar` layers must be uploaded and confirmed durable on the configured remote provider before their `ViewHead` becomes part of the remote official chain.
- **Auto-Sync on View Mount / Reattach**:
  - Unlocking a vault only loads its keys in memory; it does not auto-push views.
  - When a view is mounted/reattached with a configured remote provider, reconcile local and remote state first: if local is cleanly behind, pull and fast-forward; if local is cleanly ahead, upload missing local `.tar` layers and publish the local head; if diverged, block mount and surface explicit merge / new-view / re-pull resolution.
- **Fail-Closed Sync Gate for View Operations**:
  - When a remote provider is configured, operations that mutate or inspect the view's layer chain—specifically taking/uploading new snapshots, loading the layer list, and compacting layers—must verify fail-closed that local and remote heads are in sync (single remote active tip matching the local head, or both empty) and reject the operation if out of sync or unreachable.
- **Never Hold View Locks Across Remote I/O**:
  - Never hold `ViewInner` (`self.inner.lock()`) while calling `RemoteStorageProvider` methods (such as `list_view_heads`, `upload_layer_file`, or `verify_view_in_sync`). Extract required metadata under a brief lock, drop the guard, and then perform remote I/O so concurrent foreground VFS operations and non-blocking snapshots never deadlock.

---

## Poisoned Locks
- **Never `lock().unwrap()`**: a panic inside a critical section poisons a `std::sync` lock, and unwrapping afterwards cascades that panic through the daemon or mount. A workspace `clippy::disallowed_methods` deny (`clippy.toml`) rejects raw `Mutex::lock`, `RwLock::read` and `RwLock::write`; only `tarfs_crypto::sync` and test code may call them.
- **Plain state recovers**: for configuration, flags, maps and caches use `lock_or_recover()` / `read_or_recover()` / `write_or_recover()`. They log a `tracing::error!` (visible in the UI log view), clear the poison flag and keep serving.
- **Invariant-bearing state fails closed**: for state guarding a multi-step invariant (view/merge/pending/stash `inner`) use `lock_checked()?`. It logs an error, returns `PoisonedLock`, and the lock stays poisoned so the owner reports errors (HTTP 500, `EIO`) instead of serving half-updated state. Accessors that cannot return an error fall back to recovery.
- **No silent skips**: do not write `if let Ok(g) = m.lock()`, which silently ignores poison; pick one of the two policies above.
