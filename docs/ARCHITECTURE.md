# TarFS: System Architecture & Component Specification

**TarFS** is an encrypted, incremental tar union filesystem managed by one daemon per operating-system filesystem namespace. It combines **random-access indexed tar archives**, **authenticated 64 KiB chunked encryption (`XChaCha20-Poly1305`)**, **layered union mounting with full-file Copy-on-Write (CoW) staging**, and **Git/OSTree-style DAG branching & 3-way merging** with virtual namespace conflict resolution.

TarFS stores versioned, encrypted datasets in either **Mode A (Local Cloud Sync Folders)** managed by desktop sync clients (Google Drive, OneDrive, Dropbox, iCloud Drive) or **Mode B (Direct Cloud Storage APIs)** (Google Drive API v3, Microsoft Graph OneDrive API, Amazon S3 / R2 / MinIO), and exposes them locally via **Materialized Directory Projection (`LocalMountHandle`)**, **macOS `FSKit` / `FileProvider` & `FinderSync` Extensions**, and **Linux `FUSE`**.

> [!NOTE]
> **Document Organization**:
> - **`docs/ARCHITECTURE.md` (this document)**: High-level system architecture, storage formats, cloud/mount operational modes, and module responsibilities.
> - **[`docs/MACOS_UI_DESIGN.md`](docs/MACOS_UI_DESIGN.md)**: Component UI/UX design specification for the native macOS desktop and menu bar application (`TarFS.app`).
> - **[`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md)**: Implementation roadmap, verification status, and cross-module change tracking.

---

## 1. High-Level System Architecture

### 1.1 General Component Diagram

```mermaid
flowchart TD
    subgraph Clients["Clients"]
        UserApps["POSIX Apps & File Managers"]
        MgmtClients["Management Clients\n(Desktop App, CLI, Web UI, Shell Actions)"]
    end

    subgraph Frontend["OS Filesystem Frontend"]
        MountAdapter["Mount & Shell Adapter (tarfs-mount)\n(Projection, Virtual Mounts & Shell Extensions)"]
    end

    subgraph Daemon["tarfsd (Core Rust Daemon)"]
        ControlPlane["Control Plane & IPC\n(HTTPS REST API, Unix Socket, Async Tasks)"]
        VFS["Multi-View VFS, CoW & Merge Engine\n(tarfs-vfs)"]
        TarEngine["Indexed Tar & DAG Storage Engine\n(tarfs-tar)"]
        Crypto["Crypto & Credential Engine\n(tarfs-crypto)"]
        Cloud["Cloud & Sync Provider Layer\n(tarfs-cloud)"]
    end

    subgraph Storage["Local & Remote Storage"]
        LocalCache["Local Working Cache (<cache_dir>/)\n(views/ CoW & composite.db, metadata/, optional layers/)"]
        VaultStore["Encrypted Vault Storage (<vault_dir>/)\n(tarfs.vault, layers/, heads/, mounts/, backups/)"]
    end

    UserApps --> MountAdapter
    MgmtClients --> ControlPlane
    MountAdapter --> ControlPlane
    MountAdapter --> VFS

    ControlPlane --> VFS
    VFS --> TarEngine
    VFS --> LocalCache
    TarEngine --> Crypto
    TarEngine --> LocalCache
    TarEngine --> Cloud
    Cloud --> VaultStore
```

### 1.2 Component Details

| Component | Core Responsibility | Platform & Provider Options |
| :--- | :--- | :--- |
| **Management Clients** | Vault lifecycle, cloud setup, mounting, snapshots, 3-way merge/conflict resolution, backups, and diagnostics over `tarfsd` IPC/HTTPS. | **macOS**: Native 8-panel `TarFS.app` + `NSStatusItem` menu bar & Finder context actions/badges (`FileProviderUI` / `FinderSync`). **Cross-platform**: `tarfs` CLI & embedded Local Web UI (with Passwords.app / browser AutoFill). |
| **Mount & Shell Adapter (`tarfs-mount` + OS Extensions)** | Exposes mounted views to POSIX apps and file managers via `TarFsMount`, bridging either in-process to `tarfs-vfs` or out-of-process to `tarfsd` over IPC/HTTPS/C-FFI. | **Cross-platform**: `LocalMountHandle` incremental directory projection (`BLAKE3` reconciliation). **macOS**: `TarFSKitExtension` (`FSKit`), `TarFSFileProviderExtension` (`FileProvider`), `TarFSFinderSyncExtension` (`FinderSync`). **Linux / Optional**: POSIX `FUSE` (`fuser`). **Future Windows**: `WinFsp`, `ProjFS`, or local WebDAV/NFSv3 loopback. |
| **Control Plane & IPC (`tarfsd`)** | Namespace-scoped singleton daemon hosting the REST API, Unix domain socket IPC, embedded Web UI, per-view mutation gates, and cooperative async `TaskManager`. | Mandatory loopback HTTPS (`https://127.0.0.1:7860` via `rustls`) + owner-only (`0o600`) Unix socket (`<runtime_dir>/tarfsd.sock`). |
| **Multi-View VFS, CoW & Merge Engine (`tarfs-vfs`)** | Per-view union directory tree, `.tarfs/` virtual control/merge namespace & `xattr` triggers, dual-generation CoW rotation (`upper_gen1`/`upper_gen2`), LCA 3-way merge, active mount leases, and verified backup/restore. | OS-agnostic Rust library. |
| **Indexed Tar & DAG Storage Engine (`tarfs-tar`)** | Writes/reads encrypted POSIX USTAR layers (`blobs/<file_id>.enc` + `.tarfs_meta.enc`), maintains `.idx.enc` & SQLite `composite.db`, manages `LayerCache` (B2-Cached), and performs zero-re-encryption compaction. | OS-agnostic Rust library. |
| **Crypto & Credential Engine (`tarfs-crypto`)** | Multi-slot `tarfs.vault` envelope (`Argon2id` + `HKDF-SHA256`), 64 KiB framed `XChaCha20-Poly1305` random-access encryption, and two-tier credential storage. | **macOS**: Login Keychain (`ApplePasswords`) + `LocalAuthentication` Touch ID gate in `TarFS.app`. **Linux**: FreeDesktop Secret Service (`secret-tool`). **Cross-platform**: 1Password CLI (`op`), custom read-only CLI (`--key-command`), `FileKeyring` (headless/test). **Future Windows**: `WindowsCredentialManager`. |
| **Cloud & Sync Provider Layer (`tarfs-cloud`)** | Persists and verifies vault artifacts under `<Namespace>/<VaultName>/` with a shared 12 MiB transfer slab budget and proof-bound head trimming. | **Mode A (Local Sync Folder)**: Google Drive, OneDrive, Dropbox, iCloud Drive + `DesktopSyncVerifier`. **Mode B (Direct Cloud API)**: Google Drive API v3, Microsoft Graph OneDrive API, Amazon S3 / R2 / MinIO. |
| **Local Working Cache (`<cache_dir>/`)** | Local-only mutable state kept outside cloud sync folders: per-view `upper/`, `snapshots/`, `merge_staging/`, `wal.json`, `composite.db`, `metadata/`, and (B2-Cached only) sparse encrypted `layers/`. | Local filesystem outside sync roots. |
| **Encrypted Vault Storage (`<vault_dir>/`)** | Authoritative immutable/append-only vault store containing `tarfs.vault`, `layers/*.tar` + `.idx.enc`, `heads/<view>/*.head`, `mounts/<view>/*.mount`, and `backups/`. | Local sync folder (Mode A) or remote object/drive store (Mode B). |

---

## 2. Storage Architecture & Immutable Layer DAG

### 2.1 Multi-Mount Cloning & DAG Layer Model (Multi-Machine Cloud Sync)

Instead of a single linear chain of `.tar` files (which causes cloud sync conflicts when two machines write `layer_0003.tar` simultaneously), TarFS models `.tar` layers as an **Immutable Directed Acyclic Graph (DAG)** — similar to **Git**, **OSTree**, and **Pijul**, but operating at file-granularity over encrypted tarballs:

```mermaid
flowchart LR
    L1["Layer A1 (Base)\n8f2c.tar"] --> L2["Layer A2\n3d9a.tar"]
    L2 --> L3_M1["Layer B1 (Machine A / 'main')\n7a1e.tar"]
    L2 --> L3_M2["Layer C1 (Machine B / 'laptop' clone)\n9c4b.tar"]
    L3_M1 --> L4["Merge Snapshot M1\n(Parents: 7a1e, 9c4b)\n1f8d.tar"]
    L3_M2 --> L4
```

1. **Shared Immutable Layer Pool (`layers/<layer_uuid>.tar`)**:
   - Every snapshot writes a uniquely named `<timestamp>_<uuid>.tar` and `<timestamp>_<uuid>.idx.enc`. Two machines syncing via Google Drive or OneDrive **never overwrite each other's files**.
   - Inside each `.tar`, file payloads are stored under **opaque `FileID` names (`blobs/<file_id>.enc`)** along with a final self-contained `.tarfs_meta.enc` recovery manifest.
   - Moving or renaming a large file (`mv dirA/video.mp4 dirB/video.mp4`) is a **zero-copy metadata update**—it references the existing `FileID` and `tar_offset` without copying or re-encrypting the file!
2. **Named Mount Views & Append-Only Head DAG (`heads/<view_name>/<head_id>.head`)**:
   - A **Mount Point (View)** represents a logical branch of the filesystem, pointing to active head(s) plus its own isolated local CoW cache (`~/.cache/tarfs/<vault_id>/views/<view_id>/upper/`).
   - **Immutable Parent-Linked Heads**: Instead of relying on a single mutable pointer file requiring cross-machine Compare-And-Swap (CAS) or cloud file locks, each view head publication creates an immutable, parent-linked head object (`heads/<view_name>/<timestamp>_<uuid>.head`). Each head explicitly records its `head_id`, `parent_heads: Vec<String>`, `tip_layer_id`, timestamp, and metadata.
   - **Ancestor Subsumption & Trimming**: Head discovery identifies active tips from authenticated parent links. Immutable head records are kept append-only unless the active storage provider supplies an authenticated ancestry proof and verifies that no active mount lease references the subsumed head.
   - **Concurrent Sibling Heads & Merge Resolution**: If two devices snapshot concurrently while offline or separated by sync latency, both write their new immutable head files without collision or sync conflicts. TarFS discovers both active heads, recognizes them as concurrent sibling tips sharing a Common Ancestor, and performs or prompts a 3-way DAG merge to unite them into a new merged head with multiple parents (`parent_heads = [head_A, head_B]`).
   - **Cloning a Mount Point (`tarfs clone <src-view> <new-view>`)**:
     - Instant, zero-copy operation ($O(1)$).
     - Creates `heads/<new-view>/<new_head_id>.head` referencing the exact same `tip_layer_id` and initial parent.

---

### 2.2 Storage Layout: Cloud-Synced Vault vs. Local Working Directory

1. **Vault Directory (`<vault_dir>/`)**:
   Contains only immutable encrypted tarball layers, per-layer encrypted index files, per-view immutable parent-linked heads, and ephemeral active mount registrations.
   ```text
   <vault_dir>/
   ├── tarfs.vault                        # Vault header (KDF salt, Argon2id params, wrapped Master Key)
   ├── heads/                             # View directories containing parent-linked immutable heads
   │   ├── main/                          # View 'main'
   │   │   └── 20261107_8f2c91a0.head     # Active tip head pointing to layer UUID with parent links
   │   └── laptop/                        # Cloned view 'laptop'
   │       └── 20261107_9c4b11f8.head     # Active tip head for cloned view
   ├── mounts/                            # Active ephemeral mount registrations per view
   │   └── main/                          # Active mounts for view 'main'
   │       └── 20261110_m1a2b3c4.mount    # Active mount token (client_id, base_head, mounted_at, expires_at)
   ├── backups/                           # Full/checkpoint exported backup bundles & verification manifests
   └── layers/
       ├── 20261107_8f2c91a0.tar          # Base layer tarball (entries: blobs/<file_id>.enc + .tarfs_meta.enc)
       ├── 20261107_8f2c91a0.idx.enc      # Encrypted SQLite/bincode index + parent DAG pointers
       ├── 20261107_7a1e44b2.tar          # Incremental delta tarball on 'main'
       ├── 20261107_7a1e44b2.idx.enc
       ├── 20261107_9c4b11f8.tar          # Incremental delta tarball on 'laptop' clone
       └── 20261107_9c4b11f8.idx.enc
   ```
2. **Local Working & Cache Directory (`<cache_dir>/`)**:
   Kept on local disk outside the cloud-sync folder so uncommitted CoW staging files and SQLite `-wal`/`-shm` locks never collide with cloud sync agents:
   ```text
   <cache_dir>/
   ├── layers/<layer_id>.tar              # Range-populated encrypted layer cache (Mode B2-Cached Virtual Mounts only)
   ├── metadata/                          # Verified encrypted indexes and heads; decrypted indexes as needed
   └── views/<view_id>/
       ├── upper/                         # Full-file CoW modified & newly created files
       ├── snapshots/                     # Complete local snapshots pending remote publication
       ├── merge_staging/                 # Materialized incoming versions during an active merge
       ├── wal.json                       # Dirty paths, whiteouts, merge conflicts, snapshot state
       └── composite.db                   # Decrypted composite index for this view's DAG ancestry
   ```
   - Tar layer cache entries remain encrypted. A chunk is never returned to the caller before its AEAD authentication succeeds. Encrypted indexes and heads are authenticated as complete metadata objects before they are used to resolve user reads; incomplete or unauthenticated metadata cannot establish a readable view.

---

### 2.3 Cloud Provider Namespace Organization

Whether vaults are hosted via **Mode A (Local Cloud Sync Folder)** or **Mode B (Direct Cloud API — Google Drive, Microsoft OneDrive, Amazon S3)**, they use the exact same multi-vault namespace hierarchy:

1. **Configurable Top-Level Namespace (Default: `TarFS`)**:
   All TarFS data is encapsulated under a single top-level folder or prefix (defaulting to `"TarFS"`, configurable by the user via `--cloud-namespace` or config). In Mode A, the configured `Sync Folder Path` is the base directory (defaulting to `<discovered path>/My Drive` for Google Drive for Desktop), and TarFS automatically creates and stores all vaults under `<Sync Folder Path>/TarFS/<VaultName>/`. Loose storage artifacts in the cloud drive's root folder (`My Drive/`) are strictly prohibited.
2. **Multi-Vault Volume Containment**:
   Each vault represents an independent encrypted volume with its own encryption keys, master key header, and storage tree:
   ```text
   <Cloud Root>/
   └── <Namespace>/                       # Configurable top-level container (default: "TarFS")
       ├── <VaultName1>/                  # Dedicated container for Vault 1 (e.g. "PersonalVault")
       │   ├── tarfs.vault                # Exactly 1 vault header (strict single-instance overwrite)
       │   ├── heads/<view>/<head_id>.head
       │   ├── layers/<layer_id>.tar
       │   ├── layers/<layer_id>.idx.enc
       │   └── mounts/<view>/<mount_id>.mount
       └── <VaultName2>/                  # Dedicated container for Vault 2 (e.g. "WorkProjects")
           ├── tarfs.vault
           ├── heads/<view>/...
           ├── layers/...
           └── mounts/...
   ```
3. **Single-Instance Overwrite for Mutable Headers (`tarfs.vault`)**:
   Unlike POSIX filesystems, Google Drive allows multiple files with the same name in a folder. For mutable or updateable metadata like `tarfs.vault`, providers enforce update/replace semantics (`PATCH` or deleting existing file entities before writing) to guarantee that exactly one `tarfs.vault` file exists in the vault directory at all times.
4. **Test Lifecycle & Teardown Invariant**:
   Automated integration and end-to-end tests against live cloud providers scope test vaults to isolated ephemeral directories (e.g., `<Namespace>/test_e2e_<uuid>/`) and execute a guaranteed cleanup routine upon completion so zero residual files remain on the user's cloud account.

---

### 2.4 Cloud Storage Modes (Mode A vs. Mode B), Mount Backends & `.tar` Access Matrix

TarFS pairs two cloud storage modes (**Mode A: Local Cloud Sync Folder** and **Mode B: Direct Cloud API**) with two filesystem mount strategies (**Local Projection Mount `LocalMountHandle`** and **On-Demand Virtual Mount `FSKit` / `FileProvider` / `FUSE`**).

How `.tar` archives are accessed, whether `<cache_dir>/layers/` (`LayerCache`) is used, and how many copies of data reside on local disk depend on the active combination:

| Scenario | Cloud Mode | Mount Backend | Where Master `.tar` Lives | How `.tar` Files Are Accessed on Read & Sync | `<cache_dir>/layers/` (`LayerCache`) Used? | Copies on Local Disk |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A1** | **Mode A** (Local Sync Folder) | **Local Projection** (`LocalMountHandle`) | `<SyncFolder>/TarFS/<Vault>/layers/*.tar` (synced by vendor desktop app) | **Mount/Merge**: Decrypts changed files from `<SyncFolder>/.../layers/*.tar` into `mount_point`.<br>**Read/Edit**: Native local I/O in `mount_point` (`0` `.tar` reads).<br>**Sync/Snapshot**: Compares `mount_point` file `BLAKE3` hashes against `LayerEntry.blake3_hex` in `composite.db` (`0` `.tar` reads for unchanged files); writes new incremental `.tar` into `<SyncFolder>/.../layers/` without re-projecting `mount_point`. | **No** | Sync folder `.tar` + `mount_point` plaintext |
| **A2** | **Mode A** (Local Sync Folder) | **Virtual Mount** (`FSKit` / `FileProvider` / `FUSE`) | `<SyncFolder>/TarFS/<Vault>/layers/*.tar` (synced by vendor desktop app) | **Mount**: Instant (`0` file extraction; directory tree served from `composite.db`).<br>**Read**: Seeks directly into `<SyncFolder>/.../layers/<id>.tar` and decrypts 64 KiB chunks in RAM on demand.<br>**Write/Snapshot**: Copy-on-Write to `upper/`; snapshot writes new `.tar` to `<SyncFolder>/.../layers/`. | **No** | Sync folder `.tar` only (**1 copy total**) |
| **B1** | **Mode B** (Direct Cloud API) | **Local Projection** (`LocalMountHandle`) | Remote Cloud Only (Google Drive / OneDrive / S3) | **Unlock**: Downloads only `tarfs.vault`, `.head`, and `.idx.enc` to build local `composite.db`.<br>**Mount/Merge**: Fetches changed file ranges from remote `.tar` over HTTPS `Range` → decrypts in RAM → writes to `mount_point`.<br>**Read/Edit**: Native local I/O in `mount_point` (`0` network or `.tar` reads).<br>**Sync/Snapshot**: Compares `mount_point` file `BLAKE3` hashes against `composite.db` (`0` `.tar` downloads for unchanged files); streams new incremental `.tar` directly to cloud API without re-projecting `mount_point`. | **No** | `mount_point` plaintext only (**1 copy total**) |
| **B2-Cached** | **Mode B** (Direct Cloud API) | **Virtual Mount** (`FSKit` / `FileProvider` / `FUSE`) *(default)* | Remote Cloud Only (Google Drive / OneDrive / S3) | **Mount**: Instant (`0` bytes of `.tar` downloaded).<br>**First Read**: Fetches requested 64 KiB encrypted chunks via HTTPS `Range`, persists encrypted chunks in sparse `<cache_dir>/layers/<id>.tar` (`LayerCache` with LRU eviction budget), and decrypts in RAM.<br>**Repeat/Offline Read**: Serves and decrypts cached 64 KiB chunks directly from `<cache_dir>/layers/<id>.tar`. | **Yes** *(Only scenario that uses `LayerCache`)* | Sparse LRU encrypted chunks in `<cache_dir>/layers/` (**$\le 1$ copy**) |
| **B2-Stream** | **Mode B** (Direct Cloud API) | **Virtual Mount** (`FSKit` / `FileProvider` / `FUSE`) + `--stream-mode` | Remote Cloud Only (Google Drive / OneDrive / S3) | **Mount**: Instant (`0` bytes of `.tar` downloaded).<br>**Read**: Fetches requested 64 KiB encrypted chunks via HTTPS `Range` and decrypts in RAM (in-memory LRU only; never writes to `<cache_dir>/layers/`).<br>**Snapshot**: Streams encrypted `.tar` directly to remote staging writer with zero local `.tar` file creation. | **No** | **0 copies on disk** (only `composite.db` metadata & active `upper/`) |

> [!NOTE]
> **Runtime Backend Enforcement:** `tarfsd` reports its active `supported_mount_backends` in `GET /api/v1/status` and rejects unimplemented virtual backends at mount time (currently only `projection` / `LocalMountHandle` is active in `tarfsd`, corresponding to **A1** / **B1**). `TarFS.app` checks backend availability before mounting and keeps `config.json` consistent with the active runtime backend.

#### Key Architectural Invariants Across Scenarios
1. **Zero Duplicate `.tar` Caching (`A1`, `A2`, `B1`, `B2-Stream`)**:
   - `<cache_dir>/layers/` (`LayerCache`) is used **exclusively** in **Scenario B2-Cached** (Mode B Direct Cloud API paired with an On-Demand Virtual Mount when `--stream-mode` is off).
   - In **Mode A (`A1`, `A2`)**, `.tar` files are already present on local disk in the cloud sync folder, so `IndexedTarReader` never copies chunks into `<cache_dir>/layers/`.
   - In **Local Projection Mounts (`A1`, `B1`)**, files are already materialized in `mount_point`, so `LocalMountHandle` never populates `<cache_dir>/layers/`.
2. **`BLAKE3` Metadata Reconciliation (`A1`, `B1`)**:
   - During `LocalMountHandle::sync_from_mount_dir()`, TarFS detects modified files in `mount_point` by comparing each file's `(size, mtime)` and `BLAKE3` digest against `LayerEntry.blake3_hex` stored in local `composite.db` (or against `upper/` if already dirty)—never reading or downloading `.tar` layer blocks for unchanged files.
3. **Post-Snapshot Zero-Reprojection (`A1`, `B1`)**:
   - After `view.snapshot()` commits `upper/` into a new `.tar` layer and uploads it to the cloud, `mount_point` already contains the exact committed user files (plus any concurrent `upper_gen2` edits). TarFS refreshes only `<mount_point>/.tarfs/status.json` (`refresh_virtual_tarfs_dir()`) and never wipes or re-projects user files in `mount_point`.
   - When `project_vfs_to_mount_dir()` is invoked after `merge`, `resolve`, or `resync-head`, it reconciles `mount_point` incrementally (updating or removing only paths whose `BLAKE3` digest or presence changed).

---

### 2.5 Offline Reads, Snapshot Rotation, Leases & Remote Publication

- **Offline reads:** A mount uses its locally accepted view head and does not silently adopt remote head changes. It can serve files/ranges whose required verified metadata and encrypted blob chunks are available locally; missing ranges return an explicit unavailable/offline error. A read-through cache miss fetches from the provider when available. Remote changes enter the mounted image only through an explicit sync/refresh or merge operation.
- **Layer cache and eviction (`B2-Cached`):** Cached immutable tar data is shared across views. Cache eviction may reclaim data only when a complete recoverable copy is confirmed remotely, and must not remove data needed by an open file handle. In particular, no part of a tar layer may be evicted while any open handle references a file backed by that layer. Unsynced local snapshot data is never evictable as a remote-recoverable cache entry. If local storage is low, stop adding read-through tar cache data and continue remote streaming reads where possible.
- **Snapshot rotation (`upper_gen1` / `upper_gen2`):** A snapshot requires a stable CoW generation. TarFS freezes the active generation (`upper_gen1`), drains writable handles, and directs concurrent foreground writes to a fresh CoW overlay (`upper_gen2`). It builds a new immutable encrypted `.tar` and authenticated `.idx.enc` from the frozen generation, retains `upper_gen1` until the complete snapshot is safely stored locally or confirmed by the remote provider, and retires `upper_gen1` only after head publication and open-handle checks complete.
- **Stream mode & direct provider staging (`B1`, `B2-Stream`, or low-disk fallback):** The snapshot writer streams the archive into a bounded provider staging writer (`begin/write/finalize/abort` transaction) without first creating a persistent local `.tar` in `vault_dir` or `cache_dir`, finalizes both `.tar` and `.idx.enc` as one recoverable layer before publishing the immutable head, and preserves the CoW source until provider confirmation.
- **Publication order and concurrency:** Keep locally accepted view state distinct from remote publication state. The provider must confirm a complete recoverable layer before publishing its corresponding head (`heads/<view>/<head_id>.head`). Because head publication is strictly append-only, concurrent writers on different machines never overwrite or corrupt each other's heads. On failure during local or remote staging, TarFS retains `PendingPublication` state to retry or recover without reporting false success or retiring uncommitted CoW data.
- **Active mount registration, lease expiration & safe head trimming:**
  - *Writable mount precondition:* To create a writable mount, the client must communicate with the remote storage provider and register an ephemeral mount record at `mounts/<view>/<mount_id>.mount` containing `{ "mount_id": "<uuid>", "client_id": "<host_or_client>", "base_head_id": "<head_id>", "mounted_at": "<rfc3339>", "expires_at": "<rfc3339> | null" }`.
  - *Offline modification during active lease:* Once the writable mount is registered, user modifications proceed locally in CoW cache (`upper/` and `wal.json`) and can continue offline until the mount lease expires.
  - *Configurable expiration (TTL):* Mount leases support a configurable expiration duration, defaulting to `forever` (`expires_at: null`).
  - *Safe head trimming guard:* A committed head $H$ may be trimmed by a coordinated provider if and only if:
    1. $H$ is subsumed by a newer committed head (verified via an authenticated ancestry proof in the view's DAG), **and**
    2. No active, unexpired entry in `mounts/<view>/` points to $H$ as its `base_head_id`.
  - *Self-cleanup & administrative pruning:* On clean unmount, the local client removes its `mounts/<view>/<mount_id>.mount`. On mount startup, a client automatically cleans up expired or orphaned mounts matching its own `client_id`. Users can also list and prune stale mounts via CLI (`tarfs mount list`, `tarfs mount prune`), REST API, or `TarFS.app`.
- **Durability evidence:** A local `sync_all`, atomic rename, or file-existence check proves local filesystem persistence only. A filesystem adapter for a sync folder does not mark data remotely durable until `DesktopSyncVerifier` confirms cloud upload status via provider API or OS FileProvider sync attributes.
- **Cloud transfer memory budget:** TarFS-owned cloud upload/download payload buffers share one hard **12 MiB aggregate slab-capacity budget** across all concurrent transfers (allowing two concurrent 5 MiB S3 multipart uploads plus streaming download headroom). Each transfer sends or receives one sequential chunk at a time (256 KiB resumable chunks for Google Drive, 320 KiB for OneDrive, 5 MiB multipart slabs for S3). Independent transfers overlap only while the combined capacity of leased buffers and idle pooled cloud slabs stays at or below 12 MiB. An HTTP download processes one `reqwest::Response::chunk()` at a time before polling the next, and diagnostic error-body copies are capped at 256 KiB.
- **Integrity limits:** Every encrypted data chunk is authenticated via `XChaCha20-Poly1305` before plaintext bytes are returned, and complete head/index objects are authenticated before resolving reads.

---

### 2.6 Vault-Wide Per-View DAG Tracing Backup & Crash-Safe Ordered Publication

External vault backups produce a **complete, self-contained encrypted TarFS vault** (`tarfs.vault`, `layers/*`, `heads/*`, `backups/backup_*.json`) that preserves **every view in the vault** while excluding unreferenced or compacted dead layers:

1. **Never Blindly Copy `layers/*.tar` — Trace Every View's Reachable DAG & Blob Closure**:
   - After auto-snapshotting any uncommitted dirty CoW state on the active view, TarFS captures the vault's authenticated view head set (`heads/<view>/*`) and traces the reachable `LayerDag` from **all views' active head(s)**.
   - The union set of required layers (`layers_to_verify: BTreeSet<String>`) consists of:
     - Every ancestor `layer_id` in any view's DAG, **plus**
     - Every cross-referenced `entry.blob_layer_id` in any layer of that DAG (preserving zero-copy renamed files and 3-way merged blobs).
   - Shared ancestor layers across views (`main`, `laptop`, etc.) are verified and copied **only once**, while dead, compacted, or orphaned `.tar` files sitting in `layers/` are automatically omitted.
   - If any layer or index in `layers_to_verify` is missing (locally and on the remote provider), truncated, or fails AEAD authentication (`load_layer_index_with_recovery` + `rebuild_index_from_tar`), the backup fails closed before publishing head updates.
2. **Crash-Safe, Concurrency-Safe Ordered In-Place Publication**:
   - **Destination Serialization & Source Generation Pinning**: An exclusive cross-process destination lock (`dest/locks/backup-dest`) serializes backups to the same target directory, and each source view's exact encrypted head bytes are captured alongside its decoded `ViewHead` under its per-view head lock so concurrent source snapshots cannot cause a head/closure mismatch.
   - **Publication Ordering**:
     1. Atomically install and verify `dest/tarfs.vault` and every required `<layer_id>.tar` + `<layer_id>.idx.enc` pair in `dest/layers/` (`sync_dir`).
     2. Atomically publish each view's captured head bytes to `dest/heads/` one view at a time (`sync_dir`) only after its entire layer closure is durable and verified in `dest/layers/`.
     3. Write the backup summary manifest (`dest/backups/backup_*.json`).
     4. Remove stale heads in `dest/heads/` that no longer exist in the source vault, and prune unreachable layers from `dest/layers/` last only after stale heads are removed.
3. **Full-Closure Verification on Restore**:
   - When restoring a backup directory (`restore_backup_to_target`), TarFS authenticates all backup heads, traces their full union DAG and `blob_layer_id` closure, and cryptographically verifies every required `.tar` and `.idx.enc` pair before writing to the target vault or publishing to the active Cloud Drive.

---

## 3. Core Subsystems: 3-Way DAG Merge, Conflict Resolution & Key Management

### 3.1 Three-Way Merge & Virtual Conflict Namespace (`.tarfs/merge/`)

When merging source mount view `B` (e.g., `laptop`) into target mount view `A` (e.g., `main`):

#### Step 1: Lowest Common Ancestor (LCA) & 3-Way File Comparison
TarFS traverses the layer DAG of `A` and `B` to find their **Lowest Common Ancestor (`LCA`)** layer and compares the `BLAKE3` content hashes stored in the SQLite indexes without decrypting the `.tar` files:

| Path State in `LCA` (Base) | Path State in `A` (Target / Local) | Path State in `B` (Source / Incoming) | Merge Outcome |
| :--- | :--- | :--- | :--- |
| Hash $H_0$ | Unchanged ($H_0$) | Modified ($H_B$) | **Auto-Merge (Fast-Forward file)**: Reference $H_B$ from `B`'s `.tar` layer (zero-copy!) |
| Hash $H_0$ | Modified ($H_A$) | Unchanged ($H_0$) | **Keep Local**: Keep `A`'s version $H_A$ |
| Hash $H_0$ | Modified ($H_X$) | Modified ($H_X$, identical hash) | **Auto-Merge**: Both changed identically; keep $H_X$ |
| Absent | Absent | Created ($H_B$) | **Auto-Merge**: Reference new file $H_B$ from `B`'s `.tar` layer |
| Hash $H_0$ | Unchanged ($H_0$) | Deleted (Whiteout) | **Auto-Merge**: Stage whiteout in `A` |
| Hash $H_0$ | Modified ($H_A$) | Modified ($H_B$, $H_A \neq H_B$) | **CONFLICT (Modify/Modify)** |
| Hash $H_0$ | Modified ($H_A$) | Deleted (Whiteout) | **CONFLICT (Modify/Delete)** |
| Hash $H_0$ | Deleted (Whiteout) | Modified ($H_B$) | **CONFLICT (Delete/Modify)** |
| Absent | Created ($H_A$) | Created ($H_B$, $H_A \neq H_B$) | **CONFLICT (Add/Add)** |

#### Step 2: How Conflicts Appear in the Filesystem (`.tarfs/merge/`)
```text
<mount_point>/
├── docs/
│   └── spec.md                           # Keeps Target (View A / 'local') version by default
└── .tarfs/                               # Virtual control directory synthesized by TarFS VFS
    ├── status.json                       # Read-only virtual file showing current view, head layer, dirty & conflict counts
    ├── ctl                               # Virtual control node (accepts write commands for snapshot, backup, merge)
    └── merge/                            # Appears whenever a merge is in progress
        ├── conflicts.json                # Machine & human-readable list of all unresolved conflicts
        ├── incoming/                     # Full directory tree of conflicting files from Source View B
        │   └── docs/
        │       └── spec.md               # Read-only (or copyable) incoming version from View B
        ├── base/                         # Full directory tree of conflicting files at LCA (Common Ancestor)
        │   └── docs/
        │       └── spec.md               # Base version at the time of clone/last merge
        └── local/                        # Mirror of current Target View A version
            └── docs/
                └── spec.md
```

#### Step 3: Conflict Resolution Strategies (Automated & Manual)

When 3-way merge conflicts occur, TarFS supports both interactive manual resolution and automated resolution policies:

| Strategy | Behavior on Conflict | Best Used For |
| :--- | :--- | :--- |
| **`manual`** *(Default)* | Exposes conflicting versions in `.tarfs/merge/{incoming, base, local}/` and logs details in `conflicts.json`. Blocks new snapshots until resolved via filesystem deletion (`unlink`), `setxattr`, CLI, or Web UI. | Interactive desktop use, code editing, critical documents where human review is required. |
| **`local`** (`ours` / Target) | Automatically preserves the local mount point's entry (`Local`) for all conflicting files; incoming changes are discarded. | Edge devices that must never have local in-progress edits overwritten by remote sync. |
| **`cloud`** (`theirs` / Incoming) | Automatically accepts the cloud/incoming head's entry (`Incoming`) for all conflicting files; overwrites local modifications or accepts deletions. | Read-mostly nodes, build workers, or when cloud state is authoritative. |
| **`newer`** (Last-Write-Wins / LWW) | Compares `mtime_sec` between local and incoming entries; the higher modification timestamp wins. If one side was deleted, compares against the commit/head timestamp. If timestamps are identical, tie-breaks in favor of `local`. | General background file synchronization (similar to Dropbox or OneDrive). |
| **`both`** (Auto-Rename) | Preserves the local version at `<path>` and writes the incoming version alongside as `<path>.incoming-<source_view>`. | Collaborative multi-user directories where neither side's content may be lost. |

When an automated strategy (`local`, `cloud`, `newer`, `both`) is selected via CLI (`--conflict-strategy`) or REST API (`POST /api/v1/views/:view/merge`), all detected conflicts are resolved immediately during the merge pass without populating `.tarfs/merge/incoming/`, and TarFS immediately commits the dual-parent merge snapshot.

---

### 3.2 Key Management & Credential Integration (Dual-Path: Passwords.app AutoFill + OS Keychain)

Because TarFS uses a **2-tier key hierarchy** (a 256-bit random **Master Key** wrapped in `tarfs.vault` by one or more **Key Encryption Keys / Key Slots**), it separates **interactive user-managed passwords** (visible in Apple **Passwords.app** / browser password managers) from **background programmatic auto-unlock** (stored in local OS keychains or external CLI secret stores):

1. **Dual-Path macOS & Cross-Device Credential Model**:
   - **Path 1 — Interactive Passwords.app / Browser Password Manager AutoFill (`KeySlotKind::Passphrase`, Slot 0)**:
     - Apple's **Passwords.app** only displays and manages website/app AutoFill credentials associated with a web origin or signed Associated Domain (it does not list arbitrary CLI `add-generic-password` Keychain entries).
     - To provide a first-class **Passwords.app** experience (viewing, editing, Touch ID AutoFill, and automatic iCloud Passwords cross-device synchronization), the `tarfsd` Local Web UI presents a standards-compliant HTML `<form>` (`autocomplete="username"` set to `tarfs-vault-<vault_id>` and `autocomplete="new-password"` / `autocomplete="current-password"`). The browser credential workflow and all credential-bearing requests **must use HTTPS**, including on loopback; HTTP does not accept credentials or provide a downgrade/fallback path.
     - Users can save and autofill their **Slot 0 Passphrase** via **Passwords.app** (or 1Password / Bitwarden browser extensions) across all their Macs, and optionally check *"Enroll local Keychain slot for automatic background unlock"* when unlocking on a new machine.
   - **Path 2 — Programmatic OS Keychain Auto-Unlock (`KeySlotKind::Keychain`, Slot 1+) & Native macOS Touch ID Gate (`TarFS.app`)**:
     - For unattended CLI (`tarfs mount`) and background daemon (`tarfsd`) mounts, TarFS enrolls a per-device **Keychain Slot (`KeySlotKind::Keychain`)** containing a random 256-bit secret (64-character hex) that wraps the `MasterKey`.
     - By default (`synchronizable = false`), each machine stores its own local Keychain slot secret (`service = "com.tarfs.vault"`, `account = "tarfs-<vault_id>-<slot_id>"`), visible in macOS **Keychain Access.app**. Revoking a device's slot removes only that machine's entry from `tarfs.vault`.
     - **Native macOS Touch ID / `LocalAuthentication` Gate (`TarFS.app`)**: In `TarFS.app` (`TarFSKeychainHelper`), reading a stored vault secret from `com.tarfs.vault` or modifying mount configurations is gated by macOS `LocalAuthentication` (`LAContext` with `.deviceOwnerAuthentication` supporting Touch ID, Apple Watch, or macOS account password). Cloud provider long-term credentials (OAuth refresh tokens, OAuth client secrets, and S3 secret keys) are isolated in macOS Keychain under `service = "com.tarfs.cloud"`, while short-lived OAuth access tokens (e.g., `ya29.*`) are kept in memory only and never persisted to Keychain. Non-secret preferences reside in `config.json` (`0o600` permissions, location customizable via `Settings…` `⌘,` and persisted in `UserDefaults` key `com.tarfs.desktop.configFilePath`).
     - **iCloud Keychain Sync (`synchronizable = true`)**: Reserved as an optional capability requiring a code-signed macOS `.app`/`.appex` bundle with Data Protection Keychain (`keychain-access-groups`) entitlements; the `/usr/bin/security` CLI backend defaults to `synchronizable = false` and rejects `synchronizable = true` with `KeychainError::UnsupportedOperation`.

2. **Two-Tier Cross-Platform Credential Provider Matrix (`tarfs-crypto::keychain`)**:
   - **Tier 1 — Full Read/Write/Delete Providers (`store_key`, `load_key`, `delete_key`)** (support slot enrollment, crash-safe two-phase rotation via `<slot_id>.staged`, unlock, and revocation; secrets are always piped over `stdin`, never `argv`):
     - **`ApplePasswords { synchronizable: false }` (macOS Local Login Keychain)**: `/usr/bin/security -i` via piped `stdin` (`add-generic-password -U`), `find-generic-password -w`, and `delete-generic-password`.
     - **`LinuxSecretService` (Linux FreeDesktop Secret Service)**: `secret-tool store` (piped `stdin`), `lookup`, and `clear` for GNOME Keyring / KDE KWallet.
     - **`OnePassword { vault }` (1Password CLI `op`)**: `op item create --vault=<vault> -` (JSON item template with `CONCEALED` field over `stdin`), `op read "op://<vault>/TarFS-<vault_id>-<slot_id>/password"`, and `op item delete`.
     - **`FileKeyring { path }` (Headless / Test Only)**: Unencrypted-at-rest JSON keyring protected by strict owner-only permissions (`0o700` parent directory, `0o600` file via atomic temp-file replacement).
     - **`MemoryKeychain` (In-Memory Mock)**: Unit-test provider with deterministic fault injection (`ItemNotFound`, `AccessDenied`, `MalformedSecret`, `CommandFailed`).
   - **Tier 2 — Unlock-Only Provider (`load_key` only; `store_key` and `delete_key` return `KeychainError::UnsupportedOperation`)**:
     - **`CustomCommand { load_cmd }` (`--key-command`)**: Executes `sh -c "<load_cmd>"` to read a 64-character hex secret from `stdout`, supporting read-only unlock via **Bitwarden CLI (`bw`)**, **`pass`**, **`age`/`gpg`**, or hardware tokens without TarFS mutating the external vault.
   - **Future Windows Keychain Provider**:
     - **`WindowsCredentialManager` (`wincred` / Windows Hello)**: Native Win32 `CredWriteW` / `CredReadW` / `CredDeleteW` (`CRED_TYPE_GENERIC`, target `com.tarfs.vault/tarfs-<vault_id>-<slot_id>`) with optional `KeyCredentialManager` biometric gating.

3. **Multi-Slot Envelope & Crash Safety in `tarfs.vault`**:
   - **Slot 0 (`Passphrase`)**: Bounded `Argon2id` KDF (`m_cost_kib` $\in [8\text{ MiB}, 256\text{ MiB}]$, `t_cost` $\in [1, 16]$, `p_cost` $\in [1, 16]$) $\rightarrow$ `XChaCha20-Poly1305` wrapped `MasterKey` — portable fallback and interactive **Passwords.app** AutoFill target.
   - **Slot 1+ (`Keychain`)**: Per-device or external password-manager 256-bit secret wrapping the `MasterKey`.
   - **Crash-Safe Two-Phase Rotation**: `VaultHeader::save_to_file` writes via an atomic temp file + `sync_all()` + `rename()`, and slot rotations stage `<slot_id>.staged` in Phase 1 before replacing the active slot in Phase 2 so a crash never leaves the header and keychain out of sync.

---

## 4. Client & OS Filesystem Integration (`TarFS.app`, Extensions & Multi-Platform Mounts)

To allow users and macOS extensions to configure cloud drives, mount vaults, and trigger **Snapshot**, **Backup**, **Clone**, and **Merge / Conflict Resolution** natively from the desktop and Finder, TarFS implements a **native macOS host application (`TarFS.app`)** and a **three-tier macOS extension architecture** inside `macos-fskit-ext/` and `tarfs-vfs`:

### 4.1 Native macOS Desktop & Menu Bar Application (`TarFS.app`)
Specified in [`docs/MACOS_UI_DESIGN.md`](docs/MACOS_UI_DESIGN.md) and implemented in `macos-fskit-ext/Sources/TarFSApp/` and `macos-fskit-ext/Sources/TarFSAppCore/`:
- **8-Panel Master-Detail Split View (`NSSplitViewController`)**:
  1. `Cloud Drive`: Configure Mode A (Local Cloud Sync Folder auto-scanner with symlink deduplication and symlink path preference for Google Drive, OneDrive, Dropbox, iCloud Drive) or Mode B (Direct Cloud Account Authentication for Google Drive OAuth, OneDrive OAuth, S3/R2/MinIO), with corner `Test Connection` + clickable `Connection Status` popover and final-step pop-out unmount confirmation.
  2. `Vaults & Mounts`: Auto-discovers `<cloud_root>/TarFS/*/tarfs.vault` and Mode B remote vaults, displays Mounted/Unmounted/dirty/conflict badges, enforces a Touch ID / Passphrase / 1Password / Key File **Authentication Gate** (with collapsible `Advanced Options ▸`, mounting progress & Cancel-only state during mount) before unlocking or modifying mount points (`Projection`, `FileProvider`, or `FSKit`), and clears projected plaintext files on unmount.
  3. `Staging & Upload`: Single `Mounted View:` selector, dirty CoW staging table with corner refresh icon (`sync_from_mount_dir` + dirty-list reload), and primary `Snapshot & Upload to Cloud` action.
  4. `Snapshots & Views`: Active Vault & View selectors, 7-column sortable Layer DAG timeline table with corner refresh icon, single-context `Compact Selected Layers` footer, and vertically separated `Clone View` and `Delete Unmounted View` sections.
  5. `Merge & Conflicts`: Active Vault selector, 3-way merge runner (`manual`, `local`, `cloud`, `both`, `newer`) with corner refresh icon, and per-file Conflict Resolver cards (`Keep Local`, `Keep Incoming`, `Keep Both`, `Reveal in Finder`).
  6. `Vault Backup`: Dedicated 3-step guided **`Create Verified Backup`** wizard and 3-step guided **`Restore / Import Backup Vault`** wizard (supporting both **Mount Backup Directly in Finder** and **Restore Vault to Active Cloud Drive**).
  7. `Logs & Diagnostics`: `pluginkit` registration status for FSKit, FileProvider, and FinderSync extensions, `tarfsd` transport status, active mount leases + stale lease pruning, local cache cleanup (`Clean Local Cache`), and daemon/action log viewer.
  8. `About`: Application version, build/architecture summary, and documentation links.
- **Settings (`⌘,`), Menu Bar (`NSStatusItem`), & Clean Quit (`⌘Q`)**:
  - `Settings…` (`⌘,`) manages the customizable `config.json` location (`Choose…`, `Reset Default`, `Reveal`), startup behavior, Touch ID mount-edit gate, and daemon bind/socket/cache settings.
  - Minimizing or closing the window hides `TarFS.app` to the macOS menu bar (`NSStatusItem`) with an `Active Mounts ▸` submenu (`Reveal in Finder`, `Sync Mount`, `Unmount`, `Unmount All`).
  - `Quit TarFS` (`⌘Q`) inspects active mounts for uncommitted CoW changes (`Snapshot & Quit`, `Unmount Without Snapshot & Quit`, or `Cancel`), unmounts all active views, and terminates managed `tarfsd` cleanly.

### 4.2 Tier 1: Finder Custom Actions & Status Badges (`FileProviderUI` + `FinderSync`)
macOS allows custom filesystem bundles to register **Contextual Menu Actions**, **Finder Toolbar Buttons**, and **Per-File Status Badges**:

1. **Finder Status Badges**:
   - **Synced / Clean (Checkmark Badge)**: File comes directly from an immutable `.tar` layer.
   - **CoW Modified / Dirty (Orange Dot / Pencil Badge)**: File has been copied-up or newly created in `upper/` and is awaiting the next snapshot.
   - **Merge Conflict (Red Exclamation Badge)**: File has an unresolved conflict in `.tarfs/merge/incoming/`.
2. **Finder Context Menu & Toolbar Custom Actions**:
   - **On Mount Root / Toolbar**:
     - **"Take TarFS Snapshot..."** (`com.tarfs.action.snapshot`): Packages all dirty CoW files into a new incremental `.tar` layer.
     - **"Backup Vault to Cloud / Archive..."** (`com.tarfs.action.backup`): Runs an immediate snapshot (if dirty), verifies all DAG `.tar` layers, writes a signed backup checkpoint, and exports a self-contained backup vault.
     - **"Clone Mount View..."** (`com.tarfs.action.clone`): Creates a new cloned mount view (`heads/<new-view>/<head_id>.head`) and mounts it.
     - **"Merge Another View into This Mount..."** (`com.tarfs.action.merge`): Prompts to select another view (e.g., `laptop`) and executes a 3-way merge into the current mount.
   - **On Conflicted Files (Right-Click in Finder)**:
     - **"Resolve Conflict: Keep Local Version"** (`com.tarfs.action.resolve.local`)
     - **"Resolve Conflict: Take Incoming Version"** (`com.tarfs.action.resolve.incoming`)
     - **"Resolve Conflict: Keep Both"** (`com.tarfs.action.resolve.both`)
     - **"Compare in Diff Viewer..."** (`com.tarfs.action.diff`)

### 4.3 Tier 2: In-Band VFS Extended Attributes (`xattr`) & Control Node (`.tarfs/ctl`)
Because macOS `FSKit` (`FSVolumeOperations`), `FileProvider`, `FUSE`, and command-line scripts all have direct access to extended attributes (`getxattr` / `setxattr`) and virtual files inside the mounted volume, `tarfs-vfs` exposes **in-band filesystem triggers** that work across *every* mount backend without needing separate IPC setup:

- **Per-File Extended Attributes (`getxattr` / `setxattr`)**:
  - `getxattr(path, "user.tarfs.status")` $\rightarrow$ `"clean" | "dirty_modified" | "dirty_added" | "conflict"`
  - `getxattr(path, "user.tarfs.layer")` $\rightarrow$ `"20261107_8f2c91a0"` (which `.tar` layer owns this version)
  - `setxattr(path, "user.tarfs.resolve", "incoming" | "local" | "both")` $\rightarrow$ Immediately resolves a merge conflict on `path` directly through the filesystem!
- **Volume-Level Extended Attributes / `.tarfs/ctl` Commands**:
  - `setxattr(mount_root, "user.tarfs.action", "snapshot:Optional message")` $\rightarrow$ Triggers an atomic incremental `.tar` snapshot of the mounted view.
  - `setxattr(mount_root, "user.tarfs.action", "backup:/path/to/cloud_or_dest")` $\rightarrow$ Triggers a verified backup sync & checkpoint.
  - `setxattr(mount_root, "user.tarfs.action", "merge:laptop")` $\rightarrow$ Triggers a 3-way merge from view `laptop` into the current mount.

### 4.4 Tier 3: Native Swift `FSKit` / `FileProvider` Extension Bridge (`macos-fskit-ext`)
The `macos-fskit-ext/` directory provides a native Swift package & macOS App Extension bundle that bridges Apple's frameworks to `tarfsd` (via Unix Domain Socket `~/.local/run/tarfsd.sock`, HTTPS loopback `https://127.0.0.1:7860`, and the C-FFI header `tarfs_mount.h`):
- **`TarFSKitExtension` (`FSUnaryFileSystem` & `FSVolumeOperations`)**: Implements volume lifecycle (`load`, `mount`, `unmount`, `synchronize`) and on-demand lookup/attr/readdir/64 KiB chunk reads as a user-space ExtensionKit `.appex` (`com.apple.fskit.fsmodule`) with SIP fully enabled, where `synchronize(flags:)` can auto-trigger a snapshot or flush when ejecting/syncing from Finder.
- **`TarFSFinderSyncExtension` (`FIFinderSync`)**: Queries `tarfsd` for dirty/conflict badges and dispatches menu actions (`snapshot`, `backup`, `merge`, `resolve`) to `tarfsd`.
- **`TarFSFileProviderExtension` (`NSFileProviderReplicatedExtension` & `NSFileProviderCustomAction`)**: Registers an on-demand virtual domain under `~/Library/CloudStorage/TarFS-<vault>`, hydrating 64 KiB decrypted chunks on demand via `fetchContents` and implementing custom actions declared in `Info.plist` (`NSExtensionFileProviderActions`).

### 4.5 Cross-Platform & Future Native Windows Mount Integration
Because the on-disk vault format (`tarfs.vault`, `layers/*.tar`, `layers/*.idx.enc`, `heads/<view>/*.head`, `mounts/<view>/*.mount`) and core Rust crates (`tarfs-crypto`, `tarfs-tar`, `tarfs-vfs`, `tarfs-cloud`, `tarfsd`, `tarfs-cli`) are OS-agnostic:
- **Linux**: Supports `LocalMountHandle` directory projection, `LinuxSecretService` (`secret-tool`), and POSIX `FUSE` (`fuser`) mounts with native `getxattr`/`setxattr` triggers.
- **Windows (Current Support)**: Works via **WSL2** (running the Linux binaries against `/mnt/c/...` cloud folders) or as a **native Windows binary** using `LocalMountHandle` directory projection + `tarfs sync` with Slot 0 Passphrase / Web UI AutoFill / 1Password CLI (`op.exe`).
- **Windows (Future Native Virtual Filesystem & Shell Integration)**:
  - **WinFsp (`winfsp-rs`)**: User-mode FUSE-equivalent filesystem driver on Windows to mount a TarFS view directly as a drive letter (e.g., `T:\`) or folder with random-access 64 KiB chunk decryption and no full-tree materialization.
  - **Windows Projected File System (`ProjFS` / `Windows.Storage.Provider` Cloud Files API)**: Native Windows 10/11 hydration API (analogous to macOS `FileProvider`) supporting on-demand file virtualization, File Explorer status badges (`clean`, `dirty`, `conflict`), and Windows Explorer context-menu verbs (`IExplorerCommand`) for **Snapshot**, **Backup**, **Clone**, and **Resolve Conflict**.
  - **Zero-Driver Local WebDAV / NFSv3 Loopback**: Allows mounting a view via Windows' built-in WebDAV/NFS client (`net use T: https://127.0.0.1:7860/dav/<view>`) without installing third-party kernel drivers.

---

## 5. Daemon Control Plane, REST API & Workspace Structure

`tarfsd` embeds an `axum` HTTPS/REST server standardized on mandatory **HTTPS-only TCP loopback** (`https://127.0.0.1:7860` via `rustls`/`tokio-rustls` using `--tls-cert`/`--tls-key` or an auto-generated self-signed loopback certificate under `<runtime_dir>/tls/`, with `--no-tls`/`--allow-insecure-http` reserved strictly for reverse-proxy or test use) and a concurrent owner-only (`0o600`) **Unix domain socket** (`~/.local/run/tarfsd.sock`).

### 5.1 Daemon Scope & Singleton Ownership

- Run at most one `tarfsd` instance in a given OS filesystem namespace. On Linux, enforce this per mount namespace so a separate mount namespace can run its own daemon and mount set. On macOS, run one daemon per logged-in user filesystem environment; the per-user IPC endpoint is the daemon's rendezvous point.
- A daemon may open and manage multiple independent vaults, each with its own vault ID, provider configuration, views, and mounts. Vault multiplicity does not create additional daemon instances.
- Enforce singleton ownership with an OS-appropriate, namespace-scoped lock acquired before binding IPC endpoints or creating mounts. A second daemon must fail clearly rather than serve requests against shared local state. Do not use a lock path shared across Linux mount namespaces if that would incorrectly prevent their independent daemons.
- The singleton lock is local to the host/OS namespace. It does not coordinate different machines using a cloud-synchronized vault; cross-device coordination remains governed by provider semantics.

### 5.2 REST API Endpoints
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/status` | Daemon health, mounted views, cache usage, dirty & conflict counts |
| `GET` | `/api/v1/vaults` | List all open/unlocked vaults managed by the daemon |
| `POST` | `/api/v1/vaults/init` | Initialize a new encrypted vault (via Passwords.app AutoFill passphrase + optional local Keychain slot enrollment) |
| `POST` | `/api/v1/vaults/unlock` | Unlock a vault using either a passphrase (supports Web UI Passwords.app AutoFill) or a programmatic Keychain slot (`use_keychain: true`), with optional local Keychain enrollment |
| `POST` | `/api/v1/vaults/lock` | Lock an unlocked vault and zeroize its in-memory master key (rejected while views remain mounted) |
| `POST` | `/api/v1/vaults/inspect-backup` | Inspect a local backup or vault directory (`tarfs.vault`, `heads/*`, `backups/backup_*.json`) and return metadata summary |
| `POST` | `/api/v1/vaults/restore` | Restore a verified backup vault directory to the active Cloud Drive (Mode A or Mode B) |
| `GET` | `/api/v1/vaults/detached` | List detached/unreconciled local view states for a vault |
| `GET` | `/api/v1/mounts/detached` | List all detached/unreconciled mount states across managed vaults |
| `GET` | `/api/v1/vault/mounts` | List active mount lease tokens across the storage provider |
| `POST` | `/api/v1/vault/mounts/prune` | Prune expired or stale mount leases from the storage provider |
| `GET` | `/api/v1/views` | List all mount views/branches (`main`, `laptop`, etc.) and their DAG heads |
| `POST` | `/api/v1/views/clone` | Clone an existing view (`src_view` $\rightarrow$ `new_view`) |
| `POST` | `/api/v1/views/:view/mount` | Mount a view via `projection`, `fileprovider`, or `fskit` |
| `POST` | `/api/v1/views/:view/unmount` | Reconcile dirty state, release provider lease (retaining handle on retryable failure), and unmount view |
| `POST` | `/api/v1/views/:view/sync` | Reconcile local projection directory modifications into VFS dirty tracking |
| `GET` | `/api/v1/views/:view/files` | Browse/enumerate the union directory tree of a view (used by Web UI, CLI, and macOS `FSKit` / `FileProvider` extensions) |
| `GET` | `/api/v1/views/:view/read` | Stream on-demand decrypted 64 KiB file chunks for a view (used by `FSKit` and `FileProvider` extensions) |
| `GET` | `/api/v1/views/:view/attr` | Fetch POSIX file/directory attributes and TarFS status metadata for a path in a view |
| `GET` | `/api/v1/views/:view/layers` | Inspect the reachable DAG layer history of a view |
| `GET` | `/api/v1/views/:view/dirty` | List all pending CoW modified, created, and deleted (whiteout) paths |
| `POST` | `/api/v1/views/:view/snapshot` | Trigger an incremental snapshot into a new encrypted `.tar` layer |
| `POST` | `/api/v1/views/:view/backup` | Snapshot (if dirty), verify DAG integrity, and write/sync backup bundle |
| `POST` | `/api/v1/views/:view/compact` | Compact unreferenced or linear `.tar` layers (rejected when live clones share ancestry) |
| `POST` | `/api/v1/views/:view/merge` | Start a 3-way merge from `source_view` (optional `conflict_strategy`: `manual`\|`local`\|`cloud`\|`newer`\|`both`) |
| `GET` | `/api/v1/views/:view/conflicts` | List active merge conflicts exposed in `.tarfs/merge/` |
| `POST` | `/api/v1/views/:view/resolve` | Resolve a conflict (`local`, `incoming`, or `both`) |
| `POST` | `/api/v1/views/:view/resync-head` | Reconcile/refresh a view's local head pointer against remote head state |
| `POST` | `/api/v1/views/:view/recover-as` | Recover a detached/diverged local view state under a new view name |
| `POST` | `/api/v1/views/:view/discard-detached` | Discard a detached local view state after user confirmation |
| `POST` | `/api/v1/views/:view/verify-durability` | Verify remote cloud upload durability for a view's latest committed snapshot |
| `POST` | `/api/v1/cache/clean` | Evict clean, remotely durable cached layer archives |
| `POST` | `/api/v1/extension/action` | Dispatch macOS FinderSync / FileProvider / FSKit custom extension actions |
| `GET`/`POST` | `/api/v1/cloud/{config,vaults}` & `POST /api/v1/cloud/test` | Inspect/configure/test Cloud Drive providers (Sync Folder, Google Drive, OneDrive, S3) and discover remote `*/tarfs.vault` instances |
| `DELETE` | `/api/v1/views/:view` | Delete an unmounted non-`main` view locally and remotely and prune exclusive unreferenced `.tar` layers |
| `GET` | `/api/v1/tasks` | List all active and recently finished async daemon tasks (bounded in-memory history) |
| `GET` | `/api/v1/tasks/:task_id` | Poll status, stage, percentage/byte progress, result, or error of an async task |
| `POST` | `/api/v1/tasks/:task_id/cancel` | Request cooperative cancellation of an in-flight async task at the next safe phase boundary |

### 5.3 Async Task API, Progress Reporting & Cooperative Cancellation

Long-running operations (`mount`, `unmount`, `sync`, `snapshot`, `compact`, `delete_view`, `merge`, `resync-head`, `recover-as`, `backup`, `restore`, `cache/clean`, and `vaults/unlock`) support an opt-in `?async=true` query parameter:

- **Synchronous default (no `?async=true`)**: Preserved for CLI and scripted callers; still offloads blocking cloud/disk I/O onto `tokio::task::spawn_blocking` without holding `state.mounts.lock()`.
- **Async mode (`?async=true`)**: Returns `202 Accepted` immediately (< 5 ms) with a `TaskStatus` JSON payload containing `task_id`:
  ```json
  {
    "task_id": "task_<uuid>",
    "kind": "mount | unmount | sync | snapshot | compact | delete_view | merge | resync_head | recover_as | backup | restore | cache_clean | unlock",
    "vault_id": "3fecd3df-...",
    "view_name": "main",
    "status": "queued | running | succeeded | failed | cancelled",
    "progress_pct": 45,
    "stage": "Uploading compacted layer 2/3…",
    "bytes_done": 10485760,
    "bytes_total": 24117248,
    "started_at": "2026-11-19T02:20:00Z",
    "updated_at": "2026-11-19T02:20:14Z",
    "finished_at": null,
    "result": null,
    "error": null
  }
  ```
- **Concurrency & Lock-Free I/O Invariants**:
  - **Per-`(vault_id, view_name)` mutation gate**: At most one mutating task may run per `(vault_id, view_name)` at a time. A concurrent mutating request for the same view is rejected with `409 Conflict` including the active `task_id`. Operations on distinct views/vaults execute concurrently, and read-only routes (`/status`, `/vaults`, `/tasks`) never block.
  - **Cloud Drive Reconfiguration Gate**: Mode A (Local Sync Folder) and Mode B (Direct Cloud API) are mutually exclusive, and only one cloud provider/destination is active at a time. `POST /api/v1/cloud/config` rejects switching modes (Mode A ↔ Mode B), switching providers (e.g., Google Drive ↔ OneDrive ↔ S3), or changing the remote bucket/namespace/sync folder with `409 Conflict` while any mount point is active in `state.mounts` (requiring all mounts to be unmounted and unlocked vaults cleared first; only same-provider credential/OAuth token refresh is permitted while mounted).
  - **Lock-free I/O**: `state.mounts.lock()` is never held across remote provider I/O, disk projection, or compaction; it is acquired only for brief map lookups/inserts.
  - **Streaming cloud timeouts**: `tarfs-cloud` uses `connect_timeout(10s)` + `read_timeout(120s)` instead of a total transfer `timeout(120s)` so large active `.tar` uploads/downloads complete without spurious timeouts while stalled sockets still fail promptly.
  - **Bounded in-memory task store**: `DaemonState.tasks` retains all active tasks plus a bounded ring buffer of recently finished tasks (e.g., last 50 / 10-minute TTL) so UI clients can re-attach after reconnect without bloating `state.db`.
- **Cooperative Cancellation Safety**:
  - `POST /api/v1/tasks/:task_id/cancel` sets a per-task `AtomicBool` cancellation token.
  - Long operations check the token only at **safe phase boundaries** (e.g., between layer downloads, before packing/uploading, before head publication, or between GC deletions) — **never** mid-commit or mid-atomic-rename.
  - On cancellation, newly staged temporary files or unreferenced local `.tar` artifacts are cleaned up, the existing committed `ViewHead` remains untouched, and the task transitions to `status: "cancelled"`.

### 5.4 Workspace Component Architecture

Each workspace crate and application target owns a strictly bounded domain responsibility:

| Module / Target | Architectural Layer | Core Responsibility |
| :--- | :--- | :--- |
| **`crates/tarfs-crypto`** | Cryptographic & Keychain Foundation | `tarfs.vault` multi-slot envelope (`Argon2id` + `HKDF-SHA256`), 64 KiB framed `XChaCha20-Poly1305` random-access stream decryptor, and two-tier OS Keychain / 1Password / Custom CLI credential providers. |
| **`crates/tarfs-tar`** | Indexed Encrypted Tar & DAG Storage Engine | POSIX USTAR writer with opaque `blobs/<file_id>.enc` entries & `.tarfs_meta.enc` recovery footer, random-access chunk reader, `LayerCache`, SQLite `composite.db` DAG index, zero-re-encryption compaction, and `RemoteStorageProvider` traits. |
| **`crates/tarfs-vfs`** | Multi-View Union VFS, CoW & 3-Way Merge Engine | Union path resolution, full-file Copy-on-Write (`upper/` + `wal.json`), dual-generation `upper_gen1`/`upper_gen2` snapshot rotation, zero-copy view cloning, LCA 3-way merge & `.tarfs/merge/` conflict resolver, verified backup/restore, and active mount leases. |
| **`crates/tarfs-cloud`** | Direct Cloud Providers & Sync Verifier | Mode B direct cloud adapters (`GoogleDriveProvider`, `OneDriveProvider`, `S3StorageProvider`), 12 MiB shared transfer slab budget, OAuth 2.0 PKCE token manager, proof-bound head trimming, and Mode A `DesktopSyncVerifier`. |
| **`crates/tarfs-mount`** | OS Mount Adapters, IPC & C-FFI | `TarFsMount` trait, `LocalMountHandle` incremental directory projection & `BLAKE3` reconciliation, JSON-RPC Unix domain socket IPC (`IpcServer`/`IpcClient`), crash-safe C-FFI (`tarfs_mount.h`), and feature-gated Linux/macOS `FUSE`. |
| **`crates/tarfsd`** | Daemon Control Plane, REST API & Web UI | Namespace-scoped singleton HTTPS REST daemon (`https://127.0.0.1:7860` + `tarfsd.sock`), async `TaskManager` with progress & cooperative cancellation, and embedded Web UI with Apple Passwords.app AutoFill. |
| **`crates/tarfs-cli`** | Command-Line Interface (`tarfs`) | CLI client communicating with `tarfsd` over HTTPS loopback for vault lifecycle, keychain management, view cloning, mounting, snapshots, backups, 3-way merges, and compaction. |
| **`macos-fskit-ext`** | Native macOS Desktop App (`TarFS.app`) & System Extensions | 8-panel AppKit control center & menu bar app (`TarFSApp`, `TarFSAppCore`, specified in [`docs/MACOS_UI_DESIGN.md`](docs/MACOS_UI_DESIGN.md)), `TarFSKitExtension` (`FSUnaryFileSystem`), `TarFSFileProviderExtension` (`NSFileProviderReplicatedExtension`), and `TarFSFinderSyncExtension` (`FIFinderSync`). |
| **`crates/tarfs-bench` & `tests/e2e`** | Performance Harness & System E2E Validation | Archive density, read spectrum, CoW copy-up, and concurrency benchmarks (`tarfs-bench`), plus real-world developer toolchains (Git, Cargo, SQLite WAL), multi-client cloud convergence, and fault-injection disaster recovery (`tests/e2e`). |

### 5.5 Workspace Directory Layout

```text
TarFS/
├── Cargo.toml                  # Rust workspace root
├── docs/
│   ├── ARCHITECTURE.md         # System architecture & component specification (this document)
│   ├── MACOS_UI_DESIGN.md      # macOS Desktop & Menu Bar UI/UX design specification (TarFS.app)
│   ├── IMPLEMENTATION_PLAN.md  # Implementation roadmap, verification status & change tracking
│   ├── USER_MANUAL.md          # End-to-end user & multi-machine cloud-sync manual
│   ├── DEVELOPER_TESTING_GUIDE.md # Developer testing & live verification guide
│   └── BENCHMARK_REPORT.md     # Empirical storage, VFS, and mounted benchmark report
├── crates/
│   ├── tarfs-crypto/           # Argon2id KDF, HKDF, XChaCha20-Poly1305 64KiB chunk stream & Keychain providers
│   ├── tarfs-tar/              # Indexed tar writer (opaque FileID blobs), random-access tar reader, DAG metadata
│   ├── tarfs-vfs/              # Multi-view UnionFS + Full-File CoW, 3-way DAG merge engine, .tarfs/merge & xattrs
│   ├── tarfs-mount/            # OS mount adapters: LocalMountHandle projection, FSKit/FileProvider IPC & C-FFI, FUSE
│   ├── tarfs-cloud/            # Direct cloud providers (Google Drive, OneDrive, S3) & DesktopSyncVerifier
│   ├── tarfsd/                 # Daemon binary + Axum HTTPS REST API + Unix Socket IPC + Embedded Web Dashboard
│   ├── tarfs-cli/              # `tarfs` CLI client talking to `tarfsd` HTTPS REST API
│   └── tarfs-bench/            # Dedicated scalability, read spectrum, CoW, and concurrency benchmark suite
├── macos-fskit-ext/            # Swift macOS App (`TarFSApp`) & Extensions (`TarFSKit`, `FileProvider`, `FinderSync`)
├── tests/e2e/                  # End-to-end toolchain, POSIX conformance, multi-client & fault-injection suite
└── scripts/                    # macOS `.app` and `.dmg` bundle packaging scripts (`package-macos-dmg.sh`)
```
