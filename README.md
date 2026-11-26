# TarFS

**TarFS** is an encrypted, incremental, cloud-friendly union filesystem written in Rust with native macOS virtual volume and Finder integration.

Instead of syncing thousands of raw files directly to cloud drives, TarFS packs encrypted 64 KiB `XChaCha20-Poly1305` chunks into standard POSIX `.tar` layer archives backed by a SQLite index and immutable parent-linked DAG heads—making it naturally resilient to out-of-order sync and "conflicted copy" clutter on Google Drive, OneDrive, Dropbox, or S3.

---

## Key Features

- **Chunked Authenticated Encryption (`tarfs-crypto`)**: 64 KiB `XChaCha20-Poly1305` frames with random-access range decryption, `Argon2id` passphrase slots, `HKDF-SHA256` subkeys, and OS Keychain / 1Password / custom CLI unlock integration.
- **Indexed Encrypted Tar & DAG (`tarfs-tar`)**: Opaque `blobs/<file_id>.enc` USTAR archives with O(1)/O(log N) SQLite lookups and append-only immutable heads (`heads/<view>/<head_id>.head`).
- **Union VFS, CoW & 3-Way Merge (`tarfs-vfs`)**: Copy-on-Write local staging overlay, instant lightweight view cloning, and BLAKE3-accelerated 3-way merge with interactive conflict resolution.
- **Three macOS Mount Modes (`tarfs-mount` & `macos-fskit-ext`)**:
  1. **Materialized Directory Projection** *(Default)*: Works out of the box on macOS and Linux with zero setup.
  2. **Apple FileProvider Extension** (`--mount-backend fileprovider`): On-demand virtual streaming in Finder under **Locations / Cloud Storage** with zero SIP changes.
  3. **Native FSKit Virtual Volume** (`--mount-backend fskit`, macOS 15.4+): User-space ExtensionKit module (`com.apple.fskit.fsmodule`) with SIP fully enabled.
- **Daemon, CLI & Web UI (`tarfsd` & `tarfs-cli`)**: Local REST daemon (`127.0.0.1:7860`) + Unix socket IPC, embedded Web Control Center with Apple Passwords AutoFill support, and full CLI workflow.
- **Cloud Providers (`tarfs-cloud`)**: Direct adapters for Google Drive, Microsoft OneDrive, and Amazon S3 / S3-compatible storage, plus desktop cloud-sync folder durability tracking.

---

## Repository Layout

| Component | Description |
| :--- | :--- |
| [`crates/tarfs-crypto`](crates/tarfs-crypto) | Key envelopes, 64 KiB AEAD chunk streaming, and keychain providers |
| [`crates/tarfs-tar`](crates/tarfs-tar) | Indexed encrypted `.tar` layer writer/reader and DAG head store |
| [`crates/tarfs-vfs`](crates/tarfs-vfs) | Layered Union VFS, Copy-on-Write overlay, cloning, and 3-way merge |
| [`crates/tarfs-mount`](crates/tarfs-mount) | Mount abstraction, projection reconciliation, C-FFI, and JSON-RPC IPC |
| [`crates/tarfsd`](crates/tarfsd) | Background REST + Unix socket daemon and embedded Web UI |
| [`crates/tarfs-cli`](crates/tarfs-cli) | `tarfs` command-line interface |
| [`crates/tarfs-cloud`](crates/tarfs-cloud) | Google Drive, OneDrive, and S3 remote storage providers |
| [`crates/tarfs-bench`](crates/tarfs-bench) | Performance benchmarking and stress-test harness |
| [`macos-fskit-ext`](macos-fskit-ext) | Swift package and `.appex` extension bundles (FSKit, FileProvider, FinderSync) |
| [`scripts/package-macos-dmg.sh`](scripts/package-macos-dmg.sh) | Builds `TarFS.app` and packages a distributable `.dmg` disk image |

### Documentation

- [Architecture Overview](docs/ARCHITECTURE.md)
- [Staged Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [User Manual](docs/USER_MANUAL.md)
- [Developer Testing Guide](docs/DEVELOPER_TESTING_GUIDE.md)

---

## Building the macOS Installation Image (`.dmg`)

### Prerequisites

- **macOS** (Apple Silicon or Intel)
- **Rust toolchain** (`cargo`, `rustc`) — install via [rustup](https://rustup.rs/)
- **Xcode / Xcode Command Line Tools** (`swiftc`, `codesign`, `hdiutil`)

### Build the `.dmg`

Run the packaging script from the repository root:

```bash
./scripts/package-macos-dmg.sh
```

By default, this builds release binaries (`tarfs`, `tarfsd`), compiles and packages the macOS extensions (`TarFSKit.appex`, `TarFSFileProvider.appex`, `TarFSFinderSync.appex`), assembles `TarFS.app` with ad-hoc signing, and outputs:

```text
dist/TarFS-0.1.0.dmg
```

#### Script Options

```bash
./scripts/package-macos-dmg.sh \
  --version 0.1.0 \
  --sign "Developer ID Application: Your Name (TEAMID)" \
  --output dist/TarFS-0.1.0.dmg
```

| Flag | Description | Default |
| :--- | :--- | :--- |
| `--version <ver>` | Bundle version and DMG filename version | `0.1.0` |
| `--sign <identity>` | Code-signing identity (`-` for ad-hoc local builds) | `-` (`$CODESIGN_IDENTITY`) |
| `--output <path>` | Output `.dmg` file path | `dist/TarFS-<version>.dmg` |
| `--skip-build` | Skip `cargo build` and `build-appex.sh` (repackage existing artifacts) | Disabled |

> **Note on Signing & FSKit:** Ad-hoc signing (`--sign -`) works for packaging and local CLI/daemon/projection use. To load `TarFSKit.appex` (`com.apple.developer.fskit.fsmodule`) with macOS FSKit, sign with an Apple Development or Developer ID identity and matching provisioning profile.

---

## Installing from the `.dmg`

1. Double-click `TarFS-0.1.0.dmg` and drag **TarFS.app** into **Applications**.
2. *(Optional)* Symlink the CLI and daemon into your `PATH`:
   ```bash
   sudo ln -sf /Applications/TarFS.app/Contents/MacOS/tarfs /usr/local/bin/tarfs
   sudo ln -sf /Applications/TarFS.app/Contents/MacOS/tarfsd /usr/local/bin/tarfsd
   ```
3. Launch **TarFS.app** once to register the embedded extensions and start `tarfsd` (opens the Web Control Center at `http://127.0.0.1:7860`).
4. Enable the macOS extensions under **System Settings → General → Login Items & Extensions** (**File System Extensions** and **Finder Extensions**), and verify FSKit discovery with:
   ```bash
   pluginkit -m -vv -p com.apple.fskit.fsmodule
   ```

See the [User Manual](docs/USER_MANUAL.md) for daily usage, vault initialization, mounting, snapshots, and 3-way merging.
