# TarFS Developer Testing & Platform Integration Guide

This guide details the procedures for building from source, testing platform-gated native integrations, running developer test suites, and verifying macOS-specific features using a single personal Apple ID.

---

## 1. Developer Environment & Prerequisites

- **Rust Toolchain**: Rust 1.78+ (`rustup toolchain install stable`)
- **macOS Toolchain** (for macOS App Extensions):
  - macOS Sonoma (14.0+) or macOS Sequoia (15.0+)
  - Apple Command Line Tools (`xcode-select --install`) or Xcode 15+
  - Swift 5.10 or Swift 6.0
- **Optional External Tools**:
  - `codesign` (bundled with macOS Command Line Tools)
  - 1Password CLI (`op`) for external secret-manager integration tests

---

## 2. Testing Apple Features with a Single Personal Apple ID

All Apple-specific capabilities in TarFS can be developed, exercised, and validated on a single Mac using a **single personal Apple ID** without requiring an Apple Developer Program paid team account.

### 2.1 Apple Passwords.app & Safari AutoFill

- **Mechanism**: The embedded Web UI dashboard (`tarfsd`) renders HTML form fields configured with standard AutoFill hints:
  ```html
  <input name="username" autocomplete="username" value="tarfs-vault-<vault_id>" />
  <input name="password" type="password" autocomplete="new-password" />
  ```
- **Testing Workflow**:
  1. Start `tarfsd` behind a trusted loopback HTTPS origin (or run `./target/release/tarfsd --allow-insecure-http` for local testing).
  2. Open Safari to `https://127.0.0.1:7860` (or `http://127.0.0.1:7860` with `--allow-insecure-http`).
  3. Submit an initialization or unlock form. Safari prompts:
     > *"Would you like to save this password in your Passwords?"*
  4. Confirm the prompt with Touch ID or your user password.
  5. Inspect **System Settings → Passwords** (or **Passwords.app**): an entry titled `tarfs-vault-<vault_id>` is created with the Slot 0 passphrase.
  6. **iCloud Sync**: If you own a second Mac, iPhone, or iPad signed into the same Apple ID, verify that the entry appears in Passwords on that device via iCloud Keychain.

### 2.2 Local macOS Login Keychain (`tarfs keychain enroll`)

- **Mechanism**: Stores device-specific 256-bit slot keys in your user's login keychain via `/usr/bin/security` under service `com.tarfs.vault`.
- **Testing Workflow**:
  1. Initialize or open a vault:
     ```bash
     tarfs init --vault-dir /tmp/test-vault --cache-dir /tmp/test-cache --passphrase "test-pass"
     ```
  2. Enroll the local Keychain:
     ```bash
     tarfs keychain enroll --vault-dir /tmp/test-vault --cache-dir /tmp/test-cache --passphrase "test-pass"
     ```
  3. Verify unlock succeeds without any password (using `tarfs status` or `tarfs mount` without `--passphrase`):
     ```bash
     tarfs status --vault-dir /tmp/test-vault --cache-dir /tmp/test-cache --view main
     ```
  4. Inspect the item in **Keychain Access.app**: search for `com.tarfs.vault` to confirm the item exists under your user login keychain.
  5. Run the platform-gated native Keychain test suite:
     ```bash
     cargo test -p tarfs-crypto -- test_native_macos_apple_passwords_keychain_roundtrip -- --ignored --nocapture
     ```

### 2.3 Finder Sync Extension (`TarFSFinderSyncExtension`)

- **Mechanism**: Subclasses Apple's `FIFinderSync` framework to display badges (`clean`, `dirty`, `conflict`), toolbar buttons, and contextual menu actions.
- **Testing Workflow**:
  1. Build and package the extension bundle:
     ```bash
     cd macos-fskit-ext
     ./Scripts/build-appex.sh
     ```
  2. Enable the extension in macOS:
     - Open **System Settings → Privacy & Security → Extensions → Finder Extensions**.
     - Check **TarFSFinderSync**.
  3. Mount a view to a test directory (e.g., `~/Mounts/TarVault`).
  4. In Finder:
     - Verify green badge icons appear on committed files.
     - Modify a file: verify badge transitions to yellow (`dirty`).
     - Right-click inside the mount point: verify the custom menu items (**Take TarFS Snapshot...**, **Create Verified Backup**, **Clone View...**, **Merge View...**) appear.
     - Trigger **Take TarFS Snapshot...** from Finder: verify `tarfsd` receives the action and commits an incremental snapshot.

### 2.4 FSKit (`FSUnaryFileSystem`) Virtual Volume Mounting

- **Mechanism**: Bridges filesystem synchronization, item lookup, and on-demand 64 KiB chunk reading (`FSUnaryFileSystem` on macOS 15.4+) to `tarfsd`, mounting your vault as a native virtual volume without materializing full files to disk.
- **ExtensionKit Architecture (Zero SIP Disabling Required)**:
  - FSKit extensions run as modern **ExtensionKit app extensions** (`EXExtensionPointIdentifier = com.apple.fskit.fsmodule`), packaged as `.appex` bundles rather than legacy system extension daemons.
  - **SIP remains fully enabled**: You do **not** need to boot into Recovery Mode or run `csrutil disable`.
  - **No `systemextensionsctl` required**: ExtensionKit extensions do not use `systemextensionsctl developer on`.
  - **System Settings Activation**: After installing or building the app, enable the extension under:
    **System Settings → General → Login Items & Extensions → File System Extensions**.
- **Daemon Status Check & Fallback**:
  If FSKit is not yet enabled in System Settings or unavailable on your macOS version, `tarfsd` outputs an informative notification and automatically falls back to `LocalMountHandle` (materialized projection) so you can continue working without interruption.
- **Testing Workflow**:
  - Run the dedicated Swift test runner:
    ```bash
    cd macos-fskit-ext
    swift run TarFSMacExtensionTests
    ```
  - For Xcode debugging, open `Package.swift` in Xcode. Under the target's **Signing & Capabilities** tab, select your **Personal Team** (free personal Apple ID).

### 2.5 Multi-Device & Multi-View Sync Simulation on One Mac

- **Mechanism**: TarFS uses immutable parent-linked heads (`heads/<view>/<head_id>.head`). Multiple devices or views write independent sibling files that never collide in cloud folders.
- **Testing Workflow**:
  1. Create a shared "cloud" folder simulating Google Drive / OneDrive:
     ```bash
     mkdir -p /tmp/simulated-cloud/vault
     mkdir -p /tmp/simulated-cloud/cache-mac1
     mkdir -p /tmp/simulated-cloud/cache-mac2
     ```
  2. Initialize the vault as "Mac #1":
     ```bash
     tarfs init --vault-dir /tmp/simulated-cloud/vault --cache-dir /tmp/simulated-cloud/cache-mac1 --passphrase "shared-secret"
     ```
  3. Clone a second view simulating "Mac #2":
     ```bash
     tarfs clone --vault-dir /tmp/simulated-cloud/vault --cache-dir /tmp/simulated-cloud/cache-mac2 --passphrase "shared-secret" --source-view main --new-view laptop
     ```
  4. Make independent edits and snapshots in both `main` and `laptop`:
     - Both write distinct `.tar` archives in `layers/` and independent head files in `heads/main/` and `heads/laptop/`.
     - Zero distributed locking or cloud-provider CAS APIs are required.
  5. Run 3-way merge to integrate changes:
     ```bash
     tarfs merge --vault-dir /tmp/simulated-cloud/vault --cache-dir /tmp/simulated-cloud/cache-mac1 --target-view main --source-view laptop --conflict-strategy newer
     ```

---

## 3. Building & Packaging macOS App Extensions (`macos-fskit-ext`)

### 3.1 Packaging Script (`build-appex.sh`)

The packaging script compiles the Swift release package, applies the property list manifests, and creates ad-hoc signed `.appex` bundles in `macos-fskit-ext/Products/`:

```bash
cd macos-fskit-ext
./Scripts/build-appex.sh
```

**Generated Bundles**:
- `Products/TarFS.app`: Native macOS desktop & menu bar host application (`TarFSApp` + `TarFSAppCore`) embedding the three `.appex` extensions below.
- `Products/TarFSFinderSync.appex`: Contains `Info-FinderSync.plist` (`FIFinderSync`).
- `Products/TarFSKit.appex`: Contains `Info-FSKit.plist` (`FSUnaryFileSystem`).
- `Products/TarFSFileProvider.appex`: Contains `Info-FileProvider.plist` (`NSFileProviderExtension`).

To build and sign the full macOS `.dmg` release bundle (`dist/TarFS-0.1.0.dmg`, including `tarfsd` and `tarfs`), run from the repository root:

```bash
./scripts/package-macos-dmg.sh
```

### 3.2 Running the Swift Test Runners

To run the Swift extension and desktop UI test suites without requiring full Xcode:

```bash
cd macos-fskit-ext
swift run TarFSMacExtensionTests
swift run TarFSAppTests
```

This validates:
1. `TarFSActionRequest` and `TarFSExtensionAction` JSON serialization.
2. Context menu label generation for clean, dirty, and conflicted items.
3. FinderSync directory tracking and toolbar item setup.
4. FileProvider custom action validation.
5. FSKit volume synchronize callback dispatch.
6. `TarFSAppCore` view-model state, cloud config/symlink deduplication, auth sheet, and panel controller behavior (`TarFSAppTests`).

---

## 4. Running the Rust Workspace Test Suite

### 4.1 Standard Hermetic Workspace Tests

Run all standard unit, integration, and doc tests across the Rust workspace (excluding the long-running `tarfs-bench` benchmark crate):

```bash
cargo test --workspace --exclude tarfs-bench
```

### 4.1.1 Running as root and Continuous Integration

- Five tests inject failures with `chmod` (for example mode `0o000` or `0o555`). Root bypasses these checks, so they return early with a "skipping" message when `geteuid() == 0` (`posix_cow.rs`, `snapshot_backup.rs`, `async_progress_cancellation.rs`, and two in `tarfsd/src/tests.rs`). Run the suite as a regular user to exercise them.
- `.github/workflows/ci.yml` runs on every push and pull request: `cargo clippy` and `cargo test --workspace --exclude tarfs-bench` on Ubuntu and macOS, plus a macOS Swift job (`swift build`, `swift run TarFSMacExtensionTests`, `swift run TarFSAppTests`). Clippy is warn-only until the existing warning backlog is cleared; then add `-- -D warnings`.

### 4.2 Platform-Gated & Ignored Integration Tests

Tests that require live OS Keychain sessions, network binding, or long-running performance benchmarks are marked `#[ignore]` so standard hermetic CI passes without host dependencies.

Run them explicitly on a live host:

| Target | Command | Requirement |
| :--- | :--- | :--- |
| **Native macOS Keychain** | `cargo test -p tarfs-crypto -- test_native_macos_apple_passwords_keychain_roundtrip -- --ignored --nocapture` | Unlocked macOS GUI login session |
| **1Password CLI (`op`)** | `cargo test -p tarfs-crypto -- test_native_onepassword_cli_roundtrip -- --ignored --nocapture` | Authenticated `op` session |
| **CLI Detached Mounts via Daemon** | `cargo test -p tarfs-cli --test cli_integration -- test_cli_detached_mount_and_unmount_via_daemon -- --ignored --nocapture` | Live loopback TCP connect |
| **CLI Keychain Auto-Unlock** | `cargo test -p tarfs-cli --test cli_integration -- test_cli_keychain_enroll_and_unlock -- --ignored --nocapture` | Unlocked macOS GUI login session |
| **Unix Domain Socket Listener** | `cargo test -p tarfsd --bin tarfsd -- test_unix_domain_socket_listener_lifecycle -- --ignored --nocapture` | Unix domain socket host permission |
| **Mounted Performance Benchmark** | `cargo test -p tarfs-mount --test mounted_perf_benchmark -- test_mounted_perf_full_acceptance_benchmark -- --ignored --nocapture` | Full 10,000-file benchmark run |
| **Live Desktop Cloud Sync (Google Drive / OneDrive)** | `TARFS_TEST_GDRIVE_DIR="<path>" cargo test -p tarfs-e2e live_desktop_sync -- --ignored --nocapture` | Active Google Drive for Desktop or OneDrive folder |
| **Live Google Drive Integration (Direct API)** | `cargo test -p tarfs-cloud --test google_drive_live -- --ignored --nocapture` | Live Google Drive OAuth credentials or access token |
| **Live OneDrive Integration (Direct API)** | `cargo test -p tarfs-cloud --test onedrive_live -- --ignored --nocapture` | Live Microsoft Graph OneDrive OAuth credentials |
| **Live S3 / R2 / MinIO Integration (Direct API)** | `cargo test -p tarfs-cloud --test s3_live -- --ignored --nocapture` | Live S3-compatible bucket & access credentials |

---

## 5. Cloud Provider Testing & Google Drive Credentials Setup

TarFS includes native cloud drive adapters in `crates/tarfs-cloud` for Google Drive (API v3), Microsoft OneDrive (Graph API v1.0), and Amazon S3. 

While automated mock conformance tests run 100% offline and in-memory (`cargo test -p tarfs-cloud`), you can validate real end-to-end cloud roundtrips against your own Google Drive account using the platform-gated live test `google_drive_live.rs`.

### 5.1 Generating Google Drive OAuth 2.0 Credentials

Follow these steps to generate a free developer OAuth 2.0 **Client ID**, **Client Secret**, and **Refresh Token** (or temporary **Access Token**):

#### Step 1: Create an App in Google Cloud Console
1. Open the [Google Cloud Console](https://console.cloud.google.com/).
2. Click the project dropdown at the top and click **New Project** (e.g. name it `TarFS-Testing`), then click **Create**.
3. **Enable Google Drive API**:
   - Navigate to **APIs & Services → Library**.
   - Search for **Google Drive API**, select it, and click **Enable**.

#### Step 2: Configure the OAuth Consent Screen
1. Navigate to **APIs & Services → OAuth consent screen**.
2. Select **External** (standard for personal Google accounts), then click **Create**.
3. Fill in the required fields:
   - **App name**: `TarFS`
   - **User support email**: your email
   - **Developer contact information**: your email
4. Click **Save and Continue**.
5. **Scopes**:
   - Click **Add or Remove Scopes**.
   - Check `https://www.googleapis.com/auth/drive` (or `https://www.googleapis.com/auth/drive.file`).
   - Click **Update**, then click **Save and Continue**.
6. **Test Users** *(Crucial)*:
   - Click **+ Add Users**.
   - Enter your exact Google account email address.
   - Click **Save and Continue**.

#### Step 3: Create OAuth Client ID
1. Navigate to **APIs & Services → Credentials**.
2. Click **+ Create Credentials → OAuth client ID**.
3. **Application type**: Select **Web application**.
4. **Name**: `TarFS Test Client`.
5. Under **Authorized redirect URIs**, click **+ Add URI** and enter:
   ```text
   https://developers.google.com/oauthplayground
   ```
6. Click **Create**.
7. Copy the generated **Client ID** and **Client Secret**.

#### Step 4: Authorize and Generate Tokens via OAuth Playground
1. Open the [Google OAuth 2.0 Playground](https://developers.google.com/oauthplayground/).
2. In the top right corner, click the **Gear icon (⚙)**:
   - Check **Use your own OAuth credentials**.
   - Paste your **OAuth Client ID** and **OAuth Client Secret**.
3. In the left panel under **Step 1: Select & authorize APIs**:
   - In the input box at the bottom of the list, enter:
     ```text
     https://www.googleapis.com/auth/drive
     ```
   - Click the blue **Authorize APIs** button.
4. Sign in with the Google account you added as a test user:
   > [!NOTE]
   > When prompted with *"Google hasn't verified this app"*, click **Advanced** at the bottom-left of the warning box, click **Go to TarFS (unsafe)**, and click **Continue** / **Allow**. This warning appears on all personal test-mode OAuth apps and is completely safe.
5. You will be redirected back to the Playground at **Step 2**:
   - Click the blue button: **Exchange authorization code for tokens**.
6. The panel will display your tokens:
   - **Refresh token**: `1//04...` (persistent token)
   - **Access token**: `ya29...` (temporary token, valid for 1 hour)

---

### 5.2 Executing the Live Google Drive Integration Test

You can run the live roundtrip test using either token method:

#### Option A: Using a Temporary Access Token (Fastest)
```bash
TARFS_GDRIVE_ACCESS_TOKEN="ya29.a0..." \
cargo test -p tarfs-cloud --test google_drive_live -- --ignored --nocapture
```

#### Option B: Using Full Refresh Token Credentials
```bash
TARFS_GDRIVE_CLIENT_ID="<your_client_id>" \
TARFS_GDRIVE_CLIENT_SECRET="<your_client_secret>" \
TARFS_GDRIVE_REFRESH_TOKEN="1//04..." \
cargo test -p tarfs-cloud --test google_drive_live -- --ignored --nocapture
```

*(Optional: Pass `TARFS_GDRIVE_VAULT_FOLDER_ID="<folder_id>"` to scope the test vault to a specific Drive folder; defaults to the Drive root if omitted.)*

The test suite includes two comprehensive live integration tests:
- **`test_live_google_drive_roundtrip`**:
  - Live resumable multipart chunk streaming upload (`uploadType=resumable`)
  - Remote object durability and presence checks
  - Random-access Range-header chunk reads (`Range: bytes=5-14`)
  - Parent-linked immutable view head publication and DAG query
  - Ephemeral mount lease registration under `mounts/<view>/`
  - Active lease protection against trimming, unmount, and proof-bound head trimming
- **`test_live_google_drive_e2e_snapshot_unmount_remount`**:
  - Local vault initialization with master passphrase and `tarfs.vault` header upload to Google Drive
  - Live writable mounting (`LocalMountHandle`) with active lease coordination
  - Multi-file directory hierarchy creation
  - Snapshot committing directly to Google Drive (streamed `.tar`, encrypted index, and published head)
  - Unmount and mount lease removal from Google Drive
  - Complete local storage wiping (simulating device loss or clean second machine)
  - Re-download of `tarfs.vault` and pulling the view DAG directly from Google Drive
  - Remounting from the cloud and byte-for-byte data verification against original contents

---

## 6. Testing with Local Desktop Cloud Sync Folders (Mode A: Google Drive & OneDrive)

Unlike the direct cloud API tests in Section 5 (Mode B, which use OAuth/S3 credentials and network REST calls), **Mode A testing** tests TarFS operating inside your real **Google Drive for Desktop** or **Microsoft OneDrive** sync folder on your Mac.

This is the primary workflow for most desktop users:
- **Zero API credentials, OAuth tokens, or Google Cloud setup needed.**
- Tests real-world desktop sync engine behavior, eventual consistency, and multi-folder reconciliation.

### 6.1 Finding Your Desktop Cloud Folder Path on macOS

On modern macOS (Sonoma / Sequoia), desktop cloud clients map your drive under macOS FileProvider or user directories:

| Provider | Typical macOS Path |
| :--- | :--- |
| **Google Drive for Desktop** | `~/Library/CloudStorage/GoogleDrive-<your_email>/My Drive` (or `~/Google Drive/My Drive`) |
| **Microsoft OneDrive** | `~/Library/CloudStorage/OneDrive-<account>` (or `~/OneDrive`) |
| **Dropbox** | `~/Library/CloudStorage/Dropbox` (or `~/Dropbox`) |

### 6.2 Running the Live Desktop Sync Test

You can run the live integration test yourself or instruct an AI agent to execute it:

#### Method A: Auto-Discovery (Easiest)
If Google Drive for Desktop is installed in a standard macOS location, simply run:
```bash
cargo test -p tarfs-e2e live_desktop_sync -- --ignored --nocapture
```
The test harness automatically searches common macOS locations (`~/Library/CloudStorage/GoogleDrive-*/My Drive` and `~/Google Drive/My Drive`). If a live folder is found, the test runs immediately.

#### Method B: Explicit Directory Override
To point to an explicit folder (e.g. if you have multiple Google accounts or use OneDrive):
```bash
TARFS_TEST_GDRIVE_DIR="$HOME/Library/CloudStorage/GoogleDrive-you@gmail.com/My Drive" \
cargo test -p tarfs-e2e live_desktop_sync -- --ignored --nocapture
```
Or for Microsoft OneDrive:
```bash
TARFS_TEST_ONEDRIVE_DIR="$HOME/Library/CloudStorage/OneDrive-Personal" \
cargo test -p tarfs-e2e live_desktop_sync -- --ignored --nocapture
```

### 6.3 Safety & Automated Cleanup Guarantees

Running tests against your real Google Drive is completely safe:
1. **Isolated Unique Test Vault**: The test creates an ephemeral folder named `TarFS_LiveSync_Test_<uuid>/` inside your cloud drive. It never touches or reads any of your existing files.
2. **Automated Teardown**: An RAII cleanup guard automatically deletes the test folder when the test completes or if the test is interrupted (`Ctrl+C`), ensuring zero residual files remain in your Google Drive.
3. **Graceful Skip**: If no live cloud sync folder is detected (e.g. on a headless Linux machine or CI), the test skips gracefully with an informative message rather than failing.

### 6.4 Instructing an AI Coding Agent to Run the Test

You can give an AI agent a prompt like:
> *"Please run the live desktop sync test against my Google Drive folder. My drive is located at `$HOME/Library/CloudStorage/GoogleDrive-user@gmail.com/My Drive`. Run `TARFS_TEST_GDRIVE_DIR=\"$HOME/Library/CloudStorage/GoogleDrive-user@gmail.com/My Drive\" cargo test -p tarfs-e2e live_desktop_sync -- --ignored --nocapture` and verify that the sync roundtrip passes."*

---

## 7. Developer & Diagnostic CLI Flags

For automated testing and debugging, the following developer options are supported:

- **`--allow-insecure-http`** (`tarfsd`):
  Disables the requirement for HTTPS transport when testing REST endpoints programmatically without setting up TLS certificates:
  ```bash
  tarfsd --allow-insecure-http
  ```

- **`--trust-forwarded-headers`** (`tarfsd`):
  Enables reverse proxy `X-Forwarded-Proto` trust when running behind a local TLS reverse proxy (e.g. Caddy or Nginx).

- **`--socket <path>`** (`tarfsd`):
  Explicitly sets the Unix domain socket path for out-of-process control:
  ```bash
  tarfsd --socket /tmp/tarfsd.sock
  ```

- **`--stream-mode`** (`tarfs` CLI):
  Selects zero-local-tar streaming mode. Fails closed if no remote provider is configured:
  ```bash
  tarfs init --vault-dir /tmp/vault --cache-dir /tmp/cache --remote-dir /tmp/remote --stream-mode
  ```
