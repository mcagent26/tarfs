# TarFS User Manual

**TarFS** is an encrypted, versioned union filesystem designed to store your data safely in either **Mode A (Local Cloud Sync Folders)** (Google Drive, Microsoft OneDrive, Dropbox, iCloud Drive) or **Mode B (Direct Cloud Storage APIs)** (Google Drive API v3, Microsoft OneDrive Graph API, Amazon S3 / R2 / MinIO) while delivering local filesystem speed on macOS and Linux.

With TarFS, your files are encrypted locally before leaving your machine. Cloud providers only see opaque, immutable archive layers. Meanwhile, you interact with your files normally through Finder, your desktop applications, the native macOS desktop app (`TarFS.app`), the terminal (`tarfs`), or the embedded Web Control Center.

---

## Table of Contents
1. [Core Concepts](#1-core-concepts)
2. [Getting Started & Installation](#2-getting-started--installation)
3. [Creating Your First Vault](#3-creating-your-first-vault)
4. [Daily Desktop Workflow](#4-daily-desktop-workflow)
5. [macOS Finder Integration & Status Badges](#5-macos-finder-integration--status-badges)
6. [Working Across Multiple Machines](#6-working-across-multiple-machines)
7. [Merging Changes & Resolving Conflicts](#7-merging-changes--resolving-conflicts)
8. [Password Managers & Keychain Auto-Unlock](#8-password-managers--keychain-auto-unlock)
9. [Maintenance: Compaction & Disaster Recovery](#9-maintenance-compaction--disaster-recovery)
10. [CLI Command Reference](#10-cli-command-reference)

---

## 1. Core Concepts

TarFS organizes your data across three main locations:

```mermaid
flowchart LR
    subgraph Cloud["1. Cloud Vault (--vault-dir / Cloud API)\n<Namespace>/<VaultName>/ (default: TarFS/<VaultName>/)"]
        VaultHeader["tarfs.vault\n(Encrypted Master Key)"]
        Heads["heads/\n(Branch & Device Heads)"]
        Layers["layers/\n(Encrypted Immutable Archives)"]
        Mounts["mounts/ & backups/\n(Active Leases & Checkpoints)"]
    end

    subgraph LocalCache["2. Local Cache (--cache-dir)\nFast Local SSD (Never Cloud-Synced)"]
        LocalLayers["Optional Layer Cache\n(Mode B Virtual Mounts Only)"]
        Upper["Local Staged Edits"]
        Index["Metadata & State"]
    end

    subgraph Mount["3. Mount Point (--mount-point)\ne.g. ~/Mounts/TarVault"]
        Files["Your Decrypted Files\n(Finder, Apps & Terminal)"]
    end

    Cloud <--> LocalCache
    LocalCache <--> Mount
```

1. **The Cloud Vault (`--vault-dir` or Mode B Direct Cloud API)**:
   - Stored under a dedicated top-level namespace folder (default: `TarFS`), e.g. `~/Google Drive/My Drive/TarFS/TarVault` or `~/Library/Mobile Documents/com~apple~CloudDocs/TarFS/TarVault` in Mode A, or `<Namespace>/<VaultName>/` in Mode B (Google Drive, OneDrive, S3/R2/MinIO).
   - Contains only encrypted, immutable archive layers (`layers/`), encrypted branch heads (`heads/`), ephemeral mount leases (`mounts/`), backup manifests (`backups/`), and the master key header (`tarfs.vault`).
   - Plaintext filenames, folder hierarchies, and file contents are **never** visible to your cloud provider or anyone inspecting your cloud storage.
2. **The Local Cache (`--cache-dir`)**:
   - A dedicated folder on your fast local SSD (e.g. `~/.cache/tarfs`).
   - **Must always stay outside your cloud-sync folder.**
   - Stores uncommitted Copy-on-Write working files (`upper/`), local metadata (`composite.db`, `wal.json`), and—in Mode B virtual mounts when `--stream-mode` is off—sparse encrypted archive ranges (`layers/`) for fast repeat and offline reads.
3. **The Mount Point (`--mount-point`)**:
   - The user-visible folder (e.g. `~/Mounts/TarVault`) where your decrypted files appear.
   - You browse, open, create, and save files here using Finder, VS Code, terminal tools, or any desktop application.
4. **Views (Branches & Multi-Device Identity)**:
   - A vault can have multiple named **views** (e.g. `main`, `laptop`, `workstation`).
   - Views act like lightweight branches that share the same pool of underlying encrypted data. Cloning a view is instantaneous and consumes zero duplicate storage.
5. **Zero-Local-Tar Streaming Mode (`--stream-mode`)**:
   - For lightweight machines or temporary environments with limited disk space, TarFS can run in streaming mode. In this mode, TarFS reads data on demand directly from your remote storage without retaining offline archive files locally.

---

## 2. Getting Started & Installation

### Components
TarFS consists of two core CLI/daemon binaries, a native macOS desktop app, and three macOS system extensions:
- **`TarFS.app`** *(macOS)*: Native 8-panel desktop control center and menu bar app (`NSStatusItem`) for guided cloud setup, vault unlocking/mounting, staging, snapshots, merges, backups, and diagnostics.
- **`tarfs`**: The command-line client used to initialize, mount, sync, merge, backup, and manage vaults.
- **`tarfsd`**: The background daemon that manages active mounts, coordinates cloud transfers, and serves the loopback HTTPS REST API and embedded **Web Control Center**.
- **macOS System Extensions**: `TarFSKitExtension` (native FSKit virtual volume on macOS 15.4+), `TarFSFileProviderExtension` (on-demand FileProvider cloud drive on macOS 12+), and `TarFSFinderSyncExtension` (Finder status badges and context menus).

### Launching the Background Service (`tarfsd`)
To use the Web Control Center and desktop Finder integration, launch the background daemon:

```bash
tarfsd
```

By default, `tarfsd` listens locally over mandatory loopback HTTPS at `https://127.0.0.1:7860` (using an auto-generated self-signed certificate under `<runtime_dir>/tls/` unless `--tls-cert`/`--tls-key` are supplied) and opens an owner-only local Unix control socket (`<runtime_dir>/tarfsd.sock`).

---

## 3. Creating Your First Vault

Suppose you want to store your encrypted vault in Google Drive under the default `TarFS/` namespace at `~/Google Drive/My Drive/TarFS/TarVault` and keep your local cache at `~/.cache/tarfs`.

### Option A: Using the Web Control Center & Apple Passwords
1. With `tarfsd` running, open your web browser to `https://127.0.0.1:7860`.
2. In the **Initialize New Vault** card:
   - Enter your **Vault Directory**: `~/Google Drive/My Drive/TarFS/TarVault`
   - Enter your **Cache Directory**: `~/.cache/tarfs`
   - Enter a strong passphrase. On Safari and macOS, **Apple Passwords** will automatically offer to generate and save your passphrase under `tarfs-vault-<vault_id>`, syncing it across all your Apple devices.
   - Check **`[x] Enroll this Mac's local Keychain for future auto-unlock`** to allow unattended mounts on this machine.
3. Click **Initialize Vault**.

### Option B: Using the `tarfs` Command Line

Run `tarfs init` in your terminal:

```bash
tarfs init \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --save-to-keychain
```

When prompted:
```text
Enter new TarFS vault passphrase:
```
Type your passphrase (input is masked and immediately protected in memory). TarFS creates the vault with a default view named `main` and enrolls your local login Keychain.

### Mounting Your Vault

TarFS supports three mounting modes on macOS:

#### Mode 1: Materialized Directory Projection (Default — Zero Setup)
Works on all macOS and Linux versions out of the box without special permissions or system extensions:

```bash
mkdir -p "$HOME/Mounts/TarVault"

tarfs mount \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main \
  --mount-point "$HOME/Mounts/TarVault"
```
*(Files are projected into the folder for everyday use. Unmodified files can be inspected and edited normally, and changes are synced back to the VFS.)*

#### Mode 2: Apple FileProvider Extension (macOS 12+ — Zero-SIP Virtual Cloud Drive)
Mounts your vault natively inside Finder under **Locations / Cloud Storage** (like Google Drive, Dropbox, or iCloud Drive) with **zero special permissions, zero kernel extensions, and zero SIP changes required**:
* **Dataless Placeholders:** Files appear instantly in Finder with cloud status badges and download-on-demand icons, consuming **0 bytes** of local disk until opened.
* **On-Demand Fetching:** When an application opens a file, the FileProvider extension streams the decrypted content on-the-fly from the TarFS VFS.
* **Seamless macOS Compatibility:** Fully supported by Apple with a standard personal Apple ID or Developer ID.

To mount via FileProvider:
```bash
tarfs mount \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main \
  --mount-backend fileprovider
```

#### Mode 3: Native FSKit Virtual Volume (macOS 15.4+ — Volume Mount)
Mounts your vault as a true native block-like filesystem volume under `/Volumes/TarVault` with on-demand chunk streaming:
* **Zero Initial Disk Footprint:** A 50 GB vault mounts instantly and consumes **0 bytes** of local disk.
* **On-Demand Chunk Streaming:** Files exist as virtual entries. When an app reads bytes, TarFS intercepts the read syscall and decrypts only the specific 64 KiB chunks requested directly from memory.

To mount via FSKit:
```bash
tarfs mount \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main \
  --mount-point "$HOME/Mounts/TarVault" \
  --mount-backend fskit
```

##### FSKit Extension Activation & Startup Fallback
FSKit extensions run as modern macOS **ExtensionKit app extensions** (`com.apple.fskit.fsmodule`):
1. **Zero SIP Disabling Required:** FSKit runs entirely in user space within an ExtensionKit sandbox. System Integrity Protection (SIP) remains fully enabled at all times—no Recovery Mode or terminal commands needed.
2. **One-Click Activation in System Settings:** After installing or launching TarFS, open:
   **System Settings → General → Login Items & Extensions → File System Extensions**
   and toggle **TarFSKitExtension** to On.
3. **Graceful Fallback:** If FSKit has not yet been toggled on in System Settings or is not available on your macOS version, TarFS **automatically falls back to materialized projection** (or FileProvider if specified) so your vault remains accessible without interruption.

*(Because `--save-to-keychain` was selected during setup, TarFS unlocks your vault automatically using your local login Keychain without prompting for a password.)*

---

## 4. Daily Desktop Workflow

Once mounted, you work with files inside `~/Mounts/TarVault` exactly like any local folder.

### 4.1 Adding and Editing Files
Create, edit, copy, or delete files using Finder, your code editor, or terminal commands:

```bash
echo "# My Secure Notes" > "$HOME/Mounts/TarVault/Notes.md"
mkdir -p "$HOME/Mounts/TarVault/Documents"
cp ~/Downloads/report.pdf "$HOME/Mounts/TarVault/Documents/"
```

### 4.2 Syncing Changes
If you modify files directly in the mount directory using terminal tools or external applications, synchronize your edits to the local staging area:

```bash
tarfs sync \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main \
  --mount-point "$HOME/Mounts/TarVault"
```

*(Note: When you create a snapshot from the Web Control Center or Finder, this synchronization happens automatically.)*

### 4.3 Taking an Encrypted Snapshot
When you want to save a permanent version checkpoint of your files:

- **Via the Command Line**:
  ```bash
  tarfs snapshot \
    --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
    --cache-dir "$HOME/.cache/tarfs" \
    --view main \
    -m "Add project notes and report"
  ```
- **Via the macOS Desktop App (`TarFS.app`)**:
  Open **Staging & Upload**, select the **Active Vault**, enter an optional **Label Snapshot**, and click **Snapshot & Upload to Cloud** (syncs your mount, commits the encrypted snapshot, and uploads/verifies layers and head on your configured Cloud Drive).
- **Via the Web Control Center**:
  Navigate to the view, enter a commit note, and click **Take Incremental Snapshot**.
- **Via Finder**:
  Right-click anywhere inside the mounted folder and select **Take TarFS Snapshot...**.

TarFS packages your changes into an encrypted, immutable layer, writes it to your cloud drive, and updates the branch head.

### 4.4 Creating a Verified Backup
To verify the integrity of all your historical layers and export a verified backup checkpoint to a secondary location (e.g. an external USB drive or alternate cloud folder):

```bash
tarfs backup \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main \
  --dest "/Volumes/BackupDrive/TarVault-Backup"
```

### 4.5 Managing Vaults & Views in `TarFS.app` (macOS Desktop App)
`TarFS.app` provides an 8-panel control center organized by daily workflow:

1. **Cloud Drive**: Configure Mode A (local cloud sync folder with symlink deduplication) or Mode B (direct Google Drive, OneDrive, or S3/R2/MinIO API), with corner `Test Connection` + status popover and pop-out unmount confirmation on reconfiguration.
2. **Vaults & Mounts** *(Default Landing when configured)*: Lists **Active & Detached Mounts** (with **Reveal in Finder**, **Unmount**, plus **Recover / Reattach**, **Merge Remote**, **Save as New View…**, and **Discard & Clean** for any detached mounts tracked in `tarfsd`'s `state.db`) and **Available Vaults** (with **Unlock…** / **Mount View…** supporting multiple views per vault, **Re-pull from Cloud & Mount** on remote divergence, and `+ New Vault`).
3. **Staging & Upload**: Pick a **Mounted View**, inspect uncommitted local changes (with corner refresh icon to sync and reload), enter an optional **Label Snapshot**, and click **Snapshot & Upload to Cloud**.
4. **Snapshots & Views**: Pick a **Mounted View**, browse its Layer DAG in a 7-column sortable, multi-select table (**Date & Time**, **View**, **Label**, **Entries**, **Size**, **Name**, **Parent**), **Compact Selected Layers** into their parent, **Clone View** from any snapshot, or **Delete Unmounted View**.
5. **Merge & Conflicts**: Select **Target Mounted View** and **Source View**, choose a conflict strategy (`manual`, `local`, `incoming` / `cloud`, `both`, `newer`), run a 3-way merge, and resolve conflicts (**Keep Local**, **Keep Incoming**, **Keep Both**, **Reveal in Finder**).
6. **Vault Backup**: Guided 3-step **`Create Verified Backup`** wizard (vault-wide per-view DAG & blob closure verification) and 3-step **`Restore / Import Backup Vault`** wizard (mount backup directly read-only in Finder, or restore to active Cloud Drive).
7. **Logs & Diagnostics**: View the rotating activity/error log (`tarfs-app.log`) and daemon logs (`tarfsd.log`), inspect `tarfsd` transport status and active mount leases, **Prune Stale Leases**, and **Clean Local Cache**.
8. **About**: View application, `tarfsd`, and macOS version details alongside live macOS extension registration status (`FSKit`, `FileProvider`, `FinderSync`).

**Menu Bar & Quitting**: Closing or minimizing the window hides `TarFS.app` to the macOS menu bar (`NSStatusItem`). Choosing **Quit TarFS** (`⌘Q`) checks active mounts for uncommitted changes and, when dirty files exist, prompts with **Snapshot & Quit** (syncs and uploads snapshots, auto-stashing locally if offline), **Unmount Without Snapshot & Quit** (seals dirty CoW edits into an encrypted local stash without uploading), or **Cancel** before unmounting all views, locking vaults, and shutting down `tarfsd`.

---

## 5. macOS Finder Integration & Status Badges

On macOS, TarFS includes native Finder integration that displays live status badges on your files and provides quick actions in contextual menus.

### Live Status Badges

| Badge | Status | Description |
| :---: | :--- | :--- |
| 🟢 | **Clean** | The file is fully committed in an encrypted cloud layer and has no pending edits. |
| 🟡 | **Modified (Dirty)** | The file has been modified locally and is waiting to be included in the next snapshot. |
| 🔴 | **Conflict** | The file has concurrent edits from another machine that require conflict resolution. |

### Finder Context Menus
Right-click on any file or folder inside a TarFS mount point:
- **Take TarFS Snapshot...**: Immediately commits all staged local changes.
- **Create Verified Backup**: Verifies layer integrity and exports a backup.
- **Clone View...**: Creates an instant, zero-copy branch of your current data.
- **Merge View...**: Pulls in and merges updates from another machine or branch.
- **Resolve Conflict** *(Visible on conflicted files)*: Lets you choose **Keep Local**, **Keep Incoming**, or **Keep Both**.

### Enabling Finder Extensions in macOS
1. Open **System Settings → Privacy & Security → Extensions → Finder Extensions**.
2. Check the box next to **TarFSFinderSync**.
3. Status badges and contextual menus will immediately appear in your mounted TarFS folders.

---

## 6. Working Across Multiple Machines

TarFS makes it easy to work with the same cloud vault across multiple computers (e.g. an iMac at home and a MacBook on the go).

### Setting Up Your Second Machine (Mac #2)

Once your cloud provider (Google Drive, OneDrive, Dropbox, or iCloud Drive) syncs your vault directory to your second machine:

1. **Automatic Passphrase Retrieval**:
   If you use **Apple Passwords** or iCloud Keychain, your master passphrase is already synced to your second Mac.
2. **Unlock & Enroll**:
   Run `tarfs keychain enroll` on Mac #2:
   ```bash
   tarfs keychain enroll \
     --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
     --cache-dir "$HOME/.cache/tarfs"
   ```
   Confirm your passphrase once. Mac #2 is now enrolled in its own local Keychain slot. Subsequent mounts will unlock automatically without requiring a password.

### Recommended Multi-Machine Practice: Dedicated Device Views
While multiple machines can share the `main` view, the best practice is to clone a dedicated view for each machine (e.g. `laptop`):

```bash
tarfs clone \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --source-view main \
  --new-view laptop
```

**Why use a dedicated view per machine?**
- Cloning is instantaneous and uses **zero duplicate storage**.
- You can work and take snapshots on your laptop without needing immediate internet access or worrying about sync collisions with your desktop.
- When you are ready, you merge `laptop` into `main` with a single command.

---

## 7. Merging Changes & Resolving Conflicts

### 7.1 Merging Views
To pull changes from your `laptop` view into `main`:

```bash
tarfs merge \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --target-view main \
  --source-view laptop
```

TarFS compares file content hashes across both views:
- Files modified only on `laptop` are automatically fast-forwarded into `main`.
- Files modified only on `main` remain untouched.
- Files modified on both machines with identical contents are merged cleanly.
- Files modified differently on both machines are safely flagged as **conflicts**.

### 7.2 Resolving Conflicts
When a conflict occurs:
1. Your local working file in `main` is **never overwritten** and never cluttered with merge conflict markers.
2. A virtual `.tarfs/merge/` folder appears inside your mount point showing the competing versions:
   ```text
   ~/Mounts/TarVault/.tarfs/merge/
   ├── conflicts.json            # Details on all conflicting files
   ├── incoming/                 # The incoming version from 'laptop'
   ├── base/                     # The original common ancestor version
   └── local/                    # Your current local version
   ```
3. Choose how to resolve the conflict:
   - **Keep Local**: Discard the incoming changes and keep your local file.
   - **Keep Incoming**: Accept the file from the other machine.
   - **Keep Both**: Keep your local file and automatically save the incoming file alongside it with a `.incoming-<view>` suffix.

You can resolve conflicts through the **Web Control Center**, via the **Finder right-click menu**, or via the terminal:

```bash
tarfs resolve \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main \
  --path "Documents/report.pdf" \
  --keep incoming
```

### 7.3 Automated Conflict Strategies (`--conflict-strategy`)
If you prefer not to resolve conflicts interactively, pass an automated strategy during merge:

```bash
tarfs merge \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --target-view main \
  --source-view laptop \
  --conflict-strategy newer
```

Supported strategies:
- **`manual`** *(Default)*: Populates `.tarfs/merge/` for inspection.
- **`newer`**: The file with the most recent modification time wins automatically.
- **`local`**: Always preserves your local version.
- **`cloud`**: Always accepts the incoming version.
- **`both`**: Automatically keeps both versions side-by-side.

---

## 8. Password Managers & Keychain Auto-Unlock

TarFS uses a flexible multi-slot security model that allows seamless integration with your favorite password manager:

| Integration | Supported Platforms | How It Works |
| :--- | :--- | :--- |
| **Apple Passwords.app** | macOS, iOS, iPadOS | Saves and auto-fills your vault passphrase via Touch ID and Safari, syncing across all your Apple devices via iCloud Keychain. |
| **macOS Login Keychain** | macOS | Stores a device-specific key in your user login keychain, enabling unattended auto-unlock without storing passwords in plaintext files. |
| **Linux Secret Service** | Linux (GNOME / KDE) | Stores device keys securely in GNOME Keyring or KDE KWallet via standard desktop secret services. |
| **1Password CLI (`op`)** | macOS, Linux | Uses 1Password's command-line interface to unlock vaults using biometric authentication. |
| **Bitwarden / Pass / GPG** | macOS, Linux | Supports custom load commands to fetch keys from your preferred command-line credential store. |

### Revoking Access for a Lost Device
If a laptop is lost or decommissioned:
1. Open the vault on any of your remaining computers.
2. In the Web Control Center or via the CLI, revoke the specific device slot assigned to that machine.
3. The lost machine can no longer unlock the vault, while your passphrase and all other devices continue working without needing to re-encrypt your archives.

---

## 9. Maintenance: Compaction & Disaster Recovery

### 9.1 Compacting Storage Layers (`tarfs compact`)
As you create snapshots over months of work, multiple incremental `.tar` layers accumulate in your cloud folder. You can consolidate all active files into a single optimized base layer:

```bash
tarfs compact \
  --vault-dir "$HOME/Google Drive/My Drive/TarFS/TarVault" \
  --cache-dir "$HOME/.cache/tarfs" \
  --view main
```

- **Zero Re-Encryption**: TarFS transfers the already-encrypted file data directly into the consolidated layer without decrypting files into memory or re-encrypting them.
- **Space Recovery**: Outdated versions of deleted or replaced files are permanently purged, freeing storage space in your cloud account.

### 9.2 Disaster Recovery
Every `.tar` archive written by TarFS embeds a self-contained encrypted metadata manifest. If a cloud synchronization error or accidental deletion damages your index sidecar files (`.idx.enc`), TarFS automatically reconstructs the index directly from the `.tar` archives using your passphrase.

---

## 10. CLI Command Reference

### Global Options

| Option | Description |
| :--- | :--- |
| `--daemon-url <url>` | URL of the running `tarfsd` service (defaults to `https://127.0.0.1:7860`). |
| `--tls-cert <path>` | Optional PEM certificate path for trusting `tarfsd` self-signed loopback HTTPS. |
| `--remote-dir <dir>` | Path to remote cloud storage / sync folder for streaming and durability verification. |
| `--stream-mode` | Enables zero-local-tar streaming mode for low-disk environments. |
| `--cloud-provider <kind>` | Native cloud provider: `local-sync`, `gdrive`, `onedrive`, or `s3`. |
| `--cloud-namespace <name>` | Top-level cloud namespace folder/prefix (defaults to `TarFS`). |
| `--cloud-vault <name>` | Vault name inside the cloud namespace (`<namespace>/<vault_name>/`). |

### Command Cheat Sheet

```bash
# 1. Initialize a new vault
tarfs init --vault-dir <vault> --cache-dir <cache> [--save-to-keychain]

# 2. Enroll a computer's local Keychain or list key slots
tarfs keychain enroll --vault-dir <vault> --cache-dir <cache>
tarfs keychain list --vault-dir <vault> --cache-dir <cache>

# 3. Mount / unmount a view
tarfs mount --vault-dir <vault> --cache-dir <cache> --view <view> --mount-point <mount> [--mount-backend <projection|fileprovider|fskit>]
tarfs unmount --vault-dir <vault> --cache-dir <cache> --view <view>

# 4. Synchronize local edits & take a snapshot
tarfs sync --vault-dir <vault> --cache-dir <cache> --view <view> --mount-point <mount>
tarfs snapshot --vault-dir <vault> --cache-dir <cache> --view <view> -m "Commit message"

# 5. Inspect vault status, views, and daemon health
tarfs status --vault-dir <vault> --cache-dir <cache> --view <view>
tarfs views --vault-dir <vault> --cache-dir <cache>
tarfs daemon-status

# 6. Clone a view (instant, zero-copy)
tarfs clone --vault-dir <vault> --cache-dir <cache> --source-view <src> --new-view <new>

# 7. Merge two views, list conflicts, and resolve a conflict
tarfs merge --vault-dir <vault> --cache-dir <cache> --target-view <target> --source-view <source> [--conflict-strategy <manual|newer|local|cloud|both>]
tarfs conflicts --vault-dir <vault> --cache-dir <cache> --view <view>
tarfs resolve --vault-dir <vault> --cache-dir <cache> --view <view> --path <file> --keep <local|incoming|both>

# 8. Create or restore a verified backup
tarfs backup --vault-dir <vault> --cache-dir <cache> --view <view> --dest <backup_dir>
tarfs restore --backup-dir <backup_dir> --target-vault-dir <target_vault>

# 9. Compact layers & clean durable local layer cache
tarfs compact --vault-dir <vault> --cache-dir <cache> --view <view>
tarfs cache-clean --vault-dir <vault> --cache-dir <cache>
```
