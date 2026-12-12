# TarFS macOS Desktop & Menu Bar UI/UX Design Specification

**Target Component:** `TarFS.app` (`macos-fskit-ext/Sources/TarFSApp/` & `macos-fskit-ext/Sources/TarFSAppCore/`)  
**Backend Daemon:** `tarfsd` (Loopback HTTPS `https://127.0.0.1:7860` / Unix Domain Socket IPC `<runtime_dir>/tarfsd.sock`)  
**Related Documents:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (System Architecture) • [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) (Implementation Roadmap & Change Tracking)

---

## 1. Visual Design System & Layout Architecture

`TarFS.app` is a native macOS AppKit desktop control center paired with a persistent top menu bar icon (`NSStatusItem`):

```text
+-------------------------+-----------------------------------------------------------+
| ● ● ●                   |  [☁️]  Cloud Drive                                    [?] |
| [🛡] TarFS              |                                                           |
|-------------------------|  +-----------------------------------------------------+  |
|  ☁️  Cloud Drive        |  | Active Cloud Storage Configuration         [↻] [✓] |  |
|  💾  Vaults & Mounts  ✓ |  |                                                     |  |
|  📷  Staging & Upload   |  | Storage Mode:     Mode A — Local Cloud Sync Folder  |  |
|  🕒  Snapshots & Views  |  | Sync Client:      Google Drive                      |  |
|  🔀  Merge & Conflicts  |  | Sync Folder Path: ~/Google Drive/My Drive           |  |
|  🗄️  Vault Backup       |  | Vault Layout:     ~/Google Drive/My Drive/TarFS/... |  |
|  📄  Logs & Diagnostics |  |                                                     |  |
|  ℹ️  About              |  |                                    [Reconfigure…]   |  |
|                         |  +-----------------------------------------------------+  |
+-------------------------+-----------------------------------------------------------+
```

### 1.1 Core Visual Principles & Ergonomics
1. **Unified Full-Size Window Chrome (`NSWindow`)**:
   - Default size `1000 × 660 pt` (minimum `820 × 540 pt`) with `.fullSizeContentView`, `titlebarAppearsTransparent = true`, and `.hidden` title visibility so the macOS traffic-light buttons sit seamlessly above the translucent sidebar.
2. **Branded Translucent Sidebar (`TarFSSidebarViewController`)**:
   - Uses `NSVisualEffectView` (`.sidebar` material, `.behindWindow` blending) with width `215–260 pt`.
   - **Brand Header**: Positioned directly beneath the window traffic lights (`34 pt` top inset), featuring a blue shield icon (`checkmark.shield.fill`, `19 pt`) and bold `"TarFS"` title (`16 pt`) above a subtle divider.
   - **Spacious Navigation Rows (`38 pt` row height)**:
     - Selected row highlights its icon in `.controlAccentColor` (macOS system blue).
     - **Live Sidebar Status Badges**:
       - **`Vaults & Mounts`**: Displays a trailing green checkmark badge (`checkmark.circle.fill` in `.systemGreen`) whenever at least one vault is unlocked or mounted.
       - **`Merge & Conflicts`**: Displays a trailing red warning triangle (`exclamationmark.triangle.fill` in `.systemRed`) whenever unresolved merge conflicts exist.
3. **Full-Height Detail Container (`TarFSDetailContainerController`)**:
   - `contentArea` pins directly to `root.topAnchor` (each panel's `24 pt` top scroll inset keeps clear of the transparent titlebar drag region).
   - Live daemon status and conflict counts are displayed in the sidebar badges, the macOS menu bar item (`NSStatusItem`), and the **Logs & Diagnostics** panel; timestamped user action logs and errors are recorded and browsable in **Logs & Diagnostics**.

### 1.2 Global UX & Layout Rules
1. **Corner Helper Icon (`?`) + Popover Window (`NSPopover`)**:
   - Every panel header has a top-right **Helper Icon Button** (`questionmark.circle`, `18 × 18 pt`) that opens a structured **`NSPopover` Helper Window** (`360–420 pt` wide) containing detailed explanations, workflow guidance, keyboard shortcuts, and security/architecture notes for that panel.
2. **Corner Icon Controls for Refresh & Connection Testing**:
   - Routine refresh/rescan actions (`Sync Mount / Refresh Dirty Staging`, `Load Layers`, `Rescan Vaults`) and `Test Connection` + `Connection Status` use compact **top-right corner icon buttons** (`arrow.clockwise`, `bolt.horizontal.circle`, status badge icon) in their respective card headers rather than bulky text buttons in the main action rows.
3. **Strict Context Separation for Action Rows**:
   - **Never place buttons from different functional contexts or scopes on the same horizontal row.**
   - Keep top-level cards focused on primary actions and place advanced or secondary settings into sublevel sheets or disclosure sections.
4. **Disabled / Greyed-Out State When No Mount Is Active**:
   - Panels that operate on an active mounted view (`Staging & Upload`, `Snapshots & Views`, `Merge & Conflicts`) must visually grey out (`alphaValue = 0.45`) and disable all interactive controls (`isEnabled = false`) whenever no mounted view is available, showing an inline prompt to mount a vault in `Vaults & Mounts`.
5. **Selectable Diagnostics & Concurrency Guard (`AGENTS.md` Rule 2)**:
   - Every user-facing error banner, popover detail view, and diagnostic `NSTextField` / `NSTextView` has `isSelectable = true`.
   - Every async mutating action in `TarFSAppViewModel` is gated by `guard beginOperation(...) else { return ... }; defer { endOperation() }`.

---

## 2. Menu Bar Item (`NSStatusItem`)

Registered in the macOS system menu bar with SF Symbol `lock.shield`:

- **Status Header** *(disabled info row)*: `TarFS: ● Connected (N vault(s) open)   [⚠ M conflict(s)]`
- **Open TarFS Window** (`⌘O`)
- **Active Mounts ▸** *(submenu listing each mounted vault/view)*:
  - Header inside per-mount submenu: `<viewName> — <mountPoint>`
  - **Reveal in Finder**
  - **Sync Mount**
  - **Unmount**
  - *(Submenu Footer)* **Unmount All**
- **Unmount All** *(top-level quick action directly below `Active Mounts ▸`)*
- **Sync All Mounts**
- **Settings…** (`⌘,`)
- **Quit TarFS** (`⌘Q`)

---

## 3. Window Lifecycle, Configuration & Clean Quit (`⌘Q`)

### Window States
- **Startup**: Launches `tarfsd` if not already running, opens the main window (`1000 × 660 pt`), and registers the `NSStatusItem` in the macOS menu bar.
  - **First Run (No `config.json`)**: Selects **Row 0: `Cloud Drive`**.
  - **Returning User (`config.json` exists)**: Selects **Row 1: `Vaults & Mounts`** and syncs saved Mode B Cloud Drive configuration to `tarfsd`.
- **Minimize / Close to Menu Bar**: Clicking the window Close (`×`) button hides the window (`orderOut`) and switches the app to `.accessory` activation policy (hiding the Dock icon) while keeping `tarfsd` and all mounted vaults running.
- **Restore**: Clicking **Open TarFS Window** (`⌘O`) or the Dock icon restores `.regular` activation policy and brings the main window to the front.

### Clean Quit Uncommitted Changes Dialog (`TarFSCleanQuitDialogController`, `⌘Q`)
When the user triggers **Quit TarFS** (`⌘Q`) and any active mount has uncommitted dirty files (`hasDirtyActiveMounts() == true`), `TarFS.app` presents a centered modal dialog (`340 × 270 pt`):
- **Hero Warning Icon**: Centered `46 × 42 pt` yellow warning triangle (`exclamationmark.triangle.fill`, `.systemYellow`).
- **Title**: `"Uncommitted Changes in Mounted Vaults"` (`15 pt` bold, centered).
- **Summary**: `"You have N dirty file(s) in active mounts.\nHow would you like to proceed?"` (centered, selectable).
- **Full-Width Vertical Action Buttons (`276 pt` wide)**:
  1. **`Snapshot & Quit`** *(Primary blue button, `Return` key default)*: Syncs active mounts, uploads incremental encrypted `.tar` snapshots to Cloud Drive (auto-stashing locally if offline), unmounts all views, locks vaults, terminates `tarfsd`, and exits.
  2. **`Unmount Without Snapshot & Quit`**: Seals dirty CoW edits into an encrypted local stash (`?stash_if_dirty=true`) without uploading a new cloud snapshot, unmounts all views, locks vaults, terminates `tarfsd`, and exits.
  3. **`Cancel`** *(`Escape` key default)*: Aborts quit and keeps `TarFS.app` running.

---

## 4. Left-Sidebar Panels & Detail Views

### Panel 0: `Cloud Drive` (`icloud.fill`)
Configures where encrypted `.tar` layers, `.idx.enc` indexes, and `.head` files are stored.

1. **Header & Corner Helper Popover (`?`)**:
   - Left: Blue `icloud.fill` hero icon + `"Cloud Drive"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining **Mode A (Local Cloud Sync Folder)** vs. **Mode B (Direct Cloud API)**, credential isolation in macOS Keychain, and `<namespace>/<vault_name>/` folder layout.
2. **Symlink Deduplication & Symlink Path Preference (`scanSyncFolders`)**:
   - Desktop cloud sync clients on macOS often create both a physical directory under `~/Library/CloudStorage/<Provider>-...` and a user-friendly symlink in `$HOME` (such as `~/Google Drive`, `~/Google Drive/My Drive`, `~/OneDrive`, or `~/Dropbox`).
   - When scanning candidate sync directories, `scanSyncFolders()` resolves symlinks (`URL(fileURLWithPath:).resolvingSymlinksInPath`) to group paths that resolve to the same physical directory.
   - **Symlink Override Rule**: Whenever a symlink path (e.g., `~/Google Drive/My Drive` or `~/Google Drive`) and its canonical target path (`~/Library/CloudStorage/GoogleDrive-.../My Drive`) both point to the same underlying directory, **the symlink path overrides and replaces the canonical full path**—both in the `Detected Folders:` dropdown and when populating `Sync Folder Path:`.
3. **Structured Multi-Line Key-Value Configuration Display**:
   - In both the **Active Cloud Storage Configuration** summary card and Wizard Step 3 (**Verify & Save**), configuration details are rendered as a clean vertical stack of individual key-value rows (one field per line) with a **bold left-aligned field label** (`12.5 pt` bold, fixed label column width) and a selectable value label:
     - **Mode A rows**:
       - **Storage Mode:** `Mode A — Local Cloud Sync Folder`
       - **Sync Client:** `<Google Drive / OneDrive / Dropbox>`
       - **Sync Folder Path:** `<symlink-preferred path>`
       - **Vault Layout:** `<path>/TarFS/<vault_name>/`
     - **Mode B (Google Drive / OneDrive) rows**:
       - **Storage Mode:** `Mode B — Direct Cloud API`
       - **Provider:** `Google Drive (API v3)` or `Microsoft OneDrive (Graph API)`
       - **Remote Folder:** `<namespace>`
       - **Account Label:** `<accountLabel>`
     - **Mode B (S3 / R2 / MinIO) rows**:
       - **Storage Mode:** `Mode B — Direct Cloud API`
       - **Provider:** `S3 / R2 / MinIO`
       - **Endpoint:** `<s3Endpoint>`
       - **Region:** `<s3Region>`
       - **Bucket:** `<s3Bucket>`
       - **Prefix:** `<effectiveNamespace>`
4. **Corner Icons for Test Connection & Status Detail Popover**:
   - The Cloud Drive card header (in both the Summary Card and Wizard Step 3) places two compact icon buttons in the **top-right corner**:
     - **Test Connection Icon Button** (`arrow.triangle.2.circlepath` / `network`, tooltip: `"Test Connection"`): Triggers `testCloudDriveConnection` (shows a small inline spinner while testing).
     - **Connection Status Icon Button**:
       - Untested: muted `questionmark.circle`
       - Testing: spinning indicator
       - Success: green `checkmark.circle.fill`
       - Warning / Error: orange or red `exclamationmark.triangle.fill`
       - **Click Action**: Clicking the status icon opens an **`NSPopover`** displaying the detailed connection test report (status, provider/path tested, HTTP/xattr verification details, and timestamp, all selectable).
5. **Pop-Out Unmount Confirmation at Final Step of Reconfiguration**:
   - Do **not** show inline orange `"Unmount all active mounts..."` warning banners or inline `Unmount All` buttons inside the Summary Card or Wizard Step 3.
   - Instead, the user can freely click **Reconfigure…** and step through the wizard. At the final step (**Step 3: Verify & Save**), when the user clicks **Save & Continue to Vaults →**:
     - If `requiresUnmountBeforeCloudChange(newConfig:)` is `true` (active mounts exist and the storage target changed), present a **pop-out confirmation sheet/alert**:
       - **Title**: `"Active Mounts Must Be Unmounted"`
       - **Message**: `"Switching Cloud Drive configuration requires unmounting N active mount(s). Would you like to unmount all active mounts and save the new configuration?"`
       - **Buttons**:
         1. **`Unmount All & Save`** *(Primary blue button)*: Runs `unmountAllMounts()`, saves and syncs the new Cloud Drive configuration, scans for vaults, and navigates to `Vaults & Mounts`.
         2. **`Cancel`**: Aborts saving and returns to the reconfiguration wizard (where the user can adjust settings or cancel reconfiguration).

---

### Panel 1: `Vaults & Mounts` (`externaldrive.fill.badge.checkmark`)
Default landing panel for returning users; displays a green checkmark badge (`✓`) in the sidebar whenever any vault is unlocked or mounted.

1. **Header & Corner Helper Popover (`?`)**:
   - Left: Blue `externaldrive.fill.badge.checkmark` hero icon + `"Vaults & Mounts"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining vault discovery, the 2-step Unlock & Mount flow, FSKit vs. FileProvider vs. Local Projection backends, and Detached Mount recovery.
2. **Streamlined Top Toolbar & Section Corner Icons**:
   - Top toolbar contains primary vault creation: `+ New Vault` *(primary blue)* (plus `Unmount All` only when active mounts > 0).
   - `Vault Backup` provides the guided **Restore / Import Backup Vault** workflow for opening or restoring existing vault directories.
   - `Rescan Vaults` is a compact **corner refresh icon (`arrow.clockwise`)** in the top-right corner of the **`Available Vaults`** section header.
3. **Section A: `"Active & Detached Mounts"`**:
   - **Active Mount Cards**: Show `<VaultName> / <viewName>`, pill badges (`Mounted` in green, `<N> dirty` in yellow, `<N> conflict(s)` in red), `Mount Point: <path> (<backend>)`, and action buttons (`Reveal in Finder`, `Unmount`).
   - **Detached Mount Cards**: Show `<vaultName> / <viewName>`, pill badges (`Detached` in orange, `Locked` in gray, `Encrypted Stash` in blue, `<N> dirty` in yellow, `Diverged` or `Unpushed` in red), and recovery actions (`Recover / Reattach`, `Merge Remote` when diverged, `Save as New View…`, `Discard & Clean`).
4. **Section B: `"Available Vaults"`**:
   - **Vault Cards** show `<VaultName>`, pill badges (`Unlocked` in green or `Locked` in orange, `<N> mounted` in blue), `Vault: <vaultDir>`, and a single primary action button: **`Unlock…`** (when locked) or **`Mount View…`** (when unlocked).
   - **Consolidated Mount Configuration**: Primary mount settings (`View`, `Mount Point`, `Backend`, `Mount read-only`) and an **`Advanced Options ▸`** disclosure section (`Local Cache Dir`, `Auto-unlock on launch`, `Auto-mount on unlock`) reside inside the **Unlock / Mount Sheet** (`TarFSVaultAuthSheetController`) rather than duplicating an `Edit Mount Config…` button on the vault card.

---

### Panel 2: `Staging & Upload` (`camera.viewfinder`)

1. **Header, Active Mount Selector & Corner Helper Popover (`?`)**:
   - Left: Blue `camera.viewfinder` hero icon + `"Staging & Upload"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining Copy-on-Write (`upper/`) dirty staging, incremental `.tar` snapshot commits, and cloud durability verification.
   - **Single Active Mount Selector**: A single clean **`Mounted View:`** dropdown sits at the top of the workspace, listing currently mounted views.
2. **Greyed-Out State When No Active Mount Exists**:
   - When `activeMountedViews.isEmpty` is `true`, the entire workspace below the header is disabled and visually dimmed (`alphaValue = 0.45`, controls disabled) with an empty-state message: `"No active mounted views. Mount a vault in Vaults & Mounts to inspect changes and upload snapshots."`
3. **`Dirty Staging & Cloud Snapshot` Card**:
   - **Card Header with Corner Refresh Icon (`arrow.clockwise`)**:
     - Left: `"Dirty Staging"` title + dirty count badge (`"N modified"` or `"Clean"`).
     - Right: **Corner Refresh Icon Button (`arrow.clockwise`, tooltip: `"Sync Mount & Refresh Dirty List"`)** which runs `syncMount` (`POST /api/v1/views/:view/sync` followed by `loadDirty`).
   - **Scrollable Monospaced Dirty File List (`560 × 160 pt`)**: Lists `[ADDED]`, `[MODIFIED]`, `[DELETED]`, `[SYMLINK]` paths, or `(Working staging area is clean)`.
   - **Snapshot Controls**:
     - `Label Snapshot:` optional commit message text field.
     - **Single Primary Action Button (`Snapshot & Upload to Cloud`)**:
       - Enabled and highlighted in primary blue (`.controlAccentColor`) when dirty changes exist; disabled when no view is mounted or when an operation is in flight.

---

### Panel 3: `Snapshots & Views` (`clock.arrow.circlepath`)

1. **Header, Active Mount Selector & Corner Helper Popover (`?`)**:
   - Left: Blue `clock.arrow.circlepath` hero icon + `"Snapshots & Views"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining the immutable Layer DAG, zero-copy view cloning from historical snapshots, and zero-re-encryption layer compaction.
   - **Greyed-Out State**: Dimmed (`alphaValue = 0.45`) and disabled when no unlocked/mounted vault is active.
2. **Card 1: `Layer DAG Timeline`**:
   - **Card Header with Corner Refresh Icon (`arrow.clockwise`)**:
     - Layers are automatically loaded and cached in memory (`viewModel.layers`) when a vault view is mounted or selected.
     - A compact **top-right corner refresh icon (`arrow.clockwise`, tooltip: `"Refresh Layer History"`)** sits in the card header alongside the `Mounted View:` selector.
   - **7-Column Sortable Multi-Select `NSTableView` (`640 × 240 pt`)**:
     - Columns: `Date & Time`, `View`, `Label`, `Entries`, `Size`, `Name` (`layer_id`), and `Parent` (`parent_id`).
   - **Single-Context Card Footer**:
     - Contains **only** `Compact Selected Layers` (dynamically updating to `Compact Selected (N)` when a contiguous chain of layers is selected).
     - Local cache eviction (`Clean Local Cache`) is isolated in `Logs & Diagnostics` and `Settings → Daemon & Network`.
3. **Card 2: `Branch Views (Clone & Delete)`**:
   - Separated into two distinct vertical groups (never mixing create and destructive actions on the same line):
     - **Clone View**: `From Snapshot:` dropdown (`(Latest Head)` or any historical `<layerId>`; clicking a row in the DAG table auto-selects it) + `New View Name:` field + `+ Clone View` button.
     - **Delete Unmounted View**: Horizontal divider followed by `Unmounted View:` dropdown + `Delete View…` button (with confirmation alert).

---

### Panel 4: `Merge & Conflicts` (`arrow.triangle.merge`)

1. **Header & Corner Helper Popover (`?`)**:
   - Left: Blue `arrow.triangle.merge` hero icon + `"Merge & Conflicts"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining 3-way LCA DAG merges, automated conflict strategies (`manual`, `local`, `incoming` [CLI/API `cloud`], `both`, `newer`), and `.tarfs/merge/` virtual conflict inspection.
   - **Greyed-Out State**: Dimmed (`alphaValue = 0.45`) and disabled when no active mount is available.
2. **Card 1: `3-Way View Merge`**:
   - **Card Header**: `"3-Way View Merge"` + top-right **corner refresh icon (`arrow.clockwise`, tooltip: `"Refresh Views & Conflicts"`)**.
   - **Controls**: `Target Mounted View:` dropdown, `Source View:` dropdown, `Conflict Strategy:` dropdown (`manual`, `local`, `incoming` [CLI/API `cloud`], `both`, `newer`), and a single-action footer with primary blue **`Run 3-Way Merge`**.
3. **Section: `Conflict Resolver`**:
   - Per-conflict cards displaying `<c.path>`, `"Local: <localSummary> | Incoming: <incomingSummary>"`, and resolution actions (`Keep Local`, `Keep Incoming`, `Keep Both`, `Reveal in Finder`).

---

### Panel 5: `Vault Backup` (`externaldrive.fill.badge.timemachine` / `archivebox.fill`)

Provides a dedicated workspace for **Verified Encrypted Backup** and **Restore / Import Existing Vault** driven by **3-step guided wizards**.

1. **Header, Mode Switcher & Corner Helper Popover (`?`)**:
   - Left: Blue `externaldrive.fill.badge.timemachine` (or `archivebox.fill`) hero icon + `"Vault Backup"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining:
     - **Vault-Wide Per-View DAG Tracing**: How TarFS verified backups trace every view in the vault (`heads/*`) down its ancestor DAG and cross-layer `blob_layer_id` references (verifying shared layers once via `rebuild_index_from_tar` and excluding compacted/orphaned garbage `.tar` files rather than blindly copying `layers/*`).
     - Why a backup directory is a **complete, self-contained encrypted TarFS vault** (`tarfs.vault` + `layers/` + `heads/` + `backups/`) with all views guaranteed consistent and restorable.
     - The difference between **Mounting a Backup Directly in Finder** (for quick file recovery) vs. **Restoring a Backup to Cloud Drive**.
   - **Pill Mode Switcher (`NSSegmentedControl`, `.large` size, `.controlAccentColor` selection)**:
     - Segment 0: `Create Verified Backup`
     - Segment 1: `Restore / Import Backup Vault`

2. **Workflow A — Guided 3-Step Verified Backup (`Create Verified Backup`)**:
   - **Step 1 of 3 — Select Source Vault & View**:
     - Dropdown to pick the unlocked/mounted source vault and view (`Source Vault / View:`).
     - Displays a bold key-value inspection summary of the selected source:
       - **Vault & View:** `<VaultName> / <viewName> (exports all vault views & reachable DAG layers)`
       - **Current Head Layer:** `<head_layer_id>`
       - **Uncommitted Changes:** `<N dirty files (will be auto-snapshotted) | Clean (ready for backup)>`
     - *(When no vault is unlocked/mounted, Step 1 prompts the user to unlock a vault in `Vaults & Mounts`; when a mounted view is clean with 0 dirty files, the primary `Next →` / backup path is highlighted and ready immediately.)*
   - **Step 2 of 3 — Choose Backup Destination**:
     - Instead of typing a raw path, presents guided destination choices:
       - **`Detected Backup Locations:`** dropdown auto-listing mounted external volumes (`/Volumes/*`) and `~/Backups`.
       - **`Choose Destination Folder…`** button (`NSOpenPanel` directory picker).
     - Automatically generates a clean backup folder name under the chosen parent (`<DestinationParent>/<VaultName>-Backup-<YYYY-MM-DD>`) and displays a bold key-value preview:
       - **Destination Drive / Folder:** `<selected parent folder>`
       - **Backup Vault Directory:** `<parent>/<VaultName>-Backup-<YYYY-MM-DD>/`
       - **Available Free Space:** `<formatted available bytes>`
   - **Step 3 of 3 — Verify Integrity & Export Backup**:
     - Displays a structured multi-line bold key-value summary of the backup plan:
       - **Source Vault / View:** `<VaultName> / <viewName> (all vault views traced)`
       - **Target Backup Folder:** `<resolved backup folder path>`
       - **Integrity Check:** `Per-View DAG & Blob Closure Cryptographic Verification`
     - Clicking **`Run Verified Backup`** *(primary blue button)* executes the backup with a determinate progress bar (`Auto-Snapshot if dirty` $\rightarrow$ `Trace all views & verify reachable DAG layers` $\rightarrow$ `Ordered crash-safe vault export`) and presents the completion summary (`N layers verified`, manifest path, and a **`Reveal Backup in Finder`** button).

3. **Workflow B — Guided 3-Step Restore / Import (`Restore / Import Backup Vault`)**:
   - **Step 1 of 3 — Locate Backup or Existing Vault**:
     - Guided folder selection:
       - **Discovered Local Backups:** dropdown auto-scanning `~/Backups/*` and external volumes (`/Volumes/*`) for directories containing `tarfs.vault`.
       - **`Select Backup Vault Folder…`** button (`NSOpenPanel` directory picker).
     - Inspects the selected directory (`tarfs.vault`, `heads/`, and `backups/backup_*.json`) and displays a bold key-value summary:
       - **Backup Vault Name:** `<folder name>`
       - **Source Location:** `<selected path>`
       - **Latest Backup Manifest:** `<timestamp • N verified layers>` (or `Standard TarFS Vault`)
   - **Step 2 of 3 — Choose How to Restore**:
     - Guided choice between two restore modes:
       1. **Mount Backup Directly in Finder (Browse & Recover Files Locally)**:
          - Registers the backup vault in the current session (`addSessionVaultDir`) without modifying the active Cloud Drive, defaulting to **Read-Only** mount mode so the user can unlock it and copy individual files out of Finder safely.
       2. **Restore Vault to Active Cloud Drive**:
          - Copies/uploads the verified backup vault (`tarfs.vault`, `layers/*`, `heads/*`) into the configured Cloud Drive (Mode A `<syncFolder>/TarFS/<RestoredVaultName>/` or Mode B `<namespace>/<RestoredVaultName>/`) under a user-confirmed vault name (defaulting to `<VaultName>-Restored`).
   - **Step 3 of 3 — Review & Open Restored Vault**:
     - Displays a bold key-value summary (**Source Backup:**, **Restore Mode:**, **Target Vault Name / Destination:**).
     - Clicking **`Restore & Open in Vaults & Mounts →`** *(primary blue button)* executes the chosen restore mode, navigates to **`Vaults & Mounts`**, and automatically opens the **Unlock & Mount** sheet for the restored vault.

---

### Panel 6: `Logs & Diagnostics` (`doc.text.magnifyingglass`)

1. **Header & Corner Helper Popover (`?`)**:
   - Left: Blue `doc.text.magnifyingglass` hero icon + `"Logs & Diagnostics"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining the rotating activity/error log (`tarfs-app.log`), `tarfsd` daemon logs (`tarfsd.log`), active mount lease TTLs, and local encrypted chunk cache cleanup.
2. **Card 1: `Activity & Error Log`**:
   - **Card Header**: `"Activity & Error Log"` + top-right **corner refresh icon (`arrow.clockwise`, tooltip: `"Reload Activity Logs"`)** to reload the log view from disk.
   - **Always-On Rotating Log File (`<runtimeDir>/tarfs-app.log`)**:
     - Enabled in both debug and release builds with owner-only permissions (`0o600`).
     - Rotates `tarfs-app.log` → `tarfs-app.log.1` when the file size exceeds **1 MB** (retaining 1 backup, bounding disk usage to ~2 MB).
     - Records timestamped `[INFO]` and `[ERROR]` entries for all important user actions and errors routed through `setFeedback(_:error:)` (mount/unmount, sync/upload, snapshot/view/merge/compact, backup/restore, auth, lease pruning, cache cleanup, and failures).
   - Scrollable, selectable monospaced `NSTextView` displaying recent log entries.
   - Footer action: `View Daemon Logs` (opens `<runtimeDir>/tarfsd.log`).
3. **Card 2: `Daemon & Diagnostics`**:
   - Live selectable summary displaying `tarfsd` connection status, endpoint URL, active mount / dirty / conflict counts, and runtime directory path (`<runtimeDir>`).
   - Scrollable active mount lease list (`560 × 110 pt`).
   - Separated action rows by context:
     - **Lease Row**: `Prune Stale Leases`
     - **Local Cache Maintenance Row**: `Clean Local Cache` (evicts verified remotely-durable cached `.tar` chunks and prunes stale Mode B mirror layers).

---

### Panel 7: `About` (`info.circle.fill`)

1. **Header & Corner Helper Popover (`?`)**:
   - Left: Blue `info.circle.fill` hero icon + `"About"` title (no inline subtitle).
   - Right: `?` helper icon button opening an `NSPopover` explaining TarFS version info and macOS ExtensionKit (`FSKit`), `FileProvider`, and `FinderSync` registration.
2. **Card 1: `TarFS Version & Environment`**:
   - Structured selectable key-value summary displaying:
     - **Application Version:** `<CFBundleShortVersionString> (<CFBundleVersion>)` from `Bundle.main` (falling back to daemon version when run outside an `.app` bundle).
     - **Daemon Version (`tarfsd`):** `<daemonVersion>`
     - **macOS Version:** `ProcessInfo.processInfo.operatingSystemVersionString`
3. **Card 2: `macOS System Extension Registration`**:
   - **Card Header**: `"macOS System Extension Registration"` + top-right **corner refresh icon (`arrow.clockwise`, tooltip: `"Check Extension Registration"`)**.
   - Scrollable, selectable monospaced registration output (`560 × 140 pt`) for `FSKit` (`com.apple.fskit.fsmodule`), `File Provider` (`com.apple.fileprovider-nonui`), and `Finder Sync` (`com.apple.FinderSync`).
   - Footer action: `Open System Settings…`.

---

## 5. Modal Sheets & Settings Window

### A. 2-Phase Unlock & Mount Sheet (`TarFSVaultAuthSheetController`, `500 pt` wide)
- **Branded Header**: Leading blue lock icon (`lock.fill` when locked, `lock.open.fill` when unlocked, `24 × 24 pt`) next to bold `"Unlock Vault: <Name>"` (or `"Mount Vault: <Name>"`) and secondary `<vaultDir>` subtitle above a horizontal divider.
- **Phase 1 — Dynamic Authentication Method Controls**:
  - `Auth Method:` dropdown (`macOS Keychain (with Touch ID)`, `Vault Passphrase (Slot 0)`, `1Password CLI (op)`, `Custom CLI / Hardware Token`).
  - Shows only the active method's input fields (displaying the **Touch ID Prompt Card** with `touchid` fingerprint icon when `macOS Keychain (with Touch ID)` is selected).
  - `Remember preferred auth method for this vault` checkbox.
- **Phase 2 — Mount Controls & Collapsible `Advanced Options ▸`**:
  - Primary mount controls: `View:` dropdown, `Mount Point:` field + `Browse…`, `Backend:` dropdown (`Local Projection`, `FSKit (macOS 15.4+)`, `File Provider (macOS)`), and `Mount read-only` checkbox. The UI checks `supported_mount_backends` from `tarfsd` (`/api/v1/status`), disables/marks unavailable backends, rejects unavailable selections at mount time, and keeps `config.json` (`mountBackend`) consistent with the active runtime backend.
  - **Collapsible `Advanced Options ▸` Disclosure Section**:
    - `Local Cache Dir:` text field + `Browse…`
    - `Auto-unlock on launch` checkbox
    - `Auto-mount on unlock` checkbox
- **In-Flight Determinate Progress & Divergence Recovery**:
  - Displays a spinning indicator + `"Unlocking vault… N%"` / `"Mounting '<view>'… N%"` and a `0–100%` horizontal progress bar while busy.
  - Reveals `Merge Remote & Mount` and `Re-pull from Cloud & Mount` recovery buttons if the remote head has diverged or is stale.

### B. Create New Vault Sheet (`TarFSNewVaultSheetController`, `520 × 315 pt`)
- **Branded Header**: Leading blue `plus.square.fill` icon + bold `"Create New Vault"` title above a horizontal divider.
- **Form Fields**: `Vault Name:` (live-updates `Vault Dir:` and `Mount Point:` in both Mode A and Mode B), `Vault Dir:` (+ `Browse…`), `Mount Point:`, `Passphrase:`, and `Save passphrase to macOS Keychain` checkbox. *(No manual `Cache Dir:` field is shown in the New Vault sheet; the lightweight local working state `upper/` and `composite.db` is managed automatically under `~/Library/Caches/TarFS/<vault_id>/`, and no duplicate `.tar` layer cache is created for Mode A or `LocalMountHandle`.)*
- **Footer**: Right-aligned `Cancel` + primary blue `Create Vault` button.

### C. Settings Window (`TarFSSettingsWindowController`, `⌘,`, `620 × 470 pt`)
- **Branded Header**: Leading blue `gearshape.fill` icon + bold `"Settings"` title.
- **3-Tab `NSTabView`**:
  1. **`General`**: Single-row `Config File Location:` (`[path field] [Choose…] [Reset Default] [Reveal]`) and `Startup & Security` checkboxes.
  2. **`Daemon & Network`**: `Bind Address:`, `Runtime Dir:` (+ `Browse…`), `Cache Eviction (MB):`, `Clean Local Cache` button, live daemon status, and `Open Daemon Logs`.
  3. **`Extensions`**: `Check Extension Registration` + `Open System Settings…` and scrollable monospaced registration output.
- **Footer**: Right-aligned `Close` + primary blue `Save Settings` button.
