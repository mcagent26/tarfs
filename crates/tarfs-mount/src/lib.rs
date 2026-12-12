//! `tarfs-mount`: OS Mount Adapters & Extension Bridge (`macOS FSKit / FinderSync`, C-FFI, Local Projection).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod extension;
pub mod ffi;
pub mod fuse;
pub mod ipc;
pub mod local_mount;
pub mod perf;
pub mod traits;

#[cfg(test)]
mod tests;

pub use extension::{
    ExtensionActionRequest,
    ExtensionActionResponse,
    MacOsExtensionBridge,
    ACTION_BACKUP,
    ACTION_CLONE,
    ACTION_MERGE,
    ACTION_RESOLVE_BOTH,
    ACTION_RESOLVE_INCOMING,
    ACTION_RESOLVE_LOCAL,
    ACTION_SNAPSHOT,
};
pub use ffi::{
    tarfs_ffi_close_vault,
    tarfs_ffi_free_buffer,
    tarfs_ffi_getattr,
    tarfs_ffi_invoke_extension_action,
    tarfs_ffi_open_vault,
    tarfs_ffi_read_chunk,
    tarfs_ffi_readdir,
    tarfs_ffi_version,
    tarfs_free_string,
    TarfsVaultHandle,
    MAX_FFI_STRING_LEN,
};
pub use fuse::TarFsFuseAdapter;
pub use ipc::{
    IpcClient,
    IpcServer,
    IpcServerHandle,
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    DEFAULT_IPC_TIMEOUT,
    MAX_IPC_FRAME_SIZE,
};
pub use local_mount::{ LocalMountHandle, MountMode, MountedHandleEntry };
pub use perf::{
    benchmark_concurrent_random_reads,
    benchmark_mounted_concurrent_random_reads,
    benchmark_mounted_sequential_read,
    benchmark_mounted_sequential_write,
    benchmark_sequential_read,
    benchmark_sequential_write,
    get_machine_info,
    BenchmarkConfig,
    BenchmarkReport,
    CorpusItem,
    CorpusStats,
    DeterministicCorpus,
    MachineInfo,
    PhaseResult,
};
pub use traits::TarFsMount;
