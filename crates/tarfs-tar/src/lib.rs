//! `tarfs-tar`: Indexed encrypted tar archive engine (`ratarmount` + DAG layer model).
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod blob;
pub mod cache;
pub mod compact;
pub mod composite;
pub mod dag;
pub mod fsutil;
pub mod index;
pub mod reader;
pub mod retention;
pub mod slab;
pub mod types;
pub mod validate;
pub mod writer;

#[cfg(test)]
mod tests;

pub use cache::{ LayerCache, LayerHandleGuard, OfflineRangeUnavailable, RangeSet };
pub use compact::{ compact_layers_with_parents, compact_layers_zero_reencrypt };
pub use composite::CompositeIndexDb;
pub use dag::LayerDag;
pub use fsutil::{
    create_new_data_file,
    hard_link_no_replace,
    open_data_file,
    open_data_file_for_write,
    set_direct_io,
};
pub use index::{
    ensure_metadata_size,
    load_layer_index,
    load_layer_index_with_recovery,
    open_index,
    rebuild_index_from_tar,
    seal_index,
};
pub use reader::{ IndexedTarReader, LayerRangeReader, ReaderStats };
pub use retention::{ list_layer_ids, plan_layer_retention, RetentionPlan };
pub use slab::{
    BufferReservation, PoolGuard, SlabError, SlabLease, SlabPool, DEFAULT_ARENA_BYTES,
    DEFAULT_CLOUD_MIN_BLOCK_BYTES, DEFAULT_LOCAL_MIN_BLOCK_BYTES,
};
pub use types::{
    normalize_rel_path,
    split_parent_name,
    EntryKind,
    LayerEntry,
    LayerIndex,
    NewLayerItem,
    ViewHead,
};
pub use validate::validate_metadata_size;
pub use writer::{ write_layer_tar, write_layer_tar_to_writer };
