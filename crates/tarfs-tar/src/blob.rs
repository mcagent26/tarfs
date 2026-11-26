//! USTAR blob entry helpers (`blobs/<file_id_hex>.enc`) shared by writer, reader and compaction.

use anyhow::{ anyhow, Context, Result };
use std::fs::File;
use std::io::{ Read, Seek, SeekFrom };
use tarfs_crypto::FileId;

use crate::validate::TAR_BLOCK;

pub const META_ENTRY_NAME: &str = ".tarfs_meta.enc";

/// Opaque tar entry name for a file payload.
pub fn blob_tar_name(file_id: &FileId) -> String {
    format!("blobs/{}.enc", hex::encode(file_id))
}

/// Parse the octal `size` field of a raw USTAR header block.
fn header_size(block: &[u8; 512]) -> Result<u64> {
    let field = &block[124..136];
    let text: String = field
        .iter()
        .take_while(|b| **b != 0 && **b != b' ')
        .map(|b| *b as char)
        .collect();
    u64::from_str_radix(text.trim(), 8).map_err(|_| anyhow!("Malformed USTAR size field"))
}

/// Validate the parsed 512-byte USTAR header block against the expected payload offset, length, and file id.
pub fn check_blob_header_block(
    block: &[u8; 512],
    tar_offset: u64,
    tar_length: u64,
    file_id: &FileId,
) -> Result<()> {
    if tar_offset < TAR_BLOCK || tar_offset % TAR_BLOCK != 0 {
        return Err(anyhow!("tar_offset {tar_offset} is not a valid 512-aligned payload offset"));
    }
    let name_field = &block[..100];
    let name_len = name_field.iter().position(|b| *b == 0).unwrap_or(100);
    let name = std::str::from_utf8(&name_field[..name_len]).unwrap_or("");
    if name != blob_tar_name(file_id) {
        return Err(anyhow!("Blob header at offset {tar_offset} is {name:?}, expected {:?}", blob_tar_name(file_id)));
    }
    let size = header_size(block)?;
    if size != tar_length {
        return Err(anyhow!("Blob header size {size} != indexed tar_length {tar_length}"));
    }
    Ok(())
}

/// Verify that the 512-byte header immediately preceding `tar_offset` in `tar` is the blob
/// header of `file_id` with payload size `tar_length`, and that the payload lies inside the file.
/// Used before raw byte-range copies so a malformed offset can never copy unrelated bytes.
pub fn check_blob_header(
    tar: &mut File,
    tar_offset: u64,
    tar_length: u64,
    file_id: &FileId,
) -> Result<()> {
    if tar_offset < TAR_BLOCK || tar_offset % TAR_BLOCK != 0 {
        return Err(anyhow!("tar_offset {tar_offset} is not a valid 512-aligned payload offset"));
    }
    let end = tar_offset
        .checked_add(tar_length)
        .ok_or_else(|| anyhow!("tar range overflows u64"))?;
    let tar_len = tar.seek(SeekFrom::End(0))?;
    if tar_len < end {
        return Err(anyhow!("Blob range ends at {end} but tar is only {tar_len} bytes (truncated?)"));
    }
    tar.seek(SeekFrom::Start(tar_offset - TAR_BLOCK))?;
    let mut block = [0u8; 512];
    tar.read_exact(&mut block).context("Failed to read blob header")?;
    check_blob_header_block(&block, tar_offset, tar_length, file_id)
}
