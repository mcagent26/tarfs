//! 64 KiB random-access AEAD chunk stream (`XChaCha20-Poly1305`) and metadata blob encryption.

use anyhow::{ anyhow, Result };
use chacha20poly1305::{
    aead::{ Aead, KeyInit, Payload },
    Key,
    XChaCha20Poly1305,
    XNonce,
};
use rand::RngCore;
use std::io::{ Read, Seek, SeekFrom, Write };
use zeroize::Zeroize;

use crate::vault::MasterKey;

/// Plaintext chunk size: 64 KiB (65,536 bytes).
pub const CHUNK_PLAINTEXT_SIZE: usize = 64 * 1024;
/// XChaCha20 nonce size: 24 bytes.
pub const NONCE_SIZE: usize = 24;
/// Poly1305 authentication tag size: 16 bytes.
pub const TAG_SIZE: usize = 16;
/// Encrypted chunk frame size for a full 64 KiB plaintext chunk: 24 + 65536 + 16 = 65,576 bytes.
pub const CHUNK_FRAME_SIZE: usize = NONCE_SIZE + CHUNK_PLAINTEXT_SIZE + TAG_SIZE;

/// 16-byte unique identifier for each encrypted file blob inside a `.tar` archive.
pub type FileId = [u8; 16];

/// Generate a new random 16-byte `FileId`.
pub fn generate_file_id() -> FileId {
    let mut id = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

/// Encrypt a single metadata/index blob (`manifest.enc`, `.idx.enc`, `.tarfs_meta.enc`, `heads/*.head.enc`)
/// with `XChaCha20-Poly1305` and domain AAD.
pub fn encrypt_metadata_blob(subkey: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(subkey));
    let mut nonce = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce);

    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("Metadata encryption failed"))?;

    let mut out = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a metadata/index blob encrypted by `encrypt_metadata_blob`.
pub fn decrypt_metadata_blob(subkey: &[u8; 32], aad: &[u8], framed: &[u8]) -> Result<Vec<u8>> {
    if framed.len() < NONCE_SIZE + TAG_SIZE {
        return Err(anyhow!("Encrypted metadata blob is truncated"));
    }
    let (nonce, ciphertext) = framed.split_at(NONCE_SIZE);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(subkey));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("Metadata decryption failed (authentication tag mismatch)"))
}

/// Build the 24-byte Associated Data (`FileID (16B) || uint64_le(chunk_index) (8B)`) for a file chunk.
#[inline]
pub fn build_chunk_aad(file_id: &FileId, chunk_index: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(file_id);
    aad[16..24].copy_from_slice(&chunk_index.to_le_bytes());
    aad
}

/// Compute the total encrypted stream size for a given plaintext file size using checked arithmetic.
/// Returns `Err` if the resulting encrypted byte length would overflow `u64`.
pub fn checked_encrypted_stream_size(plaintext_size: u64) -> Result<u64> {
    if plaintext_size == 0 {
        return Ok(0);
    }
    let full_chunks = plaintext_size / (CHUNK_PLAINTEXT_SIZE as u64);
    let remainder = plaintext_size % (CHUNK_PLAINTEXT_SIZE as u64);
    let full_bytes = full_chunks
        .checked_mul(CHUNK_FRAME_SIZE as u64)
        .ok_or_else(|| {
            anyhow!(
                "Encrypted stream size overflow for plaintext_size={plaintext_size}"
            )
        })?;
    let rem_bytes = if remainder > 0 {
        (NONCE_SIZE as u64)
            .checked_add(remainder)
            .and_then(|v| v.checked_add(TAG_SIZE as u64))
            .ok_or_else(|| {
                anyhow!(
                    "Encrypted remainder frame size overflow for plaintext_size={plaintext_size}"
                )
            })?
    } else {
        0
    };
    full_bytes.checked_add(rem_bytes).ok_or_else(|| {
        anyhow!("Encrypted stream size overflow for plaintext_size={plaintext_size}")
    })
}

/// Compute the total encrypted stream size for a given plaintext file size, returning `None` on `u64` overflow.
pub fn encrypted_stream_size(plaintext_size: u64) -> Option<u64> {
    checked_encrypted_stream_size(plaintext_size).ok()
}

/// Validate that `stream_encrypted_len` is structurally valid for a chunked AEAD stream.
/// Every non-empty frame must contain at least 1 byte of plaintext (`> NONCE_SIZE + TAG_SIZE`).
pub fn validate_encrypted_stream_len(stream_encrypted_len: u64) -> Result<()> {
    if stream_encrypted_len == 0 {
        return Ok(());
    }
    let rem = stream_encrypted_len % (CHUNK_FRAME_SIZE as u64);
    if rem != 0 && rem <= (NONCE_SIZE + TAG_SIZE) as u64 {
        return Err(anyhow!(
            "Corrupted encrypted stream length {stream_encrypted_len}: trailing frame of {rem} bytes cannot hold nonce + tag + payload"
        ));
    }
    Ok(())
}

/// Stream-encrypt a plaintext `Read` into 64 KiB `XChaCha20-Poly1305` framed chunks,
/// returning `(encrypted_byte_len, plaintext_byte_len, blake3_hash_hex)`.
pub fn encrypt_file_stream<R: Read, W: Write>(
    master_key: &MasterKey,
    file_id: &FileId,
    mut reader: R,
    mut writer: W,
) -> Result<(u64, u64, String)> {
    let mut key = master_key.file_content_key(file_id);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    key.zeroize();
    let mut hasher = blake3::Hasher::new();

    let mut plain_buf = vec![0u8; CHUNK_PLAINTEXT_SIZE];
    let mut chunk_index: u64 = 0;
    let mut total_plain: u64 = 0;
    let mut total_enc: u64 = 0;

    loop {
        let mut filled = 0;
        while filled < CHUNK_PLAINTEXT_SIZE {
            let n = reader.read(&mut plain_buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }

        let chunk_slice = &plain_buf[..filled];
        hasher.update(chunk_slice);
        total_plain += filled as u64;

        let mut nonce = [0u8; NONCE_SIZE];
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad = build_chunk_aad(file_id, chunk_index);

        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: chunk_slice,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("Chunk encryption failed at chunk {chunk_index}"))?;

        writer.write_all(&nonce)?;
        writer.write_all(&ciphertext)?;
        total_enc += (NONCE_SIZE + ciphertext.len()) as u64;
        chunk_index += 1;
    }

    plain_buf.zeroize();
    let hash_hex = hasher.finalize().to_hex().to_string();
    Ok((total_enc, total_plain, hash_hex))
}

/// Decrypt a single 64 KiB (or final partial) chunk at `chunk_index` from a seekable reader
/// where the encrypted file stream starts at `stream_base_offset` and has length `stream_encrypted_len`.
pub fn decrypt_single_chunk_at<RS: Read + Seek>(
    master_key: &MasterKey,
    file_id: &FileId,
    reader: &mut RS,
    stream_base_offset: u64,
    stream_encrypted_len: u64,
    chunk_index: u64,
) -> Result<Vec<u8>> {
    validate_encrypted_stream_len(stream_encrypted_len)?;
    if stream_encrypted_len == 0 {
        return Err(anyhow!(
            "Cannot decrypt chunk {chunk_index} from an empty encrypted stream"
        ));
    }

    let required_end = stream_base_offset
        .checked_add(stream_encrypted_len)
        .ok_or_else(|| anyhow!("Stream offset overflow"))?;
    let reader_len = reader.seek(SeekFrom::End(0))?;
    if reader_len < required_end {
        return Err(anyhow!(
            "Encrypted stream is truncated in reader: reader_len={reader_len} < required_end={required_end}"
        ));
    }

    let chunk_rel_offset = chunk_index
        .checked_mul(CHUNK_FRAME_SIZE as u64)
        .ok_or_else(|| anyhow!("Chunk offset overflow"))?;
    if chunk_rel_offset >= stream_encrypted_len {
        return Err(anyhow!(
            "Chunk index {chunk_index} is out of bounds for stream_encrypted_len={stream_encrypted_len}"
        ));
    }

    let remaining_enc = stream_encrypted_len - chunk_rel_offset;
    let frame_len = remaining_enc.min(CHUNK_FRAME_SIZE as u64) as usize;
    if frame_len <= NONCE_SIZE + TAG_SIZE {
        return Err(anyhow!(
            "Corrupted encrypted chunk frame at chunk {chunk_index} (frame_len={frame_len})"
        ));
    }

    reader.seek(SeekFrom::Start(stream_base_offset + chunk_rel_offset))?;
    let mut frame = vec![0u8; frame_len];
    reader.read_exact(&mut frame)?;

    decrypt_chunk_frame(master_key, file_id, chunk_index, &frame)
}

/// Decrypt and authenticate a single raw chunk frame slice (`nonce || ciphertext || tag`).
pub fn decrypt_chunk_frame(
    master_key: &MasterKey,
    file_id: &FileId,
    chunk_index: u64,
    frame: &[u8],
) -> Result<Vec<u8>> {
    if frame.len() <= NONCE_SIZE + TAG_SIZE {
        return Err(anyhow!(
            "Corrupted encrypted chunk frame at chunk {chunk_index} (frame_len={})",
            frame.len()
        ));
    }
    let (nonce, ciphertext) = frame.split_at(NONCE_SIZE);
    let aad = build_chunk_aad(file_id, chunk_index);
    let mut key = master_key.file_content_key(file_id);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    key.zeroize();

    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            anyhow!(
                "Chunk authentication failed for file_id={} at chunk_index={chunk_index}",
                hex::encode(file_id)
            )
        })
}

/// Random-access plaintext range read (`ratarmount` + `gocryptfs` core primitive).
pub fn decrypt_range_at<RS: Read + Seek>(
    master_key: &MasterKey,
    file_id: &FileId,
    reader: &mut RS,
    stream_base_offset: u64,
    stream_encrypted_len: u64,
    plaintext_size: u64,
    plaintext_offset: u64,
    length: usize,
) -> Result<Vec<u8>> {
    validate_encrypted_stream_len(stream_encrypted_len)?;
    let expected_enc_len = checked_encrypted_stream_size(plaintext_size)?;
    if stream_encrypted_len != expected_enc_len {
        return Err(anyhow!(
            "Encrypted stream length mismatch: stream_encrypted_len={stream_encrypted_len} != expected={expected_enc_len} for plaintext_size={plaintext_size}"
        ));
    }

    let required_end = stream_base_offset
        .checked_add(stream_encrypted_len)
        .ok_or_else(|| anyhow!("Stream offset overflow"))?;
    let reader_len = reader.seek(SeekFrom::End(0))?;
    if reader_len < required_end {
        return Err(anyhow!(
            "Encrypted stream is truncated in reader: reader_len={reader_len} < required_end={required_end}"
        ));
    }

    if plaintext_offset >= plaintext_size || length == 0 {
        return Ok(Vec::new());
    }

    let max_avail = (plaintext_size - plaintext_offset) as usize;
    let target_len = length.min(max_avail);

    let start_chunk = plaintext_offset / (CHUNK_PLAINTEXT_SIZE as u64);
    let end_byte_inclusive = plaintext_offset + (target_len as u64) - 1;
    let end_chunk = end_byte_inclusive / (CHUNK_PLAINTEXT_SIZE as u64);

    let mut out = Vec::with_capacity(target_len);

    for chunk_idx in start_chunk..=end_chunk {
        let mut plain_chunk = decrypt_single_chunk_at(
            master_key,
            file_id,
            reader,
            stream_base_offset,
            stream_encrypted_len,
            chunk_idx,
        )?;

        let chunk_plain_start = chunk_idx * (CHUNK_PLAINTEXT_SIZE as u64);
        let slice_start = if chunk_idx == start_chunk {
            (plaintext_offset - chunk_plain_start) as usize
        } else {
            0
        };

        let needed = target_len - out.len();
        let avail_in_chunk = plain_chunk.len().saturating_sub(slice_start);
        let take = needed.min(avail_in_chunk);

        out.extend_from_slice(&plain_chunk[slice_start..slice_start + take]);
        plain_chunk.zeroize();
    }

    Ok(out)
}
