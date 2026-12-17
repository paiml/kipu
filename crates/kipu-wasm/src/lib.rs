// SPDX-License-Identifier: Apache-2.0
//! Hashing for the browser uploader, compiled to WebAssembly.
//!
//! The uploader reads a file in slices and feeds each one here, so a file of any size is hashed
//! with a fixed amount of memory. BLAKE3 and SHA-256 are computed in the same pass, which is how
//! a push declares a file. The browser has no streaming SHA-256 and
//! no BLAKE3 at all, which is why this module exists.
//!
//! The exported functions form a small C interface: the page allocates a buffer in this module's
//! memory, copies a slice of the file into it and calls [`kipu_hash_update`]. This crate is the
//! one place in the project that uses `unsafe`, for exactly that pointer handling; a safe
//! interface over the same state is tested natively.

#![allow(unsafe_code)]

use std::cell::RefCell;

use blake3::Hasher as Blake3;
use sha2::{Digest as _, Sha256};

/// Bytes written by [`kipu_hash_finish`]: the 32-byte BLAKE3 digest, then the 32-byte SHA-256.
pub const OUTPUT_LEN: usize = 64;

/// Both hashers, advanced together.
struct Pair {
    blake3: Blake3,
    sha256: Sha256,
}

impl Pair {
    fn new() -> Self {
        Self {
            blake3: Blake3::new(),
            sha256: Sha256::new(),
        }
    }
}

thread_local! {
    static STATE: RefCell<Pair> = RefCell::new(Pair::new());
}

/// Start hashing a new file.
pub fn reset() {
    STATE.with(|state| *state.borrow_mut() = Pair::new());
}

/// Feed the next bytes of the file.
pub fn update(data: &[u8]) {
    STATE.with(|state| {
        let mut pair = state.borrow_mut();
        pair.blake3.update(data);
        pair.sha256.update(data);
    });
}

/// The BLAKE3 digest followed by the SHA-256 digest of everything fed since [`reset`].
#[must_use]
pub fn finish() -> [u8; OUTPUT_LEN] {
    STATE.with(|state| {
        let pair = state.borrow();
        let mut out = [0u8; OUTPUT_LEN];
        out[..32].copy_from_slice(pair.blake3.finalize().as_bytes());
        out[32..].copy_from_slice(&pair.sha256.clone().finalize());
        out
    })
}

/// Allocate `len` bytes in this module's memory and return their address. The caller owns them
/// until it passes the same address and length to [`kipu_free`].
#[unsafe(no_mangle)]
pub extern "C" fn kipu_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast::<u8>()
}

/// Release a buffer from [`kipu_alloc`].
///
/// # Safety
/// `pointer` and `len` must be exactly what one call to [`kipu_alloc`] returned and was given, and
/// the buffer must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kipu_free(pointer: *mut u8, len: usize) {
    // SAFETY: the caller promises the pair came from `kipu_alloc`, which made a boxed slice of
    // exactly `len` bytes.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(pointer, len)) });
}

/// Start hashing a new file.
#[unsafe(no_mangle)]
pub extern "C" fn kipu_hash_reset() {
    reset();
}

/// Feed `len` bytes at `pointer` to both hashers.
///
/// # Safety
/// `pointer` must address `len` readable bytes, such as a buffer from [`kipu_alloc`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kipu_hash_update(pointer: *const u8, len: usize) {
    // SAFETY: the caller promises `len` readable bytes at `pointer`.
    update(unsafe { std::slice::from_raw_parts(pointer, len) });
}

/// Write both digests, [`OUTPUT_LEN`] bytes, to `out`.
///
/// # Safety
/// `out` must address [`OUTPUT_LEN`] writable bytes, such as a buffer from [`kipu_alloc`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kipu_hash_finish(out: *mut u8) {
    let digests = finish();
    // SAFETY: the caller promises `OUTPUT_LEN` writable bytes at `out`.
    unsafe { std::ptr::copy_nonoverlapping(digests.as_ptr(), out, OUTPUT_LEN) };
}

#[cfg(test)]
mod tests;
