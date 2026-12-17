// SPDX-License-Identifier: Apache-2.0
//! The hashers agree with the reference implementations whatever the slicing, and the C interface
//! gives the same answers as the safe one.

use sha2::Sha256;

use super::*;

fn sample(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 7 + i / 13) % 256).unwrap_or(0))
        .collect()
}

fn expected(data: &[u8]) -> [u8; OUTPUT_LEN] {
    let mut out = [0u8; OUTPUT_LEN];
    out[..32].copy_from_slice(blake3::hash(data).as_bytes());
    out[32..].copy_from_slice(&Sha256::digest(data));
    out
}

fn hash_in_slices(data: &[u8], slice: usize) -> [u8; OUTPUT_LEN] {
    reset();
    for part in data.chunks(slice.max(1)) {
        update(part);
    }
    finish()
}

#[test]
fn matches_the_reference_hashes_for_any_slicing() {
    for len in [0usize, 1, 63, 64, 65, 1023, 1024, 1025, 70_000] {
        let data = sample(len);
        for slice in [1usize, 7, 64, 1000, 65_536, len.max(1)] {
            assert_eq!(
                hash_in_slices(&data, slice),
                expected(&data),
                "{len} bytes in {slice}"
            );
        }
    }
}

#[test]
fn the_empty_file_has_the_known_digests() {
    reset();
    let out = finish();
    assert_eq!(
        hex::encode(&out[..32]),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );
    assert_eq!(
        hex::encode(&out[32..]),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn reset_starts_a_new_file() {
    update(b"leftover from another file");
    reset();
    update(b"abc");
    assert_eq!(finish(), expected(b"abc"));
}

#[test]
fn finish_does_not_disturb_the_running_state() {
    reset();
    update(b"ab");
    let _ = finish();
    update(b"c");
    assert_eq!(finish(), expected(b"abc"));
}

#[test]
fn the_c_interface_agrees_with_the_safe_one() {
    let data = sample(5000);
    let input = kipu_alloc(data.len());
    let output = kipu_alloc(OUTPUT_LEN);
    // SAFETY: both buffers come from `kipu_alloc` with the lengths used here, and are freed once.
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), input, data.len());
        kipu_hash_reset();
        kipu_hash_update(input, data.len());
        kipu_hash_finish(output);
        let got = std::slice::from_raw_parts(output, OUTPUT_LEN).to_vec();
        kipu_free(input, data.len());
        kipu_free(output, OUTPUT_LEN);
        assert_eq!(got, expected(&data));
    }
}
