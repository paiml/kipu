// SPDX-License-Identifier: Apache-2.0
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use super::*;

/// A version 2 header with the given fields, padded to 64 bytes.
fn v2_header(flags: u16, tensors: u32, offset: u64, size: u32) -> Vec<u8> {
    let mut bytes = b"APR\0".to_vec();
    bytes.extend_from_slice(&[2, 0]);
    bytes.extend_from_slice(&flags.to_le_bytes());
    bytes.extend_from_slice(&tensors.to_le_bytes());
    bytes.extend_from_slice(&offset.to_le_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.resize(64, 0);
    bytes
}

/// A version 1 header with the given flag byte, padded to 32 bytes.
fn v1_header(flags: u8) -> Vec<u8> {
    let mut bytes = b"APRN".to_vec();
    bytes.extend_from_slice(&[1, 0]);
    bytes.resize(V1_FLAGS_AT, 0);
    bytes.push(flags);
    bytes.resize(V1_HEADER_LEN, 0);
    bytes
}

/// A metadata JSON text with the given body between the braces.
fn json_object(body: &str) -> Vec<u8> {
    format!("{{{body}}}").into_bytes()
}

/// A JSON array nested `depth` levels deep.
fn nested(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

#[test]
fn version_two_header_reads_version_and_tensor_count() {
    let header = parse_header(&v2_header(0, 339, 64, 100), 1000).expect("valid header");
    assert_eq!(header.version, (2, 0));
    assert_eq!(header.tensors, Some(339));
    assert_eq!(header.metadata, Some(64..164));
}

#[test]
fn version_two_minor_version_is_read_not_checked() {
    let mut bytes = v2_header(0, 1, 64, 10);
    bytes[5] = 7;
    let header = parse_header(&bytes, 1000).expect("valid header");
    assert_eq!(header.version, (2, 7));
}

#[test]
fn version_two_flags_are_read_one_at_a_time() {
    for (bit, flag) in V2_FLAGS {
        let header = parse_header(&v2_header(bit, 1, 64, 10), 1000).expect("valid header");
        assert_eq!(header.flags, [flag], "bit {bit:#06x}");
    }
}

#[test]
fn version_two_flags_outside_the_known_bits_are_ignored() {
    let header = parse_header(&v2_header(0x0400 | 0x0040, 1, 64, 10), 1000).expect("valid header");
    assert_eq!(header.flags, []);
}

#[test]
fn version_two_all_known_flags_together() {
    let header = parse_header(&v2_header(0x003c, 1, 64, 10), 1000).expect("valid header");
    let all = [
        AprFlag::Signed,
        AprFlag::Encrypted,
        AprFlag::Quantized,
        AprFlag::Sharded,
    ];
    assert_eq!(header.flags, all);
}

#[test]
fn version_one_flags_are_read_from_the_single_flag_byte() {
    let cases = [
        (0x01, AprFlag::Encrypted),
        (0x02, AprFlag::Signed),
        (0x20, AprFlag::Quantized),
    ];
    for (byte, flag) in cases {
        let header = parse_header(&v1_header(byte), 100).expect("valid header");
        assert_eq!(header.version, (1, 0));
        assert_eq!(header.flags, [flag], "byte {byte:#04x}");
        assert_eq!(header.tensors, None);
        assert_eq!(header.metadata, None);
    }
}

#[test]
fn version_one_ignores_version_two_bits_and_other_flags() {
    let header = parse_header(&v1_header(0x40 | 0x08 | 0x10), 100).expect("valid header");
    assert_eq!(header.flags, []);
}

#[test]
fn version_one_needs_its_full_32_bytes() {
    let bytes = v1_header(0x02);
    assert!(parse_header(&bytes[..V1_HEADER_LEN - 1], 100).is_none());
    assert!(parse_header(&bytes[..V1_HEADER_LEN], 100).is_some());
}

#[test]
fn unsupported_major_versions_are_refused() {
    let mut v2 = v2_header(0, 1, 64, 10);
    v2[4] = 3;
    assert!(parse_header(&v2, 1000).is_none());
    let mut v2_zero = v2_header(0, 1, 64, 10);
    v2_zero[4] = 0;
    assert!(parse_header(&v2_zero, 1000).is_none());
    let mut v1 = v1_header(0);
    v1[4] = 2;
    assert!(parse_header(&v1, 100).is_none());
}

#[test]
fn wrong_magic_is_refused() {
    let mut bytes = v2_header(0, 1, 64, 10);
    bytes[3] = b'X';
    assert!(parse_header(&bytes, 1000).is_none());
    assert!(parse_header(b"APRX", 1000).is_none());
    assert!(parse_header(b"", 1000).is_none());
}

#[test]
fn safetensors_and_text_files_are_refused() {
    let safetensors = [0x91, 0xed, 0, 0, 0, 0, 0, 0, b'{', b'}'];
    assert!(parse_header(&safetensors, 1000).is_none());
    assert!(parse_header(b"{\"name\": \"not a model\"}", 1000).is_none());
}

#[test]
fn every_truncated_version_two_header_is_refused() {
    let bytes = v2_header(0, 1, 64, 10);
    for len in 0..bytes.len() {
        assert!(parse_header(&bytes[..len], 1000).is_none(), "length {len}");
    }
    assert!(parse_header(&bytes, 1000).is_some());
}

#[test]
fn metadata_range_must_end_inside_the_file() {
    let exact = parse_header(&v2_header(0, 1, 64, 100), 164).expect("valid header");
    assert_eq!(exact.metadata, Some(64..164));
    let past_end = parse_header(&v2_header(0, 1, 64, 100), 163).expect("valid header");
    assert_eq!(past_end.metadata, None);
    assert_eq!(past_end.tensors, Some(1));
}

#[test]
fn metadata_offset_that_overflows_is_dropped() {
    let header = parse_header(&v2_header(0, 1, u64::MAX - 4, 10), u64::MAX).expect("valid header");
    assert_eq!(header.metadata, None);
    assert_eq!(header.tensors, Some(1));
}

#[test]
fn metadata_offset_beyond_the_file_is_dropped() {
    let header = parse_header(&v2_header(0, 1, 5000, 10), 1000).expect("valid header");
    assert_eq!(header.metadata, None);
}

#[test]
fn metadata_inside_the_header_is_dropped() {
    let header = parse_header(&v2_header(0, 1, 0, 10), 1000).expect("valid header");
    assert_eq!(header.metadata, None);
    let overlapping = parse_header(&v2_header(0, 1, 63, 10), 1000).expect("valid header");
    assert_eq!(overlapping.metadata, None);
    let at_header_end = parse_header(&v2_header(0, 1, 64, 10), 1000).expect("valid header");
    assert_eq!(at_header_end.metadata, Some(64..74));
}

#[test]
fn empty_metadata_section_is_dropped() {
    let header = parse_header(&v2_header(0, 1, 64, 0), 1000).expect("valid header");
    assert_eq!(header.metadata, None);
}

#[test]
fn metadata_larger_than_the_limit_is_dropped() {
    let limit = u32::try_from(MAX_METADATA).expect("limit fits in u32");
    let at_limit = parse_header(&v2_header(0, 1, 64, limit), u64::MAX / 2).expect("valid header");
    assert_eq!(at_limit.metadata, Some(64..64 + MAX_METADATA));
    let over = parse_header(&v2_header(0, 1, 64, limit + 1), u64::MAX / 2).expect("valid header");
    assert_eq!(over.metadata, None);
    let huge = parse_header(&v2_header(0, 1, 64, u32::MAX), u64::MAX / 2).expect("valid header");
    assert_eq!(huge.metadata, None);
}

#[test]
fn version_one_has_no_metadata_even_with_a_size_field() {
    let mut bytes = v1_header(0);
    bytes[8..12].copy_from_slice(&5_u32.to_le_bytes());
    bytes[12..20].copy_from_slice(&64_u64.to_le_bytes());
    let header = parse_header(&bytes, 1000).expect("valid header");
    assert_eq!(header.metadata, None);
}

/// The header of a real file has to be read from disk, so the test is ignored by default.
#[test]
#[ignore = "reads multi-gigabyte sample files from the aprender checkout"]
fn real_sample_files_parse() {
    let samples = [
        "/home/alfredo/code/aprender/qwen2.5-1.5b-instruct-q4_k_m.apr",
        "/home/alfredo/code/aprender/qwen2.5-1.5B-instruct.apr",
    ];
    for path in samples {
        let (header, metadata) = read_sample(path);
        println!("{path}\n  header: {header:?}\n  metadata: {metadata:?}");
        assert_eq!(header.version, (2, 0));
        assert_eq!(header.tensors, Some(339));
        let metadata = metadata.expect("metadata parses");
        assert_eq!(metadata.architecture.as_deref(), Some("qwen2"));
        assert_eq!(metadata.layers, Some(28));
        assert_eq!(metadata.vocab_size, Some(151_936));
    }
}

/// Read the header and the metadata of a sample file, as the loader does: ranged reads only.
fn read_sample(path: &str) -> (AprHeader, Option<AprMetadata>) {
    let mut file = File::open(path).expect("sample file is present");
    let file_size = file.metadata().expect("file metadata").len();
    let mut first = Vec::new();
    (&mut file)
        .take(HEADER_LEN)
        .read_to_end(&mut first)
        .expect("header bytes");
    let header = parse_header(&first, file_size).expect("valid header");
    let metadata = header.metadata.clone().and_then(|range| {
        let size = usize::try_from(range.end - range.start).ok()?;
        file.seek(SeekFrom::Start(range.start)).ok()?;
        let mut json = vec![0; size];
        file.read_exact(&mut json).ok()?;
        parse_metadata(&json)
    });
    (header, metadata)
}

#[test]
fn metadata_reads_the_shown_fields() {
    let json = json_object(
        r#""name": "tiny", "description": "A small model", "author": "Someone",
            "license": "apache-2.0", "version": "1.0.0", "model_type": "qwen2",
            "architecture": "qwen2", "quantization": "Q4_K", "param_count": 1777088000,
            "num_layers": 28, "hidden_size": 1536, "max_position_embeddings": 32768,
            "vocab_size": 151936, "tokenizer.merges": ["a"], "unknown": {"deep": [1, 2]}"#,
    );
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.name.as_deref(), Some("tiny"));
    assert_eq!(metadata.description.as_deref(), Some("A small model"));
    assert_eq!(metadata.author.as_deref(), Some("Someone"));
    assert_eq!(metadata.license.as_deref(), Some("apache-2.0"));
    assert_eq!(metadata.version.as_deref(), Some("1.0.0"));
    assert_eq!(metadata.model_type.as_deref(), Some("qwen2"));
    assert_eq!(metadata.architecture.as_deref(), Some("qwen2"));
    assert_eq!(metadata.quantization.as_deref(), Some("Q4_K"));
    assert_eq!(metadata.parameters, Some(1_777_088_000));
    assert_eq!(metadata.layers, Some(28));
    assert_eq!(metadata.hidden_size, Some(1536));
    assert_eq!(metadata.context_length, Some(32768));
    assert_eq!(metadata.vocab_size, Some(151_936));
}

#[test]
fn short_key_names_are_read_too() {
    let json = json_object(r#""parameters": 7, "layers": 3, "context_length": 4096"#);
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.parameters, Some(7));
    assert_eq!(metadata.layers, Some(3));
    assert_eq!(metadata.context_length, Some(4096));
}

#[test]
fn quantization_object_gives_its_type_name() {
    let json = json_object(r#""quantization": {"quant_type": "int4", "bits": 4}"#);
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.quantization.as_deref(), Some("int4"));
    let without_name = json_object(r#""quantization": {"bits": 4}"#);
    assert_eq!(
        parse_metadata(&without_name).expect("valid").quantization,
        None
    );
}

#[test]
fn null_fields_are_absent() {
    let json = json_object(r#""name": null, "param_count": null, "param_count": 9"#);
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.name, None);
    assert_eq!(metadata.parameters, Some(9));
}

#[test]
fn field_of_the_wrong_type_is_none_and_others_are_kept() {
    let json = json_object(
        r#""name": 42, "description": ["a"], "author": "kept", "layers": "28",
            "hidden_size": -1, "vocab_size": 1.5, "quantization": 4, "version": true"#,
    );
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.name, None);
    assert_eq!(metadata.description, None);
    assert_eq!(metadata.author.as_deref(), Some("kept"));
    assert_eq!(metadata.layers, None);
    assert_eq!(metadata.hidden_size, None);
    assert_eq!(metadata.vocab_size, None);
    assert_eq!(metadata.quantization, None);
    assert_eq!(metadata.version, None);
}

#[test]
fn repeated_key_keeps_its_last_value() {
    let json = json_object(r#""name": "first", "name": "second", "layers": 1, "layers": 2"#);
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.name.as_deref(), Some("second"));
    assert_eq!(metadata.layers, Some(2));
}

#[test]
fn text_is_cut_to_500_characters_not_bytes() {
    let long: String = "é".repeat(600);
    let json = json_object(&format!("\"name\": \"{long}\""));
    let metadata = parse_metadata(&json).expect("valid metadata");
    let name = metadata.name.expect("name present");
    assert_eq!(name.chars().count(), TEXT_CHARS);
    assert!(long.starts_with(&name));
}

#[test]
fn nesting_bomb_in_an_unwanted_key_is_skipped_without_a_panic() {
    let json = json_object(&format!(
        "\"name\": \"kept\", \"junk\": {}",
        nested(100_000)
    ));
    let metadata = parse_metadata(&json).expect("skipped value still parses");
    assert_eq!(metadata.name.as_deref(), Some("kept"));
}

#[test]
fn nesting_bomb_in_a_wanted_key_is_refused_without_a_panic() {
    let json = json_object(&format!("\"name\": {}", nested(100_000)));
    assert_eq!(parse_metadata(&json), None);
}

#[test]
fn moderate_nesting_in_an_unwanted_key_is_skipped() {
    let json = json_object(&format!("\"name\": \"kept\", \"junk\": {}", nested(100)));
    let metadata = parse_metadata(&json).expect("valid metadata");
    assert_eq!(metadata.name.as_deref(), Some("kept"));
}

#[test]
fn metadata_that_is_not_one_object_is_refused() {
    for text in [
        "[]",
        "\"text\"",
        "42",
        "null",
        "",
        "{",
        "{\"name\": \"x\"} trailing",
    ] {
        assert_eq!(parse_metadata(text.as_bytes()), None, "{text}");
    }
    assert_eq!(
        parse_metadata(b"{\"name\": \"x\"\n}\n"),
        Some(AprMetadata {
            name: Some("x".to_owned()),
            ..AprMetadata::default()
        })
    );
}

#[test]
fn metadata_larger_than_the_limit_is_refused() {
    let mut json = b"{\"name\": \"x\"".to_vec();
    json.resize(usize::try_from(MAX_METADATA).expect("fits") + 1, b' ');
    json.push(b'}');
    assert_eq!(parse_metadata(&json), None);
}

#[test]
fn metadata_of_nothing_wanted_is_an_empty_record() {
    assert_eq!(parse_metadata(b"{}"), Some(AprMetadata::default()));
}
