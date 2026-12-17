// SPDX-License-Identifier: Apache-2.0
use proptest::prelude::*;
use serde_json::{json, Value};

use super::*;

fn header(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn one_tensor(entry: &Value) -> Value {
    json!({ "t": entry })
}

fn summary(tensors: usize, parameters: u64, dtypes: &[&str]) -> TensorSummary {
    TensorSummary {
        tensors,
        parameters,
        dtypes: dtypes.iter().map(|name| (*name).to_owned()).collect(),
    }
}

#[test]
fn known_extensions_map_to_their_formats() {
    let cases = [
        ("model.safetensors", FileFormat::Safetensors),
        ("dir/weights.gguf", FileFormat::Gguf),
        ("graph.onnx", FileFormat::Onnx),
        ("model.apr", FileFormat::Apr),
        ("a.pt", FileFormat::PyTorchCheckpoint),
        ("a.pth", FileFormat::PyTorchCheckpoint),
        ("a.ckpt", FileFormat::PyTorchCheckpoint),
        ("a.pkl", FileFormat::Pickle),
        ("a.pickle", FileFormat::Pickle),
        ("a.joblib", FileFormat::Pickle),
    ];
    for (path, expected) in cases {
        assert_eq!(detect(path), expected, "{path}");
    }
}

#[test]
fn extension_match_ignores_case() {
    assert_eq!(detect("MODEL.SAFETENSORS"), FileFormat::Safetensors);
    assert_eq!(detect("Weights.GGUF"), FileFormat::Gguf);
    assert_eq!(detect("Checkpoint.Pth"), FileFormat::PyTorchCheckpoint);
}

#[test]
fn pytorch_bin_files_are_detected_only_by_name() {
    let cases = [
        "pytorch_model.bin",
        "pytorch_model-00001-of-00002.bin",
        "PyTorch_Model-00002-OF-00002.BIN",
        "nested/dir/pytorch_model.bin",
    ];
    for path in cases {
        assert_eq!(detect(path), FileFormat::PyTorchCheckpoint, "{path}");
    }
}

#[test]
fn unrelated_bin_files_are_other() {
    let cases = [
        "model.bin",
        "mypytorch_model.bin",
        "pytorch_model.bin.gz",
        "pytorch_model.bak",
    ];
    for path in cases {
        assert_eq!(detect(path), FileFormat::Other, "{path}");
    }
}

#[test]
fn only_the_final_path_segment_counts() {
    assert_eq!(detect("models.pkl/readme.txt"), FileFormat::Other);
    assert_eq!(detect("data.pkl/"), FileFormat::Other);
    assert_eq!(detect("weights/gguf/config"), FileFormat::Other);
    assert_eq!(detect("dir.safetensors/notes"), FileFormat::Other);
}

#[test]
fn missing_or_unknown_extensions_are_other() {
    let cases = [
        "README",
        "",
        "dir/",
        "weights.safetensors.bak",
        "archive.tar.gz",
    ];
    for path in cases {
        assert_eq!(detect(path), FileFormat::Other, "{path:?}");
    }
}

#[test]
fn labels_and_code_execution_flags() {
    let cases = [
        (FileFormat::Safetensors, "safetensors", false),
        (FileFormat::Gguf, "GGUF", false),
        (FileFormat::Onnx, "ONNX", false),
        (FileFormat::PyTorchCheckpoint, "PyTorch checkpoint", true),
        (FileFormat::Pickle, "pickle", true),
        (FileFormat::Apr, "APR", false),
        (FileFormat::Other, "other", false),
    ];
    for (format, label, runs_code) in cases {
        assert_eq!(format.label(), label);
        assert_eq!(format.executes_code_on_load(), runs_code, "{label}");
    }
}

#[test]
fn header_length_needs_eight_bytes() {
    assert_eq!(safetensors_header_len(&[]), None);
    assert_eq!(safetensors_header_len(&[1, 0, 0, 0, 0, 0, 0]), None);
}

#[test]
fn header_length_rejects_zero_and_oversized() {
    assert_eq!(safetensors_header_len(&0_u64.to_le_bytes()), None);
    assert_eq!(safetensors_header_len(&u64::MAX.to_le_bytes()), None);
    let over = (SAFETENSORS_MAX_HEADER + 1).to_le_bytes();
    assert_eq!(safetensors_header_len(&over), None);
}

#[test]
fn header_length_accepts_the_limit_and_one() {
    assert_eq!(safetensors_header_len(&1_u64.to_le_bytes()), Some(1));
    let limit = SAFETENSORS_MAX_HEADER.to_le_bytes();
    assert_eq!(safetensors_header_len(&limit), Some(SAFETENSORS_MAX_HEADER));
}

#[test]
fn header_length_reads_little_endian_and_ignores_trailing_bytes() {
    let mut bytes = 300_u64.to_le_bytes().to_vec();
    bytes.extend_from_slice(b"{\"x\":1}");
    assert_eq!(safetensors_header_len(&bytes), Some(300));
    assert_eq!(
        safetensors_header_len(&[0x2c, 0x01, 0, 0, 0, 0, 0, 0]),
        Some(300)
    );
}

#[test]
fn summarizes_a_real_shaped_header() {
    let value = json!({
        "__metadata__": {"format": "pt"},
        "embed.weight": {"dtype": "F16", "shape": [4, 3], "data_offsets": [0, 24]},
        "norm.bias": {"dtype": "F32", "shape": [3], "data_offsets": [24, 36]},
        "norm.weight": {"dtype": "F16", "shape": [2, 2, 2], "data_offsets": [36, 52]},
    });
    let got = summarize_safetensors(&header(&value));
    assert_eq!(got, Some(summary(3, 12 + 3 + 8, &["F16", "F32"])));
}

#[test]
fn metadata_key_is_not_counted_even_when_odd() {
    let value = json!({"__metadata__": 7});
    assert_eq!(
        summarize_safetensors(&header(&value)),
        Some(summary(0, 0, &[]))
    );
}

#[test]
fn empty_headers_have_no_tensors() {
    assert_eq!(summarize_safetensors(b"{}"), Some(summary(0, 0, &[])));
    let metadata_only = json!({"__metadata__": {}});
    assert_eq!(
        summarize_safetensors(&header(&metadata_only)),
        Some(summary(0, 0, &[]))
    );
}

#[test]
fn scalar_tensor_has_one_element() {
    let value = one_tensor(&json!({"dtype": "F64", "shape": [], "data_offsets": [0, 8]}));
    assert_eq!(
        summarize_safetensors(&header(&value)),
        Some(summary(1, 1, &["F64"]))
    );
}

#[test]
fn zero_sized_dimension_gives_zero_elements() {
    let value = one_tensor(&json!({"dtype": "U8", "shape": [0, 5], "data_offsets": [0, 0]}));
    assert_eq!(
        summarize_safetensors(&header(&value)),
        Some(summary(1, 0, &["U8"]))
    );
}

#[test]
fn product_overflow_is_none() {
    let value = one_tensor(&json!({
        "dtype": "F32",
        "shape": [u64::MAX, 2],
        "data_offsets": [0, 8],
    }));
    assert_eq!(summarize_safetensors(&header(&value)), None);
}

#[test]
fn parameter_total_saturates_instead_of_failing() {
    let value = json!({
        "a": {"dtype": "F32", "shape": [u64::MAX], "data_offsets": [0, 1]},
        "b": {"dtype": "F32", "shape": [u64::MAX], "data_offsets": [1, 2]},
    });
    let got = summarize_safetensors(&header(&value));
    assert_eq!(got, Some(summary(2, u64::MAX, &["F32"])));
}

#[test]
fn malformed_tensor_entries_are_rejected() {
    let cases = [
        json!({"dtype": "F32", "shape": 4, "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": {}, "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": "4", "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": [-1, 2], "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": [1.5], "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": ["4"], "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": [null], "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": [[2]], "data_offsets": [0, 16]}),
        json!({"dtype": 16, "shape": [2], "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "shape": [2]}),
        json!({"shape": [2], "data_offsets": [0, 16]}),
        json!({"dtype": "F32", "data_offsets": [0, 16]}),
        json!([2]),
        json!(3),
    ];
    for entry in cases {
        let value = one_tensor(&entry);
        assert_eq!(summarize_safetensors(&header(&value)), None, "{entry}");
    }
}

#[test]
fn one_malformed_tensor_rejects_the_whole_header() {
    let value = json!({
        "good": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
        "bad": {"dtype": "F32", "shape": [-2], "data_offsets": [8, 16]},
    });
    assert_eq!(summarize_safetensors(&header(&value)), None);
}

#[test]
fn non_object_headers_are_rejected() {
    let inputs: [&[u8]; 6] = [b"[]", b"null", b"\"text\"", b"{", b"", b"3"];
    for input in inputs {
        assert_eq!(summarize_safetensors(input), None, "{input:?}");
    }
}

#[test]
fn merge_adds_counts_and_unions_dtypes() {
    let mut total = summary(2, 10, &["F32", "F16"]);
    merge(&mut total, &summary(1, 5, &["BF16", "F32"]));
    assert_eq!(total, summary(3, 15, &["BF16", "F16", "F32"]));
}

#[test]
fn merge_with_default_is_identity() {
    let part = summary(4, 9, &["I8"]);
    let mut total = TensorSummary::default();
    merge(&mut total, &part);
    assert_eq!(total, part);
    merge(&mut total, &TensorSummary::default());
    assert_eq!(total, part);
}

#[test]
fn merge_saturates_counts() {
    let mut total = summary(usize::MAX, u64::MAX, &[]);
    merge(&mut total, &summary(1, 1, &["F32"]));
    assert_eq!(total, summary(usize::MAX, u64::MAX, &["F32"]));
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in any::<Vec<u8>>()) {
        let _ = safetensors_header_len(&bytes);
        let _ = summarize_safetensors(&bytes);
    }

    #[test]
    fn header_length_is_always_within_the_limit(bytes in any::<Vec<u8>>()) {
        if let Some(len) = safetensors_header_len(&bytes) {
            prop_assert!((1..=SAFETENSORS_MAX_HEADER).contains(&len));
        }
    }

    #[test]
    fn arbitrary_paths_never_panic(path in any::<String>()) {
        let _ = detect(&path);
    }

    #[test]
    fn merged_dtypes_are_sorted_and_unique(
        left in prop::collection::vec("[A-Z][0-9]{0,2}", 0..8),
        right in prop::collection::vec("[A-Z][0-9]{0,2}", 0..8),
    ) {
        let mut total = TensorSummary { tensors: 0, parameters: 0, dtypes: left };
        let part = TensorSummary { tensors: 0, parameters: 0, dtypes: right };
        merge(&mut total, &part);
        let mut expected = total.dtypes.clone();
        expected.sort();
        expected.dedup();
        prop_assert_eq!(total.dtypes, expected);
    }
}
