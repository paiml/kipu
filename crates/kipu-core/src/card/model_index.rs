// SPDX-License-Identifier: Apache-2.0
//! The `model-index` key of a card: evaluation results, flattened to one row per metric.

use saphyr::MarkedYaml;

use super::yaml::{entry, field_warning, first_text, plain_entries, plain_sequence, Source};
use super::{
    EvalResult, MODEL_INDEX, REASON_METRIC, REASON_METRICS, REASON_METRIC_MISSING, REASON_MODEL,
    REASON_MODEL_LIST, REASON_PART, REASON_RESULT, REASON_RESULTS, REASON_RESULT_LIMIT,
    RESULT_LIMIT,
};

/// Accumulates evaluation results from `model-index` and the first problem met.
#[derive(Debug, Default)]
struct IndexScan {
    results: Vec<EvalResult>,
    problem: Option<&'static str>,
}

impl IndexScan {
    fn fail(&mut self, reason: &'static str) {
        self.problem.get_or_insert(reason);
    }

    fn push(&mut self, result: EvalResult) {
        if self.results.len() < RESULT_LIMIT {
            self.results.push(result);
        } else {
            self.fail(REASON_RESULT_LIMIT);
        }
    }
}

/// Flattens `model-index` into one `EvalResult` per metric, with one warning at most.
pub(super) fn read_model_index(
    src: &Source<'_>,
    node: &MarkedYaml<'_>,
    warnings: &mut Vec<String>,
) -> Vec<EvalResult> {
    let mut scan = IndexScan::default();
    scan_models(src, node, &mut scan);
    if let Some(reason) = scan.problem {
        warnings.push(field_warning(MODEL_INDEX, reason));
    }
    scan.results
}

fn scan_models(src: &Source<'_>, node: &MarkedYaml<'_>, scan: &mut IndexScan) {
    let Some(models) = plain_sequence(src, node) else {
        return scan.fail(REASON_MODEL_LIST);
    };
    for model in models {
        scan_model(src, model, scan);
    }
}

fn scan_model(src: &Source<'_>, model: &MarkedYaml<'_>, scan: &mut IndexScan) {
    let Some(entries) = plain_entries(src, model) else {
        return scan.fail(REASON_MODEL);
    };
    let Some(results) = entry(src, &entries, "results") else {
        return;
    };
    let Some(results) = plain_sequence(src, results) else {
        return scan.fail(REASON_RESULTS);
    };
    for result in results {
        scan_result(src, result, scan);
    }
}

fn scan_result(src: &Source<'_>, result: &MarkedYaml<'_>, scan: &mut IndexScan) {
    let Some(entries) = plain_entries(src, result) else {
        return scan.fail(REASON_RESULT);
    };
    let task = named_text(src, &entries, "task", scan);
    let dataset = named_text(src, &entries, "dataset", scan);
    let Some(metrics) = entry(src, &entries, "metrics") else {
        return;
    };
    let Some(metrics) = plain_sequence(src, metrics) else {
        return scan.fail(REASON_METRICS);
    };
    for metric in metrics {
        scan_metric(src, metric, &task, &dataset, scan);
    }
}

/// The `name` (else `type`) of a `task` or `dataset` mapping. Missing gives an empty string.
fn named_text(
    src: &Source<'_>,
    entries: &[(&MarkedYaml<'_>, &MarkedYaml<'_>)],
    parent: &str,
    scan: &mut IndexScan,
) -> String {
    let Some(node) = entry(src, entries, parent) else {
        return String::new();
    };
    let Some(inner) = plain_entries(src, node) else {
        scan.fail(REASON_PART);
        return String::new();
    };
    text_or_fail(src, &inner, &["name", "type"], scan).unwrap_or_default()
}

fn scan_metric(
    src: &Source<'_>,
    metric: &MarkedYaml<'_>,
    task: &str,
    dataset: &str,
    scan: &mut IndexScan,
) {
    let Some(entries) = plain_entries(src, metric) else {
        return scan.fail(REASON_METRIC);
    };
    let metric_name = text_or_fail(src, &entries, &["type", "name"], scan);
    let value = text_or_fail(src, &entries, &["value"], scan);
    match (metric_name, value) {
        (Some(metric), Some(value)) => scan.push(EvalResult {
            task: task.to_string(),
            dataset: dataset.to_string(),
            metric,
            value,
        }),
        _ => scan.fail(REASON_METRIC_MISSING),
    }
}

/// Like `first_text`, but a bad value records a warning in `scan` and yields `None`.
fn text_or_fail(
    src: &Source<'_>,
    entries: &[(&MarkedYaml<'_>, &MarkedYaml<'_>)],
    names: &[&str],
    scan: &mut IndexScan,
) -> Option<String> {
    match first_text(src, entries, names) {
        Ok(text) => text,
        Err(reason) => {
            scan.fail(reason);
            None
        }
    }
}
