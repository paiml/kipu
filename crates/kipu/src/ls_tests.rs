// SPDX-License-Identifier: Apache-2.0
//! Tests for `kipu ls`: the grammar of its options, the listing they describe, paging up to the
//! limit, and the rows of the model table.

use std::cell::RefCell;
use std::future::{ready, Ready};

use clap::error::ErrorKind;
use clap::Parser;
use kipu_client::{ClientError, ModelSearch};
use kipu_core::wire::{ModelList, ModelSummary};

use crate::cli::{Cli, Command, LsArgs, RemoteCommand, SortArg};
use crate::commands::{model_row, walk_models, Listing};
use crate::output;

/// Options that only make sense for a listing of models.
const LISTING_OPTIONS: [(&str, &str); 7] = [
    ("--search", "resnet"),
    ("--task", "image-classification"),
    ("--library", "torch"),
    ("--license", "mit"),
    ("--owner", "ada"),
    ("--sort", "updated"),
    ("--limit", "3"),
];

/// Parse the arguments that follow `kipu ls`.
fn ls_args(options: &[&str]) -> Result<LsArgs, clap::Error> {
    let argv = ["kipu", "ls"].into_iter().chain(options.iter().copied());
    match Cli::try_parse_from(argv)?.command {
        Command::Remote(RemoteCommand::Ls(ls)) => Ok(ls),
        other => panic!("expected ls, got {other:?}"),
    }
}

fn model(namespace: &str, name: &str) -> ModelSummary {
    ModelSummary {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        visibility: "public".to_owned(),
        default_branch: "main".to_owned(),
        head: None,
        updated_at: None,
        bytes: None,
    }
}

fn page(names: &[&str], next: Option<&str>) -> ModelList {
    ModelList {
        models: names.iter().map(|name| model("ada", name)).collect(),
        next_cursor: next.map(str::to_owned),
        total: None,
    }
}

/// Three pages of seven models, with the cursors `1` and `2` between them.
fn three_pages() -> [ModelList; 3] {
    [
        page(&["a", "b", "c"], Some("1")),
        page(&["d", "e", "f"], Some("2")),
        page(&["g"], None),
    ]
}

/// Walk `pages` with the given limit and page size. Returns the names shown and the row counts
/// the client asked for, one per request.
async fn walk(pages: &[ModelList], limit: Option<u32>, page_size: u32) -> (Vec<String>, Vec<u32>) {
    let asked = RefCell::new(Vec::new());
    let shown = RefCell::new(Vec::new());
    let fetch = |cursor: Option<String>, count: u32| -> Ready<Result<ModelList, ClientError>> {
        asked.borrow_mut().push(count);
        let index = cursor.and_then(|c| c.parse::<usize>().ok()).unwrap_or(0);
        ready(Ok(pages[index].clone()))
    };
    let show = |model: &ModelSummary| shown.borrow_mut().push(model.name.clone());
    walk_models(limit, page_size, fetch, show)
        .await
        .expect("walk");
    (shown.into_inner(), asked.into_inner())
}

#[test]
fn plain_ls_takes_no_options_and_lists_every_model() {
    let ls = ls_args(&[]).expect("plain ls");
    assert!(ls.target.is_none());
    assert_eq!(Listing::from_args(&ls), Listing::default());
}

#[test]
fn ls_with_a_model_name_still_lists_its_files() {
    let ls = ls_args(&["ada/resnet@v2"]).expect("ls with a name");
    let target = ls.target.expect("a target");
    assert_eq!(target.repo.namespace, "ada");
    assert_eq!(target.repo.name, "resnet");
    assert_eq!(target.revision.as_deref(), Some("v2"));
}

#[test]
fn filters_sort_and_limit_parse_together_without_a_name() {
    let ls = ls_args(&[
        "--search",
        "res net",
        "--task",
        "image",
        "--library",
        "torch",
        "--license",
        "mit",
        "--owner",
        "ada",
        "--sort",
        "size",
        "--limit",
        "5",
    ])
    .expect("listing options");
    assert_eq!(ls.search.as_deref(), Some("res net"));
    assert_eq!(ls.task.as_deref(), Some("image"));
    assert_eq!(ls.library.as_deref(), Some("torch"));
    assert_eq!(ls.license.as_deref(), Some("mit"));
    assert_eq!(ls.owner.as_deref(), Some("ada"));
    assert_eq!(ls.sort, Some(SortArg::Size));
    assert_eq!(ls.limit, Some(5));
}

#[test]
fn each_listing_option_is_refused_next_to_a_model_name_in_either_order() {
    for (flag, value) in LISTING_OPTIONS {
        let before = ls_args(&[flag, value, "ada/resnet"]);
        let after = ls_args(&["ada/resnet", flag, value]);
        for result in [before, after] {
            let err = result.expect_err(flag);
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict, "{flag}: {err}");
            assert!(err.to_string().contains("cannot be used with"), "{err}");
        }
    }
}

#[test]
fn an_unknown_sort_order_and_a_zero_limit_are_refused() {
    assert!(ls_args(&["--sort", "popularity"]).is_err());
    assert!(ls_args(&["--limit", "0"]).is_err());
    assert!(ls_args(&["--limit", "many"]).is_err());
}

#[test]
fn sort_keywords_are_the_server_words() {
    assert_eq!(SortArg::Name.keyword(), "name");
    assert_eq!(SortArg::Updated.keyword(), "updated");
    assert_eq!(SortArg::Size.keyword(), "size");
}

#[test]
fn filter_text_reaches_the_search_exactly_as_typed() {
    let hostile = "a&b=c d+e#f%g/h?";
    let ls = ls_args(&["--search", hostile]).expect("hostile text");
    let listing = Listing::from_args(&ls);
    assert_eq!(listing.search.text.as_deref(), Some(hostile));
}

#[test]
fn plain_listing_has_no_filters_no_sort_and_no_extra_columns() {
    let ls = ls_args(&["--limit", "4"]).expect("limit only");
    let listing = Listing::from_args(&ls);
    assert_eq!(listing.search, ModelSearch::default());
    assert_eq!(listing.limit, Some(4));
    assert!(!listing.detailed);
}

#[test]
fn a_filter_or_a_sort_makes_the_listing_detailed() {
    let filtered = Listing::from_args(&ls_args(&["--owner", "ada"]).expect("owner"));
    assert!(filtered.detailed);
    assert_eq!(filtered.search.namespace.as_deref(), Some("ada"));
    let sorted = Listing::from_args(&ls_args(&["--sort", "name"]).expect("sort"));
    assert!(sorted.detailed);
    assert_eq!(sorted.search.sort.as_deref(), Some("name"));
}

#[test]
fn filters_map_to_their_wire_fields() {
    let ls = ls_args(&[
        "--search",
        "x",
        "--task",
        "t",
        "--library",
        "l",
        "--license",
        "c",
        "--owner",
        "o",
    ])
    .expect("filters");
    let search = Listing::from_args(&ls).search;
    assert_eq!(search.text.as_deref(), Some("x"));
    assert_eq!(search.category.as_deref(), Some("t"));
    assert_eq!(search.library.as_deref(), Some("l"));
    assert_eq!(search.license.as_deref(), Some("c"));
    assert_eq!(search.namespace.as_deref(), Some("o"));
}

#[tokio::test]
async fn paging_stops_once_the_limit_is_reached() {
    let pages = three_pages();
    let (shown, asked) = walk(&pages, Some(4), 3).await;
    assert_eq!(shown, ["a", "b", "c", "d"]);
    assert_eq!(
        asked,
        [3, 1],
        "the last page asks only for the row still wanted"
    );
}

#[tokio::test]
async fn a_limit_that_ends_on_a_page_does_not_ask_for_the_next() {
    let pages = three_pages();
    let (shown, asked) = walk(&pages, Some(3), 3).await;
    assert_eq!(shown, ["a", "b", "c"]);
    assert_eq!(asked, [3]);
}

#[tokio::test]
async fn a_limit_above_the_total_shows_everything() {
    let pages = three_pages();
    let (shown, asked) = walk(&pages, Some(100), 3).await;
    assert_eq!(shown, ["a", "b", "c", "d", "e", "f", "g"]);
    assert_eq!(asked, [3, 3, 3]);
}

#[tokio::test]
async fn plain_listing_follows_every_page_to_the_last() {
    let pages = three_pages();
    let (shown, asked) = walk(&pages, None, 3).await;
    assert_eq!(shown.len(), 7);
    assert_eq!(asked, [3, 3, 3]);
}

#[test]
fn plain_rows_are_the_old_model_line() {
    let row = model_row(&model("ada", "resnet"), false);
    assert_eq!(row, output::model_line("ada", "resnet", "public"));
    assert_eq!(row, "ada/resnet  public");
}

#[test]
fn detailed_rows_add_the_date_and_size_the_server_sent() {
    let mut full = model("ada", "resnet");
    full.updated_at = Some("2026-12-16T10:11:00Z".to_owned());
    full.bytes = Some(1536);
    let row = model_row(&full, true);
    assert_eq!(row, "ada/resnet  public  2026-12-16T10:11:00Z  1.5 KiB");
}

#[test]
fn detailed_rows_leave_out_what_the_server_did_not_send() {
    let mut dated = model("ada", "resnet");
    dated.updated_at = Some("2026-12-16T10:11:00Z".to_owned());
    assert_eq!(
        model_row(&dated, true),
        "ada/resnet  public  2026-12-16T10:11:00Z"
    );
    assert_eq!(model_row(&model("ada", "vgg"), true), "ada/vgg  public");
}
