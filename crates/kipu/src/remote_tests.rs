// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the remote helpers: argument specs, configuration files, endpoint resolution,
//! output formatting and the grammar of the remote commands.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use clap::Parser;
use kipu_client::{ClientError, Digest, PullReport, PushReport};

use crate::cli::{Cli, Command, ModelCommand, RemoteCommand, VisibilityArg};
use crate::output;
use crate::remote::{
    config_path_from, load_config, parse_config, parse_repo, parse_target, resolve_remote,
    FileConfig, Remote, SpecError,
};

fn file(endpoint: Option<&str>, token: Option<&str>) -> FileConfig {
    FileConfig {
        endpoint: endpoint.map(str::to_owned),
        token: token.map(str::to_owned),
    }
}

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
}

#[test]
fn repo_spec_splits_namespace_and_name() {
    let repo = parse_repo("acme/llama").unwrap();
    assert_eq!(repo.namespace, "acme");
    assert_eq!(repo.name, "llama");
    assert_eq!(repo.to_string(), "acme/llama");
}

#[test]
fn repo_spec_refuses_a_missing_slash() {
    assert_eq!(parse_repo("acme"), Err(SpecError::MissingSlash));
    assert_eq!(parse_repo(""), Err(SpecError::MissingSlash));
}

#[test]
fn repo_spec_refuses_empty_parts() {
    assert_eq!(parse_repo("/llama"), Err(SpecError::EmptyPart));
    assert_eq!(parse_repo("acme/"), Err(SpecError::EmptyPart));
    assert_eq!(parse_repo("/"), Err(SpecError::EmptyPart));
}

#[test]
fn repo_spec_refuses_extra_slashes() {
    assert_eq!(parse_repo("acme/llama/v2"), Err(SpecError::TooManySlashes));
    assert_eq!(parse_repo("acme//llama"), Err(SpecError::TooManySlashes));
}

#[test]
fn repo_spec_refuses_a_revision() {
    assert_eq!(
        parse_repo("acme/llama@main"),
        Err(SpecError::UnexpectedRevision)
    );
}

#[test]
fn target_accepts_an_optional_revision() {
    let plain = parse_target("acme/llama").unwrap();
    assert_eq!(plain.repo.to_string(), "acme/llama");
    assert_eq!(plain.revision, None);
    let named = parse_target("acme/llama@v1.2").unwrap();
    assert_eq!(named.repo.name, "llama");
    assert_eq!(named.revision.as_deref(), Some("v1.2"));
}

#[test]
fn target_refuses_an_empty_revision() {
    assert_eq!(parse_target("acme/llama@"), Err(SpecError::EmptyRevision));
}

#[test]
fn target_refuses_an_at_sign_inside_the_revision() {
    assert_eq!(
        parse_target("acme/llama@a@b"),
        Err(SpecError::BadRevisionChar('@'))
    );
}

#[test]
fn target_refuses_a_slash_inside_the_revision() {
    assert_eq!(
        parse_target("acme/llama@feature/x"),
        Err(SpecError::BadRevisionChar('/'))
    );
}

#[test]
fn target_checks_the_repository_part_too() {
    assert_eq!(parse_target("acme@main"), Err(SpecError::MissingSlash));
    assert_eq!(parse_target("a/b/c@main"), Err(SpecError::TooManySlashes));
    assert_eq!(parse_target("/llama@main"), Err(SpecError::EmptyPart));
    assert_eq!(parse_target("@main"), Err(SpecError::MissingSlash));
}

#[test]
fn xdg_config_home_wins_when_absolute() {
    assert_eq!(
        config_path_from(
            Some(OsString::from("/xdg")),
            Some(OsString::from("/home/u"))
        ),
        Some(PathBuf::from("/xdg/kipu/config.toml"))
    );
}

#[test]
fn home_is_the_fallback_for_the_config_file() {
    let expected = Some(PathBuf::from("/home/u/.config/kipu/config.toml"));
    assert_eq!(
        config_path_from(None, Some(OsString::from("/home/u"))),
        expected
    );
    assert_eq!(
        config_path_from(
            Some(OsString::from("relative")),
            Some(OsString::from("/home/u"))
        ),
        expected
    );
    assert_eq!(
        config_path_from(Some(OsString::from("")), Some(OsString::from("/home/u"))),
        expected
    );
}

#[test]
fn config_path_is_absent_without_an_absolute_base() {
    assert_eq!(config_path_from(None, None), None);
    assert_eq!(
        config_path_from(
            Some(OsString::from("")),
            Some(OsString::from("relative-home"))
        ),
        None
    );
}

#[test]
fn config_with_both_keys_is_read() {
    let text = "endpoint = \"https://kipu.test\"\ntoken = \"abc\"\n";
    assert_eq!(
        parse_config(text).unwrap(),
        file(Some("https://kipu.test"), Some("abc"))
    );
}

#[test]
fn empty_config_is_valid_and_empty() {
    assert_eq!(parse_config("").unwrap(), file(None, None));
}

#[test]
fn absent_config_file_counts_as_empty() {
    let missing = Path::new("/nonexistent-kipu-test-dir/config.toml");
    assert_eq!(load_config(Some(missing)).unwrap(), file(None, None));
    assert_eq!(load_config(None).unwrap(), file(None, None));
}

#[test]
fn malformed_config_names_the_line_and_never_echoes_the_token() {
    let text = "token = \"s3cr3t-value\"\nendpoint = \"https://kipu.test\"\nthis is not toml\n";
    let err = parse_config(text).unwrap_err();
    assert!(err.starts_with("line 3: "), "{err}");
    assert!(!err.contains("s3cr3t"), "{err}");
}

#[test]
fn config_with_an_unknown_key_is_refused() {
    assert!(parse_config("endpont = \"https://kipu.test\"\n").is_err());
}

#[test]
fn config_with_a_wrong_type_is_refused() {
    assert!(parse_config("endpoint = 5\n").is_err());
}

#[test]
fn file_config_debug_redacts_the_token() {
    let shown = format!("{:?}", file(Some("https://kipu.test"), Some("s3cr3t")));
    assert!(shown.contains("https://kipu.test"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
    assert!(!shown.contains("s3cr3t"), "{shown}");
}

#[test]
fn remote_debug_redacts_the_token() {
    let remote = Remote {
        endpoint: "https://kipu.test".to_owned(),
        token: Some("s3cr3t".to_owned()),
    };
    let shown = format!("{remote:?}");
    assert!(!shown.contains("s3cr3t"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}

#[test]
fn flag_or_environment_value_beats_the_file() {
    let config = file(Some("https://file.test"), Some("file-token"));
    let remote = resolve_remote(
        Some("https://flag.test".to_owned()),
        Some("flag-token".to_owned()),
        &config,
        None,
    )
    .unwrap();
    assert_eq!(remote.endpoint, "https://flag.test");
    assert_eq!(remote.token.as_deref(), Some("flag-token"));
}

#[test]
fn the_file_fills_what_the_flags_leave_out() {
    let config = file(Some("https://file.test"), Some("file-token"));
    let remote = resolve_remote(None, None, &config, None).unwrap();
    assert_eq!(remote.endpoint, "https://file.test");
    assert_eq!(remote.token.as_deref(), Some("file-token"));
}

#[test]
fn the_file_token_fills_in_when_only_the_endpoint_flag_is_set() {
    let config = file(Some("https://file.test"), Some("file-token"));
    let remote = resolve_remote(Some("https://flag.test".to_owned()), None, &config, None).unwrap();
    assert_eq!(remote.endpoint, "https://flag.test");
    assert_eq!(remote.token.as_deref(), Some("file-token"));
}

#[test]
fn empty_values_count_as_unset() {
    let config = file(Some("https://file.test"), Some("file-token"));
    let remote = resolve_remote(Some(String::new()), Some(String::new()), &config, None).unwrap();
    assert_eq!(remote.endpoint, "https://file.test");
    assert_eq!(remote.token.as_deref(), Some("file-token"));
}

#[test]
fn no_token_anywhere_is_allowed() {
    let remote = resolve_remote(
        Some("https://kipu.test".to_owned()),
        None,
        &file(None, None),
        None,
    )
    .unwrap();
    assert_eq!(remote.token, None);
}

#[test]
fn missing_endpoint_names_all_three_places() {
    let path = Path::new("/home/u/.config/kipu/config.toml");
    let err = resolve_remote(None, None, &file(None, None), Some(path)).unwrap_err();
    assert!(err.contains("--endpoint"), "{err}");
    assert!(err.contains("KIPU_ENDPOINT"), "{err}");
    assert!(err.contains("endpoint = "), "{err}");
    assert!(err.contains("/home/u/.config/kipu/config.toml"), "{err}");
}

#[test]
fn missing_endpoint_without_a_home_says_so() {
    let err = resolve_remote(None, None, &file(None, None), None).unwrap_err();
    assert!(err.contains("HOME is not set"), "{err}");
}

#[test]
fn human_bytes_uses_plain_bytes_below_a_kibibyte() {
    assert_eq!(output::human_bytes(0), "0 B");
    assert_eq!(output::human_bytes(1023), "1023 B");
}

#[test]
fn human_bytes_scales_with_one_decimal_place() {
    assert_eq!(output::human_bytes(1024), "1.0 KiB");
    assert_eq!(output::human_bytes(1536), "1.5 KiB");
    assert_eq!(output::human_bytes(1024 * 1024), "1.0 MiB");
    assert_eq!(output::human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
}

#[test]
fn human_bytes_handles_the_largest_count() {
    assert!(output::human_bytes(u64::MAX).ends_with(" TiB"));
}

#[test]
fn short_revision_keeps_the_algorithm_and_twelve_digits() {
    let digest = Digest::blake3_of(b"model bytes");
    let short = output::short_revision(&digest);
    let hex = digest.hex();
    assert_eq!(short, format!("blake3:{}", &hex[..12]));
}

fn push_report(unchanged: bool) -> PushReport {
    PushReport {
        revision: Digest::blake3_of(b"revision"),
        previous: None,
        files: 3,
        uploaded_files: 1,
        uploaded_bytes: 2048,
        unchanged,
    }
}

#[test]
fn push_summary_reports_a_new_revision() {
    let line = output::push_summary(&push_report(false), "acme/llama", "main");
    assert!(line.starts_with("pushed blake3:"), "{line}");
    assert!(
        line.contains("to acme/llama@main: 3 files, 1 uploaded (2.0 KiB)"),
        "{line}"
    );
}

#[test]
fn push_summary_reports_an_unchanged_tree() {
    let line = output::push_summary(&push_report(true), "acme/llama", "main");
    assert!(
        line.starts_with("unchanged: acme/llama@main is already at blake3:"),
        "{line}"
    );
    assert!(line.ends_with("(3 files)"), "{line}");
}

#[test]
fn pull_summary_counts_downloads_and_cache_reuse() {
    let report = PullReport {
        revision: Digest::blake3_of(b"revision"),
        files: 5,
        downloaded_files: 2,
        downloaded_bytes: 1536,
        from_cache_files: 3,
    };
    let line = output::pull_summary(&report, "llama");
    assert!(
        line.contains("into llama: 5 files, 2 downloaded (1.5 KiB), 3 reused from cache"),
        "{line}"
    );
}

#[test]
fn model_and_file_rows_have_the_documented_shape() {
    assert_eq!(
        output::model_line("acme", "llama", "private"),
        "acme/llama  private"
    );
    assert_eq!(
        output::file_line(1536, "weights.bin"),
        "   1.5 KiB  weights.bin"
    );
}

#[test]
fn commit_row_shows_only_the_first_message_line() {
    let digest = Digest::blake3_of(b"commit");
    let row = output::commit_line(&digest, "2026-12-16T10:00:00Z", "acc_1", "first\nsecond");
    assert!(
        row.ends_with("  2026-12-16T10:00:00Z  acc_1  first"),
        "{row}"
    );
    assert!(!row.contains("second"), "{row}");
}

#[test]
fn whoami_text_shows_the_role_and_no_token() {
    let text = output::whoami("ada", "acct_1", true);
    assert!(text.contains("handle: ada"), "{text}");
    assert!(text.ends_with("instance administrator: yes"), "{text}");
}

#[test]
fn problem_shows_the_server_detail() {
    let err = ClientError::Problem {
        status: 422,
        slug: "digest-mismatch".to_owned(),
        detail: "the upload does not match its digest".to_owned(),
        request_id: "req_1".to_owned(),
    };
    assert_eq!(output::explain(err), "the upload does not match its digest");
}

#[test]
fn problem_without_detail_falls_back_to_status_and_slug() {
    let with_slug = ClientError::Problem {
        status: 404,
        slug: "not-found".to_owned(),
        detail: String::new(),
        request_id: String::new(),
    };
    assert_eq!(
        output::explain(with_slug),
        "the server answered HTTP 404 (not-found)"
    );
    let bare = ClientError::Problem {
        status: 500,
        slug: String::new(),
        detail: String::new(),
        request_id: String::new(),
    };
    assert_eq!(output::explain(bare), "the server answered HTTP 500");
}

#[test]
fn ref_moved_tells_the_user_to_pull_and_retry() {
    let text = output::explain(ClientError::RefMoved { current: None });
    assert!(text.contains("kipu pull"), "{text}");
    assert!(text.contains("retry"), "{text}");
    let head = Digest::blake3_of(b"head");
    let known = output::explain(ClientError::RefMoved {
        current: Some(head),
    });
    assert!(known.contains("it is now at blake3:"), "{known}");
}

#[test]
fn other_client_errors_read_plainly() {
    let mismatch = ClientError::DigestMismatch {
        path: "weights.bin".to_owned(),
        expected: Digest::blake3_of(b"a"),
        actual: Digest::blake3_of(b"b"),
    };
    assert!(output::explain(mismatch).starts_with("weights.bin arrived corrupted"));
    assert_eq!(
        output::explain(ClientError::NothingToCommit),
        "nothing to commit: the directory holds no files"
    );
    assert_eq!(
        output::explain(ClientError::InvalidPath("../x".to_owned())),
        "invalid path: ../x"
    );
    assert_eq!(
        output::explain(ClientError::Config("bad".to_owned())),
        "bad"
    );
    assert_eq!(
        output::explain(ClientError::Protocol("no tree".to_owned())),
        "the server gave an unexpected answer: no tree"
    );
    let io = std::io::Error::other("disk full");
    assert_eq!(
        output::explain(ClientError::Io(io)),
        "local file error: disk full"
    );
}

#[test]
fn whoami_takes_no_arguments() {
    let cli = parse(&["whoami"]).unwrap();
    assert!(matches!(
        cli.command,
        Command::Remote(RemoteCommand::Whoami)
    ));
    assert!(parse(&["whoami", "extra"]).is_err());
}

#[test]
fn model_create_takes_a_repo_and_an_optional_visibility() {
    let cli = parse(&["model", "create", "acme/llama", "--visibility", "internal"]).unwrap();
    let Command::Remote(RemoteCommand::Model(ModelCommand::Create {
        repo,
        visibility,
        storage,
    })) = cli.command
    else {
        unreachable!("parsed as model create");
    };
    assert_eq!(repo.to_string(), "acme/llama");
    assert!(matches!(visibility, Some(VisibilityArg::Internal)));
    assert_eq!(storage, None);
    assert_eq!(VisibilityArg::Private.as_str(), "private");
}

#[test]
fn model_create_refuses_an_unknown_visibility() {
    assert!(parse(&["model", "create", "acme/llama", "--visibility", "secret"]).is_err());
    assert!(parse(&["model", "create", "acme"]).is_err());
}

#[test]
fn push_needs_a_destination_and_has_defaults() {
    assert!(parse(&["push"]).is_err());
    let cli = parse(&["push", "--to", "acme/llama"]).unwrap();
    let Command::Remote(RemoteCommand::Push(args)) = cli.command else {
        unreachable!("parsed as push");
    };
    assert_eq!(args.path, PathBuf::from("."));
    assert_eq!(args.to.to_string(), "acme/llama");
    assert_eq!(args.branch, "main");
    assert_eq!(args.message, "Update from kipu push");
}

#[test]
fn push_takes_a_path_branch_and_message() {
    let cli = parse(&[
        "push",
        "models/out",
        "--to",
        "acme/llama",
        "--branch",
        "dev",
        "-m",
        "retrain",
    ])
    .unwrap();
    let Command::Remote(RemoteCommand::Push(args)) = cli.command else {
        unreachable!("parsed as push");
    };
    assert_eq!(args.path, PathBuf::from("models/out"));
    assert_eq!(args.branch, "dev");
    assert_eq!(args.message, "retrain");
}

#[test]
fn pull_defaults_to_no_revision_and_no_destination() {
    let cli = parse(&["pull", "acme/llama"]).unwrap();
    let Command::Remote(RemoteCommand::Pull(args)) = cli.command else {
        unreachable!("parsed as pull");
    };
    assert_eq!(args.target.revision, None);
    assert_eq!(args.dest, None);
    assert!(!args.force);
}

#[test]
fn pull_takes_a_revision_destination_and_force() {
    let cli = parse(&["pull", "acme/llama@v2", "out", "--force"]).unwrap();
    let Command::Remote(RemoteCommand::Pull(args)) = cli.command else {
        unreachable!("parsed as pull");
    };
    assert_eq!(args.target.revision.as_deref(), Some("v2"));
    assert_eq!(args.dest, Some(PathBuf::from("out")));
    assert!(args.force);
    assert!(parse(&["pull"]).is_err());
}

#[test]
fn ls_lists_models_without_a_target() {
    let cli = parse(&["ls"]).unwrap();
    let Command::Remote(RemoteCommand::Ls(args)) = cli.command else {
        unreachable!("parsed as ls");
    };
    assert!(args.target.is_none());
    assert!(parse(&["ls", "acme/llama@main"]).is_ok());
}

#[test]
fn log_defaults_to_main_and_twenty_revisions() {
    let cli = parse(&["log", "acme/llama"]).unwrap();
    let Command::Remote(RemoteCommand::Log(args)) = cli.command else {
        unreachable!("parsed as log");
    };
    assert_eq!(args.reference, "main");
    assert_eq!(args.count, 20);
}

#[test]
fn log_takes_a_reference_and_a_count_of_at_least_one() {
    let cli = parse(&["log", "acme/llama", "--ref", "dev", "-n", "5"]).unwrap();
    let Command::Remote(RemoteCommand::Log(args)) = cli.command else {
        unreachable!("parsed as log");
    };
    assert_eq!(args.reference, "dev");
    assert_eq!(args.count, 5);
    assert!(parse(&["log", "acme/llama", "-n", "0"]).is_err());
}

#[test]
fn global_flags_work_after_the_subcommand() {
    let cli = parse(&[
        "whoami",
        "--endpoint",
        "https://kipu.test",
        "--token",
        "t0k",
    ])
    .unwrap();
    assert_eq!(cli.global.endpoint.as_deref(), Some("https://kipu.test"));
    assert_eq!(cli.global.token.as_deref(), Some("t0k"));
}

#[test]
fn the_token_never_appears_in_debug_output() {
    let cli = parse(&["--token", "s3cr3t", "whoami"]).unwrap();
    let shown = format!("{cli:?}");
    assert!(!shown.contains("s3cr3t"), "{shown}");
    assert!(shown.contains("<redacted>"), "{shown}");
}
