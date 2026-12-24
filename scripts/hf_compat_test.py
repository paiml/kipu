#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Client checks for the read-only Hugging Face routes of a Kipu server.

scripts/hf-compat.sh starts a server, pushes the fixtures and runs this file under uv once for each
huggingface_hub version it tests. The settings come from the environment:

  HF_ENDPOINT      the /hf address of the server, read by huggingface_hub
  HFC_SERVER       the server address without /hf, for the checks that send raw HTTP
  HFC_READ_TOKEN   a token with models:read for ada, the owner of every fixture
  HFC_WRITE_TOKEN  a token with models:write, used only to see that uploads are refused
  HFC_FIXTURES     folder with rev1 and rev2, the two revisions of ada/hf-tiny as pushed
  HFC_WORK         scratch folder for the command-line checks

Every check runs even when an earlier one fails. The exit status is 1 when any check fails.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import traceback
import urllib.error
import urllib.request
from pathlib import Path

import huggingface_hub
from huggingface_hub import HfApi, hf_hub_download, snapshot_download
from huggingface_hub.errors import (
    EntryNotFoundError,
    GatedRepoError,
    HfHubHTTPError,
    RepositoryNotFoundError,
    RevisionNotFoundError,
)
from huggingface_hub.hf_api import RepoFolder

SERVER = os.environ["HFC_SERVER"]
READ = os.environ["HFC_READ_TOKEN"]
WRITE = os.environ["HFC_WRITE_TOKEN"]
FIXTURES = Path(os.environ["HFC_FIXTURES"])
WORK = Path(os.environ["HFC_WORK"])
REV1 = FIXTURES / "rev1"
REV2 = FIXTURES / "rev2"
TINY = "ada/hf-tiny"
PRIVATE = "ada/hf-private"
VIEW = "ada/hf-view"
BULK = [f"ada/hf-bulk-{n:02d}" for n in range(1, 32)]
MAIN_FILES = {"README.md", "config.json", "docs/notes.txt", "big.bin"}
READ_ONLY_SENTENCE = "This address is read-only. Use kipu push."
HEX40 = re.compile(r"[0-9a-f]{40}")
ISO_DATE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z")

CHECKS = []


def check(fn):
    """Register a function as one check of the run."""
    CHECKS.append(fn)
    return fn


def api(token=READ):
    """A client for the server; token=False sends no credentials."""
    return HfApi(endpoint=os.environ["HF_ENDPOINT"], token=token)


def sha256(data):
    """The SHA-256 of some bytes, as hex."""
    return hashlib.sha256(data).hexdigest()


def fetch(filename, *, repo=TINY, revision=None, token=READ, cached=False):
    """Download one file through huggingface_hub and return its local path.

    Anonymous downloads use a cache of their own, so a file that a signed-in call stored is not
    served from the cache when the server should refuse the anonymous request.
    """
    cache = WORK / "anonymous-cache" if token is False else None
    path = hf_hub_download(
        repo,
        filename,
        revision=revision,
        token=token,
        cache_dir=cache,
        local_files_only=cached,
    )
    return Path(path)


def commit_id(title):
    """The id of the commit of ada/hf-tiny with this title."""
    commits = api().list_repo_commits(TINY)
    return next(c.commit_id for c in commits if c.title == title)


def expect_error(kind, call):
    """Run call and return the error it raises, which must be of the given kind."""
    try:
        call()
    except kind as error:
        return error
    except Exception as error:
        raise AssertionError(
            f"expected {kind.__name__}, got {type(error).__name__}: {error}"
        ) from error
    raise AssertionError(f"expected {kind.__name__}, got no error")


def raw(path, *, token=None, method="GET", body=None, headers=None):
    """Send one plain HTTP request to the server and return status, headers and body."""
    sent = dict(headers or {})
    if token:
        sent["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        os.environ["HFC_SERVER"] + path, data=body, method=method, headers=sent
    )
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def cli_path():
    """The hf command of the environment, or huggingface-cli for the old client."""
    bin_dir = Path(sys.executable).parent
    return bin_dir / ("hf" if (bin_dir / "hf").exists() else "huggingface-cli")


def run_cli(args):
    """Run a command-line client with the read token and return its output."""
    env = dict(os.environ, HF_TOKEN=READ)
    done = subprocess.run(
        [str(part) for part in args],
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(
            f"{Path(args[0]).name} exited {done.returncode}: {done.stderr.strip()[-400:]}"
        )
    return done.stdout


@check
def transformers_loads_config_and_tokenizer():
    """transformers reads a model's config and fast tokenizer from the server, without torch."""
    code = (
        "from transformers import AutoConfig, AutoTokenizer\n"
        "repo = 'ada/hf-tokenizer'\n"
        "config = AutoConfig.from_pretrained(repo)\n"
        "assert config.model_type == 'bert' and config.vocab_size == 3, config\n"
        "tokenizer = AutoTokenizer.from_pretrained(repo)\n"
        "assert tokenizer('hello world')['input_ids'] == [1, 2]\n"
        "print('transformers loaded')\n"
    )
    uv = ["uv", "run", "--quiet", "--with", "transformers", "--with", "tokenizers"]
    output = run_cli([*uv, "python", "-c", code])
    assert "transformers loaded" in output, output


# Listing models


@check
def list_models_returns_every_page_once():
    """A search that spans more than one page returns each model once."""
    found = [m.id for m in api().list_models(search="hf-bulk", author="ada")]
    assert sorted(found) == BULK, (len(found), sorted(found)[:3])


@check
def list_models_filters_by_category_license_and_library():
    """A card tag, a license and a library select the models whose card has them."""
    client = api()
    tagged = sorted(m.id for m in client.list_models(filter="demo", author="ada"))
    assert tagged == [TINY, VIEW], tagged
    licensed = [m.id for m in client.list_models(filter="license:apache-2.0")]
    assert TINY in licensed, licensed
    libraries = sorted(m.id for m in client.list_models(filter="library:aprender"))
    assert libraries == [TINY, VIEW], libraries


@check
def list_models_with_a_filter_that_matches_nothing_is_empty():
    """A filter with no match gives an empty list, not an error."""
    assert list(api().list_models(filter="no-such-tag-anywhere")) == []


@check
def list_models_hides_private_models_from_anonymous_callers():
    """A private model is listed for its owner and not for an anonymous caller."""
    anonymous = [m.id for m in api(token=False).list_models(search="hf-private")]
    owner = [m.id for m in api().list_models(search="hf-private")]
    assert PRIVATE not in anonymous, anonymous
    assert owner == [PRIVATE], owner


# Models, revisions and files


@check
def model_info_with_files_metadata_describes_the_head():
    """The head commit, the card and every file with its size, blob id and LFS digest."""
    info = api().model_info(TINY, files_metadata=True)
    assert info.id == TINY, info.id
    assert HEX40.fullmatch(info.sha), info.sha
    assert info.sha == commit_id("Second revision"), info.sha
    assert info.private is False and info.gated is False
    assert info.pipeline_tag == "text-classification", info.pipeline_tag
    assert info.library_name == "aprender", info.library_name
    assert "demo" in info.tags, info.tags
    assert info.card_data.to_dict()["license"] == "apache-2.0"
    files = {s.rfilename: s for s in info.siblings}
    assert set(files) == MAIN_FILES, sorted(files)
    expected = (REV2 / "config.json").stat().st_size
    assert files["config.json"].size == expected, (files["config.json"].size, expected)
    assert files["config.json"].blob_id, "blob id missing"
    assert files["big.bin"].lfs.sha256 == sha256((REV2 / "big.bin").read_bytes())
    assert files["big.bin"].lfs.size == (REV2 / "big.bin").stat().st_size


@check
def model_info_of_a_tag_names_that_revision():
    """A tag as the revision gives the commit the tag was made at."""
    info = api().model_info(TINY, revision="v1")
    assert info.sha == commit_id("First revision"), info.sha


@check
def model_info_anonymous_for_public_and_error_for_hidden_and_missing():
    """A public model is open to anyone; hidden and missing models give the same error."""
    assert api(token=False).model_info(TINY).id == TINY
    expect_error(RepositoryNotFoundError, lambda: api(token=False).model_info(PRIVATE))
    expect_error(RepositoryNotFoundError, lambda: api(token=False).model_info("ada/nope"))
    expect_error(RepositoryNotFoundError, lambda: api().model_info("ada/nope"))
    expect_error(RevisionNotFoundError, lambda: api().model_info(TINY, revision="nope"))


@check
def private_model_is_readable_only_with_a_token():
    """The owner's token reads the private model; the same request without one does not."""
    assert api().model_info(PRIVATE).private is True
    expect_error(RepositoryNotFoundError, lambda: api(token=False).model_info(PRIVATE))


@check
def view_only_model_is_gated_for_anonymous_callers():
    """A view-only model shows gated manual, and an anonymous caller may read its text only."""
    anonymous = api(token=False)
    assert anonymous.model_info(VIEW).gated == "manual"
    assert "big.bin" in {f.path for f in anonymous.list_repo_tree(VIEW)}
    text = fetch("config.json", repo=VIEW, token=False).read_bytes()
    assert text == (REV2 / "config.json").read_bytes()
    expect_error(GatedRepoError, lambda: fetch("big.bin", repo=VIEW, token=False))


@check
def view_only_model_downloads_for_its_owner():
    """The owner may download the binary file of a view-only model."""
    data = fetch("big.bin", repo=VIEW).read_bytes()
    assert sha256(data) == sha256((REV2 / "big.bin").read_bytes())


@check
def tree_lists_folders_and_recursive_files():
    """The top level shows the folder, the recursive listing shows its files with sizes."""
    client = api()
    top = {e.path: e for e in client.list_repo_tree(TINY, recursive=False)}
    assert set(top) == {"README.md", "config.json", "big.bin", "docs"}, sorted(top)
    assert isinstance(top["docs"], RepoFolder)
    everything = {e.path: e for e in client.list_repo_tree(TINY, recursive=True)}
    assert set(everything) == MAIN_FILES | {"docs"}, sorted(everything)
    assert everything["docs/notes.txt"].size == (REV2 / "docs/notes.txt").stat().st_size
    assert everything["big.bin"].lfs is not None, "LFS entry missing for big.bin"
    inside = [e.path for e in client.list_repo_tree(TINY, path_in_repo="docs")]
    assert inside == ["docs/notes.txt"], inside


@check
def tree_expand_gives_the_last_commit_of_each_file():
    """Expanded entries carry the title of the commit that last changed them."""
    files = [
        e
        for e in api().list_repo_tree(TINY, recursive=True, expand=True)
        if e.path == "config.json"
    ]
    assert files and files[0].last_commit.title == "Second revision", files


@check
def tree_of_a_missing_folder_is_entry_not_found():
    """A path that names no folder or file is an EntryNotFound."""
    expect_error(EntryNotFoundError, lambda: list(api().list_repo_tree(TINY, path_in_repo="nope")))


@check
def refs_list_the_branches_and_the_tag():
    """The branches are main and dev, and the one tag is v1."""
    refs = api().list_repo_refs(TINY)
    assert {b.name for b in refs.branches} == {"main", "dev"}, refs.branches
    assert {t.name for t in refs.tags} == {"v1"}, refs.tags


@check
def commits_are_newest_first_with_authors():
    """The history of main lists both revisions with their author and a 40-digit id."""
    commits = api().list_repo_commits(TINY)
    assert [c.title for c in commits] == ["Second revision", "First revision"], [
        c.title for c in commits
    ]
    assert all(HEX40.fullmatch(c.commit_id) for c in commits)
    assert "ada" in commits[0].authors, commits[0].authors


@check
def paths_info_finds_files_and_folders_and_leaves_out_the_rest():
    """Only the paths that exist come back, as files or folders."""
    found = api().get_paths_info(TINY, ["config.json", "docs", "missing.txt"], expand=True)
    assert sorted(p.path for p in found) == ["config.json", "docs"], found


@check
def file_exists_for_present_and_missing_files():
    """file_exists tells a file that exists from one that does not."""
    client = api()
    assert client.file_exists(TINY, "config.json") is True
    assert client.file_exists(TINY, "missing.txt") is False


@check
def whoami_names_the_token_owner_and_its_role():
    """The read token belongs to ada and has the read role."""
    me = api().whoami()
    assert me["name"] == "ada", me.get("name")
    assert me["auth"]["accessToken"]["role"] == "read", me["auth"]


@check
def whoami_anonymous_is_refused():
    """Without a token whoami answers 401 with a JSON sentence."""
    status, _, body = raw("/hf/api/whoami-v2")
    assert status == 401 and "error" in json.loads(body), (status, body)


# Downloads


@check
def download_of_the_default_branch_and_a_cached_second_call():
    """The default branch is served, and the second call reads the cache alone."""
    first = fetch("config.json")
    assert first.read_bytes() == (REV2 / "config.json").read_bytes()
    assert fetch("config.json", cached=True) == first


@check
def download_anonymously_from_a_public_model():
    """A public file downloads without any token."""
    data = fetch("config.json", token=False).read_bytes()
    assert data == (REV2 / "config.json").read_bytes()


@check
def download_by_tag_branch_and_commit_id():
    """A tag, a branch and a full commit id each select their own revision."""
    assert fetch("config.json", revision="v1").read_bytes() == (REV1 / "config.json").read_bytes()
    assert fetch("config.json", revision="dev").read_bytes() == (REV2 / "config.json").read_bytes()
    first = commit_id("First revision")
    assert fetch("config.json", revision=first).read_bytes() == (REV1 / "config.json").read_bytes()
    assert (
        fetch("config.json", revision=first, cached=True).read_bytes()
        == (REV1 / "config.json").read_bytes()
    )


@check
def download_of_a_file_in_a_folder():
    """A file inside a folder downloads to the same bytes as the source."""
    data = fetch("docs/notes.txt").read_bytes()
    assert data == (REV2 / "docs/notes.txt").read_bytes()


@check
def download_of_a_file_larger_than_ten_megabytes():
    """A file over 10 MB arrives intact, and its second download comes from the cache."""
    source = (REV2 / "big.bin").read_bytes()
    assert len(source) > 10 * 1024 * 1024, len(source)
    first = fetch("big.bin")
    assert sha256(first.read_bytes()) == sha256(source)
    assert fetch("big.bin", cached=True) == first


@check
def download_errors_are_typed_like_the_hub():
    """Missing files, revisions and models, and gated or hidden files give the typed errors."""
    expect_error(EntryNotFoundError, lambda: fetch("missing.txt"))
    expect_error(RevisionNotFoundError, lambda: fetch("config.json", revision="nope"))
    expect_error(RepositoryNotFoundError, lambda: fetch("config.json", repo="ada/nope"))
    expect_error(RepositoryNotFoundError, lambda: fetch("config.json", repo=PRIVATE, token=False))
    expect_error(GatedRepoError, lambda: fetch("big.bin", repo=VIEW, token=False))


@check
def snapshot_download_with_allow_patterns_copies_only_matches():
    """snapshot_download keeps the matching files of the revision and no others."""
    folder = Path(
        snapshot_download(
            TINY,
            revision="main",
            allow_patterns=["*.json", "docs/*"],
            token=READ,
            cache_dir=WORK / "snapshot-cache",
        )
    )
    got = sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())
    assert got == ["config.json", "docs/notes.txt"], got
    assert (folder / "config.json").read_bytes() == (REV2 / "config.json").read_bytes()


# Writes and the error text


@check
def upload_is_refused_with_a_readable_error():
    """A client with a write token is told plainly that this address is read-only."""
    client = api(token=WRITE)
    error = expect_error(
        HfHubHTTPError,
        lambda: client.upload_file(
            path_or_fileobj=b"hello", path_in_repo="hello.txt", repo_id=TINY
        ),
    )
    assert READ_ONLY_SENTENCE in str(error), str(error)


@check
def create_repo_is_refused_with_a_readable_error():
    """Creating a repository through the client is refused in the same words."""
    client = api(token=WRITE)
    error = expect_error(HfHubHTTPError, lambda: client.create_repo("ada/hf-new", exist_ok=True))
    assert READ_ONLY_SENTENCE in str(error), str(error)


# Command-line clients


@check
def hub_cli_downloads_a_file():
    """The command-line download writes the file of the default branch."""
    dest = WORK / "cli-download"
    run_cli(
        [cli_path(), "download", TINY, "config.json", "--revision", "main", "--local-dir", dest]
    )
    assert (dest / "config.json").read_bytes() == (REV2 / "config.json").read_bytes()


@check
def hub_cli_reports_the_account():
    """The command-line whoami names the account of its token."""
    args = ["auth", "whoami"] if cli_path().name == "hf" else ["whoami"]
    output = run_cli([cli_path(), *args])
    assert "ada" in output, output


# Raw HTTP: headers, status codes and paging the client libraries do not show


@check
def hidden_and_missing_models_answer_the_same_bytes():
    """An anonymous request for a hidden model and for a missing one differ only in request id."""
    hidden = raw(f"/hf/api/models/{PRIVATE}")
    missing = raw("/hf/api/models/ada/nope")
    assert hidden[0] == missing[0] == 401, (hidden[0], missing[0])
    assert hidden[2] == missing[2], (hidden[2], missing[2])
    for header in ("X-Error-Code", "X-Error-Message"):
        assert hidden[1][header] == missing[1][header], header
    assert hidden[1]["X-Request-Id"] != missing[1]["X-Request-Id"]


@check
def signed_in_missing_model_is_not_found():
    """A signed-in request for a missing model answers 404 RepoNotFound."""
    status, headers, _ = raw("/hf/api/models/ada/nope", token=READ)
    assert status == 404 and headers["X-Error-Code"] == "RepoNotFound", (status, headers)


@check
def writes_below_hf_are_refused_with_the_read_only_sentence():
    """Every write method is answered 405 with the sentence, with or without a token."""
    path = f"/hf/api/models/{TINY}/commits/main"
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        status, _, body = raw(path, token=WRITE, method=method, body=b"{}")
        assert status == 405, (method, status)
        assert READ_ONLY_SENTENCE in json.loads(body)["error"], (method, body)


@check
def names_without_a_namespace_and_other_kinds_are_not_found():
    """A name without a namespace and the datasets and spaces kinds answer 404 RepoNotFound."""
    for path in ("/hf/api/models/gpt2", "/hf/datasets/ada/hf-tiny/resolve/main/config.json"):
        status, headers, _ = raw(path)
        assert status == 404 and headers["X-Error-Code"] == "RepoNotFound", (path, status)


@check
def bad_input_is_a_bad_request_with_json():
    """An unknown sort is a 400 with a JSON error sentence."""
    status, _, body = raw("/hf/api/models?sort=bogus")
    assert status == 400 and "error" in json.loads(body), (status, body)


@check
def refused_bearer_token_gets_json_below_hf():
    """A bearer token Kipu does not know is answered 401 with JSON below /hf."""
    status, _, body = raw(f"/hf/api/models/{TINY}", token="kipu_" + "0" * 64)
    assert status == 401 and "error" in json.loads(body), (status, body)


@check
def commits_page_with_a_total_and_a_next_link():
    """A page of commits carries the total and a rel=next link to the rest."""
    status, headers, body = raw(f"/hf/api/models/{TINY}/commits/main?limit=1")
    assert status == 200 and len(json.loads(body)) == 1, (status, body)
    assert headers["X-Total-Count"] == "2", headers["X-Total-Count"]
    assert 'rel="next"' in headers["Link"], headers["Link"]


@check
def dates_use_the_old_client_form():
    """Dates in model information use YYYY-MM-DDTHH:MM:SS.000Z."""
    body = json.loads(raw(f"/hf/api/models/{TINY}", token=READ)[2])
    assert ISO_DATE.fullmatch(body["lastModified"]), body["lastModified"]
    assert ISO_DATE.fullmatch(body["createdAt"]), body["createdAt"]


@check
def resolve_head_get_range_and_etag_agree():
    """HEAD, a 206 range, an ETag that answers 304 and the commit header of a file download."""
    path = f"/hf/{TINY}/resolve/main/config.json"
    size = (REV2 / "config.json").stat().st_size
    status, headers, body = raw(path, method="HEAD", token=READ)
    assert status == 200 and body == b"" and int(headers["Content-Length"]) == size
    status, headers, body = raw(path, token=READ)
    assert status == 200 and HEX40.fullmatch(headers["X-Repo-Commit"]), headers.get("X-Repo-Commit")
    etag = headers["ETag"]
    assert raw(path, token=READ, headers={"If-None-Match": etag})[0] == 304
    status, _, part = raw(path, token=READ, headers={"Range": "bytes=0-3"})
    assert status == 206 and part == body[:4], status


def main():
    """Run every check and print one line for each."""
    print(f"huggingface_hub {huggingface_hub.__version__}")
    failed = []
    for fn in CHECKS:
        try:
            fn()
            print(f"ok    {fn.__name__}")
        except Exception as error:  # a failing check is reported, and the run goes on
            failed.append(fn.__name__)
            where = traceback.extract_tb(error.__traceback__)[-1]
            print(f"FAIL  {fn.__name__}: {type(error).__name__}: {str(error)[:300]}")
            print(f"      at {Path(where.filename).name}:{where.lineno}: {where.line}")
    print(f"{len(CHECKS) - len(failed)} of {len(CHECKS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
