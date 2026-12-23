// SPDX-License-Identifier: Apache-2.0
//! An in-process S3 server for tests: one bucket in memory, path-style requests only.
//!
//! It implements the requests the S3 backend makes (`PutObject`, `GetObject` with ranges, `HeadObject`,
//! `DeleteObject`, `ListObjectsV2` with pages of two, and multipart upload), records every request,
//! and refuses any request that does not carry `X-Amz-Signature`. Tests can make the next requests
//! fail with a chosen status, or make the next `CompleteMultipartUpload` answer 200 with an `<Error>`
//! body. The fake does not enforce the 5 MiB minimum part size that real servers enforce.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Router;
use tokio::task::JoinHandle;

/// Largest request body the fake accepts; test payloads are far smaller.
const BODY_LIMIT: usize = 64 * 1024 * 1024;
/// Keys returned per `ListObjectsV2` page, so pagination is always exercised.
const PAGE_SIZE: usize = 2;
/// Highest part number S3 accepts.
const MAX_PART_NUMBER: u32 = 10_000;

/// One request as the fake saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// HTTP method.
    pub method: String,
    /// Decoded request path, `/bucket/key` or `/bucket`.
    pub path: String,
    /// Decoded query parameters, in the order sent.
    pub query: Vec<(String, String)>,
    /// Value of the `Range` header, when sent.
    pub range: Option<String>,
    /// Whether the request carried `X-Amz-Signature`.
    pub signed: bool,
}

impl Recorded {
    /// Value of query parameter `name`, when present.
    pub(crate) fn param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A multipart upload in progress: its key and the parts received so far.
#[derive(Default)]
struct Upload {
    key: String,
    /// Part number to (`ETag`, bytes).
    parts: BTreeMap<u32, (String, Vec<u8>)>,
}

/// Everything the server holds, behind one lock that is never held across an await.
#[derive(Default)]
struct Memory {
    objects: BTreeMap<String, Vec<u8>>,
    uploads: BTreeMap<String, Upload>,
    next_upload: u64,
    fail_status: u16,
    fail_left: usize,
    complete_errors: usize,
    log: Vec<Recorded>,
}

/// The bucket name and the locked state, shared with every request handler.
struct Shared {
    bucket: String,
    state: Mutex<Memory>,
}

/// A running fake server. It stops when dropped.
pub(crate) struct FakeS3 {
    endpoint: String,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for FakeS3 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeS3 {
    /// Start a server on a free port of 127.0.0.1 that serves one empty bucket named `bucket`.
    pub(crate) async fn start(bucket: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake S3 port");
        let addr = listener.local_addr().expect("fake S3 address");
        let shared = Arc::new(Shared {
            bucket: bucket.to_owned(),
            state: Mutex::new(Memory::default()),
        });
        let app = Router::new()
            .fallback(handle)
            .with_state(Arc::clone(&shared));
        let task = tokio::spawn(async move {
            // The server runs until the handle is dropped; a serve error only ends the fake early.
            let _ = axum::serve(listener, app).await;
        });
        Self {
            endpoint: format!("http://{addr}"),
            shared,
            task,
        }
    }

    /// Base URL to configure the store with, such as `http://127.0.0.1:41234`.
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Keys of all completed objects, sorted.
    pub(crate) fn keys(&self) -> Vec<String> {
        lock(&self.shared).objects.keys().cloned().collect()
    }

    /// Bytes of the object at `key`, when it exists.
    pub(crate) fn object(&self, key: &str) -> Option<Vec<u8>> {
        lock(&self.shared).objects.get(key).cloned()
    }

    /// Store an object directly, bypassing the request path; used to seed listings.
    pub(crate) fn seed(&self, key: &str, bytes: Vec<u8>) {
        lock(&self.shared).objects.insert(key.to_owned(), bytes);
    }

    /// Number of multipart uploads that were started and neither completed nor aborted.
    pub(crate) fn open_uploads(&self) -> usize {
        lock(&self.shared).uploads.len()
    }

    /// Answer the next `count` requests with `status` and an error body, then serve normally again.
    pub(crate) fn fail_next(&self, status: u16, count: usize) {
        let mut state = lock(&self.shared);
        state.fail_status = status;
        state.fail_left = count;
    }

    /// Answer the next `count` `CompleteMultipartUpload` requests with 200 and an `<Error>` body.
    pub(crate) fn complete_error_next(&self, count: usize) {
        lock(&self.shared).complete_errors = count;
    }

    /// Every request received so far, in arrival order, including refused ones.
    pub(crate) fn requests(&self) -> Vec<Recorded> {
        lock(&self.shared).log.clone()
    }
}

fn lock(shared: &Shared) -> MutexGuard<'_, Memory> {
    shared.state.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn handle(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, BODY_LIMIT).await else {
        return xml_error(413, "EntityTooLarge", "request body too large");
    };
    let call = Recorded {
        method: parts.method.to_string(),
        path: percent_decode(parts.uri.path()),
        query: parse_query(parts.uri.query().unwrap_or("")),
        range: parts
            .headers
            .get("range")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        signed: parts
            .uri
            .query()
            .is_some_and(|q| q.contains("X-Amz-Signature=")),
    };
    respond(&shared, &call, &bytes)
}

/// Answer one request. Runs synchronously so the lock is never held across an await.
fn respond(shared: &Shared, call: &Recorded, body: &[u8]) -> Response {
    let mut state = lock(shared);
    state.log.push(call.clone());
    if !call.signed {
        return xml_error(403, "AccessDenied", "request is not signed");
    }
    if let Some(failure) = take_failure(&mut state) {
        return failure;
    }
    let (bucket, key) = split_path(&call.path);
    if bucket != shared.bucket {
        return xml_error(404, "NoSuchBucket", "the bucket does not exist");
    }
    if key.is_empty() {
        return bucket_op(&state, call);
    }
    object_op(&mut state, call, key, body)
}

/// Serve the next injected failure, if any is still pending.
fn take_failure(state: &mut Memory) -> Option<Response> {
    if state.fail_left == 0 {
        return None;
    }
    state.fail_left -= 1;
    let code = match state.fail_status {
        403 => "AccessDenied",
        429 => "SlowDown",
        500 => "InternalError",
        503 => "ServiceUnavailable",
        _ => "InjectedFailure",
    };
    Some(xml_error(state.fail_status, code, "injected failure"))
}

fn bucket_op(state: &Memory, call: &Recorded) -> Response {
    match (call.method.as_str(), call.param("list-type")) {
        ("GET", Some("2")) => list_page(state, call),
        _ => xml_error(405, "MethodNotAllowed", "unsupported bucket operation"),
    }
}

fn object_op(state: &mut Memory, call: &Recorded, key: &str, body: &[u8]) -> Response {
    match call.method.as_str() {
        "HEAD" => head_object(state, key),
        "GET" => get_object(state, key, call.range.as_deref()),
        "PUT" => put_object(state, call, key, body),
        "POST" => post_object(state, call, key, body),
        "DELETE" => delete_object(state, call, key),
        _ => xml_error(405, "MethodNotAllowed", "unsupported object operation"),
    }
}

/// `ListObjectsV2`: keys after the continuation token, at most one page, sorted.
fn list_page(state: &Memory, call: &Recorded) -> Response {
    let prefix = call.param("prefix").unwrap_or("");
    let after = call
        .param("continuation-token")
        .or_else(|| call.param("start-after"))
        .unwrap_or("");
    let limit = call
        .param("max-keys")
        .and_then(|value| value.parse::<usize>().ok())
        .map_or(PAGE_SIZE, |max| max.clamp(1, PAGE_SIZE));
    let matching: Vec<&String> = state
        .objects
        .keys()
        .filter(|key| key.starts_with(prefix) && key.as_str() > after)
        .collect();
    let page = &matching[..matching.len().min(limit)];
    let truncated = matching.len() > page.len();

    let contents: String = page
        .iter()
        .map(|key| {
            let size = state.objects.get(*key).map_or(0, Vec::len);
            format!(
                "<Contents><Key>{}</Key><Size>{size}</Size></Contents>",
                escape(key)
            )
        })
        .collect::<Vec<_>>()
        .concat();
    let token = match page.last() {
        Some(last) if truncated => format!(
            "<NextContinuationToken>{}</NextContinuationToken>",
            escape(last)
        ),
        _ => String::new(),
    };
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{limit}</MaxKeys><IsTruncated>{truncated}</IsTruncated>{contents}{token}</ListBucketResult>",
        escape(prefix),
        page.len(),
    );
    reply(200, Body::from(xml), &[("content-type", "application/xml")])
}

fn head_object(state: &Memory, key: &str) -> Response {
    match state.objects.get(key) {
        Some(bytes) => reply(
            200,
            Body::empty(),
            &[
                ("content-length", &bytes.len().to_string()),
                ("etag", &etag(bytes)),
            ],
        ),
        None => xml_error(404, "NotFound", "the key does not exist"),
    }
}

fn get_object(state: &Memory, key: &str, range: Option<&str>) -> Response {
    let Some(bytes) = state.objects.get(key) else {
        return xml_error(404, "NoSuchKey", "the key does not exist");
    };
    let Some(spec) = range else {
        return reply(200, Body::from(bytes.clone()), &[("etag", &etag(bytes))]);
    };
    match parse_range(spec, bytes.len()) {
        Some((start, end)) => reply(
            206,
            Body::from(bytes[start..=end].to_vec()),
            &[
                ("etag", &etag(bytes)),
                (
                    "content-range",
                    &format!("bytes {start}-{end}/{}", bytes.len()),
                ),
            ],
        ),
        None => xml_error(
            416,
            "InvalidRange",
            "the requested range is not satisfiable",
        ),
    }
}

/// `PutObject`, or `UploadPart` when the request names an upload and a part number.
fn put_object(state: &mut Memory, call: &Recorded, key: &str, body: &[u8]) -> Response {
    if let (Some(upload_id), Some(number)) = (call.param("uploadId"), call.param("partNumber")) {
        return upload_part(state, upload_id, number, key, body);
    }
    state.objects.insert(key.to_owned(), body.to_vec());
    reply(200, Body::empty(), &[("etag", &etag(body))])
}

fn upload_part(
    state: &mut Memory,
    upload_id: &str,
    number: &str,
    key: &str,
    body: &[u8],
) -> Response {
    let Some(upload) = state.uploads.get_mut(upload_id).filter(|u| u.key == key) else {
        return xml_error(404, "NoSuchUpload", "the upload does not exist");
    };
    let number = match number.parse::<u32>() {
        Ok(n) if (1..=MAX_PART_NUMBER).contains(&n) => n,
        _ => return xml_error(400, "InvalidArgument", "part number out of range"),
    };
    let tag = etag(body);
    upload.parts.insert(number, (tag.clone(), body.to_vec()));
    reply(200, Body::empty(), &[("etag", &tag)])
}

fn post_object(state: &mut Memory, call: &Recorded, key: &str, body: &[u8]) -> Response {
    if call.param("uploads").is_some() {
        return create_upload(state, key);
    }
    match call.param("uploadId") {
        Some(upload_id) => complete_upload(state, upload_id, key, body),
        None => xml_error(400, "InvalidRequest", "unsupported POST"),
    }
}

fn create_upload(state: &mut Memory, key: &str) -> Response {
    state.next_upload += 1;
    let upload_id = format!("upload-{:08}", state.next_upload);
    state.uploads.insert(
        upload_id.clone(),
        Upload {
            key: key.to_owned(),
            parts: BTreeMap::new(),
        },
    );
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><InitiateMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Key>{}</Key><UploadId>{upload_id}</UploadId></InitiateMultipartUploadResult>",
        escape(key)
    );
    reply(200, Body::from(xml), &[("content-type", "application/xml")])
}

/// `CompleteMultipartUpload`: assembles the listed parts, or answers with an `<Error>` body when told to.
fn complete_upload(state: &mut Memory, upload_id: &str, key: &str, body: &[u8]) -> Response {
    let Some(upload) = state.uploads.get(upload_id).filter(|u| u.key == key) else {
        return xml_error(404, "NoSuchUpload", "the upload does not exist");
    };
    if state.complete_errors > 0 {
        state.complete_errors -= 1;
        return xml_error(
            200,
            "InternalError",
            "We encountered an internal error. Please try again.",
        );
    }
    let Some(assembled) = assemble(upload, &parse_parts(body)) else {
        return xml_error(
            400,
            "InvalidPart",
            "the part list does not match the uploaded parts",
        );
    };
    let tag = etag(&assembled);
    state.uploads.remove(upload_id);
    state.objects.insert(key.to_owned(), assembled);
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CompleteMultipartUploadResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Key>{}</Key><ETag>{tag}</ETag></CompleteMultipartUploadResult>",
        escape(key)
    );
    reply(200, Body::from(xml), &[("content-type", "application/xml")])
}

/// Concatenate the requested parts in order, or `None` when the list is unordered or unknown.
fn assemble(upload: &Upload, requested: &[(u32, String)]) -> Option<Vec<u8>> {
    let ascending = requested.windows(2).all(|pair| pair[0].0 < pair[1].0);
    if requested.is_empty() || !ascending {
        return None;
    }
    let parts: Option<Vec<&[u8]>> = requested
        .iter()
        .map(|(number, tag)| {
            let (stored_tag, bytes) = upload.parts.get(number)?;
            (stored_tag == tag).then_some(&bytes[..])
        })
        .collect();
    Some(parts?.concat())
}

/// The (part number, `ETag`) pairs of a `CompleteMultipartUpload` body, in the order listed.
fn parse_parts(body: &[u8]) -> Vec<(u32, String)> {
    let text = String::from_utf8_lossy(body);
    text.split("<Part>")
        .skip(1)
        .filter_map(|part| {
            let number = between(part, "<PartNumber>", "</PartNumber>")?
                .trim()
                .parse::<u32>()
                .ok()?;
            let tag = between(part, "<ETag>", "</ETag>")?
                .trim()
                .replace("&quot;", "\"");
            Some((number, tag))
        })
        .collect()
}

fn delete_object(state: &mut Memory, call: &Recorded, key: &str) -> Response {
    if let Some(upload_id) = call.param("uploadId") {
        let owned = state
            .uploads
            .get(upload_id)
            .is_some_and(|upload| upload.key == key);
        if owned {
            state.uploads.remove(upload_id);
            return reply(204, Body::empty(), &[]);
        }
        return xml_error(404, "NoSuchUpload", "the upload does not exist");
    }
    state.objects.remove(key);
    reply(204, Body::empty(), &[])
}

/// Build a response with the given status, body and headers.
fn reply(status: u16, body: Body, headers: &[(&'static str, &str)]) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in headers {
        if let Ok(value) = axum::http::HeaderValue::from_str(value) {
            response.headers_mut().insert(*name, value);
        }
    }
    response
}

/// An S3-style XML error response.
fn xml_error(status: u16, code: &str, message: &str) -> Response {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Code>{code}</Code><Message>{}</Message></Error>",
        escape(message)
    );
    reply(
        status,
        Body::from(xml),
        &[("content-type", "application/xml")],
    )
}

/// Quoted `ETag` for `bytes`: the `BLAKE3` hex of the content, which is enough for these tests.
fn etag(bytes: &[u8]) -> String {
    format!("\"{}\"", blake3::hash(bytes).to_hex())
}

/// Parse `bytes=start-end` or `bytes=start-` into an inclusive window of an object of `size` bytes.
fn parse_range(spec: &str, size: usize) -> Option<(usize, usize)> {
    let (start, end) = spec.strip_prefix("bytes=")?.split_once('-')?;
    let start: usize = start.parse().ok()?;
    let last = size.checked_sub(1)?;
    let end = if end.is_empty() {
        last
    } else {
        end.parse::<usize>().ok()?.min(last)
    };
    (start <= end).then_some((start, end))
}

/// Split `/bucket/key/parts` into the bucket and the rest; the rest is empty for bucket requests.
fn split_path(path: &str) -> (&str, &str) {
    let trimmed = path.trim_start_matches('/');
    trimmed.split_once('/').unwrap_or((trimmed, ""))
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(key), percent_decode(value))
        })
        .collect()
}

fn percent_decode(raw: &str) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(hex_value);
            let low = bytes.next().and_then(hex_value);
            out.push(match (high, low) {
                (Some(h), Some(l)) => h * 16 + l,
                _ => b'%',
            });
        } else {
            out.push(byte);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let rest = text.split_once(open)?.1;
    Some(rest.split_once(close)?.0)
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
