// SPDX-License-Identifier: Apache-2.0
//! Model card rendering: `CommonMark` with tables, task lists, footnotes and strikethrough, converted
//! to HTML and sanitized before a page may show it. The sanitized output is the only card data a
//! page inserts unescaped.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use ammonia::{Builder, UrlRelative, UrlRelativeEvaluate};
use kipu_core::urls::REVISION_ROOT_SEGMENTS;
use pulldown_cmark::{html, CowStr, Event, Options, Parser};

/// Elements a card may keep. Every other element is removed and its text kept.
const ALLOWED_TAGS: &[&str] = &[
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "p",
    "ul",
    "ol",
    "li",
    "blockquote",
    "pre",
    "code",
    "em",
    "strong",
    "del",
    "a",
    "img",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "hr",
    "br",
    "sup",
    "sub",
    "details",
    "summary",
    "input",
];

/// Attributes each kept element may carry. Anything else is removed.
const TAG_ATTRIBUTES: [(&str, &[&str]); 5] = [
    ("a", &["href", "title"]),
    ("img", &["src", "alt", "title"]),
    ("code", &["class"]),
    ("ol", &["start"]),
    ("input", &["type", "checked", "disabled"]),
];

/// URL schemes a kept link or image may use, checked by the sanitizer.
const URL_SCHEMES: [&str; 3] = ["http", "https", "mailto"];

/// Relationship set on every link: no opener, no referrer, and no search-engine follow.
const LINK_REL: &str = "noopener noreferrer nofollow";

/// Deepest Markdown container nesting the sanitizer receives. Deeper containers are flattened.
const MAX_NESTING: usize = 64;

/// Raw HTML start tags the sanitizer receives in total. The HTML parser takes time quadratic in
/// the depth of open elements, so once the budget is spent, raw HTML is shown as text. The count
/// never goes down, so closing tags cannot buy back room.
const RAW_TAG_BUDGET: usize = 4_096;

/// Elements that never have content, so they never open a level of nesting.
const VOID_ELEMENTS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Opening markup of a code block: a copy button, then the `pre` element that follows it.
const CODE_BLOCK_OPEN: &str = r#"<div class="code-block"><button type="button" class="copy-code" aria-label="Copy code">Copy</button><pre>"#;

/// Closing markup of a code block.
const CODE_BLOCK_CLOSE: &str = "</pre></div>";

/// `CommonMark` with tables, task lists, footnotes and strikethrough, converted and sanitized.
///
/// `base_path` is the site path that relative links and images resolve against, for example
/// `/acme/bert/resolve/main/`. Relative URLs that would climb above the revision root are dropped.
#[must_use]
pub fn render_card_html(markdown: &str, base_path: &str) -> String {
    let raw = markdown_to_html(markdown);
    let clean = sanitize(&raw, base_path);
    wrap_code_blocks(&clean)
}

/// Converts Markdown to HTML. Raw HTML in the input passes through for the sanitizer, within the
/// nesting limit.
fn markdown_to_html(markdown: &str) -> String {
    let mut limit = NestingLimit::default();
    let events =
        Parser::new_ext(markdown, markdown_options()).filter_map(|event| limit.admit(event));
    let mut out = String::with_capacity(markdown.len() + markdown.len() / 2);
    html::push_html(&mut out, events);
    out
}

/// Bounds the markup the sanitizer receives: Markdown nesting and the raw HTML tag budget.
#[derive(Debug, Default)]
struct NestingLimit {
    /// Open Markdown containers that were kept.
    markdown_depth: usize,
    /// Markdown containers opened beyond the limit whose closing events are still to drop.
    dropped_opens: usize,
    /// Raw HTML start tags passed on so far.
    raw_tags: usize,
}

impl NestingLimit {
    /// The event to pass on, or `None` when the event belongs to markup beyond the limit.
    fn admit<'a>(&mut self, event: Event<'a>) -> Option<Event<'a>> {
        match event {
            Event::Start(_) => self.open_markdown(event),
            Event::End(_) => self.close_markdown(event),
            Event::Html(text) => Some(self.raw(text, Event::Html)),
            Event::InlineHtml(text) => Some(self.raw(text, Event::InlineHtml)),
            other => Some(other),
        }
    }

    /// Keeps a Markdown container opening, or drops it when the limit is reached.
    fn open_markdown<'a>(&mut self, event: Event<'a>) -> Option<Event<'a>> {
        if self.markdown_depth < MAX_NESTING {
            self.markdown_depth += 1;
            Some(event)
        } else {
            self.dropped_opens += 1;
            None
        }
    }

    /// Keeps the closing event of a kept container, or of a dropped one.
    fn close_markdown<'a>(&mut self, event: Event<'a>) -> Option<Event<'a>> {
        if self.dropped_opens > 0 {
            self.dropped_opens -= 1;
            None
        } else {
            self.markdown_depth = self.markdown_depth.saturating_sub(1);
            Some(event)
        }
    }

    /// Keeps raw HTML as HTML while the tag budget lasts, and shows it as text after that.
    fn raw<'a>(&mut self, text: CowStr<'a>, keep: fn(CowStr<'a>) -> Event<'a>) -> Event<'a> {
        let opened = count_opened_elements(&text);
        if self.raw_tags + opened > RAW_TAG_BUDGET {
            return Event::Text(text);
        }
        self.raw_tags += opened;
        keep(text)
    }
}

/// Counts the start tags of non-void elements in a raw HTML fragment.
fn count_opened_elements(html: &str) -> usize {
    html.match_indices('<')
        .filter(|(index, _)| {
            let rest = &html.as_bytes()[index + 1..];
            rest.first().is_some_and(u8::is_ascii_alphabetic) && !is_void(tag_name(rest))
        })
        .count()
}

/// The leading ASCII-alphanumeric bytes of a tag, which hold its name.
fn tag_name(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|b| !b.is_ascii_alphanumeric())
        .unwrap_or(bytes.len());
    &bytes[..end]
}

/// Whether a tag name, as bytes, is a void element.
fn is_void(name: &[u8]) -> bool {
    VOID_ELEMENTS
        .iter()
        .any(|void| void.as_bytes().eq_ignore_ascii_case(name))
}

/// The extensions a card may use.
fn markdown_options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_FOOTNOTES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
}

/// Sanitizes converted HTML against the card allow-list, resolving relative URLs against `base_path`.
fn sanitize(html: &str, base_path: &str) -> String {
    sanitizer(RelativeUrls::new(base_path))
        .clean(html)
        .to_string()
}

/// The sanitizer configuration. Every default set of ammonia is replaced, so nothing outside the
/// card allow-list survives.
fn sanitizer(urls: RelativeUrls) -> Builder<'static> {
    let mut builder = Builder::empty();
    builder
        .tags(ALLOWED_TAGS.iter().copied().collect())
        .clean_content_tags(HashSet::from(["script", "style"]))
        .tag_attributes(tag_attributes())
        .generic_attributes(HashSet::new())
        .url_schemes(URL_SCHEMES.into_iter().collect())
        .url_relative(UrlRelative::Custom(Box::new(urls)))
        .link_rel(Some(LINK_REL))
        .set_tag_attribute_value("input", "type", "checkbox")
        .set_tag_attribute_value("input", "disabled", "")
        .attribute_filter(filter_attribute);
    builder
}

/// The allowed attributes of each kept element, as the sanitizer expects them.
fn tag_attributes() -> HashMap<&'static str, HashSet<&'static str>> {
    TAG_ATTRIBUTES
        .into_iter()
        .map(|(tag, names)| (tag, names.iter().copied().collect()))
        .collect()
}

/// Decides each attribute value after the allow-list. A value that fails the rules for its element
/// is removed. Every kept value loses `<` and `>`, so a serialized value can never contain a tag.
fn filter_attribute<'u>(element: &str, attribute: &str, value: &'u str) -> Option<Cow<'u, str>> {
    attribute_allowed(element, attribute, value).then(|| strip_angle_brackets(value))
}

/// Whether an attribute value passes the rules for its element and name.
fn attribute_allowed(element: &str, attribute: &str, value: &str) -> bool {
    match (element, attribute) {
        ("code", "class") => is_language_class(value),
        ("img", "src") => is_web_or_relative(value) && !has_control(value),
        (_, "href" | "src") => !has_control(value),
        _ => true,
    }
}

/// Whether a code class is `language-` followed by lower-case letters, digits or `+#_-`.
fn is_language_class(value: &str) -> bool {
    value.strip_prefix("language-").is_some_and(|language| {
        !language.is_empty()
            && language.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'+' | b'#' | b'_' | b'-')
            })
    })
}

/// Whether an image source is relative or uses `http` or `https`.
fn is_web_or_relative(value: &str) -> bool {
    scheme_of(value).is_none_or(|scheme| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    })
}

/// Whether a value holds a control character, which browsers strip or misread inside a URL.
fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// The value with every `<` and `>` removed, borrowed when there is none.
fn strip_angle_brackets(value: &str) -> Cow<'_, str> {
    if value.contains(['<', '>']) {
        Cow::Owned(value.replace(['<', '>'], ""))
    } else {
        Cow::Borrowed(value)
    }
}

/// The scheme of an absolute URL such as `https:` or `mailto:`, or `None` for a relative one.
fn scheme_of(value: &str) -> Option<&str> {
    let value = value.trim_matches(|c: char| c <= ' ');
    let (scheme, _) = value.split_once(':')?;
    let well_formed = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    well_formed.then_some(scheme)
}

/// Wraps every `pre` of sanitized HTML in the code-block markup with its copy button. The `<` of
/// any text or attribute value is escaped or stripped, so `<pre>` occurs only as an element tag.
fn wrap_code_blocks(html: &str) -> String {
    html.replace("<pre>", CODE_BLOCK_OPEN)
        .replace("</pre>", CODE_BLOCK_CLOSE)
}

/// Resolves relative URLs of one card against the directory of its page.
#[derive(Debug)]
struct RelativeUrls {
    /// Segments of the base path, its directory.
    directory: Vec<String>,
    /// Number of leading segments that `..` may never climb above.
    floor: usize,
}

impl RelativeUrls {
    /// Builds the resolver for `base_path`. The first five segments form the revision root.
    fn new(base_path: &str) -> Self {
        let directory: Vec<String> = base_path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(str::to_owned)
            .collect();
        let floor = directory.len().min(REVISION_ROOT_SEGMENTS);
        Self { directory, floor }
    }

    /// Resolves a relative path against the directory, or `None` when it would leave the root.
    fn join(&self, value: &str) -> Option<String> {
        let cut = value.find(['?', '#']).unwrap_or(value.len());
        let (path, suffix) = value.split_at(cut);
        if has_encoded_separator(path) {
            return None;
        }
        let mut stack: Vec<&str> = self.directory.iter().map(String::as_str).collect();
        for segment in path.split('/') {
            match segment {
                "." => {}
                ".." if stack.len() > self.floor => {
                    stack.pop();
                }
                ".." => return None,
                name => stack.push(name),
            }
        }
        Some(format!("/{}{suffix}", stack.join("/")))
    }
}

/// Whether a path holds an encoded dot, slash or backslash, which browsers may decode into
/// dot segments or separators.
fn has_encoded_separator(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    ["%2e", "%2f", "%5c"]
        .iter()
        .any(|needle| lower.contains(needle))
}

impl UrlRelativeEvaluate<'_> for RelativeUrls {
    fn evaluate<'url>(&self, url: &'url str) -> Option<Cow<'url, str>> {
        resolve(url, self).map(Cow::Owned)
    }
}

/// Resolves one relative URL. Absolute URLs with an allowed scheme stay as they are, `#` and
/// root-relative paths stay, `//` is dropped and every other value is joined to the base.
fn resolve(value: &str, urls: &RelativeUrls) -> Option<String> {
    let value = value.trim_matches(|c: char| c <= ' ');
    if is_unsafe(value) || value.starts_with("//") {
        return None;
    }
    if let Some(scheme) = scheme_of(value) {
        return is_allowed_scheme(scheme).then(|| value.to_owned());
    }
    if keeps_as_is(value) {
        return Some(value.to_owned());
    }
    urls.join(value)
}

/// Control characters and backslashes, which browsers treat in surprising ways.
fn is_unsafe(value: &str) -> bool {
    has_control(value) || value.contains('\\')
}

/// Root-relative paths and fragments are left as written.
fn keeps_as_is(value: &str) -> bool {
    value.starts_with('/') || value.starts_with('#')
}

/// Whether a scheme is one a card link may use.
fn is_allowed_scheme(scheme: &str) -> bool {
    URL_SCHEMES
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
}

#[cfg(test)]
#[path = "markdown_tests.rs"]
mod markdown_tests;
