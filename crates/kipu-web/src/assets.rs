// SPDX-License-Identifier: Apache-2.0
//! Static assets embedded in the binary and served under `/static`.

/// Every embedded asset as (bare file name, content type, bytes).
const ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "style.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/style.css"),
    ),
    (
        "theme.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/theme.js"),
    ),
    (
        "search.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/search.js"),
    ),
    (
        "landing.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/landing.js"),
    ),
    (
        "void-dust.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/void-dust.js"),
    ),
    (
        "plex-sans.woff2",
        "font/woff2",
        include_bytes!("../assets/plex-sans.woff2"),
    ),
    (
        "plex-mono.woff2",
        "font/woff2",
        include_bytes!("../assets/plex-mono.woff2"),
    ),
    (
        "newsreader.woff2",
        "font/woff2",
        include_bytes!("../assets/newsreader.woff2"),
    ),
    (
        "uploader.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/uploader.js"),
    ),
    (
        "uploader.wasm",
        "application/wasm",
        include_bytes!("../assets/uploader.wasm"),
    ),
    (
        "logo.svg",
        "image/svg+xml",
        include_bytes!("../assets/logo.svg"),
    ),
    (
        "logo-dark.svg",
        "image/svg+xml",
        include_bytes!("../assets/logo-dark.svg"),
    ),
    (
        "logo-animated.svg",
        "image/svg+xml",
        include_bytes!("../assets/logo-animated.svg"),
    ),
    (
        "logo-dark-animated.svg",
        "image/svg+xml",
        include_bytes!("../assets/logo-dark-animated.svg"),
    ),
    (
        "favicon.svg",
        "image/svg+xml",
        include_bytes!("../assets/favicon.svg"),
    ),
    (
        "favicon.ico",
        "image/x-icon",
        include_bytes!("../assets/favicon.ico"),
    ),
    (
        "apple-touch-icon.png",
        "image/png",
        include_bytes!("../assets/apple-touch-icon.png"),
    ),
];

/// Content type and bytes of an embedded asset, looked up by its bare file name such as
/// `style.css`. Returns `None` for anything not in the table, including paths with separators.
#[must_use]
pub fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    ASSETS
        .iter()
        .find(|(name, _, _)| *name == path)
        .map(|&(_, content_type, bytes)| (content_type, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_listed_asset_has_content() {
        for &(name, content_type, _) in ASSETS {
            let (found_type, bytes) = asset(name).expect("listed asset must resolve");
            assert_eq!(found_type, content_type, "content type for {name}");
            assert!(!bytes.is_empty(), "{name} is empty");
        }
    }

    #[test]
    fn all_expected_files_are_embedded() {
        let names: Vec<&str> = ASSETS.iter().map(|(name, _, _)| *name).collect();
        let expected = [
            "style.css",
            "theme.js",
            "landing.js",
            "void-dust.js",
            "search.js",
            "logo.svg",
            "logo-dark.svg",
            "logo-animated.svg",
            "logo-dark-animated.svg",
            "favicon.svg",
            "favicon.ico",
            "apple-touch-icon.png",
        ];
        for name in expected {
            assert!(names.contains(&name), "{name} is not embedded");
        }
    }

    /// The structure layer takes its colors from the color tokens and writes none of its own.
    #[test]
    fn the_structure_layer_writes_no_color_literals_of_its_own() {
        let (_, css) = asset("style.css").expect("stylesheet");
        let css = std::str::from_utf8(css).expect("utf-8");
        let layer = css
            .split("Structure: system fonts, 6px radius")
            .nth(1)
            .expect("the structure layer");
        for (at, _) in layer.match_indices('#') {
            let literal: String = layer[at..]
                .chars()
                .take_while(|c| *c == '#' || c.is_ascii_hexdigit())
                .collect();
            let is_selector_or_prose = literal.len() < 4;
            assert!(is_selector_or_prose, "color literal {literal}");
        }
    }

    #[test]
    fn unknown_names_return_none() {
        assert!(asset("missing.css").is_none());
        assert!(asset("").is_none());
        assert!(asset("STYLE.CSS").is_none());
        assert!(asset("style.css ").is_none());
    }

    #[test]
    fn traversal_returns_none() {
        assert!(asset("../Cargo.toml").is_none());
        assert!(asset("../../etc/passwd").is_none());
        assert!(asset("/style.css").is_none());
        assert!(asset("style.css/../../Cargo.toml").is_none());
        assert!(asset("..%2fCargo.toml").is_none());
    }

    #[test]
    fn text_and_svg_assets_name_no_remote_url() {
        for name in [
            "style.css",
            "theme.js",
            "landing.js",
            "void-dust.js",
            "search.js",
            "logo.svg",
            "logo-dark.svg",
            "logo-animated.svg",
            "logo-dark-animated.svg",
            "favicon.svg",
        ] {
            let (_, bytes) = asset(name).expect("asset must exist");
            let text = std::str::from_utf8(bytes).expect("text asset must be utf-8");
            let text = text.replace(crate::layout::SVG_NAMESPACE, "");
            assert!(!text.contains("http://"), "{name} contains http://");
            assert!(!text.contains("https://"), "{name} contains https://");
        }
    }

    #[test]
    fn script_and_stylesheet_use_text_content_types() {
        assert_eq!(
            asset("style.css").map(|(t, _)| t),
            Some("text/css; charset=utf-8")
        );
        assert_eq!(
            asset("theme.js").map(|(t, _)| t),
            Some("text/javascript; charset=utf-8")
        );
    }
}
