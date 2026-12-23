// SPDX-License-Identifier: Apache-2.0
//! WCAG 2.x contrast checks for the text colour pairs used in `style.css`.
//! Each pair names the stylesheet tokens it uses, and a drift test confirms the stylesheet
//! still declares those exact values, so the table cannot silently diverge from the CSS.

type Rgb = [u8; 3];

const STYLESHEET: &str = include_str!("../assets/style.css");

/// WCAG AA minimum for normal-size text.
const AA_TEXT: f64 = 4.5;

/// Dark surfaces that translucent tints sit on. Tints are checked over both, and the worse
/// result counts.
const DARK_SURFACE: &str = "#262833";
const DARK_CANVAS: &str = "#1d1e26";

/// Background of a pair.
enum Bg {
    /// An opaque colour: (token, hex).
    Solid(&'static str, &'static str),
    /// A translucent tint: (token, hex of the tint colour, opacity in percent).
    Tint(&'static str, &'static str, u32),
}

/// A text colour and the background it is drawn on: (token, hex) for the foreground.
struct Pair {
    label: &'static str,
    fg: (&'static str, &'static str),
    bg: Bg,
}

/// Every foreground and background pair used for text or text-bearing icons.
/// Light values are the brand tokens; dark values are the proposed ones, with
/// `--danger` adjusted from #f97066 to #ff7a70 because the tint failed on surface.
/// `ink-subtle` is left out on purpose: it is only for disabled text, which WCAG exempts,
/// and placeholders use `ink-meta` instead because `ink-subtle` is 3.35:1 on white.
const PAIRS: &[Pair] = &[
    Pair {
        label: "light ink on canvas",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--canvas", "#eceef3"),
    },
    Pair {
        label: "light ink on surface",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--surface", "#ffffff"),
    },
    Pair {
        label: "light ink on canvas-inset",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--canvas-inset", "#dee2eb"),
    },
    Pair {
        label: "light ink-muted on canvas",
        fg: ("--ink-muted", "#494c59"),
        bg: Bg::Solid("--canvas", "#eceef3"),
    },
    Pair {
        label: "light ink-muted on surface",
        fg: ("--ink-muted", "#494c59"),
        bg: Bg::Solid("--surface", "#ffffff"),
    },
    Pair {
        label: "light ink-muted on canvas-inset",
        fg: ("--ink-muted", "#494c59"),
        bg: Bg::Solid("--canvas-inset", "#dee2eb"),
    },
    Pair {
        label: "light ink-meta on canvas",
        fg: ("--ink-meta", "#676b79"),
        bg: Bg::Solid("--canvas", "#eceef3"),
    },
    Pair {
        label: "light ink-meta on surface",
        fg: ("--ink-meta", "#676b79"),
        bg: Bg::Solid("--surface", "#ffffff"),
    },
    Pair {
        label: "light accent on surface",
        fg: ("--accent", "#4f46e5"),
        bg: Bg::Solid("--surface", "#ffffff"),
    },
    Pair {
        label: "light accent on canvas",
        fg: ("--accent", "#4f46e5"),
        bg: Bg::Solid("--canvas", "#eceef3"),
    },
    Pair {
        label: "light on-accent on accent",
        fg: ("--on-accent", "#ffffff"),
        bg: Bg::Solid("--accent", "#4f46e5"),
    },
    Pair {
        label: "light on-accent on accent-deep",
        fg: ("--on-accent", "#ffffff"),
        bg: Bg::Solid("--accent-deep", "#3b34c0"),
    },
    Pair {
        label: "light accent-deep on accent-soft",
        fg: ("--accent-deep", "#3b34c0"),
        bg: Bg::Solid("--accent-soft", "#e8e7fb"),
    },
    Pair {
        label: "light ink on accent-soft",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--accent-soft", "#e8e7fb"),
    },
    Pair {
        label: "light public on public-bg",
        fg: ("--public-fg", "#1a6338"),
        bg: Bg::Solid("--public-bg", "#dcefe3"),
    },
    Pair {
        label: "light ink on public-bg",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--public-bg", "#dcefe3"),
    },
    Pair {
        label: "light attention on attention-bg",
        fg: ("--attention-fg", "#6e5100"),
        bg: Bg::Solid("--attention-bg", "#f6ecce"),
    },
    Pair {
        label: "light ink on attention-bg",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--attention-bg", "#f6ecce"),
    },
    Pair {
        label: "light success on surface",
        fg: ("--success", "#1a7f4e"),
        bg: Bg::Solid("--surface", "#ffffff"),
    },
    Pair {
        label: "light danger on surface",
        fg: ("--danger", "#b42318"),
        bg: Bg::Solid("--surface", "#ffffff"),
    },
    Pair {
        label: "light danger on canvas",
        fg: ("--danger", "#b42318"),
        bg: Bg::Solid("--canvas", "#eceef3"),
    },
    Pair {
        label: "light danger on danger-bg",
        fg: ("--danger", "#b42318"),
        bg: Bg::Solid("--danger-bg", "#fdecea"),
    },
    Pair {
        label: "light ink on danger-bg",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--danger-bg", "#fdecea"),
    },
    Pair {
        label: "light on-danger on danger",
        fg: ("--on-danger", "#ffffff"),
        bg: Bg::Solid("--danger", "#b42318"),
    },
    Pair {
        label: "dark ink on canvas",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Solid("--canvas", "#1d1e26"),
    },
    Pair {
        label: "dark ink on surface",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Solid("--surface", "#262833"),
    },
    Pair {
        label: "dark ink on canvas-inset",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Solid("--canvas-inset", "#15161c"),
    },
    Pair {
        label: "dark ink-muted on canvas",
        fg: ("--ink-muted", "#c9ccd6"),
        bg: Bg::Solid("--canvas", "#1d1e26"),
    },
    Pair {
        label: "dark ink-muted on surface",
        fg: ("--ink-muted", "#c9ccd6"),
        bg: Bg::Solid("--surface", "#262833"),
    },
    Pair {
        label: "dark ink-muted on canvas-inset",
        fg: ("--ink-muted", "#c9ccd6"),
        bg: Bg::Solid("--canvas-inset", "#15161c"),
    },
    Pair {
        label: "dark ink-meta on canvas",
        fg: ("--ink-meta", "#aeb2c0"),
        bg: Bg::Solid("--canvas", "#1d1e26"),
    },
    Pair {
        label: "dark ink-meta on surface",
        fg: ("--ink-meta", "#aeb2c0"),
        bg: Bg::Solid("--surface", "#262833"),
    },
    Pair {
        label: "dark accent on canvas",
        fg: ("--accent", "#8b85f0"),
        bg: Bg::Solid("--canvas", "#1d1e26"),
    },
    Pair {
        label: "dark accent on surface",
        fg: ("--accent", "#8b85f0"),
        bg: Bg::Solid("--surface", "#262833"),
    },
    Pair {
        label: "dark on-accent on accent",
        fg: ("--on-accent", "#1d1e26"),
        bg: Bg::Solid("--accent", "#8b85f0"),
    },
    Pair {
        label: "dark on-accent on accent-deep",
        fg: ("--on-accent", "#1d1e26"),
        bg: Bg::Solid("--accent-deep", "#a9a4f5"),
    },
    Pair {
        label: "dark accent-deep on accent-soft",
        fg: ("--accent-deep", "#a9a4f5"),
        bg: Bg::Tint("--accent-soft", "#8b85f0", 16),
    },
    Pair {
        label: "dark ink on accent-soft",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Tint("--accent-soft", "#8b85f0", 16),
    },
    Pair {
        label: "dark public on public-bg",
        fg: ("--public-fg", "#5fcf8f"),
        bg: Bg::Tint("--public-bg", "#5fcf8f", 14),
    },
    Pair {
        label: "dark ink on public-bg",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Tint("--public-bg", "#5fcf8f", 14),
    },
    Pair {
        label: "dark attention on attention-bg",
        fg: ("--attention-fg", "#e3b341"),
        bg: Bg::Tint("--attention-bg", "#e3b341", 14),
    },
    Pair {
        label: "dark ink on attention-bg",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Tint("--attention-bg", "#e3b341", 14),
    },
    Pair {
        label: "dark success on surface",
        fg: ("--success", "#4cc38a"),
        bg: Bg::Solid("--surface", "#262833"),
    },
    Pair {
        label: "dark danger on surface",
        fg: ("--danger", "#ff7a70"),
        bg: Bg::Solid("--surface", "#262833"),
    },
    Pair {
        label: "dark danger on canvas",
        fg: ("--danger", "#ff7a70"),
        bg: Bg::Solid("--canvas", "#1d1e26"),
    },
    Pair {
        label: "dark danger on danger-bg",
        fg: ("--danger", "#ff7a70"),
        bg: Bg::Tint("--danger-bg", "#ff7a70", 14),
    },
    Pair {
        label: "dark ink on danger-bg",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Tint("--danger-bg", "#ff7a70", 14),
    },
    Pair {
        label: "dark on-danger on danger",
        fg: ("--on-danger", "#1d1e26"),
        bg: Bg::Solid("--danger", "#ff7a70"),
    },
    Pair {
        label: "light ink on hero-mid",
        fg: ("--ink", "#1d1e26"),
        bg: Bg::Solid("--hero-mid", "#d3d7f4"),
    },
    Pair {
        label: "light ink-muted on hero-mid",
        fg: ("--ink-muted", "#494c59"),
        bg: Bg::Solid("--hero-mid", "#d3d7f4"),
    },
    Pair {
        label: "dark ink on hero-mid",
        fg: ("--ink", "#ffffff"),
        bg: Bg::Solid("--hero-mid", "#272a58"),
    },
    Pair {
        label: "dark ink-muted on hero-mid",
        fg: ("--ink-muted", "#c9ccd6"),
        bg: Bg::Solid("--hero-mid", "#272a58"),
    },
    Pair {
        label: "light on-dust on the darkest light gray",
        fg: ("--on-dust", "#1d1e26"),
        bg: Bg::Solid("--dust-top", "#c4c4c4"),
    },
    Pair {
        label: "light on-dust-muted on the darkest light gray",
        fg: ("--on-dust-muted", "#494c59"),
        bg: Bg::Solid("--dust-top", "#c4c4c4"),
    },
    Pair {
        label: "dark on-dust on the lightest dark gray",
        fg: ("--on-dust", "#ffffff"),
        bg: Bg::Solid("--dust-top", "#3b3b3b"),
    },
    Pair {
        label: "dark on-dust-muted on the lightest dark gray",
        fg: ("--on-dust-muted", "#c9ccd6"),
        bg: Bg::Solid("--dust-top", "#3b3b3b"),
    },
];

/// Parses `#rrggbb` into channels, or `None` for anything else.
fn parse_hex(hex: &str) -> Option<Rgb> {
    let digits = hex.strip_prefix('#')?;
    if digits.len() != 6 || !digits.is_ascii() {
        return None;
    }
    let channel = |index: usize| u8::from_str_radix(&digits[index..index + 2], 16).ok();
    Some([channel(0)?, channel(2)?, channel(4)?])
}

/// Linearised sRGB channel value from WCAG 2.x.
fn linear(channel: u8) -> f64 {
    let scaled = f64::from(channel) / 255.0;
    if scaled <= 0.03928 {
        scaled / 12.92
    } else {
        ((scaled + 0.055) / 1.055).powf(2.4)
    }
}

/// Relative luminance from WCAG 2.x.
fn luminance(rgb: Rgb) -> f64 {
    0.2126 * linear(rgb[0]) + 0.7152 * linear(rgb[1]) + 0.0722 * linear(rgb[2])
}

/// Contrast ratio between two colours, from 1 to 21.
fn contrast_ratio(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

/// Colour of `fg` at `percent` opacity drawn over `base`.
fn over(fg: Rgb, percent: u32, base: Rgb) -> Rgb {
    let mix = |index: usize| {
        let value = (u32::from(fg[index]) * percent
            + u32::from(base[index]) * 100u32.saturating_sub(percent)
            + 50)
            / 100;
        u8::try_from(value).unwrap_or(u8::MAX)
    };
    [mix(0), mix(1), mix(2)]
}

/// Opaque colours a background resolves to. A tint resolves over each dark base.
fn backgrounds(bg: &Bg) -> Option<Vec<Rgb>> {
    match *bg {
        Bg::Solid(_, hex) => Some(vec![parse_hex(hex)?]),
        Bg::Tint(_, hex, percent) => {
            let tint = parse_hex(hex)?;
            [DARK_SURFACE, DARK_CANVAS]
                .iter()
                .map(|base| parse_hex(base).map(|base| over(tint, percent, base)))
                .collect()
        }
    }
}

/// Lowest contrast ratio of `fg` against any of the backgrounds.
fn worst_ratio(fg: Rgb, backgrounds: &[Rgb]) -> f64 {
    backgrounds
        .iter()
        .map(|&bg| contrast_ratio(fg, bg))
        .fold(f64::INFINITY, f64::min)
}

/// The CSS declaration a pair relies on, for the stylesheet drift check.
fn declarations(pair: &Pair) -> Vec<String> {
    let (fg_token, fg_hex) = pair.fg;
    let mut out = vec![format!("{fg_token}: {fg_hex};")];
    match pair.bg {
        Bg::Solid(token, hex) => out.push(format!("{token}: {hex};")),
        Bg::Tint(token, hex, percent) => {
            if let Some([r, g, b]) = parse_hex(hex) {
                out.push(format!("{token}: rgba({r}, {g}, {b}, 0.{percent:02});"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHITE: Rgb = [255, 255, 255];
    const BLACK: Rgb = [0, 0, 0];

    #[test]
    fn every_pair_meets_aa_for_normal_text() {
        for pair in PAIRS {
            let fg = parse_hex(pair.fg.1).expect("fg hex must parse");
            let bgs = backgrounds(&pair.bg).expect("bg hex must parse");
            let ratio = worst_ratio(fg, &bgs);
            assert!(
                ratio >= AA_TEXT,
                "{}: {ratio:.2}:1 is below {AA_TEXT}:1",
                pair.label
            );
        }
    }

    #[test]
    fn every_pair_is_declared_in_the_stylesheet() {
        for pair in PAIRS {
            for declaration in declarations(pair) {
                assert!(
                    STYLESHEET.contains(&declaration),
                    "{}: `{declaration}` is not declared in style.css",
                    pair.label
                );
            }
        }
    }

    #[test]
    fn black_on_white_is_twenty_one_to_one() {
        assert!((contrast_ratio(BLACK, WHITE) - 21.0).abs() < 1e-9);
        assert!((contrast_ratio(WHITE, WHITE) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn ratio_is_symmetric() {
        let (a, b) = ([0x1d, 0x1e, 0x26], [0xec, 0xee, 0xf3]);
        assert!((contrast_ratio(a, b) - contrast_ratio(b, a)).abs() < 1e-12);
    }

    #[test]
    fn parse_hex_accepts_only_six_digit_hex() {
        assert_eq!(parse_hex("#1d1e26"), Some([0x1d, 0x1e, 0x26]));
        assert!(parse_hex("#fff").is_none());
        assert!(parse_hex("1d1e26").is_none());
        assert!(parse_hex("#gggggg").is_none());
        assert!(parse_hex("#12345678").is_none());
        assert!(parse_hex("#ééé").is_none());
    }

    #[test]
    fn over_blends_by_opacity() {
        assert_eq!(over([255, 0, 0], 50, BLACK), [128, 0, 0]);
        assert_eq!(over([255, 0, 0], 100, BLACK), [255, 0, 0]);
        assert_eq!(over([255, 0, 0], 0, BLACK), BLACK);
    }

    #[test]
    fn subtle_ink_fails_aa_so_it_stays_out_of_the_table() {
        let subtle = parse_hex("#888c9b").expect("valid hex");
        assert!(contrast_ratio(subtle, WHITE) < AA_TEXT);
        assert!(PAIRS.iter().all(|pair| pair.fg.1 != "#888c9b"));
    }

    #[test]
    fn the_original_danger_tint_fails_so_the_adjusted_value_is_required() {
        let original = parse_hex("#f97066").expect("valid hex");
        let surface_tint = over(original, 14, parse_hex(DARK_SURFACE).expect("valid hex"));
        assert!(contrast_ratio(original, surface_tint) < AA_TEXT);
    }
}
