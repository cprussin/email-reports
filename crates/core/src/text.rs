//! Cleans text written by strangers.

use unicode_general_category::{GeneralCategory, get_general_category};

/// Longest text kept from one field.
const MAX_CHARS: usize = 500;

/// Collapses text to one printable line, cut to a fixed length.
///
/// Newlines, escapes, and bidirectional or zero-width marks let one value pass
/// for another when it is shown.
pub(crate) fn one_line(text: &str) -> String {
    let mut chars = text.chars();
    let printable: String = chars
        .by_ref()
        .take(MAX_CHARS)
        .map(|c| if is_printable(c) { c } else { ' ' })
        .collect();
    let line = printable.split_whitespace().collect::<Vec<_>>().join(" ");
    if chars.next().is_some() {
        format!("{line}...")
    } else {
        line
    }
}

fn is_printable(c: char) -> bool {
    !matches!(
        get_general_category(c),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
            | GeneralCategory::PrivateUse
            | GeneralCategory::SpaceSeparator
            | GeneralCategory::Surrogate
            | GeneralCategory::Unassigned
    )
}

#[cfg(test)]
mod tests {
    use super::{MAX_CHARS, one_line};

    #[test]
    fn hides_nothing_a_terminal_or_page_would_act_on() {
        assert_eq!(
            one_line(" a\n\tb\u{1b}[2Jc\u{202e}d\u{200b}e "),
            "a b [2Jc d e"
        );
    }

    #[test]
    fn cuts_long_text() {
        assert_eq!(
            one_line(&"x".repeat(MAX_CHARS + 1)),
            format!("{}...", "x".repeat(MAX_CHARS))
        );
        assert_eq!(one_line(&"x".repeat(MAX_CHARS)), "x".repeat(MAX_CHARS));
    }
}
