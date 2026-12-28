//! Text a server sent, made fit to draw (spec `rules/lookups.md`, "A stranger writes the
//! replies"). It may be endless, turn the line around it right to left, or pile hundreds of
//! accents on one letter; Unicode's advice is https://www.unicode.org/reports/tr36/.

use unicode_general_category::{GeneralCategory::*, get_general_category};

/// The first `lines` lines stay lines, other control characters become spaces, and characters
/// that only steer the text around them go. Cut to `limit` characters.
pub fn printable(text: &str, limit: usize, lines: usize) -> String {
    let (mut out, mut count, mut marks, mut breaks) = (String::new(), 0, 0, 0);
    for c in text.chars() {
        let mut kept = c;
        match get_general_category(c) {
            Control if c == '\n' && breaks + 1 < lines => {
                breaks += 1;
                marks = 0;
            }
            Control | LineSeparator | ParagraphSeparator => {
                kept = ' ';
                marks = 0;
            }
            Format | Unassigned | PrivateUse | Surrogate => continue,
            NonspacingMark | EnclosingMark => {
                marks += 1;
                // Vietnamese and vocalized Hebrew stack two or three.
                if marks > 4 {
                    continue;
                }
            }
            _ => marks = 0,
        }
        if count == limit {
            out.push('…');
            break;
        }
        out.push(kept);
        count += 1;
    }
    out
}

/// One short line.
pub fn tidy(text: &str) -> String {
    // Room for spaces that fold together.
    let wide = printable(text, 1000, 40);
    let line = wide.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > 100 {
        printable(&line, 100, 40)
    } else {
        line
    }
}

/// "a, b, c", or its first few and how many more.
pub fn listed(items: &[String], most: usize) -> String {
    if items.len() <= most {
        items.join(", ")
    } else {
        format!(
            "{} and {} more",
            items[..most].join(", "),
            items.len() - most
        )
    }
}
