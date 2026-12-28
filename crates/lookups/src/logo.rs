use roxmltree::{Document, ParsingOptions};
use serde::Serialize;
use std::collections::BTreeSet;

/// An SVG checked against the profile inboxes accept, SVG Tiny Portable/Secure
/// (https://datatracker.ietf.org/doc/draft-svg-tiny-ps-abrotman/ section 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BrandLogo {
    pub problems: Vec<Problem>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Problem {
    NotSvg,
    /// The root must say `baseProfile="tiny-ps"` and `version="1.2"`.
    Profile,
    NoTitle,
    /// Elements the profile rules out: pictures, scripts, animation, links.
    Forbidden {
        elements: Vec<String>,
    },
    /// Over the 32 KB the profile advises, which isn't a rule.
    Large {
        bytes: usize,
    },
}

const ADVISED_SIZE: usize = 32_768;

/// Section 2.3, by the elements each ruled-out chapter of SVG Tiny 1.2 defines.
const BANNED: [&str; 18] = [
    "image",
    "switch",
    "audio",
    "video",
    "animation",
    "a",
    "script",
    "handler",
    "listener",
    "foreignObject",
    "animate",
    "set",
    "animateMotion",
    "animateColor",
    "animateTransform",
    "mpath",
    "discard",
    "prefetch",
];

impl BrandLogo {
    /// `svg`: uncompressed.
    pub fn new(svg: &[u8]) -> BrandLogo {
        BrandLogo {
            problems: problems(svg).unwrap_or_else(|| vec![Problem::NotSvg]),
        }
    }

    /// The first thing that keeps inboxes from showing it.
    pub fn fault(&self) -> Option<&Problem> {
        let mut all = self.problems.iter();
        all.find(|p| !matches!(p, Problem::Large { .. }))
    }
}

/// `None` when it isn't an SVG.
fn problems(svg: &[u8]) -> Option<Vec<Problem>> {
    let options = ParsingOptions {
        // Illustrator writes one.
        allow_dtd: true,
        ..Default::default()
    };
    let text = std::str::from_utf8(svg).ok()?;
    let document = Document::parse_with_options(text, options).ok()?;
    let root = document.root_element();
    if root.tag_name().name() != "svg" {
        return None;
    }
    let mut found = vec![];
    if root.attribute("baseProfile") != Some("tiny-ps") || root.attribute("version") != Some("1.2")
    {
        found.push(Problem::Profile);
    }
    let titled = root
        .children()
        .filter(|c| c.tag_name().name() == "title")
        .flat_map(|t| t.children().filter_map(|c| c.text()))
        .any(|t| !t.trim().is_empty());
    if !titled {
        found.push(Problem::NoTitle);
    }
    let elements: BTreeSet<&str> = document
        .descendants()
        .map(|n| n.tag_name().name())
        .filter(|n| BANNED.contains(n))
        .collect();
    if !elements.is_empty() {
        found.push(Problem::Forbidden {
            elements: elements.into_iter().map(str::to_string).collect(),
        });
    }
    if svg.len() > ADVISED_SIZE {
        found.push(Problem::Large { bytes: svg.len() });
    }
    Some(found)
}

impl Problem {
    pub fn explained(&self) -> String {
        match self {
            Problem::NotSvg => "The logo isn't an SVG picture".into(),
            Problem::Profile => {
                "The logo isn't marked as SVG Tiny PS, the only form inboxes accept".into()
            }
            Problem::NoTitle => "The logo has no title, which the standard demands".into(),
            Problem::Forbidden { elements } => {
                let names = elements.join(", ");
                format!("The logo uses {names}, which the standard rules out")
            }
            Problem::Large { bytes } => format!(
                "The logo is {} KB, and the standard advises at most {}",
                bytes / 1024,
                ADVISED_SIZE / 1024
            ),
        }
    }
}
