use crate::{Ask, RecordType, each, tag, tags};
use serde::Serialize;

/// A key a domain signs mail with (RFC 6376). DNS can't list them: a key is found only by its
/// selector, a name the sender made up. So finding none proves nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Key {
    pub selector: String,
    /// An empty `p` takes the key out of use (section 3.6.1).
    pub revoked: bool,
    pub testing: bool,
}

pub fn is_selector(text: &str) -> bool {
    text.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

/// `None` when nothing was answered at all. `nonsense` is a selector nobody has: a domain that
/// answers it answers every name, and those answers aren't keys.
pub fn find(domain: &str, selectors: &[String], nonsense: &str, ask: Ask) -> Option<Vec<Key>> {
    let texts = |selector: &str| -> Option<Vec<String>> {
        let answer = ask(&format!("{selector}._domainkey.{domain}"), RecordType::Txt);
        (!answer.failed()).then(|| answer.texts().into_iter().map(str::to_string).collect())
    };
    let wildcard = texts(nonsense).unwrap_or_default();
    let found = each(selectors, |s| texts(s));
    found.iter().any(Option::is_some).then(|| {
        selectors
            .iter()
            .zip(found)
            .filter_map(|(selector, texts)| {
                texts?
                    .iter()
                    .filter(|t| !wildcard.contains(t))
                    .find_map(|t| Key::new(selector, t))
            })
            .collect()
    })
}

impl Key {
    fn new(selector: &str, record: &str) -> Option<Key> {
        let tags = tags(record);
        let key = tag(&tags, "p")?;
        // `v` may be left out, but where present it is DKIM1.
        if tag(&tags, "v").is_some_and(|v| v != "DKIM1") {
            return None;
        }
        Some(Key {
            selector: selector.into(),
            revoked: key.is_empty(),
            testing: tag(&tags, "t").is_some_and(|t| t.split(':').any(|f| f == "y")),
        })
    }
}
