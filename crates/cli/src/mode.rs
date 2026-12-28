//! What the Modes share: their record's envelope, their outcome, and the look of the terminal.

use lookups::{
    headline::{Headline, Level},
    printable,
};
use records::At;
use serde::Serialize;
use serde_json::{Map, Value as Json, json};
use std::io::{IsTerminal, Write};
use target::Chosen;

/// What a Mode found, for a script and for a person.
pub struct Outcome {
    /// What `--fail-on` is held against.
    pub level: Level,
    pub record: Json,
    pub text: String,
}

/// `parts` in the envelope every Mode's record has (spec `rules/cli.md`, Records).
pub fn record(
    mode: &str,
    target: Option<&Chosen>,
    headline: Option<&Headline>,
    parts: Map<String, Json>,
) -> Json {
    let mut out = parts;
    out.insert("record".into(), mode.into());
    out.insert("at".into(), At::secs(model::now()).rfc3339().into());
    out.extend(target.map(|t| ("target".into(), t.text().into())));
    out.extend(headline.map(|h| ("headline".into(), json!(h))));
    fit(Json::Object(out))
}

/// Every text made fit to draw, since a script may print it.
fn fit(v: Json) -> Json {
    match v {
        Json::String(s) => printable(&s, 4096, 1).into(),
        Json::Array(all) => all.into_iter().map(fit).collect(),
        Json::Object(all) => all.into_iter().map(|(k, v)| (k, fit(v))).collect(),
        v => v,
    }
}

/// The part of a lookup that got no answer.
pub fn unanswered() -> Json {
    json!({"reading": "unanswered"})
}

/// A word as records write it.
pub fn spelled(v: &impl Serialize) -> String {
    let v = serde_json::to_value(v).unwrap_or_default();
    v.as_str().unwrap_or_default().to_string()
}

/// Whether what is printed may be colored (https://no-color.org).
pub fn color() -> bool {
    let unwanted = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    std::io::stdout().is_terminal() && !unwanted
}

/// What it is doing now, in place of what it said before; empty clears it. Only for a person
/// watching.
pub fn progress(text: &str) {
    let mut err = std::io::stderr();
    if err.is_terminal() {
        let _ = write!(err, "\r\x1b[K{text}");
        let _ = err.flush();
    }
}

/// Whether public DNS knows of it: a name, and not one on the person's own network.
pub fn has_domain(target: &Chosen) -> bool {
    target.is_name() && !target.is_local()
}

/// Both at once.
pub fn at_once<A: Send, B>(a: impl FnOnce() -> A + Send, b: impl FnOnce() -> B) -> (A, B) {
    std::thread::scope(|s| {
        let a = s.spawn(a);
        let b = b();
        (a.join().unwrap(), b)
    })
}
