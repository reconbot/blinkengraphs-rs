//! What a page's markup gives away about how it was made. Read from its tags, not searched as
//! text: a page that only writes about a framework would match otherwise.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub url: String,
    /// Loaded by `<script type="module">`.
    pub module: bool,
}

#[derive(Debug, Default)]
pub(crate) struct WebPage {
    /// Scripts and stylesheets the page loads.
    pub links: Vec<Link>,
    /// Pictures and frames it shows, and addresses its inline scripts name, which is how most
    /// services are loaded.
    pub mentions: Vec<String>,
    /// Of each `<meta name>`, the name in lower case, and the content.
    pub metas: Vec<(String, String)>,
    /// The first value of each attribute, over all tags.
    pub attributes: BTreeMap<String, String>,
    pub ids: BTreeSet<String>,
    pub classes: BTreeSet<String>,
    /// Names of form fields.
    pub fields: BTreeSet<String>,
    /// The first of each inline script. A framework's own comes with its name at the start;
    /// further in, one may carry the page's text.
    pub scripts: Vec<String>,
    pub styles: Vec<String>,
    pub comments: Vec<String>,
    /// An inline script or style names its source map.
    pub has_source_map: bool,
}

const EXCERPT: usize = 256;
/// A longer address is no file's, and is passed over.
const LONGEST: usize = 2048;

type Attributes = BTreeMap<String, String>;

impl WebPage {
    /// One pass, so its time grows only with the page's length: the text is a stranger's.
    pub fn new(html: &[u8]) -> WebPage {
        let (mut page, mut scan) = (WebPage::default(), Scanner { bytes: html, at: 0 });
        while scan.skip_past(b'<') {
            if scan.takes(b"!--") {
                page.comments.push(excerpt(scan.until(b"-->")));
            } else if let Some(name) = scan.tag_name() {
                let tag = scan.attributes();
                page.add(&name, &tag);
                if name == "script" || name == "style" {
                    let body = scan.raw(&name);
                    // Data is the page's text again.
                    let data = tag.get("type").is_some_and(|t| t.contains("json"));
                    if !(name == "script" && data) {
                        page.inline(&name, body);
                    }
                }
            }
        }
        page
    }

    fn inline(&mut self, tag: &str, body: &[u8]) {
        let start = excerpt(&body[..body.len().min(EXCERPT)]);
        if start.is_empty() {
            return;
        }
        if tag == "script" {
            // A framework's state is the page's text again.
            let state = ["self.__next_f", "window.__"];
            if !state.iter().any(|s| start.starts_with(s)) {
                addresses(body, &mut self.mentions);
            }
            self.scripts.push(start);
        } else {
            self.styles.push(start);
        }
        let end = &body[body.len().saturating_sub(EXCERPT)..];
        self.has_source_map |= memchr::memmem::find(end, b"# sourceMappingURL=").is_some();
    }

    fn add(&mut self, tag: &str, found: &Attributes) {
        for (name, value) in found {
            if !self.attributes.contains_key(name) {
                self.attributes.insert(name.clone(), value.clone());
            }
        }
        let get = |name: &str| found.get(name).cloned();
        self.ids.extend(get("id"));
        if let Some(list) = found.get("class") {
            let names = list.split_whitespace().map(str::to_string);
            self.classes.extend(names);
        }
        let address = |name: &str| get(name).filter(|u| is_address(u));
        match tag {
            "meta" => {
                if let (Some(name), Some(content)) = (found.get("name"), get("content")) {
                    self.metas.push((name.to_lowercase(), content));
                }
            }
            "input" => self.fields.extend(get("name")),
            "script" => {
                // Some hold a script back until the page is used, or until cookies are agreed to.
                let places = ["src", "data-src", "data-rocket-src", "data-litespeed-src"];
                self.links
                    .extend(places.into_iter().find_map(address).map(|url| Link {
                        url,
                        module: found.get("type").is_some_and(|t| t == "module"),
                    }));
            }
            "iframe" | "img" => self.mentions.extend(address("src")),
            "link" => {
                // Others, such as "canonical", name pages and not parts of this one.
                let kinds = get("rel").unwrap_or_default().to_lowercase();
                let part = |k| matches!(k, "stylesheet" | "preload" | "modulepreload");
                if kinds.split(' ').any(part) {
                    let link = address("href").map(|url| Link { url, module: false });
                    self.links.extend(link);
                }
            }
            _ => {}
        }
    }
}

fn is_address(url: &str) -> bool {
    !url.is_empty() && url.len() <= LONGEST && !url.starts_with("data:")
}

/// Each `//host/path` in a script, `\/\/` in JSON included.
fn addresses(script: &[u8], found: &mut Vec<String>) {
    let mut at = 0;
    while at < script.len() {
        let mut next = at + 1;
        if script.get(next) == Some(&b'\\') {
            next += 1;
        }
        // Not a comment: an address follows a quote or a scheme.
        let before = script[..at].strip_suffix(b"\\").unwrap_or(&script[..at]);
        let follows = matches!(before.last(), Some(b':' | b'"' | b'\'' | b'`'));
        if script[at] != b'/' || script.get(next) != Some(&b'/') || !follows {
            at += 1;
            continue;
        }
        let mut address = b"//".to_vec();
        at = next + 1;
        while let Some(&b) = script.get(at)
            && address.len() < 300
            && b > 0x20
            && !matches!(b, b'"' | b'\'' | b'`' | b'<')
        {
            if b != b'\\' {
                address.push(b);
            }
            at += 1;
        }
        found.push(text(&address));
    }
}

fn is_space(b: u8) -> bool {
    b == 0x20 || (0x09..=0x0D).contains(&b)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn excerpt(bytes: &[u8]) -> String {
    let start = bytes.iter().position(|b| !is_space(*b));
    let rest = &bytes[start.unwrap_or(bytes.len())..];
    text(&rest[..rest.len().min(EXCERPT)])
}

struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Scanner<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at..]
    }

    /// False at the end.
    fn skip_past(&mut self, byte: u8) -> bool {
        let found = memchr::memchr(byte, self.rest());
        self.at = found.map_or(self.bytes.len(), |i| self.at + i + 1);
        found.is_some()
    }

    fn takes(&mut self, text: &[u8]) -> bool {
        let has = self.rest().starts_with(text);
        self.at += if has { text.len() } else { 0 };
        has
    }

    /// To the end where `mark` never comes, as a browser reads it.
    fn until(&mut self, mark: &[u8]) -> &'a [u8] {
        let rest = self.rest();
        let found = memchr::memmem::find(rest, mark);
        self.at += found.map_or(rest.len(), |i| i + mark.len());
        &rest[..found.unwrap_or(rest.len())]
    }

    /// The inside of a script or style, up to its closing tag.
    fn raw(&mut self, tag: &str) -> &'a [u8] {
        let (rest, end) = (self.rest(), format!("</{tag}"));
        let closes = |i: &usize| {
            let part = rest.get(*i..*i + end.len());
            part.is_some_and(|p| p.eq_ignore_ascii_case(end.as_bytes()))
        };
        let found = memchr::memchr_iter(b'<', rest).find(closes);
        let length = found.unwrap_or(rest.len());
        self.at += length;
        &rest[..length]
    }

    /// In lower case; `None` for a closing tag or a stray `<`.
    fn tag_name(&mut self) -> Option<String> {
        if !self.rest().first()?.is_ascii_alphabetic() {
            return None;
        }
        Some(
            self.word(|b| !is_space(b) && b != b'>' && b != b'/')
                .to_lowercase(),
        )
    }

    /// Up to the tag's end; names in lower case, and the first of two with one name.
    fn attributes(&mut self) -> Attributes {
        let mut found = Attributes::new();
        while let Some(&b) = self.bytes.get(self.at) {
            if b == b'>' {
                self.at += 1;
                break;
            }
            if is_space(b) || b == b'/' {
                self.at += 1;
                continue;
            }
            // A name may start with "=", so this always moves on.
            let start = self.at;
            self.at += 1;
            self.word(|b| !is_space(b) && !matches!(b, b'=' | b'>' | b'/'));
            let name = text(&self.bytes[start..self.at]).to_lowercase();
            let value = self.value().unwrap_or_default();
            found.entry(name).or_insert(value);
        }
        found
    }

    fn value(&mut self) -> Option<String> {
        let after = |s: &Scanner, at: usize| {
            let rest = &s.bytes[at..];
            at + rest.iter().take_while(|b| is_space(**b)).count()
        };
        let next = after(self, self.at);
        if self.bytes.get(next) != Some(&b'=') {
            return None;
        }
        self.at = after(self, next + 1);
        let quote = *self.bytes.get(self.at)?;
        if quote != b'"' && quote != b'\'' {
            return Some(self.word(|b| !is_space(b) && b != b'>'));
        }
        self.at += 1;
        let text = self.word(|b| b != quote);
        self.at = (self.at + 1).min(self.bytes.len());
        Some(text)
    }

    fn word(&mut self, holds: impl Fn(u8) -> bool) -> String {
        let rest = self.rest();
        let length = rest.iter().take_while(|b| holds(**b)).count();
        self.at += length;
        text(&rest[..length])
    }
}
