//! What a website was made with, told from its front page and the headers and cookies that came
//! with it. What to look for is in the spec's `lookups/built-with.txt`. A site can hide or fake
//! any of it, so each finding carries what it was told from.

use crate::{companies::owning_domain, printable, tidy, web_page::WebPage};
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::LazyLock,
};

/// In the order shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Site,
    Plugin,
    Framework,
    Build,
    Library,
    Service,
    Server,
    Leftover,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Tool {
    pub name: String,
    pub version: Option<String>,
    pub kind: Kind,
    /// What says so.
    pub evidence: String,
    /// False where it is only likely.
    pub sure: bool,
}

fn tool(name: &str, version: Option<String>, kind: Kind, evidence: String, sure: bool) -> Tool {
    Tool {
        name: name.into(),
        version,
        kind,
        evidence,
        sure,
    }
}

#[derive(Default)]
struct Found {
    tools: Vec<Tool>,
    places: HashMap<String, usize>,
}

impl Found {
    /// Something sure beats a guess, and a version beats none.
    fn add(&mut self, tool: Tool) {
        // WordPress names a plugin by its folder, and the plugin itself its own way.
        let place = self.places.entry(tool.name.to_lowercase());
        let i = *place.or_insert(self.tools.len());
        let Some(old) = self.tools.get_mut(i) else {
            return self.tools.push(tool);
        };
        let newly_known = old.version.is_none() && tool.version.is_some();
        if tool.sure && !old.sure || tool.sure == old.sure && newly_known {
            *old = tool;
        }
    }
}

/// `headers`: their names in lower case. `cookies`: the names of those it set. `host`: the page's
/// own.
pub fn read(
    html: &[u8],
    headers: &BTreeMap<String, String>,
    cookies: &[String],
    host: &str,
) -> Vec<Tool> {
    let page = WebPage::new(html);
    let mut found = Found::default();
    let table = &*TABLE;
    let tags = page.metas.iter().filter(|(name, _)| name == "generator");
    // Limits, because a page could name any number of made-up ones.
    for (_, content) in tags.take(40) {
        let content: String = content.chars().take(300).collect();
        generators(&content).into_iter().for_each(|t| found.add(t));
    }
    let traces = Traces::new(&page, headers, cookies, host);
    let marks = table.marks.iter().filter_map(|m| traces.read(m));
    marks.for_each(|t| found.add(t));
    traces.wordpress().into_iter().for_each(|t| found.add(t));
    tailwind(&page).into_iter().for_each(|t| found.add(t));
    vite(&page, host).into_iter().for_each(|t| found.add(t));
    if page.has_source_map {
        let evidence = "Named in an inline script or style".into();
        found.add(tool("Source map", None, Kind::Leftover, evidence, true));
    }
    // Each may bring another, which may bring one more: VitePress, Vue, Vite.
    let mut i = 0;
    while let Some(whole) = found.tools.get(i).cloned() {
        for part in PARTS.get(&whole.name).into_iter().flatten() {
            let evidence = format!("{} is built on it", whole.name);
            found.add(tool(&part.name, None, part.kind, evidence, whole.sure));
        }
        i += 1;
    }
    found.tools.sort_by_key(|t| t.kind);
    found.tools
}

/// The tag HTML has for this:
/// https://html.spec.whatwg.org/multipage/semantics.html#meta-generator
fn generators(content: &str) -> Vec<Tool> {
    // MkDocs lists its theme after a comma; Elementor its settings after a semicolon.
    let first = content.split(';').find(|p| !p.is_empty());
    let parts = first.unwrap_or_default().split(',');
    parts.filter_map(generator).collect()
}

fn generator(part: &str) -> Option<Tool> {
    let mut text = part.trim();
    for end in [" - ", " ("] {
        text = text.split(end).next().unwrap_or_default();
    }
    if text.is_empty() {
        return None;
    }
    let evidence = || "Its generator tag".to_string();
    for known in &TABLE.generators {
        // The table's own starts are ASCII, so a match ends between two characters.
        let start = text.get(..known.start.len());
        if start.is_some_and(|s| s.eq_ignore_ascii_case(&known.start)) {
            let version = version(&text[known.start.len()..]);
            return Some(tool(&known.name, version, known.kind, evidence(), true));
        }
    }
    // One the table doesn't know still names itself.
    let by = "powered by ";
    if (text.get(..by.len())).is_some_and(|s| s.eq_ignore_ascii_case(by)) {
        text = &text[by.len()..];
    }
    let text: String = text.chars().take(60).collect();
    let words: Vec<&str> = text.split(' ').filter(|w| !w.is_empty()).collect();
    let numbered = |w: &&str| w.contains(char::is_numeric);
    let end = words.iter().position(numbered).unwrap_or(words.len());
    let name = printable(&tidy(&words[..end].join(" ")), 60, 1);
    let version = words.get(end).and_then(|w| version(w));
    (!name.is_empty()).then(|| tool(&name, version, Kind::Site, evidence(), true))
}

/// The version `text` opens with, as in " v7.5.2", "/8.3" or "-1.6.1"; `None` where it is
/// something else, such as a build's hash.
fn version(text: &str) -> Option<String> {
    let rest = text.trim_start_matches([' ', '-', '/', '@']);
    let rest = rest.strip_prefix(['v', 'V']).unwrap_or(rest);
    let number = &rest[..run(rest, |c| c.is_ascii_digit() || c == '.')];
    if !number.starts_with(|c: char| c.is_ascii_digit()) || number.len() >= 16 {
        return None;
    }
    let after = &rest[number.len()..];
    // "3ee48c3" is a hash; "3.7.1.min.js" ends at its dot.
    if !number.ends_with('.') && after.starts_with(char::is_alphabetic) {
        return None;
    }
    let number = number.trim_matches('.');
    if !after.starts_with('-') {
        return Some(number.into());
    }
    // "-alpha.21" belongs to it.
    let stage = run(after, |c| c.is_ascii_alphanumeric() || c == '.' || c == '-').min(24);
    let whole = format!("{number}{}", &after[..stage]);
    Some(whole.trim_matches(['.', '-']).into())
}

/// How many bytes of the start all hold.
fn run(text: &str, holds: impl Fn(char) -> bool) -> usize {
    text.find(|c| !holds(c)).unwrap_or(text.len())
}

/// On the page's own site, `cdn.example.com` for `www.example.com` included.
fn is_own(url: &str, host: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("//") else {
        return true;
    };
    if !scheme.chars().all(|c| c.is_alphabetic() || c == ':') {
        return true;
    }
    let other = rest.split(['/', ':', '?', '#']).next().unwrap_or_default();
    owning_domain(&other.to_lowercase()) == owning_domain(&host.to_lowercase())
}

/// Its class names, such as `hover:underline`. UnoCSS copies them, so it is only likely. `md:` and
/// its like alone aren't enough: Bootstrap 6 has those too.
fn tailwind(page: &WebPage) -> Option<Tool> {
    let plain = |c: char| c.is_ascii_alphanumeric() || c == ':' || c == '-';
    let starting = |starts: &'static [&str]| {
        let classes = page.classes.iter();
        classes.filter(move |n| starts.iter().any(|s| n.starts_with(s)) && n.chars().all(plain))
    };
    let states = starting(&["hover:", "focus:", "dark:"]);
    let shown = states.clone().next()?;
    if states.count() + starting(&["sm:", "md:", "lg:", "xl:"]).count() < 8 {
        return None;
    }
    let evidence = format!("Class names such as {shown}");
    Some(tool("Tailwind CSS", None, Kind::Library, evidence, false))
}

/// Names built files `assets/index-DsVsDXnX.js` unless told otherwise, and loads them as modules.
fn vite(page: &WebPage, host: &str) -> Option<Tool> {
    let named = page.links.iter().any(|link| {
        let file = link.url.rsplit_once("/assets/").map(|(_, f)| f);
        let file = file.and_then(|f| f.split('?').next()).unwrap_or_default();
        let Some((name, hash)) = file.strip_suffix(".js").and_then(|s| {
            let at = s.char_indices().rev().nth(7)?.0;
            Some(s.split_at(at))
        }) else {
            return false;
        };
        link.module
            && !file.contains('/')
            && name.len() > 1
            && name.ends_with('-')
            // A word of eight letters isn't a hash.
            && hash.contains(|c: char| c.is_numeric() || c.is_uppercase())
            && is_own(&link.url, host)
    });
    let evidence = "Its files are named the way Vite names them".into();
    named.then(|| tool("Vite", None, Kind::Build, evidence, false))
}

#[derive(Deserialize)]
struct Part {
    name: String,
    kind: Kind,
}

/// What each one always comes with.
static PARTS: LazyLock<HashMap<String, Vec<Part>>> = LazyLock::new(|| {
    #[derive(Deserialize)]
    struct File {
        parts: HashMap<String, Vec<Part>>,
    }
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/built-with-parts.json"
    ));
    let file: File = serde_json::from_str(text).expect("lookups/built-with-parts.json");
    file.parts
});

enum Sign {
    File,
    Path,
    Link,
    Attribute,
    Id,
    Class,
    Field,
    Meta(String),
    Script,
    Style,
    Comment,
    /// `None`: any header whose name starts so.
    Header(Option<String>),
    Cookie,
}

struct Mark {
    name: String,
    kind: Kind,
    sign: Sign,
    /// What to look for, or in what.
    part: String,
    sure: bool,
}

struct Generator {
    start: String,
    name: String,
    kind: Kind,
}

/// `built-with.txt`, read.
#[derive(Default)]
struct Table {
    marks: Vec<Mark>,
    /// The longest first.
    generators: Vec<Generator>,
    /// WordPress folders, and what they hold.
    plugins: HashMap<String, (String, Kind)>,
    themes: HashMap<String, String>,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    Table::read(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/lookups/built-with.txt"
    )))
    .unwrap_or_else(|line| panic!("lookups/built-with.txt: {line}"))
});

impl Table {
    /// Or the line that says nothing.
    fn read(text: &str) -> Result<Table, &str> {
        let (mut table, mut kind, mut names) = (Table::default(), None, HashSet::new());
        for line in text
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            if let Some(k) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                kind = Some(serde_json::from_value(k.into()).map_err(|_| line)?);
                continue;
            }
            let (name, signs) = line.split_once('|').ok_or(line)?;
            let (name, kind) = (name.trim(), kind.ok_or(line)?);
            if !names.insert(name) {
                return Err(line);
            }
            for sign in signs.split('|') {
                table.add(sign.trim(), name, kind).ok_or(line)?;
            }
        }
        table
            .generators
            .sort_by_key(|g| std::cmp::Reverse(g.start.len()));
        Ok(table)
    }

    fn add(&mut self, sign: &str, name: &str, kind: Kind) -> Option<()> {
        let sure = !sign.starts_with('?');
        let (word, value) = sign.trim_start_matches('?').split_once(' ')?;
        let name = name.to_string();
        let mut part = value.to_string();
        let sign = match word {
            "generator" => {
                let start = value.to_lowercase();
                self.generators.push(Generator { start, name, kind });
                return Some(());
            }
            "plugin" => {
                self.plugins.insert(part, (name, kind));
                return Some(());
            }
            "theme" => {
                self.themes.insert(part, name);
                return Some(());
            }
            "file" | "attr" => {
                part = value.to_lowercase();
                if word == "file" {
                    Sign::File
                } else {
                    Sign::Attribute
                }
            }
            "path" => Sign::Path,
            "link" => Sign::Link,
            "id" => Sign::Id,
            "class" => Sign::Class,
            "field" => Sign::Field,
            "script" => Sign::Script,
            "style" => Sign::Style,
            "comment" => Sign::Comment,
            "cookie" => Sign::Cookie,
            "meta" => {
                let (of, content) = value.split_once('=')?;
                part = of.into();
                Sign::Meta(content.into())
            }
            "header" => match value.split_once('=') {
                Some((of, content)) => {
                    part = of.into();
                    Sign::Header(Some(content.into()))
                }
                None => Sign::Header(None),
            },
            _ => return None,
        };
        self.marks.push(Mark {
            name,
            kind,
            sign,
            part,
            sure,
        });
        Some(())
    }
}

/// One page, laid out so that each mark is looked for quickly.
struct Traces<'a> {
    page: &'a WebPage,
    headers: &'a BTreeMap<String, String>,
    cookies: &'a [String],
    /// Scripts and stylesheets by the package they are of, with its version.
    files: HashMap<String, Option<String>>,
    /// Addresses: those of its own scripts and stylesheets, others', and everything it loads.
    own: Lines<'a>,
    others: Lines<'a>,
    all: Lines<'a>,
    classes: Lines<'a>,
    scripts: Lines<'a>,
    styles: Lines<'a>,
    comments: Lines<'a>,
}

impl<'a> Traces<'a> {
    fn new(
        page: &'a WebPage,
        headers: &'a BTreeMap<String, String>,
        cookies: &'a [String],
        host: &str,
    ) -> Traces<'a> {
        let loads = page.links.iter().map(|l| l.url.as_str());
        let (own, others) = loads.clone().partition(|url| is_own(url, host));
        let mut files = HashMap::new();
        loads.clone().for_each(|url| name_files(url, &mut files));
        let lines = |of: &'a [String]| Lines::new(of.iter().map(String::as_str).collect());
        Traces {
            page,
            headers,
            cookies,
            files,
            own: Lines::new(own),
            others: Lines::new(others),
            all: Lines::new(
                loads
                    .chain(page.mentions.iter().map(|m| m.as_str()))
                    .collect(),
            ),
            classes: Lines::new(page.classes.iter().map(String::as_str).collect()),
            scripts: lines(&page.scripts),
            styles: lines(&page.styles),
            comments: lines(&page.comments),
        }
    }

    fn read(&self, mark: &Mark) -> Option<Tool> {
        let (page, part) = (self.page, mark.part.as_str());
        let mut sure = mark.sure;
        let (evidence, version) = match &mark.sign {
            Sign::File => {
                let version = self.files.get(part)?.clone();
                sure |= version.is_some();
                (format!("It loads {part}"), version)
            }
            Sign::Path => {
                let own = self.own.contains(part);
                sure &= own;
                let evidence = format!("It loads files from {part}");
                (own || self.others.contains(part)).then_some((evidence, None))?
            }
            Sign::Link => (self.all.names(part)).then(|| (format!("It loads {part}"), None))?,
            Sign::Attribute => {
                let mut from = page.attributes.range(part.to_string()..);
                let (name, value) = from.next().filter(|(n, _)| n.starts_with(part))?;
                let version = (part == "ng-version").then(|| version(value)).flatten();
                (format!("{name} in its HTML"), version)
            }
            Sign::Id => {
                (page.ids.contains(part)).then(|| (format!("An element named {part}"), None))?
            }
            Sign::Class => (self.classes.start(part))
                .then(|| (format!("Class names that start with {part}"), None))?,
            Sign::Field => (page.fields.contains(part))
                .then(|| (format!("A form field named {part}"), None))?,
            Sign::Meta(content) => {
                let mut metas = page.metas.iter();
                metas.find(|(n, c)| n == part && c.contains(content))?;
                (format!("Its {part} tag"), None)
            }
            Sign::Script => {
                let text = self.scripts.first(part)?;
                (format!("{part} in a script"), after(part, text))
            }
            Sign::Style => {
                let text = self.styles.first(part)?;
                ("A note in its CSS".into(), after(part, text))
            }
            Sign::Comment => {
                let text = self.comments.first(part)?;
                ("A comment in its HTML".into(), after(part, text))
            }
            Sign::Header(None) => {
                let mut from = self.headers.range(part.to_string()..);
                let (name, _) = from.next().filter(|(n, _)| n.starts_with(part))?;
                (format!("Its {name} header"), None)
            }
            Sign::Header(Some(value)) => {
                let sent = self.headers.get(part)?;
                if !sent.to_lowercase().contains(value) {
                    return None;
                }
                (format!("Its {part} header"), after(value, sent))
            }
            Sign::Cookie => {
                let name = self.cookies.iter().find(|c| c.starts_with(part))?;
                (format!("A cookie named {name}"), None)
            }
        };
        Some(tool(&mark.name, version, mark.kind, evidence, sure))
    }

    /// WordPress loads each plugin's files, and its theme's, from a folder with that name.
    fn wordpress(&self) -> Vec<Tool> {
        let folders = |parent: &str| {
            let mut names: Vec<&str> = vec![];
            for url in &self.own.lines {
                let folder = (url.split_once(parent)).and_then(|(_, rest)| rest.split_once('/'));
                if let Some((name, _)) = folder
                    && (1..=60).contains(&name.len())
                    && names.len() < 100
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    && !names.contains(&name)
                {
                    names.push(name);
                }
            }
            names
        };
        let evidence = |parent, folder| format!("It loads files from {parent}{folder}");
        let (plugins, themes) = ("/wp-content/plugins/", "/wp-content/themes/");
        let of_plugins = folders(plugins).into_iter().map(|folder| {
            let known = TABLE.plugins.get(folder);
            let (name, kind) = known.map_or((folder, Kind::Plugin), |(n, k)| (n, *k));
            tool(name, None, kind, evidence(plugins, folder), true)
        });
        let of_themes = folders(themes).into_iter().map(|folder| {
            let known = TABLE.themes.get(folder).cloned();
            let name = known.unwrap_or_else(|| format!("{folder} theme"));
            tool(&name, None, Kind::Plugin, evidence(themes, folder), true)
        });
        of_plugins.chain(of_themes).collect()
    }
}

/// The version that follows `part`, whatever its case.
fn after(part: &str, text: &str) -> Option<String> {
    let (part, all) = (part.as_bytes(), text.as_bytes());
    let mut starts = 0..=all.len().checked_sub(part.len())?;
    let at = starts.find(|i| all[*i..*i + part.len()].eq_ignore_ascii_case(part))?;
    version(text.get(at + part.len()..)?)
}

/// `/js/jquery-3.7.1.min.js`, `/npm/swiper@11/dist/…` and `/libs/moment.js/2.30.1/…` name a
/// package and its version.
fn name_files(url: &str, files: &mut HashMap<String, Option<String>>) {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let path = path.to_lowercase();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let mut note = |name: &str, version: Option<String>| {
        let known = files.entry(name.to_string()).or_default();
        *known = known.take().or(version);
    };
    let whole = |name: &str| name.strip_suffix(".js").unwrap_or(name).to_string();
    let numeric = |c: char| c.is_numeric() || c == '.';
    for (i, part) in parts.iter().enumerate() {
        // No file system holds a longer name.
        if part.len() > 255 {
            continue;
        }
        if let Some(at) = part.rfind('@').filter(|at| *at > 0) {
            note(&whole(&part[..at]), version(&part[at..]));
        }
        if let Some(next) = parts.get(i + 1) {
            if next.contains('.') && next.chars().all(numeric) {
                note(&whole(part), Some(next.to_string()));
            }
            continue;
        }
        for (cut, _) in part.match_indices(['.', '-']) {
            let (name, rest) = (&part[..cut], &part[cut + 1..]);
            let word = &rest[..run(rest, char::is_alphanumeric)];
            if rest.starts_with(char::is_numeric) {
                let number = rest[..run(rest, numeric)].trim_matches('.');
                note(name, number.contains('.').then(|| number.to_string()));
            } else if ENDINGS.contains(&word) || is_hash(word) {
                note(name, None);
                // "jquery3.js", though "d3.js" is all name.
                let bare = name.trim_end_matches(char::is_numeric);
                if !bare.is_empty() && bare.len() < name.len() {
                    note(bare, None);
                }
            }
        }
    }
}

const ENDINGS: [&str; 17] = [
    "min",
    "js",
    "css",
    "mjs",
    "bundle",
    "all",
    "core",
    "slim",
    "pack",
    "pkgd",
    "umd",
    "esm",
    "prod",
    "production",
    "global",
    "full",
    "lc",
];

/// What a build puts in a name to tell its versions apart.
fn is_hash(word: &str) -> bool {
    word.chars().count() >= 6
        && word.contains(char::is_numeric)
        && word.contains(char::is_alphabetic)
}

/// Many texts, searched as one: a page is asked about hundreds of signs.
struct Lines<'a> {
    lines: Vec<&'a str>,
    text: String,
}

impl<'a> Lines<'a> {
    fn new(lines: Vec<&'a str>) -> Lines<'a> {
        Lines {
            text: lines.join("\n"),
            lines,
        }
    }

    fn contains(&self, part: &str) -> bool {
        self.text.contains(part)
    }

    fn first(&self, part: &str) -> Option<&'a str> {
        let found = self.contains(part).then_some(&self.lines);
        found?.iter().find(|l| l.contains(part)).copied()
    }

    /// Whether any starts with `part`.
    fn start(&self, part: &str) -> bool {
        self.text.starts_with(part) || self.contains(&format!("\n{part}"))
    }

    /// Whether any has `part`, but not in the middle of a word: `kit.com` isn't `toolkit.com`. `*`
    /// is anything but a slash.
    fn names(&self, part: &str) -> bool {
        let (first, second) = part.split_once('*').unwrap_or((part, ""));
        let bytes = self.text.as_bytes();
        let word = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
        memmem::find_iter(bytes, first).any(|at| {
            let mid_word = word(first.as_bytes().first()) && at > 0 && word(bytes.get(at - 1));
            // Only so far, or a page that repeats the first half would have each looked past to
            // the end.
            let rest = &bytes[at + first.len()..];
            let near = &rest[..rest.len().min(64)];
            let follows = memmem::find(near, second.as_bytes())
                .is_some_and(|end| !near[..end].iter().any(|b| matches!(b, b'/' | b'\n')));
            !mid_word && follows
        })
    }
}
