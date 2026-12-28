//! What a Mode prints for a person: a headline, then parts of rows, in the words the phone uses.
//! Every text here may be a stranger's, so each is made fit to draw on its way in (spec
//! `rules/lookups.md`, "A stranger writes the replies").

use lookups::{
    headline::{Headline, Level},
    printable,
};

/// Wide enough for the longest name of a row, "Verified with".
const NAME: usize = 13;
const LEVEL: usize = 7;

pub struct Page {
    text: String,
    color: bool,
}

pub fn word(level: Level) -> &'static str {
    match level {
        Level::Fine => "fine",
        Level::Unknown => "unknown",
        Level::Warn => "warn",
        Level::Bad => "bad",
    }
}

impl Page {
    /// `color`: standard output is a terminal, and nobody asked for none.
    pub fn new(color: bool) -> Page {
        Page {
            text: String::new(),
            color,
        }
    }

    fn painted(&self, text: &str, code: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.into()
        }
    }

    fn level(&self, level: Level) -> String {
        let code = match level {
            Level::Fine => "32",
            Level::Unknown => "2",
            Level::Warn => "33",
            Level::Bad => "31",
        };
        // Padded first, since the color's own characters take no room.
        self.painted(&format!("{:<LEVEL$}", word(level)), code)
    }

    pub fn headline(&mut self, h: &Headline) {
        let title = self.painted(&printable(&h.title, 300, 1), "1");
        self.text += &format!("{}  {title}\n", self.level(h.level));
        if !h.note.is_empty() {
            self.lines(LEVEL + 2, &printable(&h.note, 600, 40));
        }
    }

    pub fn part(&mut self, title: &str) {
        let title = self.painted(&printable(title, 300, 1), "1");
        self.text += &format!("\n{title}\n");
    }

    /// One thing that was tested, and what came of it.
    pub fn check(&mut self, level: Level, name: &str, detail: &str) {
        let name = printable(name, 300, 1);
        self.text += &format!("  {}  {name}\n", self.level(level));
        self.lines(LEVEL + 4, &printable(detail, 1500, 40));
    }

    /// One of a list, and what is known of it.
    pub fn item(&mut self, name: &str, detail: &str) {
        self.text += &format!("  {}\n", printable(name, 400, 1));
        self.lines(4, &printable(detail, 4096, 60));
    }

    /// A name and its value, or several under one name.
    pub fn fact(&mut self, name: &str, values: &[impl AsRef<str>]) {
        for (i, value) in values.iter().enumerate() {
            let name = if i == 0 { name } else { "" };
            let value = printable(value.as_ref(), 1500, 1);
            self.text += &format!("  {name:<NAME$}  {value}\n");
        }
    }

    /// A finding, and what it was told from.
    pub fn evidence(&mut self, name: &str, value: &str, evidence: &str) {
        self.fact(name, &[value]);
        if !evidence.is_empty() {
            self.lines(NAME + 4, &printable(evidence, 600, 1));
        }
    }

    pub fn note(&mut self, text: &str) {
        self.lines(2, &printable(text, 4096, 40));
    }

    /// Text of this program's own, already laid out.
    pub fn table(&mut self, text: &str) {
        for line in text.lines() {
            self.text += &format!("  {line}\n");
        }
    }

    /// Dim, since it says less than what stands above it.
    fn lines(&mut self, indent: usize, text: &str) {
        for line in text.lines() {
            self.text += &format!("{:indent$}{}\n", "", self.painted(line, "2"));
        }
    }

    pub fn text(self) -> String {
        self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_strangers_escape_sequence_never_reaches_the_terminal() {
        let evil = "\x1b[2J\u{202e}x\r\n";
        let mut p = Page::new(false);
        p.headline(&Headline {
            level: Level::Bad,
            title: evil.into(),
            note: evil.into(),
        });
        p.part(evil);
        p.check(Level::Fine, evil, evil);
        p.fact("TXT", &[evil]);
        p.evidence("DNS", evil, evil);
        p.note(evil);
        let text = p.text();
        assert!(!text.contains(['\x1b', '\u{202e}', '\r']), "{text:?}");
    }

    #[test]
    fn a_level_is_a_word_and_a_color_only_when_asked() {
        let page = |color| {
            let mut p = Page::new(color);
            p.check(Level::Warn, "SPF", "No record");
            p.text()
        };
        assert_eq!(page(false), "  warn     SPF\n           No record\n");
        assert!(page(true).contains("\x1b[33mwarn   \x1b[0m"));
    }
}
