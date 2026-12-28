//! The words after `blinkengraphs` (spec `rules/cli.md`, Arguments), and the help that lists them.
//! One table says which command takes which option, so the two can't disagree.

use crate::probing::View;
use lookups::headline::Level;
use model::{Family, Probe, Scheme, Target};
use std::path::PathBuf;
use target::Chosen;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Check,
    Ping,
    Trace,
    Domain,
    Email,
    Services,
    Speed,
    Probe,
    Help,
    Version,
}

use Mode::*;

/// In the order `help` lists them.
const COMMANDS: [(Mode, &str, &str, &str); 10] = [
    (
        Check,
        "check",
        "[target]",
        "Is it my network or the target? Measures for a few seconds",
    ),
    (Ping, "ping", "[target]", "How long pings take, live"),
    (
        Trace,
        "trace",
        "[target]",
        "Which routers are on the way, live",
    ),
    (
        Domain,
        "domain",
        "<target>",
        "Who runs it, and is the domain in order?",
    ),
    (Email, "email", "<target>", "Does its email work?"),
    (
        Services,
        "services",
        "<target>",
        "What does it run? Check only a host you may test",
    ),
    (Speed, "speed", "", "Is the connection fast enough?"),
    (
        Probe,
        "probe",
        "[URL ...]",
        "A live graph and hop table of any number of Probes",
    ),
    (
        Help,
        "help",
        "[command]",
        "This text, or one command's own options",
    ),
    (Version, "version", "", "This program's version"),
];

/// Words that used to be commands, and what replaced them.
const GONE: [(&str, &str); 11] = [
    ("status", "use `check`"),
    ("watch", "use `check --every S`"),
    ("start", APP),
    ("restart", APP),
    ("quit", APP),
    ("update", APP),
    ("get", APP),
    ("set", APP),
    ("export", "the desktop app exports its History itself"),
    ("series", "the desktop app exports its History itself"),
    ("linkcheck", "nothing replaced it"),
];
const APP: &str = "the desktop app's own window and menus do this";

impl Mode {
    fn of(word: &str) -> Option<Mode> {
        let word = match word {
            "--help" | "-h" => "help",
            "--version" | "-V" => "version",
            w => w,
        };
        let mut all = COMMANDS.iter();
        all.find(|(_, name, ..)| *name == word).map(|c| c.0)
    }

    pub fn word(self) -> &'static str {
        COMMANDS.iter().find(|c| c.0 == self).unwrap().1
    }

    /// A view that goes on until it is stopped.
    fn is_live(self) -> bool {
        matches!(self, Ping | Trace | Probe)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Json,
    Ip4,
    Ip6,
    Via,
    Every,
    Count,
    Plain,
    View,
    Log,
    Selector,
    FailOn,
}

struct Known {
    key: Key,
    name: &'static str,
    /// What its value stands for; empty for one that takes none.
    value: &'static str,
    taken_by: fn(Mode) -> bool,
    does: &'static str,
}

fn targeted(m: Mode) -> bool {
    matches!(m, Check | Ping | Trace)
}

const OPTIONS: [Known; 12] = [
    Known {
        key: Key::Ip4,
        name: "-4",
        value: "",
        taken_by: targeted,
        does: "IPv4 only",
    },
    Known {
        key: Key::Ip6,
        name: "-6",
        value: "",
        taken_by: targeted,
        does: "IPv6 only",
    },
    Known {
        key: Key::Via,
        name: "--via",
        value: "ADAPTER",
        taken_by: targeted,
        does: "Goes out on that adapter, by its name",
    },
    Known {
        key: Key::Every,
        name: "--every",
        value: "S",
        taken_by: |m| m == Check,
        does: "Goes on measuring, and prints again every S seconds until Ctrl+C",
    },
    Known {
        key: Key::Every,
        name: "--every",
        value: "S",
        taken_by: Mode::is_live,
        does: "Seconds between rounds, 0.2 or more; 1 without it",
    },
    Known {
        key: Key::Count,
        name: "--count",
        value: "N",
        taken_by: Mode::is_live,
        does: "Stops after N rounds and prints a report",
    },
    Known {
        key: Key::Plain,
        name: "--plain",
        value: "",
        taken_by: Mode::is_live,
        does: "Lines in place of the live view",
    },
    Known {
        key: Key::View,
        name: "--view",
        value: "graph|hops|both",
        taken_by: |m| m == Probe,
        does: "What the live view and the report hold",
    },
    Known {
        key: Key::Log,
        name: "--log",
        value: "FILE",
        taken_by: Mode::is_live,
        does: "Appends every result to the file: CSV where its name ends in .csv, else JSON Lines",
    },
    Known {
        key: Key::Selector,
        name: "--selector",
        value: "NAME",
        taken_by: |m| m == Email,
        does: "Tries this DKIM selector too",
    },
    Known {
        key: Key::FailOn,
        name: "--fail-on",
        value: "warn|bad",
        taken_by: |m| matches!(m, Check | Domain | Email | Services),
        does: "Exits with 3 when the outcome is that or worse",
    },
    Known {
        key: Key::Json,
        name: "--json",
        value: "",
        taken_by: |m| !matches!(m, Help | Version),
        does: "Prints records for a script, one JSON object a line",
    },
];

/// Only what was given.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Options {
    pub json: bool,
    pub ip_version: Option<Family>,
    pub via: Option<String>,
    pub every_s: Option<f64>,
    pub count: Option<u64>,
    pub plain: bool,
    pub view: Option<View>,
    pub log: Option<PathBuf>,
    pub selector: Option<String>,
    /// `Warn` or `Bad`.
    pub fail_on: Option<Level>,
    /// The command `help` was asked about.
    pub command: Option<Mode>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Args {
    pub mode: Mode,
    /// For the Modes that ask about one.
    pub target: Option<Chosen>,
    /// Of `probe`; empty for its defaults.
    pub probes: Vec<Probe>,
    pub options: Options,
}

impl Args {
    /// An error says what is wrong, in a line.
    pub fn read(words: &[String]) -> Result<Args, String> {
        let Some((first, mut rest)) = words.split_first() else {
            return Ok(Args::of(Help));
        };
        let mode = match Mode::of(first) {
            Some(mode) => mode,
            // A mistyped command must never turn into a lookup.
            None if first.contains(['.', ':']) && !first.starts_with('-') => {
                rest = words;
                Check
            }
            None => {
                let gone = GONE.iter().find(|(word, _)| word == first);
                return Err(gone.map_or_else(
                    || format!("unknown command {first}"),
                    |(word, now)| format!("{word} is gone: {now}"),
                ));
            }
        };
        let mut args = Args::of(mode);
        if mode != Help && rest.iter().any(|w| w == "--help" || w == "-h") {
            args = Args::of(Help);
            args.options.command = Some(mode);
            return Ok(args);
        }
        let (mut names, mut rest) = (vec![], rest.iter());
        while let Some(word) = rest.next() {
            if !word.starts_with('-') {
                names.push(word.as_str());
                continue;
            }
            let (name, value) = match word.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (word.as_str(), None),
            };
            let named = OPTIONS.iter().filter(|o| o.name == name);
            let Some(known) = named.clone().find(|o| (o.taken_by)(mode)) else {
                return Err(match named.count() {
                    0 => format!("unknown option {name}"),
                    _ => format!("{} doesn't take {name}", mode.word()),
                });
            };
            let value = match (known.value, value) {
                ("", None) => "",
                ("", Some(_)) => return Err(format!("{name} takes no value")),
                (_, Some(value)) => value,
                (of, None) => (rest.next())
                    .filter(|w| !w.starts_with("--"))
                    .ok_or_else(|| format!("{name} needs a value: {name} {of}"))?,
            };
            args.options.set(known.key, value)?;
        }
        args.name(&names)?;
        Ok(args)
    }

    fn of(mode: Mode) -> Args {
        Args {
            mode,
            target: None,
            probes: vec![],
            options: Options::default(),
        }
    }

    /// Takes the words that are no option.
    fn name(&mut self, names: &[&str]) -> Result<(), String> {
        let word = self.mode.word();
        if self.mode == Probe {
            self.probes = names.iter().map(|n| probe(n)).collect::<Result<_, _>>()?;
            return Ok(());
        }
        let name = match names {
            [] => None,
            [name] => Some(*name),
            [_, second, ..] => {
                return Err(match self.mode {
                    Speed | Version => format!("{word} takes no {second}"),
                    _ => format!("{word} takes one at a time, so drop {second}"),
                });
            }
        };
        match (self.mode, name) {
            (Speed | Version, Some(name)) => return Err(format!("{word} takes no {name}")),
            (Speed | Version | Help, None) => {}
            (Help, Some(name)) => {
                let command = Mode::of(name).ok_or_else(|| format!("unknown command {name}"))?;
                self.options.command = Some(command);
            }
            (Domain | Email | Services, None) => {
                return Err(format!("{word} needs a target, such as example.com"));
            }
            (_, None) => self.target = Some(Chosen::default()),
            (_, Some(name)) => {
                let target = Chosen::read(name)
                    .ok_or_else(|| format!("{name} isn't a name, an address or a link"))?;
                if matches!(self.mode, Domain | Email) && target.host == Target::Gateway {
                    return Err(format!("{word} needs a name or an address, not the router"));
                }
                self.target = Some(target);
            }
        }
        Ok(())
    }
}

/// A Probe `probe` can send. A bare host is ICMP.
fn probe(text: &str) -> Result<Probe, String> {
    let url = if text.contains("://") {
        text.to_string()
    } else if text.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("icmp://[{text}]")
    } else {
        format!("icmp://{text}")
    };
    let probe: Probe = url.parse().map_err(|e| format!("{text}: {e}"))?;
    match probe.scheme {
        Scheme::Icmp
        | Scheme::Trace { .. }
        | Scheme::Tcp(_)
        | Scheme::Dns { .. }
        | Scheme::Http { .. } => Ok(probe),
        _ => Err(format!(
            "{text}: probe takes icmp://, tcp://, dns://, trace://, http:// and https:// URLs"
        )),
    }
}

impl Options {
    fn set(&mut self, key: Key, value: &str) -> Result<(), String> {
        match key {
            Key::Json => self.json = true,
            Key::Plain => self.plain = true,
            Key::Ip4 | Key::Ip6 => {
                let version = if key == Key::Ip4 {
                    Family::V4
                } else {
                    Family::V6
                };
                if self.ip_version.is_some_and(|v| v != version) {
                    return Err("-4 and -6 together leave nothing; drop both for both".into());
                }
                self.ip_version = Some(version);
            }
            Key::Via => self.via = Some(given(value, "--via needs an adapter's name")?),
            Key::Log => self.log = Some(given(value, "--log needs a file")?.into()),
            Key::Selector => {
                self.selector = Some(given(value, "--selector needs a DKIM selector's name")?);
            }
            Key::Every => {
                let every = value.parse().ok().filter(|v| (0.2..=86_400.0).contains(v));
                self.every_s = Some(every.ok_or("--every needs seconds, 0.2 or more")?);
            }
            Key::Count => {
                let count = value.parse().ok().filter(|n| *n > 0);
                self.count = Some(count.ok_or("--count needs a number of rounds, 1 or more")?);
            }
            Key::View => {
                self.view = Some(match value {
                    "graph" => View::Graph,
                    "hops" => View::Hops,
                    "both" => View::Both,
                    _ => return Err("--view is graph, hops or both".into()),
                });
            }
            Key::FailOn => {
                self.fail_on = Some(match value {
                    "warn" => Level::Warn,
                    "bad" => Level::Bad,
                    _ => return Err("--fail-on is warn or bad".into()),
                });
            }
        }
        Ok(())
    }
}

fn given(value: &str, or: &str) -> Result<String, String> {
    if value.is_empty() {
        Err(or.into())
    } else {
        Ok(value.into())
    }
}

/// `help`, or `help command`.
pub fn help(command: Option<Mode>) -> String {
    let Some(mode) = command else {
        let line = |(_, name, takes, does): &(Mode, &str, &str, &str)| {
            format!("  {:<20} {does}\n", format!("{name} {takes}"))
        };
        let modes: String = COMMANDS[..7].iter().map(line).collect();
        let rest: String = COMMANDS[7..].iter().map(line).collect();
        return format!(
            "usage: blinkengraphs <command> [target] [options]\n\n\
             {modes}\n{rest}\n\
             A target is a name, an address, host:port or a pasted link; `gateway` is your router.\n\
             `blinkengraphs example.com` is `check example.com`.\n\
             `blinkengraphs help <command>` lists its options.\n"
        );
    };
    let (_, name, takes, does) = COMMANDS.iter().find(|c| c.0 == mode).unwrap();
    let mut out = format!("usage: blinkengraphs {name}");
    if !takes.is_empty() {
        out += &format!(" {takes}");
    }
    let options: Vec<&Known> = OPTIONS.iter().filter(|o| (o.taken_by)(mode)).collect();
    if !options.is_empty() {
        out += " [options]";
    }
    out += &format!("\n\n{does}.\n");
    if mode == Probe {
        out += "A Probe is a URL: icmp://host, tcp://host:port, trace://host, dns://host,\n\
                dns://system, or an http:// or https:// one. A bare host is icmp://host.\n\
                Without one: the router, and Cloudflare with a trace to it.\n";
    }
    if !options.is_empty() {
        out += "\n";
    }
    for o in options {
        let usage = format!("{} {}", o.name, o.value);
        out += &format!("  {usage:<23} {}\n", o.does);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(words: &str) -> Result<Args, String> {
        let words: Vec<String> = words.split_whitespace().map(str::to_string).collect();
        Args::read(&words)
    }

    /// The spec's vectors say which words are wrong; this is what a person is told.
    #[test]
    fn an_error_says_what_is_wrong() {
        for (words, says) in [
            ("status", "status is gone: use `check`"),
            ("emial example.com", "unknown command emial"),
            ("domain", "domain needs a target, such as example.com"),
            (
                "email gateway",
                "email needs a name or an address, not the router",
            ),
            ("ping --fail-on warn", "ping doesn't take --fail-on"),
            ("check --colour", "unknown option --colour"),
            ("check --json=yes", "--json takes no value"),
            ("ping --log --json", "--log needs a value: --log FILE"),
            (
                "check a.com b.com",
                "check takes one at a time, so drop b.com",
            ),
            ("speed a.com", "speed takes no a.com"),
        ] {
            assert_eq!(read(words), Err(says.into()), "{words}");
        }
    }

    #[test]
    fn help_names_every_command_and_only_the_options_it_takes() {
        let all = help(None);
        for (mode, name, ..) in COMMANDS {
            assert!(all.contains(&format!("\n  {name}")), "{name}");
            let own = help(Some(mode));
            assert!(own.starts_with(&format!("usage: blinkengraphs {name}")));
            for o in &OPTIONS {
                let listed = own.contains(&format!("\n  {} ", o.name));
                let taken = (OPTIONS.iter()).any(|p| p.name == o.name && (p.taken_by)(mode));
                assert_eq!(listed, taken, "{name} {}", o.name);
            }
            assert!(own.lines().chain(all.lines()).all(|l| l.len() <= 110));
        }
    }
}
