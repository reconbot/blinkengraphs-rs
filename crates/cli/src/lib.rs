//! The command line (spec `rules/cli.md`). [`run`] is all of it: a program's `main` hands it the
//! words it was given. [`Cmd`], `data` and `text` are the older commands, which ask a desktop app;
//! blinkengraphs-win runs them until it moves to [`run`].

pub mod args;
mod check;
pub mod data;
mod domain;
mod email;
mod live;
mod mode;
mod page;
pub mod probing;
mod run;
mod services;
mod speed;
mod text;

#[cfg(test)]
mod vectors;

pub use run::run;
pub use text::{config_file, render, settings_text, status_json};

use std::time::Duration;

#[derive(Debug, PartialEq)]
pub enum Cmd {
    Status {
        json: bool,
    },
    Watch {
        json: bool,
        every: Duration,
    },
    Export(data::Export),
    Series {
        query: data::Query,
        json: bool,
    },
    Set {
        set: Vec<(String, String)>,
        reset: Vec<String>,
    },
    Get {
        keys: Vec<String>,
        json: bool,
    },
    Probe(probing::Options),
}

fn unknown(a: &str) -> String {
    format!("unknown argument {a}")
}

impl Cmd {
    /// `None` when `word` names no shared command. An error says what is wrong; the program
    /// adds its usage.
    pub fn parse(word: &str, rest: &[String]) -> Option<Result<Cmd, String>> {
        Some(match word {
            "status" => flags(rest, false).map(|(json, _)| Cmd::Status { json }),
            "watch" => flags(rest, true).map(|(json, every)| Cmd::Watch { json, every }),
            "export" => export(rest),
            "series" => series(rest),
            "set" => set(rest),
            "get" => get(rest),
            "probe" => probing::parse(rest).map(Cmd::Probe),
            _ => return None,
        })
    }
}

/// `--json`, and where `takes_every`, `--every S`.
fn flags(rest: &[String], takes_every: bool) -> Result<(bool, Duration), String> {
    let (mut json, mut every) = (false, 1.0);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--every" if takes_every => {
                every = it
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
                    .filter(|v| *v >= 0.2)
                    .ok_or("--every needs seconds, 0.2 or more")?;
            }
            other => return Err(unknown(other)),
        }
    }
    let every = Duration::try_from_secs_f64(every).map_err(|e| format!("--every: {e}"))?;
    Ok((json, every))
}

fn export(rest: &[String]) -> Result<Cmd, String> {
    let mut e = data::Export {
        path: None,
        format: None,
        query: data::Query::default(),
    };
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if a == "--format" {
            e.format = Some(match it.next().map(String::as_str) {
                Some("csv") => history::Format::Csv,
                Some("jsonl") => history::Format::Jsonl,
                _ => return Err("--format is csv or jsonl".into()),
            });
        } else if data::QUERY_FLAGS.contains(&a.as_str()) {
            data::query_flag(&mut e.query, a, it.next())?;
        } else if e.path.is_none() && (a == "-" || !a.starts_with('-')) {
            e.path = Some(a.clone());
        } else {
            return Err(unknown(a));
        }
    }
    Ok(Cmd::Export(e))
}

fn series(rest: &[String]) -> Result<Cmd, String> {
    let (mut json, mut query) = (false, data::Query::default());
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if a == "--json" {
            json = true;
        } else if data::QUERY_FLAGS.contains(&a.as_str()) {
            data::query_flag(&mut query, a, it.next())?;
        } else {
            return Err(unknown(a));
        }
    }
    Ok(Cmd::Series { query, json })
}

fn set(rest: &[String]) -> Result<Cmd, String> {
    let (mut set, mut reset) = (Vec::new(), Vec::new());
    for a in rest {
        let kv = a
            .strip_prefix("--")
            .and_then(|a| a.split_once('='))
            .filter(|(k, _)| !k.is_empty())
            .ok_or(format!("{a}: write settings as --key=value"))?;
        match kv {
            ("reset", k) => reset.push(k.to_string()),
            (k, v) => set.push((k.to_string(), v.to_string())),
        }
    }
    if set.is_empty() && reset.is_empty() {
        return Err("set needs --key=value".into());
    }
    Ok(Cmd::Set { set, reset })
}

fn get(rest: &[String]) -> Result<Cmd, String> {
    let json = rest.iter().any(|a| a == "--json");
    let keys: Vec<String> = rest.iter().filter(|a| *a != "--json").cloned().collect();
    match keys.iter().find(|k| k.starts_with('-')) {
        Some(bad) => Err(unknown(bad)),
        None => Ok(Cmd::Get { keys, json }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Result<Cmd, String> {
        let mut words = s.split_whitespace().map(String::from);
        let word = words.next().unwrap();
        Cmd::parse(&word, &words.collect::<Vec<_>>()).expect("a shared command")
    }

    #[test]
    fn parses_commands() {
        assert_eq!(Cmd::parse("start", &[]), None);
        assert_eq!(args("status --json"), Ok(Cmd::Status { json: true }));
        assert_eq!(
            args("watch"),
            Ok(Cmd::Watch {
                json: false,
                every: Duration::from_secs(1)
            })
        );
        assert_eq!(
            args("watch --every 5"),
            Ok(Cmd::Watch {
                json: false,
                every: Duration::from_secs(5)
            })
        );
        assert!(args("status --every 2").is_err());
        assert!(args("watch --every 0").is_err());
        assert!(args("watch --every inf").is_err());
        assert_eq!(
            args("set --appearance.theme.dark=dracula --hotkey=Ctrl+Alt+K --reset=updates"),
            Ok(Cmd::Set {
                set: vec![
                    ("appearance.theme.dark".into(), "dracula".into()),
                    ("hotkey".into(), "Ctrl+Alt+K".into())
                ],
                reset: vec!["updates".into()]
            })
        );
        assert!(args("set").is_err());
        assert!(args("set theme=dracula").is_err());
        assert!(args("set --theme").is_err());
        assert_eq!(
            args("get updates.check hotkey --json"),
            Ok(Cmd::Get {
                keys: vec!["updates.check".into(), "hotkey".into()],
                json: true
            })
        );
        assert!(args("get --all").is_err());
    }

    #[test]
    fn parses_history_queries() {
        assert_eq!(
            args("export - --format jsonl --since 7d --series icmp://* --series cpu://*"),
            Ok(Cmd::Export(data::Export {
                path: Some("-".into()),
                format: Some(history::Format::Jsonl),
                query: data::Query {
                    since: Some("7d".into()),
                    series: vec!["icmp://*".into(), "cpu://*".into()],
                    ..Default::default()
                },
            }))
        );
        assert_eq!(
            args("export"),
            Ok(Cmd::Export(data::Export {
                path: None,
                format: None,
                query: data::Query::default(),
            }))
        );
        assert!(args("export a.csv b.csv").is_err());
        assert!(args("export --resolution 2m").is_err());
        assert!(args("export --since").is_err());
        assert_eq!(
            args("series --resolution 1h --json"),
            Ok(Cmd::Series {
                query: data::Query {
                    resolution: Some("1h".into()),
                    ..Default::default()
                },
                json: true
            })
        );
    }
}
