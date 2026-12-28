//! Runs what was typed: all a program's `main` has to do.

use crate::{
    args::{Args, Mode, help},
    check, domain, email, live,
    mode::Outcome,
    probing, services, speed,
};
use lookups::headline::Level;
use std::io::{ErrorKind, Write};

const FAILED: u8 = 1;
const USAGE: u8 = 2;
/// `--fail-on` was met.
const MET: u8 = 3;

/// `words` after the program's name. The answer goes to standard output, and what it returns is
/// the program's exit code (spec `rules/cli.md`, Output).
pub fn run(words: &[String]) -> u8 {
    let args = match Args::read(words) {
        Ok(args) => args,
        Err(e) => {
            eprintln!("blinkengraphs: {e}\nTry `blinkengraphs help`.");
            return USAGE;
        }
    };
    match answer(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("blinkengraphs: {e}");
            FAILED
        }
    }
}

fn answer(args: Args) -> Result<u8, String> {
    let o = args.options.clone();
    let measures = !matches!(args.mode, Mode::Help | Mode::Version);
    // The live view waits for a network instead: a person may be watching for it to come back.
    let is_live = matches!(args.mode, Mode::Ping | Mode::Trace | Mode::Probe);
    if measures && !is_live && !probe::path_up() {
        return Err("no network connection".into());
    }
    let target = args.target.clone().unwrap_or_default();
    let found = match args.mode {
        Mode::Help => {
            write(&help(o.command))?;
            return Ok(0);
        }
        Mode::Version => {
            write(&format!("blinkengraphs {}\n", model::VERSION))?;
            return Ok(0);
        }
        Mode::Ping | Mode::Trace | Mode::Probe => {
            if let Some(why) = probe::icmp_blocked() {
                eprintln!("blinkengraphs: {why}");
            }
            probing::run(live::options(args)?)?;
            return Ok(0);
        }
        Mode::Check => {
            let mut code = 0;
            let mut print = |found: &Outcome| {
                code = exit(found.level, o.fail_on);
                write(&shown(found, o.json)).is_ok_and(|open| open)
            };
            check::run(&target, &o, &mut print)?;
            return Ok(code);
        }
        Mode::Domain => domain::run(&target),
        Mode::Email => email::run(&target, o.selector.as_deref()),
        Mode::Services => services::run(&target),
        Mode::Speed => speed::run()?,
    };
    write(&shown(&found, o.json))?;
    Ok(exit(found.level, o.fail_on))
}

fn shown(found: &Outcome, json: bool) -> String {
    if json {
        format!("{}\n", found.record)
    } else {
        found.text.clone()
    }
}

/// Silence isn't a fault, so `unknown` never meets it.
fn exit(level: Level, fail_on: Option<Level>) -> u8 {
    let met = match fail_on {
        Some(Level::Bad) => level == Level::Bad,
        Some(_) => matches!(level, Level::Warn | Level::Bad),
        None => false,
    };
    if met { MET } else { 0 }
}

/// Whether anyone still reads: `| head` stops early, which is no failure.
fn write(text: &str) -> Result<bool, String> {
    let mut out = std::io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(false),
        r => r.map(|()| true).map_err(|e| e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fault_as_bad_as_asked_fails() {
        use Level::*;
        for (level, fail_on, code) in [
            (Bad, None, 0),
            (Fine, Some(Warn), 0),
            (Unknown, Some(Warn), 0),
            (Warn, Some(Warn), 3),
            (Bad, Some(Warn), 3),
            (Warn, Some(Bad), 0),
            (Unknown, Some(Bad), 0),
            (Bad, Some(Bad), 3),
        ] {
            assert_eq!(exit(level, fail_on), code, "{level:?} {fail_on:?}");
        }
    }

    #[test]
    fn a_mistyped_command_is_a_usage_error() {
        assert_eq!(run(&["emial".to_string()]), 2);
    }
}
