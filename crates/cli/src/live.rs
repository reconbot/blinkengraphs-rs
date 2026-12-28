//! `ping`, `trace` and `probe`: the live view, given the Probes each is about (spec
//! `rules/cli.md`, What each does).

use crate::{
    args::{Args, Mode, Options},
    check, probing,
};
use model::{Probe, Scheme, Target};
use probing::{Output, View, log};
use std::time::Duration;
use target::{Check, Chosen};

/// A target's Probes for `mode`.
fn probes(mode: Mode, target: &Chosen, o: &Options) -> Vec<Probe> {
    let plan = check::plan(target, o);
    if mode == Mode::Trace {
        // The Gateway is the first hop, so its trace is that one hop.
        if target.host == Target::Gateway {
            return vec![Probe::new(Scheme::Icmp, Target::Gateway)];
        }
        return plan.traces;
    }
    // The port check is there where a port was typed without `http` or `https`.
    let wanted = |c: Check| matches!(c, Check::Ping | Check::Port);
    let items = plan.items.into_iter().filter(|i| wanted(i.check));
    items.map(|i| i.probe).collect()
}

pub fn options(args: Args) -> Result<probing::Options, String> {
    let o = &args.options;
    let probes = match args.mode {
        Mode::Probe if args.probes.is_empty() => {
            let first = Chosen::default().host;
            vec![
                Probe::new(Scheme::Icmp, Target::Gateway),
                Probe::new(Scheme::Trace { tcp: None }, first),
            ]
        }
        Mode::Probe => args.probes,
        mode => probes(mode, &args.target.unwrap_or_default(), o),
    };
    let mut hosts = vec![];
    for p in probes {
        // Every host's path is traced anyway, so a trace and a ping of one host are one row.
        let (url, _) = probing::url(&p.to_string())?;
        if !hosts.contains(&url) {
            hosts.push(url);
        }
    }
    let mut out = probing::Options {
        hosts,
        view: match args.mode {
            Mode::Ping => View::Graph,
            Mode::Trace => View::Hops,
            _ => o.view.unwrap_or(View::Both),
        },
        log: o.log.clone(),
        count: o.count,
        output: match (o.json, o.plain) {
            (true, _) => Some(Output::Records(log::Format::Jsonl)),
            (_, true) => Some(Output::Plain),
            _ => None,
        },
        ..probing::Options::default()
    };
    if let Some(s) = o.every_s {
        out.interval = Duration::from_secs_f64(s);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(words: &str) -> (Vec<String>, View) {
        let words: Vec<String> = words.split_whitespace().map(str::to_string).collect();
        let o = options(Args::read(&words).unwrap()).unwrap();
        (o.hosts, o.view)
    }

    #[test]
    fn each_command_measures_its_own_probes() {
        for (words, expected, view) in [
            (
                "ping example.com:22 -4",
                vec![
                    "icmp://example.com?family=ip4",
                    "tcp://example.com:22?family=ip4",
                ],
                View::Graph,
            ),
            (
                "ping https://example.com:8443 -6",
                vec!["icmp://example.com?family=ip6"],
                View::Graph,
            ),
            (
                "trace example.com --via eth0",
                vec![
                    "icmp://example.com?family=ip4&via=eth0",
                    "icmp://example.com?family=ip6&via=eth0",
                ],
                View::Hops,
            ),
            ("trace gateway", vec!["icmp://gateway"], View::Hops),
            (
                "probe",
                vec!["icmp://gateway", "icmp://1.1.1.1"],
                View::Both,
            ),
            (
                "probe dns://9.9.9.9 --view graph",
                vec!["dns://9.9.9.9"],
                View::Graph,
            ),
        ] {
            let expected: Vec<String> = expected.into_iter().map(str::to_string).collect();
            assert_eq!(hosts(words), (expected, view), "{words}");
        }
    }
}
