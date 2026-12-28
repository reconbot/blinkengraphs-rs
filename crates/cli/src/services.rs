//! `services`: what a host runs, by its common ports (spec `rules/services.md`).

use crate::{
    mode::{self, Outcome},
    page::Page,
};
use lookups::{
    headline::{Headline, Level},
    service::Port,
    sweep::{PortReading, Sweep},
};
use model::{Family, Target};
use probe::{SystemTransport, Transport};
use serde_json::{Map, Value as Json, json};
use target::Chosen;

pub const WARNING: &str = "Connecting to many ports can look like an attack. Check only a host \
                           you run or may test.";

/// What to do where the OS refuses to connect to the local network.
const SETTING: &str = "This computer's settings or firewall refuse connections to the local \
                       network.";

/// One per port tried, open ones first.
fn ports(sweep: &Sweep) -> Json {
    let state = |r: &PortReading| match r {
        PortReading::Open(_) => "open",
        PortReading::Closed => "closed",
        PortReading::Denied => "denied",
        PortReading::Silent | PortReading::NoAddress => "no-answer",
    };
    let one = |(port, reading): (&u16, &PortReading)| {
        let mut out = json!({"port": port, "state": state(reading)});
        if let (PortReading::Open(s), Json::Object(out)) = (reading, &mut out)
            && let Json::Object(service) = json!(s)
        {
            // A warning is there only where there is one to give.
            out.extend(service.into_iter().filter(|(_, v)| !v.is_null()));
        }
        out
    };
    let is_open = |r: &PortReading| matches!(r, PortReading::Open(_));
    let open = sweep.readings.iter().filter(|(_, r)| is_open(r));
    let rest = sweep.readings.iter().filter(|(_, r)| !is_open(r));
    open.chain(rest).map(one).collect()
}

fn page(page: &mut Page, sweep: &Sweep) {
    let mut open = sweep.services().peekable();
    if open.peek().is_some() {
        page.part("Open");
    }
    for s in open {
        let mut lines = s.details.clone();
        lines.extend(s.warning.clone());
        let name = format!("{:<5}  {}", s.port, s.name);
        match s.warning {
            Some(_) => page.check(Level::Warn, &name, &lines.join("\n")),
            None => page.check(Level::Fine, &name, &lines.join("\n")),
        }
    }
    let with = |wanted: fn(&PortReading) -> bool| -> Vec<String> {
        let found = sweep.readings.iter().filter(|(_, r)| wanted(r));
        found.map(|(port, _)| port.to_string()).collect()
    };
    let closed = with(|r| *r == PortReading::Closed);
    let silent = with(|r| *r == PortReading::Silent);
    let denied = with(|r| *r == PortReading::Denied);
    if closed.len() + silent.len() + denied.len() == 0 {
        return;
    }
    page.part("Not open");
    for (name, ports) in [
        ("Closed", closed),
        ("No answer", silent.clone()),
        ("Not tried", denied),
    ] {
        if !ports.is_empty() {
            page.fact(name, &[ports.join(", ")]);
        }
    }
    if !silent.is_empty() {
        page.note(
            "A firewall there, or this network, drops the ones with no answer. Many networks \
             block port 25.",
        );
    }
}

/// `None` when the router's address isn't known.
fn address(target: &Chosen) -> Option<String> {
    match target.host {
        Target::Gateway => {
            let found = SystemTransport::default().lookup(&Target::Gateway, Family::V4)?;
            Some(found.to_string())
        }
        ref host => Some(host.to_string()),
    }
}

pub fn run(target: &Chosen) -> Outcome {
    eprintln!("blinkengraphs: {WARNING}");
    let name = target.name();
    let ports = Port::list(target.port);
    let sweep = match address(target) {
        None => Sweep::default(),
        Some(host) => wire::service::sweep(&host, &ports, |done| {
            mode::progress(&format!("Trying {done} of {} ports…", ports.len()));
        }),
    };
    mode::progress("");
    outcome(target, &name, &sweep)
}

fn outcome(target: &Chosen, name: &str, sweep: &Sweep) -> Outcome {
    let headline = if sweep.total == 0 {
        Headline {
            level: Level::Unknown,
            title: "No address".into(),
            note: "Your router's address isn't known on this connection.".into(),
        }
    } else {
        let finished = sweep.headline(name, SETTING);
        finished.expect("every port was tried")
    };
    let mut p = Page::new(mode::color());
    p.headline(&headline);
    page(&mut p, sweep);
    let parts = Map::from_iter([("services".to_string(), ports(sweep))]);
    Outcome {
        level: headline.level,
        record: mode::record("services", Some(target), Some(&headline), parts),
        text: p.text(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lookups::service::Service;

    #[test]
    fn open_ports_come_first_and_a_port_keeps_its_state() {
        let caddy = Service {
            port: 443,
            name: "Caddy".into(),
            details: vec!["Web server, over TLS".into()],
            warning: None,
            identified: true,
        };
        let sweep = Sweep {
            readings: [
                (23, PortReading::Closed),
                (443, PortReading::Open(caddy)),
                (9100, PortReading::Silent),
            ]
            .into(),
            total: 3,
        };
        let target = Chosen::read("gateway").unwrap();
        let found = outcome(&target, &target.name(), &sweep);
        // `records.json`'s own case.
        let expected = json!([
            {"port": 443, "state": "open", "name": "Caddy", "identified": true,
             "details": ["Web server, over TLS"]},
            {"port": 23, "state": "closed"},
            {"port": 9100, "state": "no-answer"},
        ]);
        assert_eq!(found.record["services"], expected);
        assert_eq!(found.record["target"], "My router");
        assert_eq!(found.level, Level::Fine);
        assert!(found.text.contains("fine     443    Caddy\n"));
        assert!(found.text.contains("  Closed         23\n"));
    }
}
