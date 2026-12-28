//! `check`: is it my network or the target? Runs the engine in this process for a few seconds,
//! with History in memory only, and prints what the Network View shows (spec
//! `rules/network-view.md`).

use crate::{
    args::Options,
    mode::{self, Outcome},
    page::Page,
};
use config::Config;
use engine::{Command, Engine};
use lookups::{
    headline::{Headline, Level},
    registration::provider,
};
use model::{Family, Link, LinkKind, Probe, Role, Target};
use probe::{SystemTransport, Transport, public};
use serde_json::{Map, Value as Json, json};
use std::{
    collections::HashSet,
    net::{IpAddr, ToSocketAddrs},
    thread,
    time::{Duration, Instant},
};
use target::{Chosen, IpVersion, Judge, NotSent, Plan, Reading, Shown, Standing};
use verdict::{Finding, Member, Outcome as Ruling, Rule, Severity, State, Step, Timing, path};

/// A fault must last `verdict.sustain_s` before the Verdict names it, and the first Rounds take a
/// moment.
pub const LEAST: Duration = Duration::from_secs(8);
/// For a fault that began late, or a check that hasn't answered.
const MOST: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(100);

/// Where the target is.
#[derive(Default)]
struct Addresses {
    /// Each with its reverse name.
    all: Vec<(IpAddr, Option<String>)>,
    /// Of those, the ones the checks go to: IPv4's and IPv6's.
    measured: [Option<IpAddr>; 2],
}

impl Addresses {
    fn look_up(target: &Chosen) -> Addresses {
        let transport = SystemTransport::default();
        let measured = [Family::V4, Family::V6].map(|f| transport.lookup(&target.host, f));
        let mut found: Vec<IpAddr> = match &target.host {
            // Every address it has, not only the ones measured.
            Target::Name(name) => (name.as_str(), 0)
                .to_socket_addrs()
                .map(|all| all.map(|a| a.ip()).collect())
                .unwrap_or_default(),
            _ => vec![],
        };
        found.extend(measured.into_iter().flatten());
        let mut seen = HashSet::new();
        found.retain(|a| seen.insert(*a));
        let names = lookups::each(&found, |a| wire::dns::reverse(*a));
        Addresses {
            all: found.into_iter().zip(names).collect(),
            measured,
        }
    }

    fn has(&self, family: Family) -> bool {
        self.measured[usize::from(family == Family::V6)].is_some()
    }
}

/// The engine, measuring one target in this process.
struct Measurement {
    engine: Engine,
    plan: Plan,
    addresses: Addresses,
    judge: Judge,
    timing: Timing,
    /// The checks that have answered since it started.
    answered: HashSet<Probe>,
    judged: u64,
    seen: Seen,
}

/// What it shows at one moment.
struct Seen {
    state: State,
    /// The network's.
    findings: Vec<Finding>,
    shown: Shown,
    reading: Reading,
    walk: Vec<Step>,
    members: Vec<Member>,
    link: Option<Link>,
    public: Vec<(String, Option<String>)>,
    traces: Vec<(Probe, Vec<history::Hop>)>,
}

impl Measurement {
    fn start(plan: Plan) -> Measurement {
        let mut config = plan.config.clone();
        // Nobody is away from a command they just ran.
        config.pause_when_idle = false;
        let v = &config::defaults::get().verdict;
        let timing = Timing {
            sustain_s: v.sustain_s,
            hold_s: v.hold_s,
        };
        let engine = Engine::start(config.clone(), None, false, || {}, Box::new(|| false));
        let addresses = Addresses::look_up(&plan.target);
        let settling = || {
            let shared = engine.shared.lock().unwrap();
            let end = shared.history.pause_end();
            end.is_some_and(|t| t > model::now_f64())
        };
        // Rounds sent while a launch settles are dropped, and a slow Probe's next is a minute
        // off: the Captive-portal member's. Starting the Probes again sends each one now.
        while settling() {
            thread::sleep(Duration::from_millis(50));
        }
        engine.send(Command::Reconfigure(Box::new(config)));
        let seen = Seen {
            state: State::Checking,
            findings: vec![],
            shown: Shown::Network,
            reading: Reading::new(&plan, |_| Standing::Waiting),
            walk: vec![],
            members: vec![],
            link: None,
            public: vec![],
            traces: vec![],
        };
        Measurement {
            engine,
            plan,
            addresses,
            judge: Judge::default(),
            timing,
            answered: HashSet::new(),
            judged: 0,
            seen,
        }
    }

    /// Takes in what the engine has since the last call, and judges the target once for each time
    /// the rules ran.
    fn read(&mut self) {
        let s = self.engine.shared.lock().unwrap();
        if s.sample_count == self.judged {
            return;
        }
        self.judged = s.sample_count;
        let (now, h) = (model::now(), &s.history);
        for item in &self.plan.items {
            if h.now(&item.probe, now).is_some_and(|s| s.loss < 1.0) {
                self.answered.insert(item.probe.clone());
            }
        }
        let is_name = self.plan.target.is_name();
        let no_ping = probe::icmp_blocked().is_some();
        let up = [probe::family_up(false), probe::family_up(true)];
        let reading = Reading::new(&self.plan, |p| {
            let answered = self.answered.contains(p);
            match h.reading(p, now, h.window_s(), model::Aggregate::P95) {
                history::Reading::NotConnected => Standing::NotSent(NotSent::Unreachable),
                history::Reading::NotSent => Standing::NotSent(NotSent::Denied),
                _ if answered => (h.now(p, now)).map_or(Standing::Waiting, Standing::Measured),
                _ if no_ping && p.scheme == model::Scheme::Icmp => {
                    Standing::NotSent(NotSent::Denied)
                }
                _ if is_name && !self.addresses.has(p.family()) => {
                    Standing::NotSent(NotSent::Unresolved)
                }
                _ if !up[usize::from(p.family() == Family::V6)] => {
                    Standing::NotSent(NotSent::Unreachable)
                }
                _ => Standing::Waiting,
            }
        });
        // A Reference Host's own loss is nobody's question.
        let mut findings = s.findings.clone();
        findings.retain(|f| f.rule != Some(Rule::RemoteLoss));
        if findings.is_empty() && s.state == State::Judged {
            findings.push(Finding {
                rule: None,
                domain: verdict::FaultDomain::Clear,
                severity: Severity::Ok,
                headline: "All clear".into(),
            });
        }
        let at = model::now_f64();
        let shown = (self.judge).judge(at, &reading, &s.state, &findings, self.timing);
        let config = &self.plan.config;
        let members = engine::verdict_members(h, config, &s.links, now).0;
        let public = s.public.iter().flat_map(|[v4, v6]| {
            [(false, v4), (true, v6)].map(|(v6, r)| (public::line(v6, r).0, asn(r)))
        });
        let followed = engine::followed(config, &s.links);
        let link = s.links.iter().find(|l| Some(&l.id) == followed.as_ref());
        self.seen = Seen {
            state: s.state.clone(),
            shown,
            reading,
            members,
            public: public.collect(),
            link: link.cloned(),
            traces: (self.plan.traces.iter())
                .map(|t| (t.clone(), h.hops(t)))
                .filter(|(_, hops)| !hops.is_empty())
                .collect(),
            walk: s.walk.clone(),
            findings,
        };
    }

    /// Measures until there is an answer to give.
    fn settle(&mut self) {
        let start = Instant::now();
        loop {
            thread::sleep(POLL);
            self.read();
            let ran = start.elapsed();
            let offline = matches!(self.seen.state, State::Offline(_));
            if ran >= MOST || ran >= LEAST && (offline || self.seen.is_settled()) {
                return;
            }
        }
    }

    fn outcome(&self) -> Outcome {
        let seen = &self.seen;
        let headline = seen.headline();
        let mut page = Page::new(mode::color());
        page.headline(&headline);
        seen.page(&mut page, &self.addresses, &self.plan.config);
        Outcome {
            level: headline.level,
            record: mode::record("check", Some(&self.plan.target), None, seen.parts()),
            text: page.text(),
        }
    }
}

fn asn(r: &public::Reading) -> Option<String> {
    use public::Reading::*;
    match r {
        Agree { asn, .. } | Differ { asn, .. } | Single { asn, .. } => asn.clone(),
        public::Reading::None | Nat64(_) => Option::None,
    }
}

fn level(f: &Finding) -> Level {
    match f.judged() {
        None => Level::Unknown,
        Some(Severity::Ok) => Level::Fine,
        Some(Severity::Warn) => Level::Warn,
        Some(Severity::Crit) => Level::Bad,
    }
}

fn percent(loss: f32) -> String {
    format!("{:.0}%", loss * 100.0)
}

/// How a row of the Verdict's steps came out.
enum Mark {
    Passed,
    Fault(Severity),
    /// Failing for less than `sustain_s`.
    Pending,
    Waiting,
    Skipped,
}

impl Mark {
    fn shown(&self) -> (Level, &'static str) {
        match self {
            Mark::Passed => (Level::Fine, ""),
            Mark::Fault(Severity::Crit) => (Level::Bad, ""),
            Mark::Fault(_) => (Level::Warn, ""),
            Mark::Pending => (Level::Unknown, " (pending)"),
            Mark::Waiting => (Level::Unknown, " (waiting)"),
            Mark::Skipped => (Level::Unknown, " (skipped)"),
        }
    }
}

/// The walk's steps behind each row, its rules, and what to say when nothing was measured.
const ROWS: [(&str, &[&str], &[Rule], &str); 6] = [
    (
        "Router answers",
        &["Gateway reachable", "Local network steady"],
        &[Rule::GatewayUnreachable, Rule::LanUnstable],
        "This connection has no router to check.",
    ),
    (
        "No sign-in page",
        &["No sign-in page"],
        &[Rule::CaptivePortal],
        "No answer yet.",
    ),
    (
        "Internet works",
        &["Internet reachable", "ISP not losing packets"],
        &[Rule::InternetUnreachable, Rule::IspLoss],
        "No answer yet.",
    ),
    (
        "IPv4 and IPv6 both work",
        &["IPv4 and IPv6 both work"],
        &[Rule::Ipv6Broken, Rule::Ipv4Broken],
        "Only one of them has answered.",
    ),
    (
        "Ping isn't blocked",
        &["Ping not filtered"],
        &[Rule::IcmpFiltered],
        "Needs an answer to ping and to HTTPS.",
    ),
    (
        "Your DNS server answers",
        &["DNS answers"],
        &[Rule::Dns],
        "No answer yet.",
    ),
];

impl Seen {
    /// Whether more measuring would add nothing: it is judging, no rule that fires waits to be
    /// shown, and every check has answered.
    fn is_settled(&self) -> bool {
        let clear = self.findings.iter().all(|f| f.rule.is_none());
        let fires = |s: &Step| s.outcome == Ruling::Fired && s.check != "Every host answers";
        let pending = clear && self.walk.iter().any(fires);
        let loses = |loss: f32| loss > 0.0 && loss < 1.0;
        let mut rows = self.reading.rows.iter();
        let undecided = match self.shown {
            // A few Rounds of random loss fall on either side of a threshold, so more decide it.
            Shown::Fine => rows.any(|(_, s)| match s {
                Standing::Measured(s) => s.loss > 0.0,
                Standing::Waiting => true,
                Standing::NotSent(_) => false,
            }),
            Shown::Waiting => rows.any(|(_, s)| *s == Standing::Waiting),
            Shown::Network | Shown::Fault(_) => false,
        };
        let members = clear && self.members.iter().any(|m| loses(m.stat.loss));
        self.state == State::Judged && !pending && !undecided && !members
    }

    /// The findings it shows: the network's, or the target's own fault alone.
    fn shown_findings(&self) -> Vec<&Finding> {
        match &self.shown {
            Shown::Network | Shown::Fine => self.findings.iter().collect(),
            Shown::Fault(f) => vec![f],
            Shown::Waiting => vec![],
        }
    }

    fn headline(&self) -> Headline {
        let target = &self.reading.target;
        let name = target.name();
        let fine = if target.is_local() {
            "Your network is fine"
        } else {
            "Your internet is fine"
        };
        let findings = self.shown_findings();
        let Some(first) = findings.first() else {
            let mut rows = self.reading.rows.iter();
            let unresolved = !self.reading.rows.is_empty()
                && rows.all(|(_, s)| *s == Standing::NotSent(NotSent::Unresolved));
            return Headline {
                level: Level::Unknown,
                title: if unresolved {
                    format!("No address found for {name}")
                } else {
                    format!("No answer from {name}")
                },
                note: format!("{fine}."),
            };
        };
        let also: Vec<&str> = findings[1..].iter().map(|f| f.headline.as_str()).collect();
        let note = match &self.shown {
            Shown::Fault(f) => one_version(f, target)
                .unwrap_or_else(|| format!("{fine}, so the problem is at {name}.")),
            _ if !also.is_empty() => format!("Also: {}.", also.join("; ")),
            _ => match self.connection() {
                Some(c) if !matches!(self.state, State::Offline(_)) => format!("{c} to {name}"),
                _ => String::new(),
            },
        };
        Headline {
            level: level(first),
            title: first.headline.clone(),
            note,
        }
    }

    /// How the checks go out, as a person calls it.
    fn connection(&self) -> Option<String> {
        let link = self.link.as_ref()?;
        let kind = match link.kind {
            LinkKind::Ethernet => "Ethernet",
            LinkKind::WiFi => "Wi-Fi",
            LinkKind::Vpn => "VPN",
            LinkKind::Cellular => "Cellular",
            LinkKind::Other => return Some(link.alias.clone()),
        };
        Some(if link.alias == kind {
            kind.into()
        } else {
            format!("{kind} ({})", link.alias)
        })
    }

    fn parts(&self) -> Map<String, Json> {
        let shows = match self.shown {
            Shown::Network => "network",
            Shown::Waiting => "waiting",
            Shown::Fine => "fine",
            Shown::Fault(_) => "fault",
        };
        let finding = |f: &&Finding| {
            let mut out = json!({"domain": f.domain, "severity": f.severity,
                "headline": f.headline});
            // The target's own fault borrows a network rule's id, so it goes unnamed.
            if let Some(rule) = f.rule.filter(|_| !matches!(self.shown, Shown::Fault(_))) {
                out["rule"] = json!(rule);
            }
            out
        };
        let check = |(item, standing): &(target::Item, Standing)| {
            let mut out = json!({"label": item.label, "probe": item.probe.to_string()});
            let round = |v: f32| records::num((f64::from(v) * 1000.0).round() / 1000.0);
            match standing {
                Standing::Measured(s) => {
                    out["loss"] = round(s.loss);
                    if let Some(rtt) = s.rtt_ms {
                        out["rtt_ms"] = round(rtt);
                    }
                }
                Standing::Waiting => out["waiting"] = true.into(),
                Standing::NotSent(why) => out["reason"] = reason(*why).into(),
            }
            out
        };
        let findings: Json = self.shown_findings().iter().map(finding).collect();
        let checks: Json = self.reading.rows.iter().map(check).collect();
        Map::from_iter([
            ("shows".to_string(), shows.into()),
            ("findings".to_string(), findings),
            ("checks".to_string(), checks),
        ])
    }

    fn page(&self, page: &mut Page, addresses: &Addresses, config: &Config) {
        page.part("What was checked");
        for (check, mark, detail) in self.steps(config) {
            let (level, how) = mark.shown();
            page.check(level, &format!("{check}{how}"), &detail);
        }
        self.path(page);
        page.part(&format!(
            "Checks of {}, p95 of the last 10 s",
            self.reading.target.name()
        ));
        for (item, standing) in &self.reading.rows {
            let said = match standing {
                Standing::Measured(s) => figure(s.rtt_ms, Some(s.loss)),
                Standing::Waiting => "No answer yet".into(),
                Standing::NotSent(NotSent::Denied) => "Not sent: this computer refuses it".into(),
                Standing::NotSent(NotSent::Unresolved) => "No address".into(),
                Standing::NotSent(NotSent::Unreachable) => "No route".into(),
            };
            page.fact(&item.label, &[said]);
        }
        if !addresses.all.is_empty() {
            page.part("Addresses");
            for (address, name) in &addresses.all {
                let measured = addresses.measured.contains(&Some(*address));
                let mut about: Vec<&str> = name.iter().map(String::as_str).collect();
                if measured {
                    about.push("measured");
                }
                page.item(&address.to_string(), &about.join(", "));
            }
        }
        if !self.public.is_empty() {
            page.part("Public Address");
            page.fact("Connection", self.connection().as_slice());
            page.fact("Provider", self.provider().as_slice());
            for (name, (line, _)) in ["IPv4", "IPv6"].iter().zip(&self.public) {
                page.fact(name, &[line]);
            }
        }
        for (probe, hops) in &self.traces {
            let version = match probe.family() {
                Family::V6 => " over IPv6",
                Family::V4 => " over IPv4",
                Family::Auto => "",
            };
            let name = self.reading.target.name();
            page.part(&format!("Hop Trace to {name}{version}"));
            page.table(&table(hops));
        }
    }

    fn provider(&self) -> Option<&'static str> {
        let mut asns = self.public.iter().filter_map(|(_, asn)| asn.as_deref());
        asns.find_map(provider::known)
    }

    fn stat(&self, role: Role) -> Option<&model::ProbeStat> {
        self.members
            .iter()
            .find(|m| m.role == role)
            .map(|m| &m.stat)
    }

    /// Of the members `keep` picks: a rule about all of them reads the best.
    fn least(&self, keep: impl Fn(Role) -> bool) -> String {
        let losses = self.members.iter().filter(|m| keep(m.role));
        let least = losses.map(|m| m.stat.loss).reduce(f32::min);
        least.map_or("–".into(), percent)
    }

    /// Spec `rules/network-view.md`, The Verdict's steps.
    fn steps(&self, config: &Config) -> Vec<(String, Mark, String)> {
        let connected = !matches!(self.state, State::Offline(_));
        let mut out = vec![if connected {
            let on = self.connection().map_or(String::new(), |c| c + ".");
            ("Connected".to_string(), Mark::Passed, on)
        } else {
            let fault = Mark::Fault(Severity::Crit);
            ("Connected".to_string(), fault, "No network.".into())
        }];
        if matches!(self.state, State::Paused | State::Checking) {
            let said = "No results yet.".to_string();
            out.push(("Taking measurements".into(), Mark::Waiting, said));
        }
        for (check, steps, rules, missing) in ROWS {
            let steps: Vec<&Step> = (self.walk.iter())
                .filter(|s| steps.contains(&s.check))
                .collect();
            if steps.is_empty() {
                continue;
            }
            let of = |o: Ruling| steps.iter().any(|s| s.outcome == o);
            let mut shown = self.findings.iter();
            let shown = shown.find(|f| f.rule.is_some_and(|r| rules.contains(&r)));
            let detail = self.detail(check, config);
            let (mark, detail) = match shown {
                Some(f) => (Mark::Fault(f.severity), detail),
                None if of(Ruling::Fired) => {
                    let lasts = config::defaults::get().verdict.sustain_s;
                    let detail = format!("{detail} It has to last {lasts} s to count.");
                    (Mark::Pending, detail)
                }
                None if of(Ruling::Passed) => (Mark::Passed, detail),
                None if steps.iter().any(|s| s.detail == "an earlier rule decided") => {
                    let said = "Not checked: a step above decided it.";
                    (Mark::Skipped, said.into())
                }
                None => (Mark::Skipped, missing.into()),
            };
            out.push((check.into(), mark, detail));
        }
        out.push(self.target_step());
        out
    }

    fn detail(&self, check: &str, config: &Config) -> String {
        let fired = |r: Rule| self.findings.iter().any(|f| f.rule == Some(r));
        match check {
            "Router answers" => {
                let loss = self.stat(Role::Gateway).map_or(0.0, |s| s.loss);
                let faulty = fired(Rule::GatewayUnreachable) || fired(Rule::LanUnstable);
                let pending = self.walk.iter().any(|s| {
                    s.outcome == Ruling::Fired
                        && matches!(s.check, "Gateway reachable" | "Local network steady")
                });
                if loss >= 0.05 && !faulty && !pending {
                    "It ignores ping, but traffic through it arrives.".into()
                } else {
                    let lost = self.least(|r| r == Role::Gateway);
                    format!("{lost} lost. A fault from 5%.")
                }
            }
            "No sign-in page" if fired(Rule::CaptivePortal) => {
                "The network answers web requests with its own page.".into()
            }
            "No sign-in page" => "A test page came back unchanged.".into(),
            "Internet works" => {
                let fires = fired(Rule::IspLoss)
                    || self
                        .walk
                        .iter()
                        .any(|s| s.outcome == Ruling::Fired && s.check == "ISP not losing packets");
                let told = verdict::told_loss(&self.members).filter(|_| fires);
                let lost = told.map_or_else(|| self.least(Role::is_internet), percent);
                format!(
                    "{lost} lost. A fault from 5% past your router. {}",
                    references(config)
                )
            }
            "IPv4 and IPv6 both work" => {
                let over = |f| self.least(move |r: Role| r.is_internet() && r.family() == f);
                format!(
                    "IPv4 {} lost, IPv6 {} lost. A fault from 50% on one.",
                    over(Family::V4),
                    over(Family::V6)
                )
            }
            "Ping isn't blocked" => {
                let is_ping = |r: Role| matches!(r, Role::IcmpIp4 | Role::IcmpIp6);
                format!(
                    "Ping {} lost, HTTPS {} lost.",
                    self.least(is_ping),
                    self.least(|r| r.is_internet() && !is_ping(r))
                )
            }
            _ => {
                let stat = self.stat(Role::SystemDns);
                let lost = stat.map_or("–".into(), |s| percent(s.loss));
                let rtt = stat
                    .and_then(|s| s.rtt_ms)
                    .map(|v| model::rtt_text(v.into()));
                let rtt = rtt.map_or(String::new(), |t| format!(", {t}"));
                format!("{lost} lost{rtt}. A fault from 30%, or over 250 ms.")
            }
        }
    }

    fn target_step(&self) -> (String, Mark, String) {
        let rows = self.reading.rows.iter();
        let lost: Vec<String> = rows
            .filter_map(|(i, s)| Some(format!("{} {}", i.label, percent(s.stat()?.loss))))
            .collect();
        let detail = if lost.is_empty() {
            "No check has answered yet.".to_string()
        } else {
            format!("Lost: {}.", lost.join(", "))
        };
        let check = format!("{} answers", self.reading.target.name());
        match &self.shown {
            Shown::Network => {
                let detail = format!("Not judged: the network comes first. {detail}");
                (check, Mark::Skipped, detail)
            }
            Shown::Waiting => (check, Mark::Waiting, detail),
            Shown::Fine => (check, Mark::Passed, detail),
            Shown::Fault(f) => (check, Mark::Fault(f.severity), detail),
        }
    }

    fn path(&self, page: &mut Page) {
        let target = &self.reading.target;
        let lead = self.reading.lead();
        let trace = lead.and_then(|(item, _)| {
            let same = |(t, _): &&(Probe, Vec<history::Hop>)| t.family() == item.probe.family();
            self.traces.iter().find(same)
        });
        let trace = trace.or(self.traces.first());
        let hops: Option<Vec<path::Hop>> = trace.map(|(_, hops)| {
            let row = |h: &history::Hop| path::Hop {
                ttl: h.ttl,
                addr: h.addr,
                loss: h.loss,
                p95_ms: h.p95_ms,
            };
            hops.iter().map(row).collect()
        });
        let stat = |s: &model::ProbeStat| path::Stat {
            rtt_ms: s.rtt_ms,
            loss: Some(s.loss),
        };
        // The Path blames the way there for the target's loss, so with the network fine it is
        // told of none.
        let loss = lead.map_or(0.0, |(_, s)| s.loss);
        let judged = path::Stat {
            rtt_ms: None,
            loss: Some(if self.shown == Shown::Network {
                loss
            } else {
                0.0
            }),
        };
        let gateway = (self.stat(Role::Gateway))
            .filter(|_| target.host != Target::Gateway)
            .map(stat);
        let stops = path::stops(gateway, judged, target.is_local(), hops.as_deref());
        page.part("Path");
        let up = !matches!(self.state, State::Offline(_));
        let on = self.connection().unwrap_or("Not connected".into());
        let level = |s: Severity| match s {
            Severity::Ok => Level::Fine,
            Severity::Warn => Level::Warn,
            Severity::Crit => Level::Bad,
        };
        let device = if up { Level::Fine } else { Level::Bad };
        page.check(device, "This computer", &on);
        for stop in &stops {
            let Some(stat) = stop.stat else { continue };
            match stop.kind {
                path::Kind::Gateway => {
                    let said = match (stat.loss, stat.rtt_ms) {
                        (None, None) => "Ignores ping".into(),
                        (loss, rtt) => figure(rtt, loss),
                    };
                    page.check(level(stop.severity), "Router", &said);
                }
                path::Kind::Isp => {
                    let addr = stop.hop.and_then(|h| h.addr);
                    let at = addr.map(|a| probe::names::name(a).unwrap_or(a.to_string()));
                    // Its loss is judged by the target's, so not before that has answered.
                    let loss = stat.loss.filter(|_| lead.is_some());
                    let said = format!("{}\n{}", figure(stat.rtt_ms, loss), at.unwrap_or_default());
                    let name = self.provider().unwrap_or("Provider");
                    page.check(level(stop.severity), name, &said);
                }
                path::Kind::Device | path::Kind::Target => {}
            }
        }
        match lead {
            Some((item, s)) => {
                let said = format!("{}: {}", item.label, figure(s.rtt_ms, Some(s.loss)));
                page.check(level(path::severity(s.loss)), &target.name(), &said);
            }
            None => page.check(Level::Unknown, &target.name(), "No answer yet"),
        }
    }
}

/// "20 ms, 0% lost".
fn figure(rtt_ms: Option<f32>, loss: Option<f32>) -> String {
    if loss.is_some_and(|l| l >= 1.0) {
        return "No answer, 100% lost".into();
    }
    let rtt = rtt_ms.map_or("–".into(), |v| model::rtt_text(v.into()));
    match loss {
        Some(l) => format!("{rtt}, {} lost", percent(l)),
        None => rtt,
    }
}

fn table(hops: &[history::Hop]) -> String {
    let ms = |v: Option<f32>| v.map_or("–".into(), |v| format!("{v:.1}"));
    let mut out = format!(
        "{:>5}  {:>5} {:>7} {:>7}  Router\n",
        "Hop", "Loss", "p95 ms", "Best"
    );
    // Routers that answer no trace come in runs, and a row for each says nothing more.
    for run in hops.chunk_by(|a, b| a.addr.is_none() && b.addr.is_none()) {
        let (h, last) = (&run[0], &run[run.len() - 1]);
        let Some(addr) = h.addr else {
            let which = if run.len() > 1 {
                format!("{}-{}", h.ttl, last.ttl)
            } else {
                h.ttl.to_string()
            };
            out += &format!("{which:>5}  {:>5} {:>7} {:>7}  no answer\n", "–", "–", "–");
            continue;
        };
        let name = probe::names::name(addr).map(|n| lookups::printable(&n, 255, 1));
        let router = name.map_or(addr.to_string(), |n| format!("{n} ({addr})"));
        let (loss, p95, best) = (percent(h.loss), ms(h.p95_ms), ms(h.best_ms));
        out += &format!("{:>5}  {loss:>5} {p95:>7} {best:>7}  {router}\n", h.ttl);
    }
    out
}

fn reason(why: NotSent) -> &'static str {
    match why {
        NotSent::Denied => "denied",
        NotSent::Unresolved => "unresolved",
        NotSent::Unreachable => "unreachable",
    }
}

/// Why hosts nobody typed are being checked.
fn references(config: &Config) -> String {
    let d = &config.diagnostics;
    let ours = d.reference_hosts.iter().filter(|h| {
        let is = |a: IpAddr| d.chosen.contains(&Target::Addr(a));
        !is(h.ip4.into()) && !is(h.ip6.into())
    });
    let names: Vec<&str> = ours.map(|h| h.name.as_str()).collect();
    match names[..] {
        [] => String::new(),
        [one] => format!("Checked with {one}, not your target."),
        [ref first @ .., last] => format!(
            "Checked with {} and {last}, not your target; one answering is enough.",
            first.join(", ")
        ),
    }
}

fn one_version(f: &Finding, target: &Chosen) -> Option<String> {
    let versions = [("IPv6", "IPv4"), ("IPv4", "IPv6")];
    let (bad, good) = (versions.into_iter())
        .find(|(_, good)| f.headline.ends_with(&format!("; {good} is fine")))?;
    let whose = if target.is_local() {
        "network"
    } else {
        "provider"
    };
    Some(format!(
        "{good} works, so you may not notice. The loss could be at {} or in your {whose}'s {bad}.",
        target.name()
    ))
}

pub fn plan(target: &Chosen, o: &Options) -> Plan {
    let options = target::Options {
        via: o.via.clone(),
        ip_version: match o.ip_version {
            Some(Family::V4) => IpVersion::V4,
            Some(Family::V6) => IpVersion::V6,
            _ => IpVersion::Both,
        },
        ..target::Options::default()
    };
    let mut config = Config::default();
    for m in &mut config.diagnostics.members {
        // This computer's own load isn't the question.
        if matches!(m.role, Role::Cpu | Role::Memory | Role::Disk) {
            m.row.options.enabled = Some(false);
        }
    }
    Plan::new(target.clone(), &options, config)
}

/// `print` is given each outcome: one, or one every `--every` seconds until it says to stop. An
/// error says why nothing could be measured.
pub fn run(
    target: &Chosen,
    o: &Options,
    mut print: impl FnMut(&Outcome) -> bool,
) -> Result<(), String> {
    let plan = plan(target, o);
    if let Some(alias) = engine::via_missing(&plan.config, &probe::links()) {
        return Err(format!("{alias} is not connected"));
    }
    if let Some(why) = probe::icmp_blocked() {
        eprintln!("blinkengraphs: {why}");
    }
    let say = |text: &str| mode::progress(text);
    say(&format!("Measuring for about {} seconds…", LEAST.as_secs()));
    let mut m = Measurement::start(plan);
    m.settle();
    say("");
    let mut next = Instant::now();
    while print(&m.outcome()) {
        let Some(every) = o.every_s else {
            break;
        };
        next += Duration::from_secs_f64(every);
        while Instant::now() < next {
            thread::sleep(POLL.min(next.saturating_duration_since(Instant::now())));
            m.read();
        }
    }
    if let State::Offline(headline) = &m.seen.state {
        return Err(headline.clone());
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use model::ProbeStat;
    use verdict::FaultDomain;

    fn finding(rule: Option<Rule>, domain: FaultDomain, severity: Severity, says: &str) -> Finding {
        Finding {
            rule,
            domain,
            severity,
            headline: says.into(),
        }
    }

    fn seen(target: &str, shown: Shown, standings: &[Standing]) -> Seen {
        let o = Options {
            ip_version: Some(Family::V4),
            ..Options::default()
        };
        let plan = plan(&Chosen::read(target).unwrap(), &o);
        let mut reading = Reading::new(&plan, |_| Standing::Waiting);
        // `records.json` has the ping and, in one, the DNS check, over both versions' labels.
        let wanted = ["Ping", "DNS"];
        reading
            .rows
            .retain(|(i, _)| wanted.contains(&i.label.as_str()));
        reading.rows.truncate(standings.len());
        for ((item, standing), s) in reading.rows.iter_mut().zip(standings) {
            *standing = s.clone();
            if item.label == "Ping" {
                item.label = "Ping IPv4".into();
            }
        }
        let clear = finding(None, FaultDomain::Clear, Severity::Ok, "All clear");
        Seen {
            state: State::Judged,
            findings: vec![clear],
            shown,
            reading,
            walk: vec![],
            members: vec![],
            link: None,
            public: vec![],
            traces: vec![],
        }
    }

    fn stat(loss: f32, rtt_ms: Option<f32>) -> Standing {
        Standing::Measured(ProbeStat {
            loss,
            rtt_ms,
            baseline_ms: None,
            jitter_ms: None,
        })
    }

    fn stopped() -> Shown {
        let says = "shop.example.com stopped answering";
        let rule = Some(Rule::RemoteLoss);
        Shown::Fault(finding(rule, FaultDomain::Remote, Severity::Crit, says))
    }

    /// What `records.json`'s cases for `check` would have measured.
    pub fn cases() -> [(&'static str, &'static str, Map<String, Json>); 3] {
        let fine = [stat(0.0, Some(20.0)), Standing::Waiting];
        let unresolved = [Standing::NotSent(NotSent::Unresolved)];
        [
            (
                "check: the network and the target are fine",
                "example.com",
                seen("example.com", Shown::Fine, &fine).parts(),
            ),
            (
                "check: the target's own fault has no rule",
                "shop.example.com",
                seen("shop.example.com", stopped(), &[stat(1.0, None)]).parts(),
            ),
            (
                "check: a check that sent nothing",
                "nas.local",
                seen("nas.local", Shown::Waiting, &unresolved).parts(),
            ),
        ]
    }

    #[test]
    fn the_headline_says_whose_fault_it_is() {
        let down = seen("shop.example.com", stopped(), &[stat(1.0, None)]).headline();
        assert_eq!(down.level, Level::Bad);
        assert_eq!(down.title, "shop.example.com stopped answering");
        assert_eq!(
            down.note,
            "Your internet is fine, so the problem is at shop.example.com."
        );
        let nowhere = [Standing::NotSent(NotSent::Unresolved)];
        let nowhere = seen("nas.local", Shown::Waiting, &nowhere).headline();
        // Never "All clear", and nothing for `--fail-on` to meet.
        assert_eq!(nowhere.level, Level::Unknown);
        assert_eq!(nowhere.title, "No address found for nas.local");
        assert_eq!(nowhere.note, "Your network is fine.");
    }

    #[test]
    fn the_internet_step_tells_the_loss_its_headline_tells() {
        let member = |role, loss| Member {
            role,
            probe: "icmp://1.1.1.1".parse().unwrap(),
            stat: ProbeStat {
                loss,
                rtt_ms: Some(10.0),
                baseline_ms: Some(10.0),
                jitter_ms: None,
            },
        };
        let mut s = seen("example.com", Shown::Network, &[]);
        s.members = vec![
            member(Role::IcmpIp4, 0.4),
            member(Role::IcmpIp6, 0.2),
            member(Role::HttpsIp4, 0.1),
        ];
        let says = |s: &Seen| s.detail("Internet works", &Config::default());
        assert!(says(&s).starts_with("10% lost."), "{}", says(&s));

        let headline = "Your provider is losing 40% of packets";
        let rule = Some(Rule::IspLoss);
        s.findings = vec![finding(rule, FaultDomain::Isp, Severity::Crit, headline)];
        assert!(says(&s).starts_with("40% lost."), "{}", says(&s));

        // Before it has lasted long enough to be a headline.
        s.findings.clear();
        s.walk = vec![Step {
            check: "ISP not losing packets",
            outcome: Ruling::Fired,
            detail: String::new(),
            reads: vec![],
        }];
        assert!(says(&s).starts_with("40% lost."), "{}", says(&s));
    }

    #[test]
    fn it_measures_on_until_every_check_has_answered() {
        let settled = |s: Standing| seen("example.com", Shown::Fine, &[s]).is_settled();
        assert!(settled(stat(0.0, Some(20.0))));
        assert!(!settled(Standing::Waiting));
        assert!(!settled(stat(0.2, Some(20.0))));
        assert!(settled(Standing::NotSent(NotSent::Unreachable)));
    }

    #[test]
    fn routers_that_answer_no_trace_share_a_row() {
        let hop = |ttl, addr: Option<&str>| history::Hop {
            ttl,
            addr: addr.map(|a| a.parse().unwrap()),
            sent: 5,
            loss: if addr.is_some() { 0.0 } else { 1.0 },
            last_ms: None,
            best_ms: None,
            avg_ms: None,
            p95_ms: None,
            worst_ms: None,
            rtts: vec![],
        };
        let hops = [
            hop(1, None),
            hop(2, Some("192.0.2.1")),
            hop(3, None),
            hop(4, None),
        ];
        let table = table(&hops);
        let rows: Vec<Vec<&str>> = table
            .lines()
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[1][0], "1");
        assert_eq!(rows[2][..2], ["2", "0%"]);
        assert_eq!(rows[3][0], "3-4");
    }
}
