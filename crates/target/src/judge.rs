use crate::{Check, Chosen, Item, Plan};
use model::{Family, Probe, ProbeStat};
use verdict::{FaultDomain, Finding, Rule, Settler, Severity, State, Timing};

const LOSING: f32 = 0.05;
const DOWN: f32 = 0.5;

/// Why a check sent nothing (spec `rules/probe.md`, Results).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotSent {
    Denied,
    Unresolved,
    Unreachable,
}

/// How a check stands. Only a measured one counts.
#[derive(Clone, Debug, PartialEq)]
pub enum Standing {
    NotSent(NotSent),
    /// It has never answered on this Link.
    Waiting,
    Measured(ProbeStat),
}

impl Standing {
    pub fn stat(&self) -> Option<&ProbeStat> {
        match self {
            Standing::Measured(s) => Some(s),
            _ => None,
        }
    }
}

/// How the target's checks stand on one Link.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    pub target: Chosen,
    pub rows: Vec<(Item, Standing)>,
}

impl Reading {
    pub fn new(plan: &Plan, stand: impl Fn(&Probe) -> Standing) -> Reading {
        Reading {
            target: plan.target.clone(),
            rows: plan
                .items
                .iter()
                .map(|i| (i.clone(), stand(&i.probe)))
                .collect(),
        }
    }

    fn measured(&self) -> impl Iterator<Item = (&Item, &ProbeStat)> + Clone {
        self.rows.iter().filter_map(|(i, s)| Some((i, s.stat()?)))
    }

    /// The check that speaks for the target on the Path: the first that still answers, or else
    /// the first that has.
    pub fn lead(&self) -> Option<(&Item, &ProbeStat)> {
        self.measured()
            .find(|(_, s)| s.loss < DOWN)
            .or_else(|| self.measured().next())
    }

    /// The target's own fault as this moment has it, the network aside.
    fn fault(&self) -> Option<Finding> {
        let rows: Vec<_> = self.measured().collect();
        // The first of equals.
        let (item, worst) = rows
            .iter()
            .copied()
            .reduce(|a, b| if b.1.loss > a.1.loss { b } else { a })?;
        if worst.loss < LOSING {
            return None;
        }
        let name = self.target.name();
        let lost = format!("{:.0}%", worst.loss * 100.0);
        let down: Vec<&str> = rows
            .iter()
            .filter(|(_, s)| s.loss >= DOWN)
            .map(|(i, _)| i.label.as_str())
            .collect();
        let all_down = down.len() == rows.len();
        let headline = if all_down && rows.iter().all(|(_, s)| s.loss >= 1.0) {
            format!("{name} stopped answering")
        } else if all_down {
            format!("{name} is losing {lost}")
        } else if !down.is_empty() {
            format!("{name} stopped answering {}", down.join(", "))
        } else if let Some(bad) = self.losing_family() {
            let (bad, good) = match bad {
                Family::V6 => ("IPv6", "IPv4"),
                _ => ("IPv4", "IPv6"),
            };
            format!("{bad} to {name} is losing {lost}; {good} is fine")
        } else {
            format!("{name} is losing {lost} of {}", item.label)
        };
        Some(Finding {
            rule: Some(Rule::RemoteLoss),
            domain: FaultDomain::Remote,
            severity: if all_down {
                Severity::Crit
            } else {
                Severity::Warn
            },
            headline,
        })
    }

    /// The one IP version that loses while the other is fine. Only ping and web run over both,
    /// so a loss in any other check compares nothing.
    fn losing_family(&self) -> Option<Family> {
        let both = |i: &Item| matches!(i.check, Check::Ping | Check::Web);
        let mut losing = self.measured().filter(|(_, s)| s.loss >= LOSING);
        let family = losing.clone().next()?.0.probe.family();
        let alone = losing.all(|(i, _)| both(i) && i.probe.family() == family);
        let other = self
            .measured()
            .any(|(i, _)| both(i) && i.probe.family() != family);
        (alone && other).then_some(family)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Shown {
    /// The network's Verdict is the answer: it explains the target's silence, or nothing can be
    /// judged yet.
    Network,
    /// The network is fine and nothing at the target has answered.
    Waiting,
    Fine,
    Fault(Finding),
}

/// Puts the target beside the network's Verdict: its silence is its own fault only while the
/// network is fine (spec `rules/target.md`, The network first).
#[derive(Default)]
pub struct Judge {
    settler: Settler,
    target: Option<Chosen>,
}

impl Judge {
    /// Once per run of the rules. `findings` are the network's, as shown; `at` is in seconds.
    pub fn judge(
        &mut self,
        at: f64,
        reading: &Reading,
        state: &State,
        findings: &[Finding],
        t: Timing,
    ) -> Shown {
        if self.target.as_ref() != Some(&reading.target) {
            self.settler.reset();
            self.target = Some(reading.target.clone());
        }
        if *state != State::Judged || findings.iter().any(|f| explains(f, &reading.target)) {
            self.settler.reset();
            return Shown::Network;
        }
        let firing: Vec<Finding> = reading.fault().into_iter().collect();
        let shown = self.settler.settle(at, &firing, t);
        match shown.into_iter().find(|f| f.rule.is_some()) {
            Some(f) => Shown::Fault(f),
            None if reading.measured().next().is_some() => Shown::Fine,
            None => Shown::Waiting,
        }
    }
}

/// Whether a network fault would silence the target too.
fn explains(f: &Finding, target: &Chosen) -> bool {
    match f.rule {
        Some(
            Rule::Offline
            | Rule::Resuming
            | Rule::Checking
            | Rule::GatewayUnreachable
            | Rule::LanUnstable,
        ) => true,
        Some(Rule::Dns) => target.is_name(),
        Some(
            Rule::CaptivePortal
            | Rule::Ipv6Broken
            | Rule::Ipv4Broken
            | Rule::InternetUnreachable
            | Rule::IspLoss,
        ) => !target.is_local(),
        // `RemoteLoss` is a Reference Host's own loss, which nobody asked about.
        _ => false,
    }
}
