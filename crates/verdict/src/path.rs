//! The Path (spec rules/path.md): this PC, the Gateway, the ISP and the target in one line, each
//! stop in the color of its loss, so where the loss starts shows where the fault is.

use crate::{Member, Severity};
use model::{Probe, Role};
use std::net::IpAddr;

/// A Probe's latency and loss, as its stats give them.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stat {
    pub rtt_ms: Option<f32>,
    /// `None` for a Gateway that ignores ping: its loss says nothing about the way through it.
    pub loss: Option<f32>,
}

/// One row of a hop table, as far as the Path reads it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hop {
    pub ttl: u8,
    pub addr: Option<IpAddr>,
    pub loss: f32,
    pub p95_ms: Option<f32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Device,
    Gateway,
    Isp,
    Target,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Stop {
    pub kind: Kind,
    /// `None` for the device, which has no measurement of its own.
    pub stat: Option<Stat>,
    pub severity: Severity,
    /// The ISP stop's hop.
    pub hop: Option<Hop>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Path {
    /// The Internet member the Path ends at.
    pub target: Probe,
    /// In order; one without its input is left out.
    pub stops: Vec<Stop>,
}

/// The Path through the Diagnostics members with stats, and each trace member's hop table, in
/// any order. `None` until an Internet member has stats (spec `rules/path.md`, Inputs).
pub fn of(members: &[Member], tables: &[(Role, Vec<Hop>)]) -> Option<Path> {
    let member = |wanted: fn(Role) -> bool| {
        Role::ALL
            .into_iter()
            .filter(|r| wanted(*r))
            .find_map(|r| members.iter().find(|m| m.role == r))
    };
    let stat = |m: &Member| Stat {
        rtt_ms: m.stat.rtt_ms,
        loss: Some(m.stat.loss),
    };
    let target = member(Role::is_internet)?;
    let gateway = member(|r| r == Role::Gateway).map(stat);
    let hops = [Role::TraceIp4, Role::TraceIp6]
        .into_iter()
        .find_map(|r| tables.iter().find(|(t, h)| *t == r && !h.is_empty()));
    Some(Path {
        target: target.probe.clone(),
        stops: stops(
            gateway,
            stat(target),
            false,
            hops.map(|(_, h)| h.as_slice()),
        ),
    })
}

/// The stops alone, for a target that is no Diagnostics member. `local`: the target is on this network, so the way to it needn't pass the Gateway. No Internet
/// member is; a Check-up App's target can be.
pub fn stops(gateway: Option<Stat>, target: Stat, local: bool, hops: Option<&[Hop]>) -> Vec<Stop> {
    let stop = |kind, stat: Stat, hop| Stop {
        kind,
        stat: Some(stat),
        severity: severity(stat.loss.unwrap_or(0.0)),
        hop,
    };
    let mut out = vec![Stop {
        kind: Kind::Device,
        stat: None,
        severity: Severity::Ok,
        hop: None,
    }];
    let far = target.loss.unwrap_or(0.0);
    out.extend(gateway.map(|mut g| {
        g.loss = g.loss.filter(|near| {
            let arrives = if *near >= 1.0 {
                far < 0.5
            } else {
                far < (near / 2.0).min(0.05)
            };
            local || !arrives
        });
        stop(Kind::Gateway, g, None)
    }));
    let losing = far > 0.0;
    if let Some(h) = hops.and_then(|h| isp_hop(h, losing)) {
        // Loss at a middle hop that the target doesn't share is the router rate-limiting
        // replies to traces, not loss on the path (RFC 4443 §2.4(f) allows it).
        let loss = if losing { h.loss } else { 0.0 };
        out.push(stop(
            Kind::Isp,
            Stat {
                rtt_ms: h.p95_ms,
                loss: Some(loss),
            },
            Some(h),
        ));
    }
    out.push(stop(Kind::Target, target, None));
    out
}

pub fn severity(loss: f32) -> Severity {
    if loss >= 0.2 {
        Severity::Crit
    } else if loss > 0.0 {
        Severity::Warn
    } else {
        Severity::Ok
    }
}

/// The first hop past the home network, short of the table's last row (the host, or the
/// farthest TTL tried): the first with a public address, or a CGNAT one, which the ISP runs.
/// While the target loses, the first from there on that loses too, so the stop shows where the
/// loss starts, as the Verdict's provider Finding says, rather than a clean edge router ahead of it.
fn isp_hop(hops: &[Hop], target_losing: bool) -> Option<Hop> {
    let candidates = &hops[..hops.len().saturating_sub(1)];
    let first = candidates.iter().position(|h| match h.addr {
        Some(IpAddr::V4(a)) => !(a.is_private() || a.is_link_local() || a.is_loopback()),
        Some(IpAddr::V6(a)) => {
            !(a.is_unique_local() || a.is_unicast_link_local() || a.is_loopback())
        }
        None => false,
    })?;
    let lossy = target_losing
        .then(|| {
            candidates[first..]
                .iter()
                .find(|h| h.addr.is_some() && h.loss > 0.0)
        })
        .flatten();
    lossy.or(candidates.get(first)).copied()
}
