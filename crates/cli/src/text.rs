//! What the shared commands print, and the settings file they read.

use ipc::Status;

/// `get`'s output: every setting as TOML (or JSON), one value bare, several as `key = value`.
pub fn settings_text(
    config: &config::Config,
    keys: &[String],
    json: bool,
) -> Result<String, String> {
    let values: Vec<(String, config::keys::Value)> = if keys.is_empty() {
        vec![(String::new(), config.get("")?)]
    } else {
        keys.iter()
            .map(|k| Ok((k.clone(), config.get(k)?)))
            .collect::<Result<_, String>>()?
    };
    if json {
        let v = if keys.is_empty() {
            serde_json::to_value(&values[0].1)
        } else {
            serde_json::to_value(
                values
                    .iter()
                    .cloned()
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
        }
        .map_err(|e| e.to_string())?;
        return Ok(format!("{v}\n"));
    }
    Ok(match values.as_slice() {
        [(_, v)] => {
            let s = config::keys::show(v);
            if s.ends_with('\n') { s } else { s + "\n" }
        }
        many => many
            .iter()
            .map(|(k, v)| format!("{k} = {}\n", config::keys::show(v)))
            .collect(),
    })
}

/// `status --json`: the spec's Verdict record, with the rest of the Status beside it
/// (spec `rules/records.md`, Verdict).
pub fn status_json(s: &Status) -> String {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.insert("record".into(), "verdict".into());
        o.insert("at".into(), records::At::secs(s.at).rfc3339().into());
    }
    v.to_string()
}

/// `status` as text: the Verdict, each Section, then each Link's Probes.
pub fn render(s: &Status) -> String {
    let mut out = String::new();
    if s.paused {
        out += "Paused: not measuring while the machine rests\n";
    }
    for f in &s.findings {
        out += &format!("{:<5} {}\n", f.severity.to_uppercase(), f.headline);
    }
    out += "\n";
    for x in &s.sections {
        out += &format!("{:<5} {:<9} {}\n", x.section, x.value, x.detail);
    }
    for l in &s.links {
        out += "\n";
        let name = if l.alias.is_empty() {
            "Probes"
        } else {
            &l.alias
        };
        out += name;
        if !l.kind.is_empty() {
            out += &format!(" ({})", l.kind);
        }
        if l.followed && !l.alias.is_empty() {
            out += ", followed";
        }
        out += "\n";
        if l.probes.is_empty() {
            out += "  no Probe has results yet\n";
        }
        let ms = |v: Option<f32>| v.map_or("–".to_string(), |v| format!("{v:.1} ms"));
        for p in &l.probes {
            if p.denied {
                out += &format!("  {:<34} not sent: refused by a firewall\n", p.probe);
                continue;
            }
            out += &format!(
                "  {:<34} {:>9}  loss {:>3.0}%  baseline {:>9}  jitter {:>8}\n",
                p.probe,
                ms(p.rtt_ms),
                p.loss * 100.0,
                ms(p.baseline_ms),
                ms(p.jitter_ms)
            );
        }
    }
    if !s.public.is_empty() {
        out += &format!("\nPublic address: {}\n", s.public.join("; "));
    }
    out
}

/// The settings in `path`: the defaults if it doesn't exist, an error if it can't be read, so a
/// change never replaces a file someone is still fixing.
pub fn config_file(path: &std::path::Path) -> Result<config::Config, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => config::Config::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(config::Config::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_prints_values_toml_or_json() {
        let c = config::Config::default();
        let one = |k: &str| settings_text(&c, &[k.into()], false).unwrap();
        assert_eq!(one("updates.check"), "true\n");
        assert_eq!(one("hotkey"), "Ctrl+Alt+B\n");
        assert_eq!(
            settings_text(&c, &["updates.check".into(), "hotkey".into()], false).unwrap(),
            "updates.check = true\nhotkey = Ctrl+Alt+B\n"
        );
        let all = settings_text(&c, &[], false).unwrap();
        assert!(all.contains("[updates]"), "{all}");
        let j: serde_json::Value =
            serde_json::from_str(&settings_text(&c, &["updates".into()], true).unwrap()).unwrap();
        assert_eq!(j["updates"]["prereleases"], false);
        assert!(settings_text(&c, &["nope".into()], false).is_err());
    }

    #[test]
    fn status_json_is_the_verdict_record_and_more() {
        let s = Status {
            at: 1_800_000_000,
            findings: vec![ipc::Finding {
                rule: Some("dns".into()),
                severity: "Warn".into(),
                domain: "Dns".into(),
                headline: "DNS is slow".into(),
            }],
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&status_json(&s)).unwrap();
        assert_eq!(v["record"], "verdict");
        assert_eq!(v["at"], "2027-01-15T08:00:00Z");
        assert_eq!(
            v["findings"],
            serde_json::json!([{"rule": "dns", "domain": "Dns", "severity": "Warn", "headline": "DNS is slow"}])
        );
        assert_eq!(v["paused"], false);
        let clear = Status {
            findings: vec![ipc::Finding {
                severity: "Ok".into(),
                domain: "Clear".into(),
                headline: "All clear".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let v: serde_json::Value = serde_json::from_str(&status_json(&clear)).unwrap();
        assert!(v["findings"][0].get("rule").is_none());
    }

    #[test]
    fn renders_status_as_text() {
        let s = Status {
            at: 1,
            paused: false,
            findings: vec![ipc::Finding {
                rule: Some("dns".into()),
                severity: "Warn".into(),
                domain: "Dns".into(),
                headline: "DNS is slow".into(),
            }],
            sections: vec![ipc::SectionStatus {
                section: "CPU".into(),
                value: "18%".into(),
                detail: "CPU 18%  kernel 3%".into(),
            }],
            links: vec![ipc::LinkStatus {
                alias: "Wi-Fi".into(),
                kind: "wifi".into(),
                followed: true,
                probes: vec![
                    ipc::ProbeStatus {
                        probe: "icmp 1.1.1.1".into(),
                        loss: 0.25,
                        rtt_ms: Some(12.34),
                        baseline_ms: Some(10.0),
                        jitter_ms: None,
                        denied: false,
                    },
                    ipc::ProbeStatus {
                        probe: "tcp:443 1.1.1.1".into(),
                        denied: true,
                        ..Default::default()
                    },
                ],
            }],
            public: vec!["203.0.113.9".into()],
        };
        let text = render(&s);
        assert!(text.starts_with("WARN  DNS is slow\n"), "{text}");
        assert!(
            text.contains("CPU   18%       CPU 18%  kernel 3%\n"),
            "{text}"
        );
        assert!(text.contains("Wi-Fi (wifi), followed\n"), "{text}");
        assert!(
            text.contains("12.3 ms  loss  25%  baseline   10.0 ms  jitter        –"),
            "{text}"
        );
        assert!(text.contains("tcp:443 1.1.1.1"), "{text}");
        assert!(text.contains("not sent: refused by a firewall\n"), "{text}");
        assert!(text.ends_with("Public address: 203.0.113.9\n"), "{text}");
    }
}
