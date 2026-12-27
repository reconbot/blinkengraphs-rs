//! `config.toml` as a person, a sync tool or a failing disk might leave it. Whatever loads must
//! be safe to run and to save again.

use config::Config;
use model::Section;
use std::time::Instant;

/// The same numbers every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
}

/// All that the tray and the commands ask of it.
fn use_all(c: &Config) {
    let now = Instant::now();
    for s in c.scheduled() {
        assert!(!s.interval.is_zero() && !s.timeout.is_zero());
        assert!(now.checked_add(s.interval).is_some(), "{:?}", s.interval);
        let _ = history::window_s(30, s.interval.as_secs_f64());
        c.line_slot(&s.probe);
        c.probe_name(&s.probe);
        c.probe_view(&s.probe);
    }
    for section in Section::ALL {
        c.meter(section);
        c.graph(section);
    }
    c.traces();
    c.sign_in_url();
    assert!((400.0..=1000.0).contains(&c.panel_height(1000.0)));
    c.appearance.palette(palette::Shade::Dark);
    c.appearance.taskbar_palette(palette::Shade::Light);
    let limits = c.history_limits();
    assert!((1..=365).contains(&limits.archives[2].1));
}

#[test]
fn whatever_loads_runs_and_saves() {
    let good = format!(
        "{}\npanel_height = 500.0\n[[groups]]\nname = \"Mine\"\nenabled = true\ninterval_ms = 1000\nprobes = [{{ url = \"icmp://example.com\", label = \"a\", interval_ms = 500, timeout_ms = 100, graph = [\"latency\"] }}]\n[probe_views.\"icmp://example.com\"]\nwindow_secs = 60\naggregate = \"p95\"\n",
        Config::default()
            .to_toml()
            .replace("panel_height", "# panel_height")
    );
    assert!(
        Config::parse(&good).is_ok(),
        "{:?}",
        Config::parse(&good).err()
    );
    let long = "x".repeat(100_000);
    let odd = [
        "0",
        "-1",
        "9223372036854775807",
        "nan",
        "inf",
        "-0.0",
        "\"\"",
        "[]",
        "{}",
        "true",
        "\"\\u202e\\u0000\"",
        "\"icmp://\"",
        "\"trace://[::1]?via=\"",
        "\"#+12345\"",
        &long,
        "\n",
        "[[",
        "=",
    ];
    let mut r = Rng(1);
    let mut loaded = 0;
    for _ in 0..4000 {
        let mut lines: Vec<String> = good.lines().map(String::from).collect();
        for _ in 0..1 + r.below(3) {
            let i = r.below(lines.len());
            let new = odd[r.below(odd.len())];
            match r.below(4) {
                0 => {
                    lines.remove(i);
                }
                1 => {
                    let l = lines[i].clone();
                    lines.push(l)
                }
                2 => lines[i].push_str(new),
                _ => {
                    if let Some((k, _)) = lines[i].split_once('=') {
                        lines[i] = format!("{k}= {new}")
                    }
                }
            }
        }
        if let Ok(c) = Config::parse(&lines.join("\n")) {
            loaded += 1;
            use_all(&c);
            let again = Config::parse(&c.to_toml()).expect("what is saved loads");
            use_all(&again);
        }
    }
    assert!(loaded > 400, "{loaded}");
}
