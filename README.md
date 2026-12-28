<p align="center"><img src="https://raw.githubusercontent.com/reconbot/blinkengraphs/main/brand/icon.svg" width="96" height="96" alt="blinkengraphs icon: three bars in blue, green and light blue"></p>

<h1 align="center">blinkengraphs-rs</h1>

<p align="center">The Rust crates behind blinkengraphs on Windows and Linux, and its command line on macOS.</p>

**Looking for the app?** [Download blinkengraphs](https://github.com/reconbot/blinkengraphs#download). It tells you whether a slow connection is your computer, your Wi-Fi or your internet provider.

This repository is for developers. It implements the [spec](https://github.com/reconbot/blinkengraphs)'s rules in Rust, verified by the spec's test vectors, for the [Windows](https://github.com/reconbot/blinkengraphs-win) app and the [Linux](https://github.com/reconbot/blinkengraphs-linux) command line.

| Crate | Contents |
|---|---|
| `model` | Probes, Links, Metrics and the types the rest share |
| `verdict` | The Verdict: its rules, states, settling and Episodes |
| `history`, `records` | History in SQLite, its archives and Pauses, and the spec's record formats |
| `config`, `palette` | Settings, the spec's defaults and the Themes |
| `probe` | ICMP, TCP, DNS and HTTPS Probes, Hop Traces and their schedule |
| `collect`, `netdev` | CPU, memory, disk and network counters; Linux and macOS interfaces and routes |
| `target` | The Chosen Target: reading one, the Probes it takes, and its fault beside the Verdict |
| `lookups` | What a target's DNS, registration, mail records, services and website mean |
| `wire` | The connections those lookups make, and the speed test |
| `engine` | Measures, keeps History and reaches the Verdict |
| `meters`, `render` | What each Meter and `status` show, and Meters drawn to pixels |
| `ipc` | What the Windows command line and tray say to each other, and the Status both platforms print |
| `cli` | The command line: its words, its help and what each command prints |
| `fixtures` | The spec's preview data |

## Use

The crates aren't on crates.io. Pin a [release](https://github.com/reconbot/blinkengraphs-rs/releases):

```toml
[dependencies]
engine = { git = "https://github.com/reconbot/blinkengraphs-rs", tag = "v5.1.0" } # x-release-please-version
```

An app names its version and default overrides in `.cargo/config.toml` ([ADR 0002](docs/adr/0002-an-app-names-its-version-and-defaults-at-build-time.md)).

## Test

```sh
git submodule update --init
cargo test                  # all of it, the spec's vectors included
cargo test -p conformance   # only the vectors
```

Runs on Windows, Linux and macOS. On macOS the counters are missing: the command line there measures the network only.

## Repositories

| Repo | Contents |
|---|---|
| [blinkengraphs](https://github.com/reconbot/blinkengraphs) | Start here: what it is, downloads, and the shared spec |
| [blinkengraphs-win](https://github.com/reconbot/blinkengraphs-win) | Windows 11 app and command line (Rust) |
| [blinkengraphs-linux](https://github.com/reconbot/blinkengraphs-linux) | Linux command line (Rust) |
| [blinkengraphs-mac](https://github.com/reconbot/blinkengraphs-mac) | macOS menu bar app (Swift) and command line (Rust) |
| [blinkengraphs-ios](https://github.com/reconbot/blinkengraphs-ios) | iPhone, iPad and Apple TV app (Swift) |
| [blinkengraphs-android](https://github.com/reconbot/blinkengraphs-android) | Android app (Kotlin) |
| [blinkengraphs-kit](https://github.com/reconbot/blinkengraphs-kit) | Swift package the Apple apps share |
| [blinkengraphs-rs](https://github.com/reconbot/blinkengraphs-rs) | Rust crates the Windows and Linux programs share |

## License

[MIT](LICENSE)
