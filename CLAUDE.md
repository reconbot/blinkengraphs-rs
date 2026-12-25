# blinkengraphs-rs

The Rust workspace the Windows and Linux programs share: the rules, History, the engine, the Probe sockets, the counters, and the commands both have. What only one program uses stays in that program's repo (ADR 0001).

The spec repo, reconbot/blinkengraphs, is the authority. It is checked out at `spec/` as a submodule on a release tag; `cargo test -p conformance` runs every vector against this code. Bump the submodule in a PR when the spec releases (spec `docs/sync.md`).

An app gives these crates its version and `defaults.override.json` through its `.cargo/config.toml` (ADR 0002), so no crate here may read `CARGO_PKG_VERSION` or an app's file for them.

A rule an app needs starts as a spec PR. A departure one app needs for its normal use (spec ADR 0002) lives in that app, not here.

Local checks before pushing: `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`; CI repeats them on Windows. A change to a seam (`probe::Transport`, `collect::Collector`) changes its Windows and Linux halves together. To try a change in an app before it releases, add to the app's `Cargo.toml`, uncommitted, `[patch."https://github.com/reconbot/blinkengraphs-rs"]` with a path for each crate you changed.

Project memory lives in the repo: decisions `docs/adr/`. `win ADR` and `win research` in comments are in blinkengraphs-win (ADR 0001). Record learnings here.

Skills (`mattpocock-skills`): `domain-modeling` when a term or decision changes, `codebase-design` when shaping a module interface, `tdd` for features and fixes, `writing-for-agents` for any doc or CLAUDE.md edit.

Comments carry only what code can't: the why, the platform gotcha, the source URL. Prose earns each sentence.

Commits follow Conventional Commits; release-please cuts tags from them, and the apps pin a tag. A change to a public API that breaks an app is `feat!:`.

Commits, PRs and comments stay free of session links and personal or employer details; the repo is public.

Never force-push `main` once the repo has a release.

Batch commits into one push: each push builds.

Release PRs (release-please) merge only after the owner has reviewed them and said so. Feature PRs merge when tests pass.
