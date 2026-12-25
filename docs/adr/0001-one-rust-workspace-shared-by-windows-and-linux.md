# One Rust workspace, shared by the Windows and Linux programs

**Status:** accepted

These crates began inside blinkengraphs-win. The Linux command line needs the same rules, History, engine and `probe`, in the same language, so they moved here with their history and both repos import one copy. blinkengraphs-kit does the same for the two Apple apps.

- **What is here runs on both systems**, or is one system's half of a seam both use: `probe::Transport` and `collect::Collector` have a Windows and a Linux implementation side by side, so a change to a seam changes both in one pull request.
- **What only one program uses stays with it.** The tray, the Panel, the installer, `update` and `linkcheck` are in blinkengraphs-win; how Linux measures with no background app is in blinkengraphs-linux.
- **`cli` holds the commands both programs share**: their arguments, the text and JSON they print, and all of `probe`, `export` and `series`. Each program adds its own commands and its own help.
- **One version for every crate.** An app pins one release tag of this repo as a git dependency. Nothing is published to crates.io.

## Decisions that came along

Comments cite the ADRs and research they were written against by repo: `win ADR 0019` and `win research 07` are in blinkengraphs-win's [`docs/adr/`](https://github.com/reconbot/blinkengraphs-win/tree/main/docs/adr) and [`docs/research/`](https://github.com/reconbot/blinkengraphs-win/tree/main/docs/research), `spec ADR 0007` in the spec's. An ADR with no repo named is here. New decisions about this code are recorded here.

## Considered options

- **Leave the crates in blinkengraphs-win, with Linux importing them by tag.** Rejected: every Linux change to a shared crate would move with a Windows release.
- **Each program keeps its own copy.** Rejected: two copies of the same Rust to keep passing the same vectors.

## Consequences

- A shared change takes two steps: a release here, then a pull request in each app that moves its pin.
- An app's `Cargo.lock` names the exact commit, and Cargo checks out the `spec` submodule with it, so an app gets the defaults and Themes of the spec release pinned here.
