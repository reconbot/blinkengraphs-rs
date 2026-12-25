# An app names its version and default overrides at build time

**Status:** accepted

Inside one workspace, `model::VERSION` was the workspace's version, and `config` embedded the `defaults.override.json` beside it. A dependency can see neither: both belong to the app.

An app sets them in its `.cargo/config.toml`, whose [`[env]`](https://doc.rust-lang.org/cargo/reference/config.html#env) table Cargo passes to the build of every crate, dependencies included:

```toml
[env]
BLINKENGRAPHS_VERSION = "8.6.0" # x-release-please-version
BLINKENGRAPHS_DEFAULTS_OVERRIDE = { value = "defaults.override.json", relative = true }
```

- A variable already in the environment wins, so a release workflow still names a prerelease's version.
- With no override file, the spec's `defaults.json` stands as it is. A named file that can't be read stops the build.
- `history.settle_s`, which the spec leaves to each platform, is 2 seconds unless overridden.

## Considered options

- **The app passes both in at startup.** Rejected: defaults are read in many places and in tests, and a program or test that forgot would run with the wrong ones and say nothing.
