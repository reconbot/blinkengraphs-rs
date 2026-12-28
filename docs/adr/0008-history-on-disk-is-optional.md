# History on disk is optional

**Status:** accepted

The command line keeps no History: `check` runs the engine with no database and exits. It carried SQLite anyway, some 0.9 MB of a 7.3 MB program, because the engine depends on `history`.

`history`'s database is now behind its feature `disk`, off by default. `disk.rs` is the database, and `no_disk.rs` is an empty type in its place, so nothing else in the crate asks which was built.

- **An app that records turns it on** in its own dependency: `history = { …, features = ["disk"] }`. One that forgets can't export and fails to compile, since `export` and `spans` go with it.
- **Cargo joins the features of everything built by one command.** An app that builds the command line beside a program with `disk` runs `cargo build` once for each, or the command line gets SQLite back.

## Considered options

- **On by default, off for the command line.** One dependency that forgets `default-features = false` turns it on for all, and nothing says so.
- **Trust the linker to drop it.** It can't tell that the database is never opened.
