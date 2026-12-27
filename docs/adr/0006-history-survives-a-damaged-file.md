# History survives a damaged file

**Status:** accepted

The database outlives crashes, full disks, sync tools and clocks that were wrong. What it holds is read as if a stranger wrote it, and none of it may stop the program, hang it or end recording. `crates/history/tests/damaged.rs` opens it full of random values and random bytes; `crates/config/tests/damaged.rs` does the same for `config.toml`.

- A file SQLite calls corrupt, or fails [`quick_check`](https://www.sqlite.org/pragma.html#pragma_quick_check), is renamed `*.damaged.db` and a new one started. Kept as it was, every later write would fail silently. The check read 21 MB in 34 ms.
- A Row is left out unless recording could have made it (`Row::is_sound`).
- Times more than an hour after the launch came from a clock that was wrong then, and are ignored but not deleted. A launch before November 2023 has a wrong clock itself, so it ignores nothing.
- Of a Pause, each Archive writes only the steps it keeps. One that began when the clock said 1970 spans 6 million A1 steps.
- An Archive drops old steps only after the Archives above it are written, and one that never wrote starts from the oldest step below it. After a day or more away, the last hours before it no longer go missing from A2 and A3.
