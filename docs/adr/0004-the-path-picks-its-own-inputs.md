# The Path picks its own inputs from the members the Verdict reads

**Status:** accepted

`verdict::path` took a target, a Gateway and a hop table, and the caller chose them. The Windows Panel chose by its own rules, so a user's `icmp://1.0.0.1` ended the Path in place of the Diagnostics member, and a machine measuring only HTTPS had no Path. The spec's vectors passed, because they started after the choice.

`verdict::path::of` now takes every Diagnostics member with stats and every trace member's table, and applies [spec `rules/path.md`](https://github.com/reconbot/blinkengraphs/blob/main/rules/path.md), Inputs. `engine::path` calls it with `verdict_members`, the list the Verdict is judged on, so:

- the Path and the Verdict read the same numbers: Probe stats over the recent window, not the window and aggregate a user picks for a Probe's readout;
- through a VPN, the Gateway stop is that of the Link carrying the tunnel;
- with Diagnostics off there is no Path.

The function that only laid out the stops is private, so no caller can choose inputs again.
