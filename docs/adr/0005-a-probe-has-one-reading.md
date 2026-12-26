# A Probe has one reading, and "nothing measured" isn't 0% loss

**Status:** accepted

`History::aggregate` returned a value and a loss, and an empty window gave `0.0` loss. Each readout had to remember `denied_on` and `adapter_missing` as well, and most didn't, so a Probe a firewall refused could read "0% loss".

`History::reading` now answers what a Probe says now: `Measured`, or which of the three nothings it is, `NotConnected` (its `via` adapter isn't up), `NotSent` (the OS refused it) or `Empty`. Only `Measured` holds a loss, so no caller can show one for a Probe that measured nothing. The checks it replaces are private. `meters::reading` adds the window and aggregate the user picked for that Probe; every readout in the apps asks it.

- `now` stays apart: it is the Verdict's input, on the spec's own windows, and a Probe with no stats is absent from it.
- A refusal lasts as long as the Probe's stats window. It lasted 30 s before, so a Probe running every minute went from "not sent" to nothing between its turns.
- On the Strip, a cell is too narrow for "not connected", so `latency_text` says "no link". `unsent` gives the longer reason, with the adapter's name.
