# Adding an attack framework to run_attack.sh

Every real framework (Sliver, Impacket/CME, Atomic Red Team, Caldera-Manx, Empire, ...) plugs into the
purple-team harness the same way, so each produces exactly one labelable row in `attack_log.csv`. ML labeling
(`src/data/extract_with_attacks.py`, used by the v5 scorer) reads ONLY `attack_log.csv`, correlating
`source_ip == 10.10.20.20` (sear) and `target_ip` within a time window. If an action does not go through the
harness, it is invisible to training.

## The contract: run_framework_attack

Every framework action runs through one function in `run_attack.sh`:

```
run_framework_attack <category> <subcategory> <technique_id> <tool> \
                     <target_ip> <target_port> <service> <notes> \
                     <timeout_seconds> -- <command...>
```

It does, in order: `validate_scope` (abort if out of scope), `gen_attack_id`, `log_start`, the
VLAN-appropriate confirmation (auto-confirmed in campaign mode), runs `<command...>` under `timeout` with
combined output teed to `results/<attack_id>/output.log`, derives `success` from the command's exit code
(`true` iff exit 0; a `timeout` kill, exit 124, is `false`), writes `results/<attack_id>/meta.json`, appends one
`attack_log.csv` row via `log_complete`, and returns the command's exit code. Do NOT write `attack_log.csv`
from a framework script yourself; always go through `run_framework_attack`.

## The framework script

Put the framework's logic in `attacks/scripts/<framework>.sh`, invoked with a uniform signature and exiting 0
on success:

```
scripts/<framework>.sh <subtype> <target_ip> <target_port> <results_dir> [extra...]
```

Keep framework identity in the `tool` argument (e.g. `sliver`, `impacket`, `atomic`, `caldera`, `empire`) and
the MITRE technique in `technique_id`.

## Wiring a case entry

Add one `case` entry per attack type in `run_attack.sh`'s dispatch, each calling `run_framework_attack`. Example
(Sliver C2 over an HTTP beacon, built in the Sliver sub-project):

```
sliver_beacon_http)
    run_framework_attack c2 beacon_http T1071.001 sliver "$WINDOWS_IP" 443 https "$NOTES" 600 -- \
        "$SCRIPTS_DIR/sliver_c2.sh" beacon_http "$WINDOWS_IP" 443 ;;
```

Also add the new attack type to `list_attacks` (the `--list` output) and a one-line description.

## Scope rule

`validate_scope` permits a target only if it is inside `10.10.40.0/24` (VLAN 40) or is exactly DC01
(`10.10.30.40`) or WS01 (`10.10.30.41`). Every other address hard-aborts with `SAFETY ABORT ... outside
authorized scope` and writes no row. VLAN 30 (DC01/WS01) is authorized for the v4 campaign only; interactively
it still requires the `CONFIRM-AD` prompt, which campaign mode (`--auto-confirm`) satisfies. The scope check is
centralized, so `run_script_attack`, `run_msf_attack`, and `run_ad_attack` enforce it too.

## Holdout convention

A generalization-holdout attack (a tool or technique deliberately excluded from training, run late in the
campaign) carries the marker `holdout=v4_day15` in its `notes`. The modeling side excludes any correlated row
whose `notes` contains `holdout=` from the TRAIN split and reports those rows separately as the generalization
set. The harness passes `notes` through verbatim; no special handling is needed beyond putting the marker in
the campaign config's notes for that day.

## Notes and CSV safety

`log_complete` wraps `notes` as a quoted CSV field and doubles any embedded double quote, so a note may contain
commas, pipes, or quotes without corrupting the row. Keep secrets (passwords, tokens, keys, authenticated URLs)
out of `notes` and out of `meta.json`.
