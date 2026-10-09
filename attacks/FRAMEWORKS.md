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
(the shipped Sliver C2 over a distcc exploit chain, see the worked example below):

```
sliver_http_distcc)
    RUN_ID="$(date +%s)$RANDOM"
    run_framework_attack c2 http T1071.001 sliver 10.10.40.20 3632 distcc \
        "transport=http exploit=distcc_exec run_id=$RUN_ID" 600 \
        -- "$SCRIPTS_DIR/sliver_c2.sh" http distcc_exec 10.10.40.20 3632 linux "$RUN_ID" ;;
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

## Worked example: Sliver C2 (Sub-project 1)

Two shipped attack types deliver a real Sliver implant to a VLAN 40 target via a Metasploit exploit, establish a
C2 beacon, run post-exploitation, and log exactly one row:

- `sliver_http_distcc`: `distcc_exec` on MS3-Linux `10.10.40.20:3632` to a Sliver HTTP beacon (`T1071.001`,
  service `distcc`).
- `sliver_mtls_ms17`: `ms17_010_psexec` on MS3-Win `10.10.40.21:445` to a Sliver mTLS beacon (`T1071.004`,
  service `smb`).

Framework script signature (the per-run id makes each implant name unique, so `confirm` can reject a stale
beacon from a prior run):

```
scripts/sliver_c2.sh <transport> <exploit> <target_ip> <target_port> <os> <run_id>
```

It runs prep (sliver-py generates a per-run-named implant and ensures the C2 listener), starts an
operator-owned HTTP stager on an OS-assigned port, delivers (the msf exploit runs a fetch-and-exec one-liner
rendered into `metasploit/rc/<exploit>_sliver.rc` by a literal `%%STAGE_CMD%%` substitution), confirms (polls
this run's beacon or session, runs post-ex, dwells), then tears down via a trap on EXIT INT TERM that kills the
owned stager and the msf child. Only `confirm` can succeed the run; the exploit's exit code is ignored.

rc templates (command-payload, one `%%STAGE_CMD%%` each): `metasploit/rc/distcc_exec_sliver.rc`
(`cmd/unix/generic`) and `metasploit/rc/ms17_010_sliver.rc` (`windows/x64/exec`).

`notes` carries comma-free `k=v` tokens: `transport=<t> exploit=<e> run_id=<id>`.

Secret allowlist: the only fields the driver may emit are `implant_name, implant_id, listener_id, stager_url,
stager_path` (prep) and `checked_in, id, tasks_ok` (confirm); `redact()` drops everything else. The operator
config, its cert and key, the implant bytes, and any listener token are never printed or written; the implant
file is `0600` outside the results dir; and `msf_wrapper.sh` does not echo the rendered rc. See
`attacks/sliver/server.md` for the server setup and the version pin.
