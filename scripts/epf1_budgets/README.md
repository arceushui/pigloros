# EPF1 budget measurement

`scripts/epf1_budget_tool.py` measures the deterministic budgets of the Gateway release rows.
It needs only Python's standard library, runs as root on the row's release VM, and is not part
of the release binary. Copy the reviewed tree to the VM: a record names the digests of the
workload list, the setup script, the unit, the drop-ins and the binary.

| Rows | Workload list | VM |
| --- | --- | --- |
| 1, 2 (live) | `live.json` | Local, Air-Gapped |
| 3, 4 (Replay) | none yet: the Replay route is not served | Local, Air-Gapped |
| 5, 6 (deterministic) | `deterministic.json` | Local, Air-Gapped |

For an Air-Gapped row the tool sends every request from inside the service's network namespace.

## Before a run

- The VM has no swap, no other service load and the other VM is shut down; nothing else runs on
  the physical host. The tool checks swap; the rest is the operator's to keep.
- `/usr/bin/piglor-gateway` and the units of `deploy/systemd` are installed.
- The trust state store is provisioned once per build on each VM. It is never restored.
- The row's store is prepared with `setup-store.sh` (`begin`, `finish`, `save`), which stops at
  each step that needs the owner's key. Its `begin` step ends at the consent grant: today only
  `piglor-owner grant-consent` records one, and it needs an installed owner store.
- `save` installs the mode's drop-in from `drop-ins/`. The tool requires the shipped serve unit
  with exactly that drop-in.

## Runs

```bash
sudo python3 scripts/epf1_budget_tool.py run --list scripts/epf1_budgets/live.json --row 1 \
  --prepared /root/prepared-local --records /root/records --replace-store
```

`--replace-store` allows the tool to replace the contents of `/var/lib/pigloros`, except
`trust-state.db` and its companion files. It refuses while the service runs. Every started run
writes one record, failed runs included; keep them all. Exit status: 0 passed, 1 failed, 2
refused (nothing changed).

## Ceilings and the pass rule

```bash
python3 scripts/epf1_budget_tool.py summarize records/*.json >ceilings.json   # 5 runs per row
python3 scripts/epf1_budget_tool.py summarize --ceilings ceilings.json final/*.json  # 10 per row
```

Give one set of records at a time: a failed record fails its set. `cpu_fuel` is not measured; its
ceiling is the hard cap.

## Workload lists

A list names its `setup_script`, `poll_interval_ms`, `timeout_ms` (the limit of each request and
of each polled step), its `claimed_maxima`, each row's `drop_ins` and `variables`, and `steps`.
A step has `id`, `method`, `path`, `headers`, `body` and the expected `status`, and may have:

| Key | Meaning |
| --- | --- |
| `capture` | names a variable for the response value at a JSON pointer |
| `expect` | response values that must match |
| `until` | poll this request until the value at `pointer` is one of `terminal` |
| `for_each_index` | send once per index below the named variable, as `${index}` |
| `ticks` | `fork` or `ensemble`: count the Ticks of the complete members |
| `replayed_timeline` | this is a finished Replay of the named Timeline |

`${name}` is replaced by a variable; a string that is only a placeholder keeps the value's type.
For rows 3 and 4, the Events folded come from the `EXP1` member among the `for_each_index`
responses, at the Timeline each `replayed_timeline` step names.
