# Service 3 profiling (Req 4)

`workload.py` builds the app with `create_app()` on a temporary SQLite DB using the shared fakes (no other service
needed), seeds N incidents, then replays a fixed mix of endpoint calls (create, list all, get by id with notes and
history, assign, status transitions, notes, employee reads) through the Flask test client.

Run from `services/service3` (use the project venv's Python):

```
python profiling/workload.py --n 1000 --seed 435 --repeat 3 --mode plain     # wall times only
python profiling/workload.py --mode cprofile   # cprofile.prof, cprofile.txt (top 40 by cumulative), hot_functions.txt
python profiling/workload.py --mode line       # line_profiler.txt for the 2 hottest project functions (from cProfile)
python profiling/workload.py --mode memory     # memory_profiler.txt (whole-run peak + per-line for list/details)
make profile PHASE=before                      # all four modes into profiling/results/before
```

Options: `--n` (default 1000), `--seed` (default 435), `--repeat` (default 3, fresh DB each), `--out DIR`
(default `results/before`). `env.txt` records CPU, RAM, OS, Python, N, seed, repeats and wall time.

`line` reuses `hot_functions.txt` from a previous `cprofile` run in the same folder (it runs cProfile first if missing).
No decorators are added to the app code; line_profiler and memory_profiler are driven programmatically.

**Before/after rule:** capture `results/before` with the final N/seed BEFORE any optimization, then
`make profile PHASE=after` with the same `--n/--seed` (edit the Makefile variables or pass `ARGS="--n 1000 --seed 435"`).

Limitations: Service 3 has no "list my incidents" endpoint, so the employee path is get-by-id of incidents they
reported. Peak memory includes Flask test-client overhead; timings depend on the machine, so compare runs on the same one.
