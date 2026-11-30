"""Req 4 profiling harness for Service 3 (Incidents): repeatable workload + cProfile / line_profiler / memory_profiler.

The app is built with create_app() on a temporary SQLite DB and the shared test fakes (no other service needed).
N incidents are seeded directly (deterministic, seed-driven), then a fixed mix of real endpoint calls is replayed
through the Flask test client. Run with the same --n/--seed before and after an optimisation.
"""
import argparse
import cProfile
import ctypes
import gc
import io
import os
import platform
import pstats
import random
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parent.parent
SERVICES_DIR = SERVICE_DIR.parent
for path in (SERVICE_DIR, SERVICES_DIR):
    sys.path.insert(0, str(path))

from app import PREFIX, create_app  # noqa: E402
from database import get_db, initialize  # noqa: E402
from incidents import CATEGORIES, LIFECYCLE, SEVERITIES  # noqa: E402
from shared import testing  # noqa: E402

USERS = {'admin': 'seed_admin', 'analyst': 'seed_analyst', 'employee': 'seed_employee'}
# Number of calls per replay (fixed, so before/after runs do identical work).
OPS = dict(create=25, list_all=5, get=60, assign=25, status=40, note=30, employee_get=40)


# --------------------------------------------------------------------------- setup
def build(tmpdir, n, seed):
    """Create the app on a fresh temp DB and seed n incidents (not part of the measured work)."""
    app = create_app(testing.test_config(str(Path(tmpdir) / 'profile.db')))
    with app.app_context():
        initialize()
        rng = random.Random(seed)
        db = get_db()
        rows = []
        for i in range(n):
            status = rng.choices(LIFECYCLE, weights=(5, 3, 2, 1, 1))[0]
            analyst = 2 if status != 'Open' or rng.random() < 0.4 else None
            rows.append((f'Seeded incident {i}', 'Synthetic description ' + 'x' * rng.randint(20, 200),
                         rng.choice(CATEGORIES), rng.choice(SEVERITIES), rng.choice((1, 3)),
                         rng.randint(1, 3), analyst, status))
        with db:
            db.executemany('INSERT INTO incidents(title,description,category,severity,reporter_id,'
                           'affected_asset_id,assigned_analyst_id,status) VALUES(?,?,?,?,?,?,?,?)', rows)
            # Notes and a history row per incident so details() has realistic child rows.
            for incident_id in range(1, n + 1):
                for k in range(rng.randint(0, 3)):
                    db.execute('INSERT INTO investigation_notes(incident_id,analyst_id,content) VALUES(?,?,?)',
                               (incident_id, 2, f'note {k} ' + 'y' * rng.randint(10, 100)))
                db.execute('INSERT INTO incident_status_history(incident_id,from_status,to_status,changed_by) '
                           "VALUES(?,NULL,'Open',3)", (incident_id,))
    return app


def make_client(app):
    identity = app.config['IDENTITY']
    headers = {role: {'Authorization': 'Bearer ' + identity.token(user)} for role, user in USERS.items()}
    client = app.test_client()

    def call(method, route, role, **kwargs):
        return client.open(PREFIX + route, method=method, headers=headers[role], **kwargs)
    return call


# --------------------------------------------------------------------------- workload
def replay(app, n, seed):
    """Replay the fixed endpoint mix. Returns {status_code: count}. Deterministic for a given (n, seed)."""
    rng = random.Random(seed + 1)
    call = make_client(app)
    codes = {}

    def tally(response):
        codes[response.status_code] = codes.get(response.status_code, 0) + 1
        return response

    created = []
    for i in range(OPS['create']):                                       # create (employee)
        r = tally(call('POST', '/incidents', 'employee', json=dict(
            title=f'Replay incident {i}', description='Credential harvesting link reported',
            category=rng.choice(CATEGORIES), severity=rng.choice(SEVERITIES), affected_asset_id=rng.randint(1, 3))))
        if r.status_code == 201:
            created.append(r.json['data']['id'])
    for _ in range(OPS['list_all']):                                     # list all (admin)
        tally(call('GET', '/incidents', 'admin'))
    for _ in range(OPS['get']):                                          # get by id incl. notes + history (admin)
        tally(call('GET', f'/incidents/{rng.randint(1, n)}', 'admin'))
    targets = created + [rng.randint(1, n) for _ in range(OPS['assign'])]
    for incident_id in targets[:OPS['assign']]:                          # assign analyst (admin)
        tally(call('PUT', f'/incidents/{incident_id}/assign', 'admin', json={'analyst_id': 2}))
    for _ in range(OPS['status']):                                       # advance status one step (admin)
        incident_id = rng.choice(targets)
        current = call('GET', f'/incidents/{incident_id}', 'admin').json['data']['status']
        step = LIFECYCLE[min(LIFECYCLE.index(current) + 1, len(LIFECYCLE) - 1)]
        tally(call('PUT', f'/incidents/{incident_id}/status', 'admin', json={'status': step}))
    for _ in range(OPS['note']):                                         # add investigation note (admin)
        tally(call('POST', f'/incidents/{rng.choice(targets)}/notes', 'admin',
                   json={'content': 'Investigated; IOC blocked.'}))
    # Service 3 has no list-own-incidents endpoint, so the employee reads incidents they reported.
    for _ in range(OPS['employee_get']):
        tally(call('GET', f'/incidents/{rng.choice(created) if created else 1}', 'employee'))
    return codes


# --------------------------------------------------------------------------- hot-function discovery
def project_function_stats(profiler):
    """(cumtime, tottime, key) of functions defined under services/ (service3 + shared), excluding harness/tests."""
    stats = pstats.Stats(profiler).stats
    skip = {'create_app', 'wrapper', 'decorated', 'protected', 'api_error', 'http_error', 'unexpected_error'}
    found = []
    for (filename, lineno, name), (_cc, _nc, tt, ct, _callers) in stats.items():
        path = Path(filename)
        if not filename.endswith('.py') or not path.exists():
            continue
        path = path.resolve()
        if SERVICES_DIR not in path.parents or 'profiling' in path.parts or 'tests' in path.parts:
            continue
        if name in skip or name.startswith('<'):
            continue
        found.append((ct, tt, (str(path), lineno, name)))
    return sorted(found, reverse=True)


def find_functions(keys):
    """Locate live function objects for (file, firstlineno, name) keys (also finds nested closures)."""
    wanted = {(f, line) for f, line, _ in keys}
    result = {}
    for obj in gc.get_objects():
        if not isinstance(obj, types.FunctionType):
            continue
        code = obj.__code__
        key = (str(Path(code.co_filename).resolve()), code.co_firstlineno)
        if key in wanted:
            result.setdefault(key, obj)
    return list(result.values())


# --------------------------------------------------------------------------- modes
def run_repeats(args, around):
    """Fresh app + DB per repeat (setup untimed). Returns (wall times of the replay, status codes of last run)."""
    times, codes = [], {}
    for _ in range(args.repeat):
        with tempfile.TemporaryDirectory() as tmp:
            app = build(tmp, args.n, args.seed)
            start = time.perf_counter()
            codes = around(app)
            times.append(time.perf_counter() - start)
    return times, codes


def mode_plain(args, out):
    times, codes = run_repeats(args, lambda app: replay(app, args.n, args.seed))
    text = (f'plain run: n={args.n} seed={args.seed} repeats={args.repeat}\n'
            f'wall times (s): {", ".join(f"{t:.3f}" for t in times)}\n'
            f'mean {sum(times) / len(times):.3f}s  min {min(times):.3f}s\nstatus codes: {codes}\n')
    (out / 'plain.txt').write_text(text)
    print(text)


def mode_cprofile(args, out):
    profiler = cProfile.Profile()

    def run(app):
        profiler.enable()
        try:
            return replay(app, args.n, args.seed)
        finally:
            profiler.disable()
    run_repeats(args, run)
    profiler.dump_stats(str(out / 'cprofile.prof'))
    buf = io.StringIO()
    pstats.Stats(profiler, stream=buf).strip_dirs().sort_stats('cumulative').print_stats(40)
    (out / 'cprofile.txt').write_text(f'cProfile, n={args.n} seed={args.seed} repeats={args.repeat}, '
                                      f'sorted by cumulative time (top 40)\n{buf.getvalue()}')
    # Project-code functions ranked by cumulative time: input for the line_profiler mode.
    (out / 'hot_functions.txt').write_text('cumtime\ttottime\tfile\tline\tname\n' + '\n'.join(
        f'{ct:.4f}\t{tt:.4f}\t{k[0]}\t{k[1]}\t{k[2]}' for ct, tt, k in project_function_stats(profiler)) + '\n')
    print(buf.getvalue()[:3500])


def hot_keys(args, out, count=2):
    """The hottest project functions from the cProfile run (cProfile is run first if its output is missing)."""
    hot = out / 'hot_functions.txt'
    if not hot.exists():
        mode_cprofile(args, out)
    keys = []
    for line in hot.read_text().splitlines()[1:]:
        _ct, _tt, filename, lineno, name = line.split('\t')
        keys.append((filename, int(lineno), name))
    return keys[:count]


def mode_line(args, out):
    from line_profiler import LineProfiler
    keys = hot_keys(args, out)
    profiler = LineProfiler()
    with tempfile.TemporaryDirectory() as tmp:
        app = build(tmp, args.n, args.seed)
        for func in find_functions(keys):       # app exists now, so nested view functions are alive
            profiler.add_function(func)
        profiler.enable_by_count()
        try:
            replay(app, args.n, args.seed)
        finally:
            profiler.disable_by_count()
    buf = io.StringIO()
    buf.write(f'line_profiler (programmatic), n={args.n} seed={args.seed}, one replay; '
              f'functions: {", ".join(k[2] for k in keys)}\n')
    profiler.print_stats(stream=buf, stripzeros=True)
    (out / 'line_profiler.txt').write_text(buf.getvalue())
    print(buf.getvalue()[:3500])


def mode_memory(args, out):
    from memory_profiler import LineProfiler as MemLineProfiler, memory_usage, show_results
    from incidents import IncidentRepository
    buf = io.StringIO()
    buf.write(f'memory_profiler, n={args.n} seed={args.seed}\n\n')
    with tempfile.TemporaryDirectory() as tmp:
        app = build(tmp, args.n, args.seed)
        usage = memory_usage((replay, (app, args.n, args.seed)), interval=0.01)
        buf.write('== memory_usage over the whole workload (MiB) ==\n'
                  f'baseline {usage[0]:.1f}  peak {max(usage):.1f}  increment {max(usage) - usage[0]:.1f}  '
                  f'samples {len(usage)}\n\n== line-by-line memory: IncidentRepository.list / .details '
                  '(list-all is the heaviest path: full-table fetch + dict copies) ==\n')
        profiler = MemLineProfiler(backend='psutil')
        profiler.add_function(IncidentRepository.list)
        profiler.add_function(IncidentRepository.details)
        profiler.enable_by_count()
        try:
            replay(app, args.n, args.seed)
        finally:
            profiler.disable_by_count()
        show_results(profiler, stream=buf)
    (out / 'memory_profiler.txt').write_text(buf.getvalue())
    print(buf.getvalue()[:3500])


# --------------------------------------------------------------------------- environment
def cpu_name():
    try:
        if os.name == 'nt':
            out = subprocess.run(['powershell', '-NoProfile', '-Command', '(Get-CimInstance Win32_Processor).Name'],
                                 capture_output=True, text=True, timeout=30)
            if out.stdout.strip():
                return out.stdout.strip().splitlines()[0]
        elif Path('/proc/cpuinfo').exists():
            for line in Path('/proc/cpuinfo').read_text().splitlines():
                if line.startswith('model name'):
                    return line.split(':', 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or 'unknown'


def total_ram():
    try:
        if os.name == 'nt':
            class Mem(ctypes.Structure):
                _fields_ = [('length', ctypes.c_ulong), ('load', ctypes.c_ulong), ('total', ctypes.c_ulonglong),
                            ('avail', ctypes.c_ulonglong), ('pt', ctypes.c_ulonglong), ('pa', ctypes.c_ulonglong),
                            ('vt', ctypes.c_ulonglong), ('va', ctypes.c_ulonglong), ('ve', ctypes.c_ulonglong)]
            mem = Mem()
            mem.length = ctypes.sizeof(Mem)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
            return f'{mem.total / 2 ** 30:.1f} GiB'
        import psutil
        return f'{psutil.virtual_memory().total / 2 ** 30:.1f} GiB'
    except Exception:
        return 'unknown'


def write_env(args, out, wall):
    env = out / 'env.txt'
    previous = [line for line in env.read_text().splitlines() if line.startswith('Wall time')] if env.exists() else []
    lines = [f'CPU: {cpu_name()} ({os.cpu_count()} logical cores)', f'RAM: {total_ram()}',
             f'OS: {platform.platform()}', f'Python: {sys.version.split()[0]} ({platform.python_implementation()})',
             f'N (seeded incidents): {args.n}', f'Seed: {args.seed}', f'Repeats: {args.repeat}',
             f'Date: {time.strftime("%Y-%m-%d %H:%M:%S")}'] + previous + [f'Wall time, mode {args.mode}: {wall:.2f}s']
    env.write_text('\n'.join(lines) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--n', type=int, default=1000, help='incidents to seed (default 1000)')
    parser.add_argument('--seed', type=int, default=435)
    parser.add_argument('--repeat', type=int, default=3, help='workload repetitions (fresh DB each)')
    parser.add_argument('--mode', choices=('cprofile', 'line', 'memory', 'plain'), default='plain')
    parser.add_argument('--out', default=str(Path(__file__).parent / 'results' / 'before'))
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    start = time.perf_counter()
    {'plain': mode_plain, 'cprofile': mode_cprofile, 'line': mode_line, 'memory': mode_memory}[args.mode](args, out)
    write_env(args, out, time.perf_counter() - start)


if __name__ == '__main__':
    main()
