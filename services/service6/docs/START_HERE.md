# Service 6 — start here (Maria El Farran)

## 1. Open the service in VS Code

The prepared folder is:

```text
/Users/mariafaran/Documents/Codex/2026-10-18/my/outputs/service6-mariaelfarran
```

Open it and choose Terminal → New Terminal. Run:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## 2. Start the actual team services and reports

The team’s main source was downloaded through your signed-in Chrome session. Use this local snapshot for the launcher (it contains Services 1/3/4/5). This does not merge or push anything to GitHub.

```bash
python launch_local.py --team-root /Users/mariafaran/Documents/Codex/2026-10-18/my/work/main-snapshot/EECE435LSprint1-MuhammadAlNatour-SandraFawaz-MariaElFarran-main
```

The launcher will ask privately for:

1. A **new local Service 1 test password**, at least 12 characters. Remember it as `team_password`.
2. Your **existing Service 2 maria_admin password**. This is `demo_password`, the one already used for Services 2/7.

Do not send either password in chat or commit it. They can be different. The launcher saves its local settings with owner-only file permissions in the ignored `instance/local_settings.json` so future starts can reuse them. It generates a local JWT signing secret and passes the same value to the team services. It does not change the existing Service 2 password or database records.

It initializes isolated local Service 1/5, incident and threat databases under `instance/local_state`, starts the actual team source apps, reuses your running Services 2/7 if their ports are occupied, and starts Service 6 on **5006**. It seeds the team’s actual test accounts using Service 1’s existing seed command. On repeated starts existing seeded users are not overwritten.

If ports 5001/5003/5004/5005/5006 are already occupied, the launcher stops before making changes. Use the manually configured existing services instead (see README), or stop your own old local servers before retrying. The launcher never kills a pre-existing server. Press Control+C to stop only the processes it started. Their log files are in `instance/local_state/*.log`.

If the source snapshot is moved or you use a current team checkout, change `--team-root` to the folder containing `service1`, `service5`, and `muhammadalnatour`. If Services 2/7 are elsewhere, use `--assets-root /path/to/service2-mariaelfarran --vulnerabilities-root /path/to/service7-mariaelfarran`.

## 3. Postman — you take the screenshots

Import `postman/Service6-MariaElFarran.postman_collection.json` (or use the already imported collection if it is present). Select a **local environment** and add:

| Variable | Value |
|---|---|
| `team_password` | New local Service 1 test password chosen in the launcher |
| `demo_password` | Existing Service 2 password |

Keep these values local/private. Do not export/commit the environment. The collection sets `s6_` tokens and IDs automatically, so it does not replace your Service 2/7 token variables.

Run the six folders in order:

1. **0 Login and actual source data setup:** authenticates all roles, records a failed login, creates a Critical test asset, incidents at four severity levels, threats at four severity levels, and two vulnerabilities at different severities/statuses through actual source APIs.
2. **1 Source records for verification:** shows the source rows.
3. **2 Six required reports - administrator:** all six reports and optional query limits.
4. **3 Auditor can generate all six reports:** proves permitted read access.
5. **4 Analyst and employee cannot generate reports:** 12 role-denial cases.
6. **5 Authentication validation and missing route:** missing/bad tokens, invalid parameters, unknown report, and real Service 5 audit delivery.

Run from the first request when repeating the collection. It generates fresh test identifiers and preserves old records. Counts therefore increase on repeated setup runs: never hard-code expected totals in your report. Test indicators/findings are explicitly labeled sample inputs, not verified real incidents/CVEs.

No screenshot capture is performed by this package. Use Shift+Command+4 yourself. Show request method, full URL containing `mariaelfarran`, query parameters, status and JSON response. For each image write **Maria El Farran — [report/API action and what it proves]**. Hide passwords and bearer token values. For login screenshots show the username and response status; hide/collapse the token. Do not modify response numbers or fabricate screenshots.

## 4. Verify the report counts

With the launcher still running, open a SECOND terminal in this service folder:

```bash
source .venv/bin/activate
python verify_reports.py
```

Enter the two existing passwords privately when asked. It checks live API totals/groupings and prints PASS lines. Run with no other client modifying source data. For direct database evidence use `docs/DATABASE_EVIDENCE.sql` and the instructions in `docs/SUBMISSION_CHECKLIST.md`.

## 5. Commit the code

From a new terminal:

```bash
cd /Users/mariafaran/Documents/Codex/2026-10-18/my/work/team-project
git status
git branch --show-current
```

If there are existing uncommitted changes, resolve them before switching branches. From your clean Service 7 branch:

```bash
git switch -c mariaelfarran/service6-reports
```

If it already exists, use `git switch mariaelfarran/service6-reports` instead. This branch contains your earlier Services 2/7 too; a branch holds the whole project.

Copy and review Service 6:

```bash
rsync -av --exclude='.venv/' --exclude='__pycache__/' --exclude='instance/' --exclude='.env' --exclude='.DS_Store' \
  /Users/mariafaran/Documents/Codex/2026-10-18/my/outputs/service6-mariaelfarran/ \
  service6-mariaelfarran/
git add service6-mariaelfarran
git diff --cached --stat
git status
git config user.name
git config user.email
```

Verify no credentials, local settings, databases, sessions or virtual environments are staged. Then:

```bash
git commit -m "Implement security reports with team API integration (Maria El Farran)"
git push -u origin mariaelfarran/service6-reports
```

Nothing has been committed or pushed automatically. Screenshot your actual GitHub history and commit details after pushing. Preserve attribution for the included team shared clients; do not claim you wrote your teammate’s code.
