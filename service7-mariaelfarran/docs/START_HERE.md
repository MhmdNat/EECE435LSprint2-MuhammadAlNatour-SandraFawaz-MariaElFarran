# Service 7 — Maria El Farran: start here

## What is ready

- Source code is in `service7-mariaelfarran`.
- The Postman collection **Service 7 - Vulnerability Management - Maria El Farran** is already imported into your Postman workspace (38 requests).
- Keep the existing **Maria Service 2 Local** environment selected. It contains the local `demo_password`; Service 7 uses separate `s7_` token/ID variables.
- Four automated tests passed: lifecycle/dates, role permissions, validation, and search/deletion/foreign-key behavior. Actual creation calls also validated assets through Service 2's running HTTP API.
- No screenshot files are included in the code ZIP. Capture the Postman executions yourself.

## Your current local database state

Requests 01–38 have now been executed while preparing and demonstrating the service. The three actual test records are:

| ID | Test record | Current status |
|---|---|---|
| 1 | Lab test - server remediation | Closed |
| 2 | Lab test - laptop finding | Open |
| 3 | Disposable deletion test | Deleted (history retained) |

The valid states are **Open → Under Investigation → In Progress → Resolved → Closed**. Requests 32–36 have completed with HTTP 200, 200, 200, 400, and 200 respectively. Request 37 deleted test vulnerability 3 with approval (HTTP 200); request 38 confirmed it is absent (HTTP 404). Request 37 permanently deletes only the disposable vulnerability whose ID is in `s7_delete_id`; check that value before you send it. Only disposable test vulnerability 3 has been deleted.

If you repeat requests 06–08 unchanged, they will return **409** because the CVE/asset combinations already exist. For fresh creation evidence, change the three example CVE identifiers to three new CVE-format test values. The returned IDs are saved automatically. Update request 14's CVE search to match your new first record. Do not claim these example CVE-format identifiers are verified catalog entries or that the test findings were discovered on the machine.

## Running the servers later

Service 2 must run on port 5002 for asset lookups. From the original Service 2 folder:

```bash
source .venv/bin/activate
python -m flask --app app run --host 127.0.0.1 --port 5002
```

In a separate terminal, from the Service 7 folder beside it:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m flask --app app init-db
python -m flask --app app run --host 127.0.0.1 --port 5007
```

If they are already running, do not start duplicate servers. Login again using requests 01–04 when tokens expire after an hour. Use the same existing password; no new accounts are needed.

## Screenshots to take yourself

Show the method, URL with `mariaelfarran`, request body/parameters, actual HTTP status, and response. Use Shift+Command+4. Each caption must begin **Maria El Farran —** and explain the operation/result.

| Requests | Evidence |
|---|---|
| 01 and 05 | Successful and failed login; hide password/token values |
| 06–08 | Multiple vulnerability creations, generated IDs, severities and affected assets |
| 09 | List including severity, asset and status |
| 10, 12, 13 | Record before update, analyst update request, persisted record afterwards |
| 11 | Rejected skipped lifecycle transition |
| 14–17 | Search separately by CVE, severity, affected asset and status |
| 18–19 | Combined filters and an empty result |
| 20 | Missing vulnerability ID returns 404 |
| 21–25 | Invalid CVE, score, severity, missing title, unknown asset |
| 26–29 | Missing token, employee denial, auditor read, auditor update denial |
| 30–31 | Analyst deletion denied, followed by proof the record still exists |
| 32–35 | In Progress, Resolved with generated resolution date, Closed, rejected reopening |
| 36 | Recorded lifecycle history |
| 37–38 | Administrator deletion and subsequent 404 |

Example caption: **Maria El Farran — Analyst advances the vulnerability to Resolved; the API records the resolution date automatically.**

Database commands, design explanations, all request formats, role rules, and Git commit/push instructions are in `README.md`. Database and GitHub screenshots must also come from your actual system. This service reuses local authentication/audit scaffolding; replacing it with the team's identity/audit APIs remains a team integration task. Follow the assignment's AI-use disclosure requirements.
