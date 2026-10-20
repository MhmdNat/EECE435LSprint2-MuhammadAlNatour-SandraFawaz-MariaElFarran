# Service 2 evidence and commits (Maria El Farran)

This is a plan for evidence you must generate yourself. Status codes below are expected outcomes, not claimed student results. Take the screenshots only after running your own code on your Mac. The assignment requires your actual requests/responses and database records; code screenshots alone do not count.

## A. Screenshot setup

Use **Shift+Command+4** on your Mac to select the relevant region. In Postman show:

- The request name, HTTP method, and full URL containing `mariaelfarran`.
- The request body or query parameters, where applicable.
- The actual response body and HTTP status.

Resize the response pane so it is readable. If the request and response cannot fit in one image, take two labeled images for the same API. Hide passwords and bearer token values before submitting. For login evidence, hide the password and returned token but keep the username, HTTP status, role and success/error structure visible. Do not modify response values or combine unrelated executions.

Create a local `evidence/service2-mariaelfarran` folder in the team repository. Save images using the names below and paste them into the common report with captions. Database screenshots should show the SQL query and returned rows, including the IDs that match Postman. Do not include password hashes or session tables.

## B. Exact sequence

Run the numbered requests in the supplied Postman collection in order. All caption examples start with your full name. Change a caption if your actual result differs.

| When / request | Suggested screenshot file | Caption to place under the actual screenshot |
|---|---|---|
| Start Flask in VS Code | `01-server-running.png` | Maria El Farran — Asset service running locally on port 5002. |
| 01 Login admin | `02-login-success.png` | Maria El Farran — Administrator login authenticates a valid active user and issues an access token. |
| 05 Login wrong password | `03-login-failure.png` | Maria El Farran — Login rejects an incorrect password with HTTP 401. |
| 06 Create Finance Server | `04-create-server.png` | Maria El Farran — POST assets creates a Critical Finance server and returns its generated asset ID. |
| 07 Create HR Laptop | `05-create-laptop.png` | Maria El Farran — POST assets creates a Medium HR workstation with a different owner. |
| 08 Create Lab Switch | `06-create-switch.png` | Maria El Farran — POST assets creates an inactive Low-criticality network device for later deletion testing. |
| Database now, before delete | `07-database-inserts.png` | Maria El Farran — SQLite stores the three assets with their owner IDs, criticality levels and statuses. |
| Database schema | `08-database-schema.png` | Maria El Farran — Assets schema defines its primary key, owner foreign key and allowed criticality/status values. |
| 09 Retrieve all assets | `09-list-assets.png` | Maria El Farran — GET assets returns an array of stored asset details and a matching count. |
| 10 Specific asset BEFORE update | `10-asset-before.png` | Maria El Farran — GET asset shows the Finance server values before modification. |
| 11 Update asset | `11-update-asset.png` | Maria El Farran — PUT asset updates its name, owner, department, criticality and status. |
| 12 Specific asset AFTER update | `12-asset-after.png` | Maria El Farran — GET asset confirms the changed values persisted after the update. |
| Database after update | `13-database-update.png` | Maria El Farran — SQLite confirms the asset owner, department, criticality and status changes. |
| 13 Search name | `14-search-name.png` | Maria El Farran — Asset name search returns assets whose name contains Finance. |
| 14 Search type | `15-search-type.png` | Maria El Farran — Asset type search returns Server assets. |
| 15 Search IP | `16-search-ip.png` | Maria El Farran — IP address search returns the asset with 192.168.1.10. |
| 16 Search department | `17-search-department.png` | Maria El Farran — Department search returns HR assets. |
| 17 Search criticality | `18-search-criticality.png` | Maria El Farran — Criticality search returns Medium assets. |
| 18 Search combined filters | `19-search-combined.png` | Maria El Farran — Combined search returns assets that satisfy both IT department and High criticality filters. |
| 19 Search no match | `20-search-no-match.png` | Maria El Farran — A search without matches returns HTTP 200 and an empty data array. |
| 20 Missing asset ID | `21-missing-asset.png` | Maria El Farran — GET for an absent asset ID returns HTTP 404 with a clear error message. |
| 21 Malformed asset ID | `22-malformed-id.png` | Maria El Farran — GET with a noninteger asset ID returns a JSON HTTP 404 response. |
| 22 Reject missing name | `23-missing-name.png` | Maria El Farran — Asset creation rejects a missing required name with HTTP 400. |
| 23 Reject invalid type | `24-invalid-type.png` | Maria El Farran — Asset creation rejects an unsupported asset type with HTTP 400. |
| 24 Reject invalid IP | `25-invalid-ip.png` | Maria El Farran — Asset creation rejects an invalid IP address with HTTP 400. |
| 25 Reject invalid criticality | `26-invalid-criticality.png` | Maria El Farran — Asset creation rejects a criticality value outside the allowed vocabulary. |
| 26 Reject invalid status | `27-invalid-status.png` | Maria El Farran — Asset creation rejects an unsupported status value. |
| 27 Reject unknown owner | `28-unknown-owner.png` | Maria El Farran — Asset creation rejects an owner ID that does not exist. |
| 28 Missing authentication | `29-no-token.png` | Maria El Farran — A protected asset API rejects a request without authentication with HTTP 401. |
| 29 Employee denied assets | `30-employee-denied.png` | Maria El Farran — An authenticated employee cannot access asset details and receives HTTP 403. |
| 30 Analyst allowed search | `31-analyst-search.png` | Maria El Farran — An authenticated analyst can search asset information. |
| 31 Auditor allowed list | `32-auditor-list.png` | Maria El Farran — An auditor can retrieve assets through a permitted read operation. |
| 32 Auditor cannot update | `33-auditor-update-denied.png` | Maria El Farran — A read-only auditor cannot update an asset and receives HTTP 403. |
| 33 Analyst cannot delete | `34-unauthorized-delete.png` | Maria El Farran — An analyst's asset deletion attempt is denied with HTTP 403. |
| 34 Asset still exists | `35-denied-delete-preserved.png` | Maria El Farran — GET confirms the denied deletion did not remove the asset. |
| Database logs now | `36-permission-audit.png` | Maria El Farran — The local audit table records the denied deletion with the authenticated user ID and requested operation. |
| 35 Admin deletes asset | `37-authorized-delete.png` | Maria El Farran — An administrator deletes the same asset successfully. |
| 36 Deleted asset absent | `38-deleted-asset-404.png` | Maria El Farran — GET confirms the deleted asset is no longer available. |
| Database after delete | `39-database-delete.png` | Maria El Farran — SQLite confirms that the deleted asset row is absent. |
| 37 Asset history | `40-asset-history.png` | Maria El Farran — Asset history preserves create and update snapshots with the acting user and timestamp. |
| GitHub commit history | `41-github-history.png` | Maria El Farran — GitHub history shows my Service 2 implementation, tests and documentation commits. |
| GitHub commit detail | `42-github-contribution.png` | Maria El Farran — GitHub identifies my account as the author of the Service 2 changes. |

You may need more than one image per row to keep text readable. This is an evidence checklist, not a required screenshot count specified by the instructor. It covers each requested API scenario and supporting checks.

Database queries: use those in README section 6. For the before/after comparison, run the asset SELECT both before and after the update. For deletion, find the actual `delete_asset_id` saved in your Postman environment and query that ID before and after deletion. Do not assume it is 3 if you have rerun the collection.

## C. What to commit

Work in your actual clone of:

https://github.com/SandraF13/EECE435LSprint1-MuhammadAlNatour-SandraFawaz-MariaElFarran

If you do not have a clone yet, use your own GitHub account when VS Code asks you to authenticate. You need collaborator access; a public link alone does not grant push access.

```bash
git clone https://github.com/SandraF13/EECE435LSprint1-MuhammadAlNatour-SandraFawaz-MariaElFarran.git
cd EECE435LSprint1-MuhammadAlNatour-SandraFawaz-MariaElFarran
git switch -c mariaelfarran/service2-assets
```

If your repository is already cloned, open its root and run only the branch command. Copy your reviewed/adapted service into `service2-mariaelfarran/`. Follow any existing team repository instructions. Avoid creating a nested Git repository inside the service folder.

Check your commit identity **before committing**:

```bash
git config user.name
git config user.email
```

If the identity is wrong or missing, set it locally in this repository. Use an email attached to your own GitHub account (or your GitHub-provided private commit email). Replace the example email before running:

```bash
git config user.name "Maria El Farran"
git config user.email "YOUR_GITHUB_VERIFIED_EMAIL"
```

Make these commits as you actually develop, review and verify each part. Do not backdate commits or invent work history. If you add all the code at once, one honest implementation commit followed by later test/documentation changes is better than implying a false development timeline. The commands below are a suggested grouping for work performed in those stages.

From the **team repository root**:

```bash
git add service2-mariaelfarran/.gitignore service2-mariaelfarran/requirements.txt service2-mariaelfarran/schema.sql service2-mariaelfarran/database.py service2-mariaelfarran/assets.py
git commit -m "Add asset schema, validation and repository (Maria El Farran)"

git add service2-mariaelfarran/app.py service2-mariaelfarran/auth.py
git commit -m "Implement protected asset APIs and local auth adapter (Maria El Farran)"

git add service2-mariaelfarran/tests/test_service2.py
git commit -m "Test asset operations, role permissions and validation (Maria El Farran)"

git add service2-mariaelfarran/README.md service2-mariaelfarran/docs service2-mariaelfarran/postman/Service2-MariaElFarran.postman_collection.json
git commit -m "Document Service 2 APIs and add Postman collection (Maria El Farran)"

git status
git push -u origin mariaelfarran/service2-assets
```

Push your own commits using your own GitHub account. These commands publish to your branch; use your team's review/merge workflow to bring the work into the shared branch. GitHub may require authentication through VS Code or an established credential manager. Do not paste credentials into terminal commands.

After generating and checking your own evidence, optionally commit the images if your team stores evidence in Git:

```bash
git add evidence/service2-mariaelfarran
git commit -m "Add actual Service 2 API and database evidence (Maria El Farran)"
git push
```

Before this final add, confirm the folder contains only intended screenshots and no visible credentials. Update the common report to include your actual captions and section attribution, for example **Asset Management Service (Maria El Farran)**. Add the report to the repository only according to your team's established workflow.

Do not commit `.venv`, `__pycache__`, live SQLite database/session files, passwords, bearer tokens or exported Postman environments. Commit the SQL schema and reproducible setup instead. If a database snapshot is explicitly required by your instructor, prepare a separate sanitized database export without authentication/session secrets for that submission.

## D. Short explanations for your report

Rewrite these in your own words after confirming they match your final implementation:

- **Criticality:** Assets use a text criticality field constrained to Low, Medium, High or Critical in both input validation and the database.
- **Authorization:** The server authenticates the bearer token and loads the user's current role. Only an administrator can create, update or delete assets. Other roles are restricted by the Service 2 permission table.
- **Owner relationship:** Each asset stores one existing owner ID as a foreign key. A user may own many assets.
- **List response:** The JSON envelope contains a status, count, and array of complete asset objects.
- **Search:** Name and department use literal substring searches; type, IP and criticality use exact matches. Multiple filters are combined with AND.
- **Validation:** Invalid fields are rejected before insertion; SQL parameters prevent values from being interpreted as SQL commands.
- **Audit integration:** This version records permission denials locally. Describe communication with the team's audit service only after you actually implement and test it.
- **AI use:** State what Codex generated, which parts you adapted, and how you verified and understood the final implementation. Do not omit the assignment's required AI-use disclosure.
