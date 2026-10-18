# Muhammad Al Natour: Services 3, 4, 9

Every service here is **independent**: it has its own Flask app, port, SQLite database, tests and README. Services never read each other's tables; they only interact through REST calls. All routes use the `/muhammadalnatour` prefix.

| Service | Folder | Port | Status |
|---|---|---|---|
| 3. Incident Management | `service3-incidents/` | 5003 | Implemented |
| 4. Threat Intelligence | `service4-threats/` | 5004 | Implemented |
| 9. Security Playbook and Response Automation | `service9-playbooks/` | 5009 | Implemented |

## Planned cross-service communication

- Service 3 → Service 2 (Maria): verify `affected_asset_id` exists.
- Service 9 → Service 3: look up an incident's category/severity to suggest matching playbooks.
- Service 3 → Service 4: check incident indicators (IP/domain/hash) against known threats.
- All → Service 1: verify tokens and users. All → Service 5: send audit events.

Until Services 1 and 5 are available, each service uses a local login adapter (`POST /muhammadalnatour/dev/login`) and a local append-only `logs` table.

## Postman

`postman/MuhammadAlNatour.postman_collection.json` has one top-level folder per service. Each service issues its own tokens, so variables are prefixed per service (`s3_token_admin`, `s4_threat_ip`, ...). Regenerate the collection with `python postman/build_collection.py postman/MuhammadAlNatour.postman_collection.json`.

See each service's README for run instructions and API details.
