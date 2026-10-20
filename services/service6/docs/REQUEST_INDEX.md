# Postman execution index — Maria El Farran

These are expected statuses, not claims of execution on your system.

| Request | Method | Expected HTTP |
|---|---|---|
| 01 Service 1 login via reports - admin | POST | 200 |
| 02 Service 1 login via reports - analyst | POST | 200 |
| 03 Service 1 login via reports - employee | POST | 200 |
| 04 Service 1 login via reports - auditor | POST | 200 |
| 05 Failed login is audited | POST | 401 |
| 06 Local asset source login | POST | 200 |
| 07 Create critical lab asset | POST | 201 |
| 08 Create Low lab incident | POST | 201 |
| 09 Create Medium lab incident | POST | 201 |
| 10 Create High lab incident | POST | 201 |
| 11 Create Critical lab incident | POST | 201 |
| 12 Create Critical lab threat | POST | 201 |
| 13 Create High lab threat | POST | 201 |
| 14 Create Medium lab threat | POST | 201 |
| 15 Create Low lab threat | POST | 201 |
| 16 Create Critical lab vulnerability | POST | 201 |
| 17 Create Medium lab vulnerability | POST | 201 |
| 18 Progress lab vulnerability to Under Investigation | PUT | 200 |
| 19 Progress lab vulnerability to In Progress | PUT | 200 |
| 20 Progress lab vulnerability to Resolved | PUT | 200 |
| 21 Read source Users | GET | 200 |
| 22 Read source Assets | GET | 200 |
| 23 Read source Incidents | GET | 200 |
| 24 Read source Threats | GET | 200 |
| 25 Read source Vulnerabilities | GET | 200 |
| 26 Read source Audit logs | GET | 200 |
| 27 Generate summary report | GET | 200 |
| 28 Generate incidents report | GET | 200 |
| 29 Generate assets report | GET | 200 |
| 30 Generate threats report | GET | 200 |
| 31 Generate vulnerabilities report | GET | 200 |
| 32 Generate activity report | GET | 200 |
| 33 Limit recent threats | GET | 200 |
| 34 Limit activity and top actions | GET | 200 |
| 35 Auditor summary report | GET | 200 |
| 36 Auditor incidents report | GET | 200 |
| 37 Auditor assets report | GET | 200 |
| 38 Auditor threats report | GET | 200 |
| 39 Auditor vulnerabilities report | GET | 200 |
| 40 Auditor activity report | GET | 200 |
| 41 analyst denied summary | GET | 403 |
| 42 analyst denied incidents | GET | 403 |
| 43 analyst denied assets | GET | 403 |
| 44 analyst denied threats | GET | 403 |
| 45 analyst denied vulnerabilities | GET | 403 |
| 46 analyst denied activity | GET | 403 |
| 47 employee denied summary | GET | 403 |
| 48 employee denied incidents | GET | 403 |
| 49 employee denied assets | GET | 403 |
| 50 employee denied threats | GET | 403 |
| 51 employee denied vulnerabilities | GET | 403 |
| 52 employee denied activity | GET | 403 |
| 53 Missing authentication | GET | 401 |
| 54 Invalid authentication | GET | 401 |
| 55 Recent limit too low | GET | 400 |
| 56 Recent limit too high | GET | 400 |
| 57 Top actions invalid | GET | 400 |
| 58 Unknown parameter | GET | 400 |
| 59 Repeated parameter | GET | 400 |
| 60 Unknown report | GET | 404 |
| 61 Verify reports audit delivery | GET | 200 |
