# Postman request index — Maria El Farran

Expected status codes below are documentation, not execution evidence.

| Request | Method | Expected status |
|---|---|---|
| 01 Login admin | POST | 200 |
| 02 Login analyst | POST | 200 |
| 03 Login employee | POST | 200 |
| 04 Login auditor | POST | 200 |
| 05 Login wrong password | POST | 401 |
| 06 Create Finance Server | POST | 201 |
| 07 Create HR Laptop | POST | 201 |
| 08 Create Lab Switch | POST | 201 |
| 09 Retrieve all assets | GET | 200 |
| 10 Specific asset BEFORE update | GET | 200 |
| 11 Update asset | PUT | 200 |
| 12 Specific asset AFTER update | GET | 200 |
| 13 Search name | GET | 200 |
| 14 Search type | GET | 200 |
| 15 Search IP | GET | 200 |
| 16 Search department | GET | 200 |
| 17 Search criticality | GET | 200 |
| 18 Search combined filters | GET | 200 |
| 19 Search no match | GET | 200 |
| 20 Missing asset ID | GET | 404 |
| 21 Malformed asset ID | GET | 404 |
| 22 Reject missing name | POST | 400 |
| 23 Reject invalid type | POST | 400 |
| 24 Reject invalid IP | POST | 400 |
| 25 Reject invalid criticality | POST | 400 |
| 26 Reject invalid status | POST | 400 |
| 27 Reject unknown owner | POST | 400 |
| 28 Missing authentication | GET | 401 |
| 29 Employee denied assets | GET | 403 |
| 30 Analyst allowed search | GET | 200 |
| 31 Auditor allowed list | GET | 200 |
| 32 Auditor cannot update | PUT | 403 |
| 33 Analyst cannot delete | DELETE | 403 |
| 34 Asset still exists after denied delete | GET | 200 |
| 35 Admin deletes asset | DELETE | 200 |
| 36 Deleted asset is absent | GET | 404 |
| 37 Retrieve asset change history | GET | 200 |
