# Developer validation (not student submission evidence)

The following checks were actually run while preparing this package:

- 10 automated test methods passed, covering all six reports, administrator/auditor permissions, analyst/employee denials, expired/suspended identity, query validation, missing reports, source failure behavior, aggregation/order/zero groups, login outcome auditing, field normalization/incomplete response rejection, and audit retry retention.
- All 61 Postman collection requests were replayed over real localhost HTTP against seven running Flask applications: the inspected Service 1/3/4/5 source snapshot, existing Service 2/7 source code, and Service 6.
- All expected HTTP status codes matched. Group totals, audit delivery, recorded login counts, summary counts and actual source SQL totals matched in the isolated integration run.
- Integration testing used temporary databases and temporary credentials. Existing Service 2/7 records were not modified. Servers created by the test were stopped afterwards.
- No screenshots were taken for Service 6. No screenshots, response snapshots, credentials or live databases are bundled as submission evidence.

The integration script is included under tests/integration_local.py. It needs the actual team/source folders and starts independent temporary-port servers. It does not evaluate Postman's JavaScript runtime; it checks the collection's expected HTTP statuses and independently verifies grouping/audit/SQL behavior. Run Postman yourself for the supplied sandbox assertions and actual submission evidence.
