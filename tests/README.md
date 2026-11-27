# Lead pool regression checks

`npm test` runs pool-parameter validation. Database tests are explicitly skipped
unless `LEAD_POOLS_TEST_MONGO_URI` points to a disposable local MongoDB instance:

```powershell
$env:LEAD_POOLS_TEST_MONGO_URI = 'mongodb://127.0.0.1:27017/'
npm test
Remove-Item Env:LEAD_POOLS_TEST_MONGO_URI
```

Use MongoDB 7 or newer (the application already uses `$getField`). The tests
create a uniquely named `lead_pool_test_*` database and drop only that database
afterward. They never load `.env` or start the application's production services.
They exercise the actual route bodies against MongoDB, with test authentication.

Coverage includes current/history/legacy disposition matches, combined filters,
counts and pagination, existing API behavior without a pool, invalid parameters,
history preservation through both assignment routes, admin edits and agent
progress, and unchanged agent data after pool reads.

For frontend changes, run `npm run build` and check the two pools in a browser:
keyboard and touch toggle/tooltip use; page reset and cleared selection; retained
filters; rapid switches with delayed responses; failed requests; reload defaults;
and narrow portrait/landscape layouts in both themes.
