# AnemoScan on Railway

## 1. Add MySQL and create the tables

In your Railway project, add a **MySQL** service. In a MySQL client connected
to that service, select the database shown in its **MYSQLDATABASE** variable
(often `railway`) and run the included `anemoscan.sql`.

If you have the Railway CLI and a MySQL client installed, run `railway link` to
select your project, then run `railway connect MySQL`. Use your exact service
name if it differs. In the MySQL prompt:

```sql
SELECT DATABASE();
SHOW TABLES;
```

If no database is selected, select the name shown in MYSQLDATABASE:

```sql
USE `railway`;
```

Replace `railway` if your database has a different name. Then paste the SQL
from `anemoscan.sql` into that same prompt or run it in your GUI client's SQL
editor. `SHOW TABLES;` should list `active_sessions`, `photo_cleanup`,
`scans`, and `users`.

For a fresh Railway setup this SQL creates empty tables. It does not import
local accounts, scan data, Cloudinary asset references, or login sessions.
Create a new account after switching Flutter to the Railway API. For an
existing older AnemoScan database, check that `scans` already contains
`secondary_photo_public_id`; the create-table script does not migrate
existing tables.

## 2. Deploy the Flask service

Put the files from this folder at the root of your backend GitHub repository.
Connect that repository to a separate Railway service in the same project
as MySQL. The included `railway.toml` configures Railpack, Gunicorn, and
the health check. Gunicorn listens on Railway's assigned `PORT`.

Set these **on the Flask service**, in Railway's Variables tab:

| Variable | Value |
| --- | --- |
| `MYSQL_URL` | `${{MySQL.MYSQL_URL}}` (replace `MySQL` if your database service has a different name) |
| `CLOUDINARY_CLOUD_NAME` | Your Cloudinary cloud name |
| `CLOUDINARY_API_KEY` | Your Cloudinary API key |
| `CLOUDINARY_API_SECRET` | Your Cloudinary API secret |
| `WEB_ORIGINS` | For Flutter Web, the browser origin, e.g. `https://your-frontend.example.com`. Separate multiple origins with commas. For Android alone, this can be omitted. |

The backend also accepts the standard Cloudinary SDK variable `CLOUDINARY_URL`
in place of the three Cloudinary variables. If `DATABASE_URL` and `MYSQL_URL`
are both set, `DATABASE_URL` takes precedence. Keep it unset when using the
MySQL service reference. The backend automatically changes Railway's
`mysql://` prefix to `mysql+pymysql://`.

After deploying, generate a public HTTPS domain in the Flask service's
Networking settings. Visit `https://YOUR-APP.up.railway.app/health`. Expect
`"status":"ok"` and `"cloudinary_configured":true`. The first checks the
database connection. The second checks that credentials are present. Confirm
table setup by signing up, and confirm Cloudinary by submitting a test scan.

## 3. Update Flutter

Set the Flask HTTPS domain as the default URL in
`frontend/lib/api_service.dart`, or use:

```sh
flutter run --dart-define=ANEMOSCAN_API_URL=https://YOUR-APP.up.railway.app
```

Use the Flask service domain, without a trailing slash. Keep your Groq
configuration in Flutter. The Railway backend only handles API accounts,
the database, and Cloudinary.

## Photo cleanup

The backend removes photos when history is cleared and queues remaining
deletions or interrupted uploads. To retry them, run the existing CLI command
in the Railway environment with access to the database and Cloudinary:

```sh
flask --app anemoscan_app:app cleanup-photos
```

If you want automatic retries, use that command in a separate scheduled
Railway service with the same repository and variables.
