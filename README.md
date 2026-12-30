# TriageDB

CSCI 4370 final project: a cybersecurity alert triage app.
Java + Spring Boot (Maven), MySQL in Docker, plain JDBC with prepared statements.

## Setup (first time)

Run from the project root:

```bash
docker run -d --name triage-mysql -e TZ=America/New_York -e MYSQL_ROOT_PASSWORD=mysqlpass -p 33307:3306 mysql:8.0
until docker exec triage-mysql mysqladmin ping -uroot -pmysqlpass --silent 2>/dev/null; do sleep 2; done
docker exec -i -e MYSQL_PWD=mysqlpass triage-mysql mysql -uroot < database/ddl.sql
docker exec -i -e MYSQL_PWD=mysqlpass triage-mysql mysql -uroot < data.sql
mvn spring-boot:run
```

Open http://localhost:8080

- **After a reboot:** `docker start triage-mysql`, then `mvn spring-boot:run`
- **Reset the data:** rerun the `ddl.sql` and `data.sql` commands (sample times are relative to now)

## Flow anomaly demo

The Python worker trains an Isolation Forest on benign flows from one data source and writes a prediction for every flow it scores. Flagged flows create medium-severity alerts with evidence links in `/alerts`.

Use Python 3.13 or 3.14 and apply the additive migration to your initialized database. From the project root in PowerShell:

```powershell
Get-Content -Raw database/ml_migration.sql | docker exec -i triage-mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot'
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r ml/requirements.txt
```

Set `DB_PASSWORD` in the environment. The worker defaults to `DB_HOST=127.0.0.1`, `DB_PORT=33307`, and `DB_USER=root` for local development. Use a restricted SQL account for shared deployments.

For a fresh import of `data.sql`, a cutoff one week ago selects the older synthetic background traffic and keeps the hand-written scenario out of training and calibration. For an older import, choose a cutoff after the background events and before the scenario using the database's event time zone.

```powershell
$triageCutoff = (Get-Date).AddDays(-7).ToString('yyyy-MM-ddTHH:mm:ss')
.venv/Scripts/python.exe -m ml.train --source-id 1 --before $triageCutoff --version 2.0-demo --artifact ml/artifacts/2.0-demo.joblib
.venv/Scripts/python.exe -m ml.score --version 2.0-demo --artifact ml/artifacts/2.0-demo.joblib
.venv/Scripts/python.exe -m ml.cluster --version 2.0-demo
```

Training deduplicates normalized feature patterns and reserves the newest 20% of distinct patterns for threshold calibration. The artifact includes the cutoff, event IDs, threshold, and model dependency versions. Keep it as a trusted local file and use the same Python environment for scoring. When retraining, choose a new version and artifact path.

Scoring processes the registered source in batches and uses the stored prediction key to skip previously scored flows. A second run against the same data should save zero predictions and alerts. Scores are relative to the model, and precision shown by the existing UI is based on alerted events. Because scoring also covers training and calibration rows, use these results to demonstrate the workflow and use a dedicated held-out dataset for model evaluation.

Clustering groups at least two unclustered alerts from the same source host and known service within five minutes of the first triggering flow in the group. The alert queue displays the resulting cluster label. Run the clustering command again after scoring more flows to process new batches. Existing clusters and incident links are preserved, and late arrivals are processed with other unassigned alerts.

## Gemini AI features

TriageDB uses the Google Gemini API for two analyst aids.

- **Incident summary** (`/incidents/{id}`): the **Generate AI summary** button sends the incident's title, severity, status, and recent timeline (alerts, analyst decisions, and status changes) to Gemini and asks for a short manager-level summary. The summary is saved in `incident.ai_summary` (with `ai_summary_at`), so it is generated once. Reloading the page, restarting the app, or visiting again shows the saved text with no new API call, and the button is hidden once a summary exists.
- **"What did this account touch?"** (`/alerts/{id}`): the destinations contacted by the account behind an alert during the 60 minutes before it are queried from MySQL, and Gemini explains them in plain language. Gemini only sees the rows returned by that query.

### Setup

1. Open `src/main/resources/application.properties` and set the key:
2. Set it in the same terminal that runs the app, before `mvn spring-boot:run`:

### Without a key

The app starts and runs normally. Clicking the AI button shows "AI summary failed: GEMINI_API_KEY is not set." Summaries already saved in the database still display.



## Pages

| URL | Page |
|---|---|
| `/` | Overview: summary counts, alerts by severity, top hosts, latest alerts and decisions |
| `/alerts` | Alert queue |
| `/alerts/{id}` | Alert detail: evidence, "what did this account touch?", decisions, save a decision |
| `/incidents`, `/incidents/{id}` | Incidents and their timeline |
| `/detectors` | Detector precision vs. ground truth |
| `/status` | Row count per table (debugging) |

## Project layout

```
src/main/java/uga/cs4370/triagedb/
  controllers/   routes
  services/      all SQL (JDBC)
  models/        row objects for templates
src/main/resources/
  application.properties   DB connection (port 33307)
  templates/               Mustache pages
database/        ddl.sql, data.sql, queries.sql, constraint_tests.sql
```

## Status

### Done
- [x] ER model, ER-to-table conversion, normalization (`prelim.pdf`, `db_design.pdf`)
- [x] Schema with constraints and indexes, tested in Docker MySQL
- [x] Sample data with timestamps relative to now
- [x] Spring Boot + JDBC app with prepared statements
- [x] Pages: Overview, Alert Queue, Alert Detail, Incidents, Detectors
- [x] INSERT + UPDATE (saving a decision updates the alert status)
- [x] Added 1,200 synthetic log events and verified 1,206 total rows in `log_event`.
- [x] Verified index use for two alert-detail queries and recorded the timings in `perf.txt`.
- [x] Analyst signup, login, and logout with hashed passwords. Saved decisions use the signed-in analyst.
- [x] DELETE action and a standalone UPDATE action
- [x] Gemini: incident summary + "what did this account touch?" explanation
- [x] ML pipeline: anomaly detection + alert clustering

### IMPORTANT
> This is a public copy of our CSCI 4370 (UGA) group project, published
> without its original commit history. The Gemini API key has been removed. The
> app runs normally without a key, and only the AI features ("Explain with
> Gemini" and incident summaries) need one.
>
> To enable them, create a free key at https://aistudio.google.com/apikey and set
> it in the same terminal before starting the app:
>
> ```bash
> export GEMINI_API_KEY=your-key-here
> mvn spring-boot:run
> ```