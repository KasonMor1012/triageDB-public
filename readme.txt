TriageDB
CSCI 4370 Final Project
Group name: Group 5

Team Members and Contributions

Kason Morgan
- Wrote the initial project proposal (prelim.pdf).
- Wrote the database design report (db_design.pdf): ER model,
  relations, functional dependencies, and BCNF normalization.
- Wrote the MySQL schema with keys, constraints, and indexes, plus
  constraint tests.
- Built the main pages: Overview, Alert Queue, Alert Detail, Incidents,
  and Detector Metrics.
- Implemented saving an analyst decision and updating the alert status
  together in one transaction.
- Fixed the incident status update so closing an incident sets its
  closed time
- Required login for every page except login and signup.
- Restyled the CSS so every page uses the same fonts, spacing, forms,
  and buttons.

Griselda Castro
- Added 1,200 synthetic log events and verified that the database
  contained 1,206 log events after import.
- Documented how the demo data was generated in datasource.txt.
- Tested two indexed SQL queries in MySQL and recorded the results
  in perf.txt.
- Implemented analyst signup, login, and logout with PBKDF2 password
  hashing. Added three demo accounts and documented password storage
  in security.txt.
- Updated the alert decision form to save decisions under the
  signed-in analyst's account.

Vanna Yan
- Presented the Incidents and Database Status pages in the demo video.

Nathanael Hazard
- Built a machine learning pipeline that trains and calibrates an
  Isolation Forest model to detect anomalous network flows.
- Added batch scoring that stores predictions and creates alerts for
  anomalous events without duplicating previously processed results.
- Implemented alert clustering by source host, service, and time window.
- Added the database migration and updated the application services and
  alert pages to integrate ML predictions, alerts, and cluster labels.
- Documented the ML environment setup, model training, scoring, and
  clustering workflow.

Yewande Adegoroye
- Added the delete action for the incidents so that they can be deleted, 
  also added in alert before deleting for confirmation
- Added the update action for the status in the incidents so that they can be 
  changed to different statuses: Open, investigating, contained, closed
- Used redirect to make login the first page user visits
- Added Gemini API Summary which generates a summary about the incident for easier readibility 
- Added Gemini API Summary in the "What did this account touch?" in alerts 

Technologies and Libraries
Java, Spring Boot, Maven, Docker, MySQL 8.0, JDBC, MySQL Connector/J,
Mustache, HTML, Python with pandas and scikit-learn, Google Gemini API, and CSS.

Local Demo Database
Database name: triage_db
Database username: root
Database password: mysqlpass
MySQL host and port: localhost:33307

Demo Login Accounts
1. Bob  | bob@soc.example  | TriageDemo2026!1
2. Tom  | tom@soc.example  | TriageDemo2026!2
3. Lisa | lisa@soc.example | TriageDemo2026!3
