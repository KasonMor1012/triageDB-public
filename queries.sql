-- queries.sql: every SQL statement the TriageDB web app runs.
-- All statements run through JDBC PreparedStatements; "?" marks a bound parameter.
-- Each comment gives the query's purpose and the URL path of the page that uses it.

USE triage_db;

-- =====================================================================
-- Authentication
-- =====================================================================

-- Q1. Sign up: create a new analyst account. password_hash is a salted
--     PBKDF2-HMAC-SHA256 hash computed in Java (see security.txt).
--     URL: POST /signup
INSERT INTO analyst (full_name, email, password_hash)
VALUES (?, ?, ?);

-- Q2. Log in: look up the analyst by email to verify the password hash
--     and store analyst_id in the session.
--     URL: POST /login
SELECT analyst_id, password_hash
  FROM analyst
 WHERE email = ?;

-- =====================================================================
-- Overview page
-- =====================================================================

-- Q3. KPI cards: open/urgent/untriaged alerts, open incidents,
--     events and decisions in the last 24 hours.
--     URL: GET /home
SELECT
  (SELECT COUNT(*) FROM alert WHERE status <> 'closed')                                     AS open_alerts,
  (SELECT COUNT(*) FROM alert WHERE status <> 'closed' AND severity IN ('high','critical')) AS urgent_alerts,
  (SELECT COUNT(*) FROM alert WHERE status = 'new')                                         AS untriaged_alerts,
  (SELECT COUNT(*) FROM incident WHERE status <> 'closed')                                  AS open_incidents,
  (SELECT COUNT(*) FROM log_event WHERE event_ts >= NOW() - INTERVAL 24 HOUR)               AS events_24h,
  (SELECT COUNT(*) FROM analyst_decision WHERE decided_at >= NOW() - INTERVAL 24 HOUR)      AS decisions_24h;

-- Q4. Open alerts by severity (aggregation; every severity shown, even with 0).
--     URL: GET /home
SELECT s.severity, COUNT(a.alert_id) AS n
  FROM (SELECT 'critical' AS severity, 1 AS ord UNION ALL SELECT 'high', 2
        UNION ALL SELECT 'medium', 3 UNION ALL SELECT 'low', 4) s
  LEFT JOIN alert a ON a.severity = s.severity AND a.status <> 'closed'
 GROUP BY s.severity, s.ord
 ORDER BY s.ord;

-- Q5. Hosts involved in the most alerts (join + aggregation).
--     URL: GET /home
SELECT h.ip_address, h.hostname, h.is_internal,
       COUNT(DISTINCT ae.alert_id) AS alerts
  FROM alert_event ae
  JOIN log_event e ON e.event_id = ae.event_id
  JOIN host h      ON h.host_id IN (e.src_host_id, e.dst_host_id)
 GROUP BY h.host_id, h.ip_address, h.hostname, h.is_internal
 ORDER BY alerts DESC, h.ip_address
 LIMIT ?;

-- Q6. Most recent analyst decisions (join).
--     URL: GET /home
SELECT TIMESTAMPDIFF(MINUTE, ad.decided_at, NOW()) AS minutes_ago,
       an.full_name, ad.verdict, ad.alert_id
  FROM analyst_decision ad
  JOIN analyst an ON an.analyst_id = ad.analyst_id
 ORDER BY ad.decided_at DESC, ad.decision_id DESC
 LIMIT ?;

-- Q7. Most recently created alerts (shared alert SELECT, newest first).
--     URL: GET /home
SELECT a.alert_id, CONCAT(d.name, ' ', d.version) AS detector,
       DATE_FORMAT(a.created_at, '%Y-%m-%d %H:%i:%s') AS created_at,
       a.score, a.severity, a.status, c.label AS cluster,
       a.incident_id, i.title AS incident_title,
       (SELECT COUNT(*) FROM alert_event ae
          JOIN indicator_match im ON im.event_id = ae.event_id
         WHERE ae.alert_id = a.alert_id) AS ioc_hits,
       (SELECT ad.verdict FROM analyst_decision ad
         WHERE ad.alert_id = a.alert_id
         ORDER BY ad.decided_at DESC, ad.decision_id DESC LIMIT 1) AS latest_verdict
  FROM alert a
  JOIN detector d           ON d.detector_id = a.detector_id
  LEFT JOIN alert_cluster c ON c.cluster_id = a.cluster_id
  LEFT JOIN incident i      ON i.incident_id = a.incident_id
 ORDER BY a.created_at DESC, a.alert_id DESC
 LIMIT ?;

-- =====================================================================
-- Alert Queue and Alert Detail
-- =====================================================================

-- Q8. Triage queue: open alerts with detector, cluster, incident, IOC hit
--     count and latest verdict, most severe first (multi-table join).
--     The "show all" toggle drops the WHERE clause to include closed alerts.
--     URL: GET /alerts  (GET /alerts?all=true for all alerts)
SELECT a.alert_id, CONCAT(d.name, ' ', d.version) AS detector,
       DATE_FORMAT(a.created_at, '%Y-%m-%d %H:%i:%s') AS created_at,
       a.score, a.severity, a.status, c.label AS cluster,
       a.incident_id, i.title AS incident_title,
       (SELECT COUNT(*) FROM alert_event ae
          JOIN indicator_match im ON im.event_id = ae.event_id
         WHERE ae.alert_id = a.alert_id) AS ioc_hits,
       (SELECT ad.verdict FROM analyst_decision ad
         WHERE ad.alert_id = a.alert_id
         ORDER BY ad.decided_at DESC, ad.decision_id DESC LIMIT 1) AS latest_verdict
  FROM alert a
  JOIN detector d           ON d.detector_id = a.detector_id
  LEFT JOIN alert_cluster c ON c.cluster_id = a.cluster_id
  LEFT JOIN incident i      ON i.incident_id = a.incident_id
 WHERE a.status <> 'closed'
 ORDER BY FIELD(a.severity, 'critical', 'high', 'medium', 'low'), a.created_at;

-- Q9. One alert's header information (same SELECT as Q8, filtered by id).
--     URL: GET /alerts/{alertId}
SELECT a.alert_id, CONCAT(d.name, ' ', d.version) AS detector,
       DATE_FORMAT(a.created_at, '%Y-%m-%d %H:%i:%s') AS created_at,
       a.score, a.severity, a.status, c.label AS cluster,
       a.incident_id, i.title AS incident_title,
       (SELECT COUNT(*) FROM alert_event ae
          JOIN indicator_match im ON im.event_id = ae.event_id
         WHERE ae.alert_id = a.alert_id) AS ioc_hits,
       (SELECT ad.verdict FROM analyst_decision ad
         WHERE ad.alert_id = a.alert_id
         ORDER BY ad.decided_at DESC, ad.decision_id DESC LIMIT 1) AS latest_verdict
  FROM alert a
  JOIN detector d           ON d.detector_id = a.detector_id
  LEFT JOIN alert_cluster c ON c.cluster_id = a.cluster_id
  LEFT JOIN incident i      ON i.incident_id = a.incident_id
 WHERE a.alert_id = ?;

-- Q10. Evidence: the log events behind an alert, with source/destination
--      host IPs and the account involved (join).
--      URL: GET /alerts/{alertId}  (also sent to Gemini by POST /alerts/{alertId}/explain)
SELECT e.event_id, DATE_FORMAT(e.event_ts, '%Y-%m-%d %H:%i:%s') AS ts,
       sh.ip_address AS src_ip, e.src_port, dh.ip_address AS dst_ip, e.dst_port,
       e.protocol, e.service, e.bytes_out, e.bytes_in,
       u.username, e.attack_category
  FROM alert_event ae
  JOIN log_event e ON e.event_id = ae.event_id
  JOIN host sh     ON sh.host_id = e.src_host_id
  JOIN host dh     ON dh.host_id = e.dst_host_id
  LEFT JOIN user_account u ON u.user_id = e.user_id
 WHERE ae.alert_id = ?
 ORDER BY e.event_ts;

-- Q11. Decision history for an alert (join).
--      URL: GET /alerts/{alertId}
SELECT an.full_name, ad.verdict, ad.notes,
       DATE_FORMAT(ad.decided_at, '%Y-%m-%d %H:%i:%s') AS decided_at
  FROM analyst_decision ad
  JOIN analyst an ON an.analyst_id = ad.analyst_id
 WHERE ad.alert_id = ?
 ORDER BY ad.decided_at DESC, ad.decision_id DESC;

-- Q12. "What did this account touch before the alert?": every destination
--      the alert's account contacted in the look-back window (join +
--      aggregation). Uses index ix_event_user_ts.
--      URL: GET /alerts/{alertId}  (also sent to Gemini by POST /alerts/{alertId}/explain)
SELECT u.username, h.ip_address, h.hostname, e.dst_port, e.service,
       COUNT(*) AS flows,
       DATE_FORMAT(MIN(e.event_ts), '%Y-%m-%d %H:%i:%s') AS first_seen,
       DATE_FORMAT(MAX(e.event_ts), '%Y-%m-%d %H:%i:%s') AS last_seen,
       SUM(e.bytes_out) AS bytes_sent
  FROM (SELECT ev.user_id, MAX(ev.event_ts) AS evidence_ts
          FROM alert_event ae
          JOIN log_event ev ON ev.event_id = ae.event_id
         WHERE ae.alert_id = ? AND ev.user_id IS NOT NULL
         GROUP BY ev.user_id) acct
  JOIN log_event e ON e.user_id = acct.user_id
                  AND e.event_ts BETWEEN acct.evidence_ts - INTERVAL ? MINUTE AND acct.evidence_ts
  JOIN user_account u ON u.user_id = e.user_id
  JOIN host h         ON h.host_id = e.dst_host_id
 GROUP BY u.username, h.ip_address, h.hostname, e.dst_port, e.service
 ORDER BY first_seen;

-- Q13. Analyst list for the decision form's dropdown.
--      URL: GET /alerts/{alertId}
SELECT analyst_id, full_name, tier FROM analyst ORDER BY full_name;

-- Q14. Record an analyst's verdict on an alert.
--      Runs in one transaction with Q15.
--      URL: POST /alerts/{alertId}/decision
INSERT INTO analyst_decision (alert_id, analyst_id, verdict, notes)
VALUES (?, ?, ?, ?);

-- Q15. Move a new alert into review once a decision is recorded.
--      URL: POST /alerts/{alertId}/decision
UPDATE alert SET status = 'in_review' WHERE alert_id = ? AND status = 'new';

-- =====================================================================
-- Incidents
-- =====================================================================

-- Q16. Incident list with lead analyst and alert count (join + aggregation).
--      URL: GET /incidents
SELECT i.incident_id, i.title, i.severity, i.status,
       DATE_FORMAT(i.opened_at, '%Y-%m-%d %H:%i:%s') AS opened_at,
       an.full_name AS lead_analyst,
       (SELECT COUNT(*) FROM alert a WHERE a.incident_id = i.incident_id) AS alert_count,
       i.ai_summary
  FROM incident i
  LEFT JOIN analyst an ON an.analyst_id = i.lead_analyst_id
 ORDER BY FIELD(i.status, 'open', 'investigating', 'contained', 'closed'), i.opened_at DESC;

-- Q17. One incident's header (same SELECT as Q16, filtered by id).
--      URL: GET /incidents/{incidentId}
SELECT i.incident_id, i.title, i.severity, i.status,
       DATE_FORMAT(i.opened_at, '%Y-%m-%d %H:%i:%s') AS opened_at,
       an.full_name AS lead_analyst,
       (SELECT COUNT(*) FROM alert a WHERE a.incident_id = i.incident_id) AS alert_count,
       i.ai_summary
  FROM incident i
  LEFT JOIN analyst an ON an.analyst_id = i.lead_analyst_id
 WHERE i.incident_id = ?;

-- Q18. Alerts grouped into an incident (same SELECT as Q8, filtered by incident).
--      URL: GET /incidents/{incidentId}
SELECT a.alert_id, CONCAT(d.name, ' ', d.version) AS detector,
       DATE_FORMAT(a.created_at, '%Y-%m-%d %H:%i:%s') AS created_at,
       a.score, a.severity, a.status, c.label AS cluster,
       a.incident_id, i.title AS incident_title,
       (SELECT COUNT(*) FROM alert_event ae
          JOIN indicator_match im ON im.event_id = ae.event_id
         WHERE ae.alert_id = a.alert_id) AS ioc_hits,
       (SELECT ad.verdict FROM analyst_decision ad
         WHERE ad.alert_id = a.alert_id
         ORDER BY ad.decided_at DESC, ad.decision_id DESC LIMIT 1) AS latest_verdict
  FROM alert a
  JOIN detector d           ON d.detector_id = a.detector_id
  LEFT JOIN alert_cluster c ON c.cluster_id = a.cluster_id
  LEFT JOIN incident i      ON i.incident_id = a.incident_id
 WHERE a.incident_id = ?
 ORDER BY FIELD(a.severity, 'critical', 'high', 'medium', 'low'), a.created_at;

-- Q19. Incident timeline: alerts and analyst decisions merged in time order
--      (joins + UNION). Also the context sent to Gemini for the summary.
--      URL: GET /incidents/{incidentId}  (and POST /incidents/{incidentId}/summary)
SELECT 'alert' AS kind, a.created_at AS sort_ts,
       CONCAT('Alert #', a.alert_id, ' raised by ', d.name,
              ' (', a.severity, ', score ', a.score, ')') AS detail
  FROM alert a
  JOIN detector d ON d.detector_id = a.detector_id
 WHERE a.incident_id = ?
UNION ALL
SELECT 'decision', ad.decided_at,
       CONCAT(an.full_name, ' marked alert #', ad.alert_id, ' ', ad.verdict,
              COALESCE(CONCAT(': ', ad.notes), ''))
  FROM analyst_decision ad
  JOIN alert a    ON a.alert_id = ad.alert_id
  JOIN analyst an ON an.analyst_id = ad.analyst_id
 WHERE a.incident_id = ?
 ORDER BY sort_ts;

-- Q20. Change an incident's status; sets closed_at when closed and clears
--      it otherwise (satisfies CHECK ck_incident_closed).
--      URL: POST /incidents/{incidentId}/status
UPDATE incident
   SET status = ?,
       closed_at = CASE WHEN ? = 'closed' THEN COALESCE(closed_at, NOW()) ELSE NULL END
 WHERE incident_id = ?;

-- Q21. Check whether an incident already has a Gemini summary
--      (the summary is generated only once).
--      URL: POST /incidents/{incidentId}/summary
SELECT ai_summary IS NOT NULL AND ai_summary <> '' FROM incident WHERE incident_id = ?;

-- Q22. Save the Gemini-generated incident summary.
--      URL: POST /incidents/{incidentId}/summary
UPDATE incident SET ai_summary = ?, ai_summary_at = NOW() WHERE incident_id = ?;

-- Q23. Delete an incident, step 1: detach its alerts (alerts are kept).
--      Runs in one transaction with Q24.
--      URL: POST /incidents/{incidentId}/delete
UPDATE alert SET incident_id = NULL WHERE incident_id = ?;

-- Q24. Delete an incident, step 2: remove the incident row.
--      URL: POST /incidents/{incidentId}/delete
DELETE FROM incident WHERE incident_id = ?;

-- =====================================================================
-- Detector Metrics
-- =====================================================================

-- Q25. Detector quality vs. ground truth: alerts, malicious events and
--      event-level precision per detector (5-table join + aggregation).
--      URL: GET /detectors
SELECT CONCAT(d.name, ' ', d.version) AS name, d.detector_type,
       COUNT(DISTINCT a.alert_id)        AS alerts,
       COALESCE(SUM(ac.is_malicious), 0) AS malicious_events,
       COUNT(ae.event_id)                AS total_events,
       ROUND(AVG(ac.is_malicious), 2)    AS event_precision
  FROM detector d
  LEFT JOIN alert a            ON a.detector_id = d.detector_id
  LEFT JOIN alert_event ae     ON ae.alert_id = a.alert_id
  LEFT JOIN log_event e        ON e.event_id = ae.event_id
  LEFT JOIN attack_category ac ON ac.category = e.attack_category
 GROUP BY d.detector_id, d.name, d.version, d.detector_type
 ORDER BY d.name, d.version;

-- =====================================================================
-- Database Status
-- =====================================================================

-- Q26. Row count for each table (run once per table name; log_event shown).
--      URL: GET /status
SELECT COUNT(*) FROM log_event;