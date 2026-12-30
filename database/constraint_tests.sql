-- Constraint tests for triage_db. Run AFTER schema.sql + sample_data.sql, with --force:
--   mysql --force -u root -p triage_db < constraint_tests.sql
-- Tests 1-11 SHOULD FAIL (each prints an ERROR). Tests 12-13 SHOULD SUCCEED.
USE triage_db;

SELECT 'T01 expect ERROR 3819 ck_host_crit' AS test;
INSERT INTO host (ip_address, criticality) VALUES ('10.0.0.1', 9);

SELECT 'T02 expect ERROR 1062 uq_host_ip' AS test;
INSERT INTO host (ip_address) VALUES ('192.168.10.50');

SELECT 'T03 expect ERROR 1452 fk_event_dst' AS test;
INSERT INTO log_event (source_id, event_ts, src_host_id, dst_host_id, protocol, attack_category)
VALUES (1, NOW(), 1, 999, 'tcp', 'BENIGN');

SELECT 'T04 expect ERROR 1452 fk_event_cat' AS test;
INSERT INTO log_event (source_id, event_ts, src_host_id, dst_host_id, protocol, attack_category)
VALUES (1, NOW(), 1, 2, 'tcp', 'NotALabel');

SELECT 'T05 expect ERROR 3819 ck_incident_closed' AS test;
INSERT INTO incident (title, severity, status) VALUES ('x', 'low', 'closed');

SELECT 'T06 expect ERROR 3819 ck_incident_window' AS test;
INSERT INTO incident (title, severity, status, opened_at, closed_at)
VALUES ('x', 'low', 'closed', '2026-01-02', '2026-01-01');

SELECT 'T07 expect ERROR 1062 duplicate alert_event PK' AS test;
INSERT INTO alert_event VALUES (1, 3);

SELECT 'T08 expect ERROR 1451 fk_ae_event (evidence kept)' AS test;
DELETE FROM log_event WHERE event_id = 3;

SELECT 'T09 expect ERROR 1451 fk_dec_alert (audit trail)' AS test;
DELETE FROM alert WHERE alert_id = 1;

SELECT 'T10 expect ERROR 1062 uq_ioc' AS test;
INSERT INTO threat_indicator (ioc_type, ioc_value, feed, confidence)
VALUES ('ip', '205.174.165.73', 'other', 50);

SELECT 'T11 expect ERROR 1265 verdict not in ENUM' AS test;
INSERT INTO analyst_decision (alert_id, analyst_id, verdict) VALUES (1, 1, 'maybe');

SELECT 'T12 expect OK: deleting cluster sets alert.cluster_id NULL' AS test;
DELETE FROM alert_cluster WHERE cluster_id = 1;
SELECT alert_id, cluster_id FROM alert WHERE alert_id = 3;      -- cluster_id = NULL

SELECT 'T13 expect OK: deleting user sets log_event.user_id NULL' AS test;
DELETE FROM user_account WHERE username = 'jdoe';
SELECT COUNT(*) AS events_without_user FROM log_event WHERE user_id IS NULL;   -- 1206
