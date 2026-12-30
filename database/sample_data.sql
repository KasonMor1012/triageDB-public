-- Small hand-made sample (CICIDS2017-style addressing) that exercises every table.
-- All timestamps are RELATIVE TO NOW(): the scenario always looks like it happened
-- in the last ~80 minutes, whenever this file is loaded.
USE triage_db;

-- Scenario start = 80 minutes ago. Every event/alert/decision is an offset in seconds from @t0.
SET @t0 = NOW() - INTERVAL 80 MINUTE;

INSERT INTO data_source (name, description, capture_start, capture_end) VALUES
 ('CICIDS2017', 'CIC-IDS2017 labelled flows (CICFlowMeter), replayed with shifted timestamps', @t0 - INTERVAL 1 DAY, NOW()),
 ('UNSW-NB15',  'UNSW-NB15 Argus/Bro flow records, replayed with shifted timestamps',          @t0 - INTERVAL 1 DAY, NOW());

INSERT INTO attack_category VALUES
 ('BENIGN',0),('Normal',0),('SSH-Patator',1),('PortScan',1),('DoS Hulk',1),('Exploits',1);

INSERT INTO host (ip_address, hostname, os, subnet, is_internal, criticality) VALUES
 ('192.168.10.50','web-01','Ubuntu 16.04','192.168.10.0/24',1,5),
 ('192.168.10.8', 'ws-finance-08','Windows 10','192.168.10.0/24',1,3),
 ('192.168.10.3', 'dc-01','Windows Server 2016','192.168.10.0/24',1,5),
 ('172.16.0.1',   NULL,'unknown','172.16.0.0/16',0,1),
 ('205.174.165.73',NULL,'Kali','205.174.165.0/24',0,1);

INSERT INTO user_account (username, full_name, department, role, privilege_level) VALUES
 ('jdoe','Jane Doe','Finance','Accountant','standard'),
 ('svc_backup','Backup Service',NULL,'service','service');

INSERT INTO analyst (full_name, email, password_hash, tier) VALUES
 ('Ana Lyst','ana@soc.example','$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5BWX4Z2Qw0V1dXnF8v4aW6zJ3kCbe',1),
 ('Sam Tier','sam@soc.example','$2a$10$Q8m3Jw1x6y5uX2nV9pL0eO1c7Zb4Rk2Tq6Yh8Wd3Fg5Js9Lm1Np0a',2);

INSERT INTO detector (name, version, detector_type, algorithm, threshold, trained_at) VALUES
 ('iforest-flows','1.0','ml_anomaly','IsolationForest',0.62, @t0 - INTERVAL 7 DAY),
 ('ssh-bruteforce','1.0','rule',NULL,NULL,NULL),
 ('ioc-ip-match','1.0','ioc_match',NULL,NULL,NULL);

INSERT INTO threat_indicator (ioc_type, ioc_value, feed, confidence, first_seen, last_seen) VALUES
 ('ip','205.174.165.73','internal-blocklist',90, @t0 - INTERVAL 30 DAY, @t0),
 ('port','4444','metasploit-defaults',40,NULL,NULL);

-- Events: jdoe on ws-finance-08 touches dc-01 and web-01, then sends 9.8 MB to the attacker;
-- a little later 172.16.0.1 brute-forces SSH on web-01.
INSERT INTO log_event (source_id,event_ts,src_host_id,src_port,dst_host_id,dst_port,protocol,service,
                       duration_s,bytes_out,bytes_in,pkts_out,pkts_in,conn_state,user_id,attack_category) VALUES
 (1, TIMESTAMPADD(SECOND,   60, @t0), 2,51000,3,445, 'tcp','smb', 1.2, 4200, 9000, 12, 15,'SF',1,'BENIGN'),       -- t0+01:00
 (1, TIMESTAMPADD(SECOND,  310, @t0), 2,51010,1,80,  'tcp','http',0.4, 800, 52000, 6, 40,'SF',1,'BENIGN'),       -- t0+05:10
 (1, TIMESTAMPADD(SECOND, 1233, @t0), 2,51022,5,4444,'tcp','-', 300, 9800000, 1200, 7000, 20,'SF',1,'BENIGN'),   -- t0+20:33
 (1, TIMESTAMPADD(SECOND, 1800, @t0), 4,40000,1,22,  'tcp','ssh', 2.0, 3000, 2500, 20, 18,'REJ',NULL,'SSH-Patator'), -- t0+30:00
 (1, TIMESTAMPADD(SECOND, 1802, @t0), 4,40002,1,22,  'tcp','ssh', 2.1, 3100, 2500, 21, 18,'REJ',NULL,'SSH-Patator'), -- t0+30:02
 (2, @t0 - INTERVAL 1 DAY,            4,1043,1,80,   'tcp','http',0.1, 500, 300, 4, 3,'FIN',NULL,'Exploits');     -- yesterday

INSERT INTO indicator_match VALUES (3,1,'dst_ip'),(3,2,'dst_port');

INSERT INTO alert_cluster (algorithm, label, created_at) VALUES
 ('HDBSCAN','SSH brute force from 172.16.0.1', TIMESTAMPADD(SECOND, 1860, @t0));             -- t0+31:00

INSERT INTO incident (title, severity, status, opened_at, lead_analyst_id) VALUES
 ('Possible exfiltration from ws-finance-08','high','investigating', TIMESTAMPADD(SECOND, 1800, @t0), 2);  -- t0+30:00

INSERT INTO alert (detector_id, cluster_id, incident_id, created_at, score, severity, status) VALUES
 (1, NULL, 1, TIMESTAMPADD(SECOND, 1560, @t0), 0.91, 'high','in_review'),   -- #1 iforest on event 3, t0+26:00
 (3, NULL, 1, TIMESTAMPADD(SECOND, 1240, @t0), 1.00, 'high','in_review'),   -- #2 IOC hit on event 3, t0+20:40
 (2, 1,  NULL,TIMESTAMPADD(SECOND, 1805, @t0), 0.75, 'medium','new');       -- #3 brute force, events 4,5, t0+30:05

INSERT INTO alert_event VALUES (1,3),(2,3),(3,4),(3,5);

INSERT INTO analyst_decision (alert_id, analyst_id, verdict, notes, decided_at) VALUES
 (1,1,'escalate','Large outbound to known-bad IP on 4444', TIMESTAMPADD(SECOND, 2400, @t0)),  -- t0+40:00
 (1,2,'true_positive','Confirmed; host isolated',          TIMESTAMPADD(SECOND, 4500, @t0)),  -- t0+75:00
 (2,2,'true_positive',NULL,                                TIMESTAMPADD(SECOND, 4560, @t0));  -- t0+76:00