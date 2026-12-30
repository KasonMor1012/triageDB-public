-- =====================================================================
-- TriageDB : Cybersecurity Log Analyzer & Incident Triage
-- Final relational schema (ER-derived + attack_category from normalization)
-- Target: MySQL 8.0 (course Docker instance), InnoDB, utf8mb4
-- =====================================================================

DROP DATABASE IF EXISTS triage_db;
CREATE DATABASE triage_db CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
USE triage_db;

-- ---------------------------------------------------------------------
-- Lookup / reference tables
-- ---------------------------------------------------------------------

-- Dataset an event was ingested from (CICIDS2017, UNSW-NB15)
CREATE TABLE data_source (
    source_id      SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name           VARCHAR(40)  NOT NULL,
    description    VARCHAR(255),
    capture_start  DATETIME,
    capture_end    DATETIME,
    PRIMARY KEY (source_id),
    UNIQUE KEY uq_source_name (name),
    CONSTRAINT ck_source_window
        CHECK (capture_start IS NULL OR capture_end IS NULL OR capture_end >= capture_start)
);

-- Ground-truth label vocabulary.  Added from normalization:
--   attack_category -> is_malicious   (transitive dependency in log_event)
CREATE TABLE attack_category (
    category       VARCHAR(40) NOT NULL,         -- 'BENIGN', 'Normal', 'DoS Hulk', 'Exploits', ...
    is_malicious   BOOLEAN     NOT NULL,
    PRIMARY KEY (category)
);

-- ---------------------------------------------------------------------
-- Core entities
-- ---------------------------------------------------------------------

CREATE TABLE host (
    host_id        INT UNSIGNED NOT NULL AUTO_INCREMENT,
    ip_address     VARCHAR(45)  NOT NULL,        -- IPv4 or IPv6 text form
    hostname       VARCHAR(255),
    os             VARCHAR(60),
    subnet         VARCHAR(49),                  -- CIDR, e.g. 192.168.10.0/24
    is_internal    BOOLEAN      NOT NULL DEFAULT FALSE,
    criticality    TINYINT UNSIGNED NOT NULL DEFAULT 3,
    PRIMARY KEY (host_id),
    UNIQUE KEY uq_host_ip (ip_address),
    CONSTRAINT ck_host_crit CHECK (criticality BETWEEN 1 AND 5)
);

CREATE TABLE user_account (
    user_id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
    username         VARCHAR(64)  NOT NULL,
    full_name        VARCHAR(100),
    department       VARCHAR(60),
    role             VARCHAR(60),
    privilege_level  ENUM('standard','elevated','admin','service') NOT NULL DEFAULT 'standard',
    PRIMARY KEY (user_id),
    UNIQUE KEY uq_username (username)
);

CREATE TABLE analyst (
    analyst_id     SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    full_name      VARCHAR(100) NOT NULL,
    email          VARCHAR(255) NOT NULL,          -- login name
    password_hash  VARCHAR(255) NOT NULL,      -- Encoded password hash
    tier           TINYINT UNSIGNED NOT NULL DEFAULT 1,   -- SOC tier 1-3
    PRIMARY KEY (analyst_id),
    UNIQUE KEY uq_analyst_email (email),
    CONSTRAINT ck_analyst_tier CHECK (tier BETWEEN 1 AND 3)
);

-- Anomaly-detection models, correlation rules, and IOC matchers
CREATE TABLE detector (
    detector_id    SMALLINT UNSIGNED NOT NULL AUTO_INCREMENT,
    name           VARCHAR(60)  NOT NULL,
    version        VARCHAR(20)  NOT NULL,
    detector_type  ENUM('ml_anomaly','rule','ioc_match') NOT NULL,
    algorithm      VARCHAR(60),                  -- 'IsolationForest', NULL for rules
    threshold      DECIMAL(10,5),
    trained_at     DATETIME,
    PRIMARY KEY (detector_id),
    UNIQUE KEY uq_detector_name_ver (name, version)
);

CREATE TABLE threat_indicator (
    indicator_id   INT UNSIGNED NOT NULL AUTO_INCREMENT,
    ioc_type       ENUM('ip','cidr','port','domain','hash') NOT NULL,
    ioc_value      VARCHAR(255) NOT NULL,
    feed           VARCHAR(60)  NOT NULL,
    confidence     TINYINT UNSIGNED NOT NULL,    -- 0-100
    first_seen     DATETIME,
    last_seen      DATETIME,
    PRIMARY KEY (indicator_id),
    UNIQUE KEY uq_ioc (ioc_type, ioc_value),
    CONSTRAINT ck_ioc_conf   CHECK (confidence BETWEEN 0 AND 100),
    CONSTRAINT ck_ioc_window CHECK (first_seen IS NULL OR last_seen IS NULL OR last_seen >= first_seen)
);

-- One row per network flow / log record
CREATE TABLE log_event (
    event_id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    source_id        SMALLINT UNSIGNED NOT NULL,
    event_ts         DATETIME(6)  NOT NULL,
    src_host_id      INT UNSIGNED NOT NULL,
    src_port         SMALLINT UNSIGNED,          -- 0-65535
    dst_host_id      INT UNSIGNED NOT NULL,
    dst_port         SMALLINT UNSIGNED,
    protocol         VARCHAR(10)  NOT NULL,      -- tcp, udp, icmp, ...
    service          VARCHAR(20),                -- http, ssh, dns, '-' ...
    duration_s       DECIMAL(14,6),
    bytes_out        BIGINT UNSIGNED NOT NULL DEFAULT 0,
    bytes_in         BIGINT UNSIGNED NOT NULL DEFAULT 0,
    pkts_out         INT UNSIGNED NOT NULL DEFAULT 0,
    pkts_in          INT UNSIGNED NOT NULL DEFAULT 0,
    conn_state       VARCHAR(10),
    user_id          INT UNSIGNED NULL,          -- partial: not every flow is attributable
    attack_category  VARCHAR(40)  NOT NULL,      -- ground truth (evaluation only)
    PRIMARY KEY (event_id),
    CONSTRAINT fk_event_source FOREIGN KEY (source_id)   REFERENCES data_source(source_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_event_src    FOREIGN KEY (src_host_id) REFERENCES host(host_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_event_dst    FOREIGN KEY (dst_host_id) REFERENCES host(host_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_event_user   FOREIGN KEY (user_id)     REFERENCES user_account(user_id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_event_cat    FOREIGN KEY (attack_category) REFERENCES attack_category(category)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT ck_event_dur    CHECK (duration_s IS NULL OR duration_s >= 0),
    INDEX ix_event_user_ts (user_id, event_ts),      -- "what did this account touch?"
    INDEX ix_event_src_ts  (src_host_id, event_ts),
    INDEX ix_event_dst_ts  (dst_host_id, event_ts),
    INDEX ix_event_ts      (event_ts)
);

CREATE TABLE alert_cluster (
    cluster_id     INT UNSIGNED NOT NULL AUTO_INCREMENT,
    algorithm      VARCHAR(40)  NOT NULL,        -- 'HDBSCAN', 'KMeans'
    label          VARCHAR(160),                 -- e.g. 'SSH brute force from 172.16.0.1'
    created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (cluster_id)
);

CREATE TABLE incident (
    incident_id      INT UNSIGNED NOT NULL AUTO_INCREMENT,
    title            VARCHAR(200) NOT NULL,
    severity         ENUM('low','medium','high','critical') NOT NULL,
    status           ENUM('open','investigating','contained','closed') NOT NULL DEFAULT 'open',
    opened_at        DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    closed_at        DATETIME NULL,
    lead_analyst_id  SMALLINT UNSIGNED NULL,
    ai_summary       TEXT,                       -- Gemini incident timeline summary
    ai_summary_at    DATETIME,
    PRIMARY KEY (incident_id),
    CONSTRAINT fk_incident_lead FOREIGN KEY (lead_analyst_id) REFERENCES analyst(analyst_id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT ck_incident_window CHECK (closed_at IS NULL OR closed_at >= opened_at),
    CONSTRAINT ck_incident_closed CHECK ((status = 'closed') = (closed_at IS NOT NULL)),
    INDEX ix_incident_status (status, severity)
);

CREATE TABLE alert (
    alert_id       BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    detector_id    SMALLINT UNSIGNED NOT NULL,
    cluster_id     INT UNSIGNED NULL,
    incident_id    INT UNSIGNED NULL,
    created_at     DATETIME(6) NOT NULL,
    score          DECIMAL(10,5) NOT NULL,
    severity       ENUM('low','medium','high','critical') NOT NULL,
    status         ENUM('new','in_review','closed') NOT NULL DEFAULT 'new',
    PRIMARY KEY (alert_id),
    CONSTRAINT fk_alert_detector FOREIGN KEY (detector_id) REFERENCES detector(detector_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    CONSTRAINT fk_alert_cluster  FOREIGN KEY (cluster_id)  REFERENCES alert_cluster(cluster_id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    CONSTRAINT fk_alert_incident FOREIGN KEY (incident_id) REFERENCES incident(incident_id)
        ON DELETE SET NULL ON UPDATE CASCADE,
    INDEX ix_alert_queue (status, severity, created_at)
);

-- ---------------------------------------------------------------------
-- M:N relationship tables
-- ---------------------------------------------------------------------

-- TRIGGERS: LogEvent (M) -- Alert (N)
CREATE TABLE alert_event (
    alert_id   BIGINT UNSIGNED NOT NULL,
    event_id   BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (alert_id, event_id),
    CONSTRAINT fk_ae_alert FOREIGN KEY (alert_id) REFERENCES alert(alert_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_ae_event FOREIGN KEY (event_id) REFERENCES log_event(event_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,          -- keep evidence
    INDEX ix_ae_event (event_id)
);

-- MATCHES: LogEvent (M) -- ThreatIndicator (N), attribute matched_field
CREATE TABLE indicator_match (
    event_id       BIGINT UNSIGNED NOT NULL,
    indicator_id   INT UNSIGNED NOT NULL,
    matched_field  ENUM('src_ip','dst_ip','dst_port') NOT NULL,
    PRIMARY KEY (event_id, indicator_id),
    CONSTRAINT fk_im_event FOREIGN KEY (event_id) REFERENCES log_event(event_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_im_ioc   FOREIGN KEY (indicator_id) REFERENCES threat_indicator(indicator_id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    INDEX ix_im_ioc (indicator_id)
);

-- ---------------------------------------------------------------------
-- Analyst decisions (entity: an analyst may rule on the same alert many times)
-- ---------------------------------------------------------------------
CREATE TABLE analyst_decision (
    decision_id    BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    alert_id       BIGINT UNSIGNED NOT NULL,
    analyst_id     SMALLINT UNSIGNED NOT NULL,
    verdict        ENUM('true_positive','false_positive','benign_true_positive',
                        'escalate','needs_info') NOT NULL,
    notes          TEXT,
    decided_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (decision_id),
    CONSTRAINT fk_dec_alert   FOREIGN KEY (alert_id)   REFERENCES alert(alert_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,          -- audit trail
    CONSTRAINT fk_dec_analyst FOREIGN KEY (analyst_id) REFERENCES analyst(analyst_id)
        ON DELETE RESTRICT ON UPDATE CASCADE,
    INDEX ix_dec_alert (alert_id, decided_at),
    INDEX ix_dec_analyst (analyst_id, decided_at)
);
