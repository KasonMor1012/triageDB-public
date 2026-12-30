-- Apply after schema.sql. This migration preserves existing demo data.
USE triage_db;

CREATE TABLE IF NOT EXISTS ml_model (
    detector_id     SMALLINT UNSIGNED NOT NULL,
    source_id       SMALLINT UNSIGNED NOT NULL,
    feature_version VARCHAR(32) NOT NULL,
    artifact_sha256 CHAR(64) CHARACTER SET ascii NOT NULL,
    PRIMARY KEY (detector_id),
    CONSTRAINT fk_ml_model_detector FOREIGN KEY (detector_id) REFERENCES detector(detector_id),
    CONSTRAINT fk_ml_model_source FOREIGN KEY (source_id) REFERENCES data_source(source_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS ml_prediction (
    event_id     BIGINT UNSIGNED NOT NULL,
    detector_id  SMALLINT UNSIGNED NOT NULL,
    raw_score    DOUBLE NOT NULL,
    is_anomaly   BOOLEAN NOT NULL,
    scored_at    DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    alert_id     BIGINT UNSIGNED NULL,
    PRIMARY KEY (event_id, detector_id),
    UNIQUE KEY uq_ml_prediction_alert (alert_id),
    INDEX ix_ml_prediction_detector_time (detector_id, scored_at),
    CONSTRAINT fk_ml_prediction_event FOREIGN KEY (event_id) REFERENCES log_event(event_id),
    CONSTRAINT fk_ml_prediction_model FOREIGN KEY (detector_id) REFERENCES ml_model(detector_id),
    CONSTRAINT fk_ml_prediction_alert FOREIGN KEY (alert_id) REFERENCES alert(alert_id) ON DELETE SET NULL,
    CONSTRAINT ck_ml_prediction_anomaly CHECK (is_anomaly IN (0, 1))
) ENGINE=InnoDB;
