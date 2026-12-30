import os

import mysql.connector
from mysql.connector import errorcode

from .model import CATEGORICAL, FEATURE_VERSION, NAME, NUMERIC, rounded_score


FLOW_COLUMNS = ", ".join(f"e.{column}" for column in ("event_id", *NUMERIC, *CATEGORICAL))


def connect():
    return mysql.connector.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "33307")),
        user=os.getenv("DB_USER", "root"),
        password=os.environ["DB_PASSWORD"],
        database="triage_db",
        autocommit=True,
        connection_timeout=10,
    )


def training_rows(conn, source_id, before):
    with conn.cursor(dictionary=True) as cursor:
        cursor.execute(f"""
            SELECT {FLOW_COLUMNS}
              FROM log_event e
              JOIN attack_category ac ON ac.category = e.attack_category
             WHERE e.source_id = %s AND e.event_ts < %s AND ac.is_malicious = 0
             ORDER BY e.event_ts, e.event_id
        """, (source_id, before))
        return cursor.fetchall()


def get_model(conn, version):
    with conn.cursor(dictionary=True) as cursor:
        cursor.execute("""
            SELECT d.detector_id, d.threshold, m.source_id, m.feature_version, m.artifact_sha256
              FROM detector d
              JOIN ml_model m ON m.detector_id = d.detector_id
             WHERE d.name = %s AND d.version = %s AND d.detector_type = 'ml_anomaly'
        """, (NAME, version))
        return cursor.fetchone()


def register_model(conn, version, source_id, threshold, digest):
    conn.start_transaction()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                INSERT INTO detector (name, version, detector_type, algorithm, threshold, trained_at)
                VALUES (%s, %s, 'ml_anomaly', 'IsolationForest', %s, NOW())
            """, (NAME, version, threshold))
            detector_id = cursor.lastrowid
            cursor.execute("""
                INSERT INTO ml_model (detector_id, source_id, feature_version, artifact_sha256)
                VALUES (%s, %s, %s, %s)
            """, (detector_id, source_id, FEATURE_VERSION, digest))
        conn.commit()
        return detector_id
    except BaseException:
        conn.rollback()
        raise


def unscored_rows(conn, detector_id, source_id, batch_size):
    with conn.cursor(dictionary=True) as cursor:
        cursor.execute(f"""
            SELECT {FLOW_COLUMNS}
              FROM log_event e
             WHERE e.source_id = %s
               AND NOT EXISTS (
                   SELECT 1 FROM ml_prediction p
                    WHERE p.event_id = e.event_id AND p.detector_id = %s
               )
             ORDER BY e.event_ts, e.event_id
             LIMIT %s
        """, (source_id, detector_id, batch_size))
        return cursor.fetchall()


def save_prediction(conn, detector_id, event_id, score, is_anomaly):
    conn.start_transaction()
    try:
        with conn.cursor() as cursor:
            try:
                cursor.execute("""
                    INSERT INTO ml_prediction (event_id, detector_id, raw_score, is_anomaly)
                    VALUES (%s, %s, %s, %s)
                """, (event_id, detector_id, score, is_anomaly))
            except mysql.connector.IntegrityError as exc:
                if exc.errno != errorcode.ER_DUP_ENTRY:
                    raise
                conn.rollback()
                return False

            if is_anomaly:
                cursor.execute("""
                    INSERT INTO alert (detector_id, created_at, score, severity, status)
                    VALUES (%s, NOW(6), %s, 'medium', 'new')
                """, (detector_id, rounded_score(score)))
                alert_id = cursor.lastrowid
                cursor.execute("INSERT INTO alert_event (alert_id, event_id) VALUES (%s, %s)",
                               (alert_id, event_id))
                cursor.execute("""
                    UPDATE ml_prediction SET alert_id = %s WHERE event_id = %s AND detector_id = %s
                """, (alert_id, event_id, detector_id))
        conn.commit()
        return True
    except BaseException:
        conn.rollback()
        raise
