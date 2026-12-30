import argparse
from datetime import timedelta

from mysql.connector import Error

from .db import connect, get_model


ALGORITHM = "flow-window-v1"
WINDOW = timedelta(minutes=5)


def cluster_candidates(conn, detector_id, source_id):
    # A flow-model alert has one prediction and its triggering flow as evidence.
    with conn.cursor(dictionary=True) as cursor:
        cursor.execute("""
            SELECT a.alert_id, e.src_host_id, h.ip_address, e.service, e.event_ts
              FROM ml_prediction p
              JOIN alert a ON a.alert_id = p.alert_id AND a.detector_id = p.detector_id
              JOIN alert_event ae ON ae.alert_id = a.alert_id AND ae.event_id = p.event_id
              JOIN log_event e ON e.event_id = ae.event_id
              JOIN host h ON h.host_id = e.src_host_id
             WHERE p.detector_id = %s AND e.source_id = %s AND a.cluster_id IS NULL
             ORDER BY e.event_ts, a.alert_id
        """, (detector_id, source_id))
        return cursor.fetchall()


def related_groups(rows):
    """Group chronological rows by host and service in windows anchored at the first alert."""
    active = {}
    for row in rows:
        service = (row["service"] or "").strip().lower()
        if service in ("", "-"):
            continue
        key = (row["src_host_id"], service)
        first_ts, ip, alert_ids = active.get(key, (row["event_ts"], row["ip_address"], []))
        if row["event_ts"] - first_ts > WINDOW:
            if len(alert_ids) >= 2:
                yield service, ip, first_ts, alert_ids
            first_ts, alert_ids = row["event_ts"], []
        alert_ids.append(row["alert_id"])
        active[key] = (first_ts, ip, alert_ids)

    for (_, service), (first_ts, ip, alert_ids) in active.items():
        if len(alert_ids) >= 2:
            yield service, ip, first_ts, alert_ids


def save_group(conn, detector_id, label, alert_ids):
    conn.start_transaction()
    try:
        with conn.cursor() as cursor:
            cursor.execute("INSERT INTO alert_cluster (algorithm, label) VALUES (%s, %s)",
                           (ALGORITHM, label))
            cluster_id = cursor.lastrowid
            placeholders = ", ".join(["%s"] * len(alert_ids))
            cursor.execute(f"""
                UPDATE alert SET cluster_id = %s
                 WHERE detector_id = %s AND cluster_id IS NULL AND alert_id IN ({placeholders})
            """, (cluster_id, detector_id, *alert_ids))
            if cursor.rowcount != len(alert_ids):
                # A competing run or analyst changed a member after we read the candidates.
                conn.rollback()
                return False
        conn.commit()
        return True
    except BaseException:
        conn.rollback()
        raise


def main():
    parser = argparse.ArgumentParser(description="Group related unclustered flow-model alerts")
    parser.add_argument("--version", required=True, help="Registered detector version")
    args = parser.parse_args()

    clusters = assigned = conflicts = 0
    try:
        with connect() as conn:
            detector = get_model(conn, args.version)
            if detector is None:
                raise ValueError("No trained model is registered for this detector version")
            detector_id = detector["detector_id"]
            candidates = cluster_candidates(conn, detector_id, detector["source_id"])
            for service, ip, first_ts, alert_ids in related_groups(candidates):
                label = f"Similar {service.upper()} activity from {ip} ({first_ts:%Y-%m-%d %H:%M:%S})"
                if save_group(conn, detector_id, label, alert_ids):
                    clusters += 1
                    assigned += len(alert_ids)
                else:
                    conflicts += 1
    except (Error, KeyError, ValueError) as exc:
        parser.exit(1, f"Clustering stopped after saving {clusters} clusters: {exc}\n")

    print(f"Created {clusters} clusters and grouped {assigned} alerts for version {args.version}")
    if conflicts:
        print(f"Skipped {conflicts} groups whose members changed during this run")


if __name__ == "__main__":
    main()
