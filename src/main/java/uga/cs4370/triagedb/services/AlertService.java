package uga.cs4370.triagedb.services;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import uga.cs4370.triagedb.models.AlertSummary;
import uga.cs4370.triagedb.models.DecisionRow;
import uga.cs4370.triagedb.models.EventRow;
import uga.cs4370.triagedb.models.Option;
import uga.cs4370.triagedb.models.TouchRow;

/**
 * Alerts: triage queue, alert details, evidence events, decisions,
 * and the "what did this account touch before the alert?" look-back.
 */
@Service
public class AlertService {

    /** Shared SELECT for one-row-per-alert listings. Callers append WHERE / ORDER BY. */
    private static final String ALERT_SELECT = """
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
          JOIN detector d       ON d.detector_id = a.detector_id
          LEFT JOIN alert_cluster c ON c.cluster_id = a.cluster_id
          LEFT JOIN incident i      ON i.incident_id = a.incident_id
        """;

    private static final String SEVERITY_ORDER =
        " ORDER BY FIELD(a.severity, 'critical', 'high', 'medium', 'low'), a.created_at";

    private final DataSource dataSource;

    @Autowired
    public AlertService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    /** Triage queue. includeClosed=false hides closed alerts. */
    public List<AlertSummary> getQueue(boolean includeClosed) throws SQLException {
        String sql = ALERT_SELECT + (includeClosed ? "" : " WHERE a.status <> 'closed'") + SEVERITY_ORDER;
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            return readAlerts(pstmt);
        }
    }

    /** The newest alerts, for the home page. */
    public List<AlertSummary> getRecentAlerts(int limit) throws SQLException {
        String sql = ALERT_SELECT + " ORDER BY a.created_at DESC, a.alert_id DESC LIMIT ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setInt(1, limit);
            return readAlerts(pstmt);
        }
    }

    /** Alerts grouped into one incident. */
    public List<AlertSummary> getAlertsForIncident(long incidentId) throws SQLException {
        String sql = ALERT_SELECT + " WHERE a.incident_id = ?" + SEVERITY_ORDER;
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setLong(1, incidentId);
            return readAlerts(pstmt);
        }
    }

    /** One alert, or null if the id does not exist. */
    public AlertSummary getAlert(long alertId) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(ALERT_SELECT + " WHERE a.alert_id = ?")) {
            pstmt.setLong(1, alertId);
            List<AlertSummary> rows = readAlerts(pstmt);
            return rows.isEmpty() ? null : rows.get(0);
        }
    }

    /** Evidence: the log events that triggered the alert. */
    public List<EventRow> getEvents(long alertId) throws SQLException {
        final String sql = """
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
             ORDER BY e.event_ts
            """;
        List<EventRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setLong(1, alertId);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    rows.add(new EventRow(
                        rs.getLong("event_id"), rs.getString("ts"),
                        rs.getString("src_ip"), nz(rs.getString("src_port")),
                        rs.getString("dst_ip"), nz(rs.getString("dst_port")),
                        rs.getString("protocol"), nz(rs.getString("service")),
                        rs.getLong("bytes_out"), rs.getLong("bytes_in"),
                        nz(rs.getString("username")), rs.getString("attack_category")));
                }
            }
        }
        return rows;
    }

    /** Decision history, newest first. */
    public List<DecisionRow> getDecisions(long alertId) throws SQLException {
        final String sql = """
            SELECT an.full_name, ad.verdict, ad.notes,
                   DATE_FORMAT(ad.decided_at, '%Y-%m-%d %H:%i:%s') AS decided_at
              FROM analyst_decision ad
              JOIN analyst an ON an.analyst_id = ad.analyst_id
             WHERE ad.alert_id = ?
             ORDER BY ad.decided_at DESC, ad.decision_id DESC
            """;
        List<DecisionRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setLong(1, alertId);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    rows.add(new DecisionRow(rs.getString("full_name"), rs.getString("verdict"),
                                             nz(rs.getString("notes")), rs.getString("decided_at")));
                }
            }
        }
        return rows;
    }

    /**
     * "What did this account touch before the alert?"
     * Destinations contacted in the N minutes ending at an account's latest evidence event.
     */
    public List<TouchRow> getAccountTouches(long alertId, int minutes) throws SQLException {
        final String sql = """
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
             ORDER BY first_seen
            """;
        List<TouchRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setLong(1, alertId);
            pstmt.setInt(2, minutes);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    String host = rs.getString("hostname");
                    rows.add(new TouchRow(
                        rs.getString("username"), rs.getString("ip_address"),
                        host == null ? "(external)" : host,
                        nz(rs.getString("dst_port")), nz(rs.getString("service")),
                        rs.getLong("flows"), rs.getString("first_seen"), rs.getString("last_seen"),
                        rs.getLong("bytes_sent")));
                }
            }
        }
        return rows;
    }

    /**
     * Records a decision and moves a 'new' alert to 'in_review'.
     * Both statements run in one transaction.
     */
    public void addDecision(long alertId, long analystId, String verdict, String notes) throws SQLException {
        final String insertSql = """
            INSERT INTO analyst_decision (alert_id, analyst_id, verdict, notes)
            VALUES (?, ?, ?, ?)
            """;
        final String statusSql = "UPDATE alert SET status = 'in_review' WHERE alert_id = ? AND status = 'new'";

        try (Connection conn = dataSource.getConnection()) {
            conn.setAutoCommit(false);
            try (PreparedStatement insert = conn.prepareStatement(insertSql);
                 PreparedStatement status = conn.prepareStatement(statusSql)) {
                insert.setLong(1, alertId);
                insert.setLong(2, analystId);
                insert.setString(3, verdict);
                if (notes == null || notes.isBlank()) {
                    insert.setNull(4, java.sql.Types.VARCHAR);
                } else {
                    insert.setString(4, notes.trim());
                }
                insert.executeUpdate();

                status.setLong(1, alertId);
                status.executeUpdate();

                conn.commit();
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            } finally {
                conn.setAutoCommit(true);
            }
        }
    }

    /** Analysts for the decision form's dropdown. (Replaced by the logged-in analyst once login exists.) */
    public List<Option> getAnalystOptions() throws SQLException {
        List<Option> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(
                 "SELECT analyst_id, full_name, tier FROM analyst ORDER BY full_name");
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                rows.add(new Option(rs.getString("analyst_id"),
                                    rs.getString("full_name") + " (tier " + rs.getInt("tier") + ")"));
            }
        }
        return rows;
    }

    private List<AlertSummary> readAlerts(PreparedStatement pstmt) throws SQLException {
        List<AlertSummary> rows = new ArrayList<>();
        try (ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                rows.add(new AlertSummary(
                    rs.getLong("alert_id"), rs.getString("detector"), rs.getString("created_at"),
                    rs.getString("score"), rs.getString("severity"), rs.getString("status"),
                    nz(rs.getString("cluster")), rs.getInt("ioc_hits"), nz(rs.getString("latest_verdict")),
                    rs.getLong("incident_id"),           // getLong returns 0 for SQL NULL
                    nz(rs.getString("incident_title"))));
            }
        }
        return rows;
    }

    /** Templates never receive null; show a dash instead. */
    static String nz(String s) {
        return s == null ? "—" : s;
    }
}
