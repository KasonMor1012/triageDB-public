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

import uga.cs4370.triagedb.models.ActivityRow;
import uga.cs4370.triagedb.models.CountRow;
import uga.cs4370.triagedb.models.KpiSummary;
import uga.cs4370.triagedb.models.TableCount;

/**
 * Data for the home page (SOC overview) and the /status page (row counts).
 */
@Service
public class DashboardService {

    // Fixed list (table names cannot be bound as ? parameters, so they are never user input).
    private static final String[] TABLES = {
        "data_source", "attack_category", "host", "user_account", "analyst", "detector",
        "threat_indicator", "log_event", "indicator_match", "alert_cluster", "incident",
        "alert", "alert_event", "analyst_decision"
    };

    private final DataSource dataSource;

    @Autowired
    public DashboardService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    /** Headline numbers for the KPI tiles. */
    public KpiSummary getKpis() throws SQLException {
        final String sql = """
            SELECT
              (SELECT COUNT(*) FROM alert WHERE status <> 'closed')                                  AS open_alerts,
              (SELECT COUNT(*) FROM alert WHERE status <> 'closed' AND severity IN ('high','critical')) AS urgent_alerts,
              (SELECT COUNT(*) FROM alert WHERE status = 'new')                                       AS untriaged_alerts,
              (SELECT COUNT(*) FROM incident WHERE status <> 'closed')                                AS open_incidents,
              (SELECT COUNT(*) FROM log_event WHERE event_ts >= NOW() - INTERVAL 24 HOUR)             AS events_24h,
              (SELECT COUNT(*) FROM analyst_decision WHERE decided_at >= NOW() - INTERVAL 24 HOUR)    AS decisions_24h
            """;
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            rs.next();
            return new KpiSummary(rs.getLong("open_alerts"), rs.getLong("urgent_alerts"),
                                  rs.getLong("untriaged_alerts"), rs.getLong("open_incidents"),
                                  rs.getLong("events_24h"), rs.getLong("decisions_24h"));
        }
    }

    /** Open alerts per severity level. Every level is listed, even with 0 alerts. */
    public List<CountRow> getOpenAlertsBySeverity() throws SQLException {
        final String sql = """
            SELECT s.severity, COUNT(a.alert_id) AS n
              FROM (SELECT 'critical' AS severity, 1 AS ord UNION ALL SELECT 'high', 2
                    UNION ALL SELECT 'medium', 3 UNION ALL SELECT 'low', 4) s
              LEFT JOIN alert a ON a.severity = s.severity AND a.status <> 'closed'
             GROUP BY s.severity, s.ord
             ORDER BY s.ord
            """;
        List<String> labels = new ArrayList<>();
        List<Long> counts = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                labels.add(rs.getString("severity"));
                counts.add(rs.getLong("n"));
            }
        }
        long max = counts.stream().mapToLong(Long::longValue).max().orElse(0);
        List<CountRow> rows = new ArrayList<>();
        for (int i = 0; i < labels.size(); i++) {
            String sev = labels.get(i);
            rows.add(new CountRow(sev, "", counts.get(i), percent(counts.get(i), max), "sev-" + sev));
        }
        return rows;
    }

    /** Hosts (source or destination) that appear in the evidence of the most alerts. */
    public List<CountRow> getTopAlertHosts(int limit) throws SQLException {
        final String sql = """
            SELECT h.ip_address, h.hostname, h.is_internal,
                   COUNT(DISTINCT ae.alert_id) AS alerts
              FROM alert_event ae
              JOIN log_event e ON e.event_id = ae.event_id
              JOIN host h      ON h.host_id IN (e.src_host_id, e.dst_host_id)
             GROUP BY h.host_id, h.ip_address, h.hostname, h.is_internal
             ORDER BY alerts DESC, h.ip_address
             LIMIT ?
            """;
        List<String[]> raw = new ArrayList<>();
        List<Long> counts = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setInt(1, limit);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    String name = rs.getString("hostname");
                    boolean internal = rs.getBoolean("is_internal");
                    raw.add(new String[] {
                        name != null ? name : (internal ? "(unnamed)" : "(external)"),
                        rs.getString("ip_address"),
                        internal ? "internal" : "external" });
                    counts.add(rs.getLong("alerts"));
                }
            }
        }
        long max = counts.stream().mapToLong(Long::longValue).max().orElse(0);
        List<CountRow> rows = new ArrayList<>();
        for (int i = 0; i < raw.size(); i++) {
            String[] r = raw.get(i);
            rows.add(new CountRow(r[0], r[1], counts.get(i), percent(counts.get(i), max), "host-" + r[2]));
        }
        return rows;
    }

    /** Most recent analyst decisions, newest first. */
    public List<ActivityRow> getRecentDecisions(int limit) throws SQLException {
        final String sql = """
            SELECT TIMESTAMPDIFF(MINUTE, ad.decided_at, NOW()) AS minutes_ago,
                   an.full_name, ad.verdict, ad.alert_id
              FROM analyst_decision ad
              JOIN analyst an ON an.analyst_id = ad.analyst_id
             ORDER BY ad.decided_at DESC, ad.decision_id DESC
             LIMIT ?
            """;
        List<ActivityRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setInt(1, limit);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    rows.add(new ActivityRow(ago(rs.getLong("minutes_ago")), rs.getString("full_name"),
                                             rs.getString("verdict"), rs.getLong("alert_id")));
                }
            }
        }
        return rows;
    }

    /** Row count for every table (the /status page). */
    public List<TableCount> getTableCounts() throws SQLException {
        List<TableCount> counts = new ArrayList<>();
        try (Connection conn = dataSource.getConnection()) {
            for (String table : TABLES) {
                try (PreparedStatement pstmt = conn.prepareStatement("SELECT COUNT(*) FROM " + table);
                     ResultSet rs = pstmt.executeQuery()) {
                    rs.next();
                    counts.add(new TableCount(table, rs.getLong(1)));
                }
            }
        }
        return counts;
    }

    private static int percent(long value, long max) {
        if (max <= 0) {
            return 0;
        }
        return (int) Math.round(100.0 * value / max);
    }

    /** 4 -> "4 min ago", 130 -> "2 h ago", 3000 -> "2 d ago". */
    private static String ago(long minutes) {
        if (minutes < 1) {
            return "just now";
        } else if (minutes < 60) {
            return minutes + " min ago";
        } else if (minutes < 60 * 24) {
            return (minutes / 60) + " h ago";
        }
        return (minutes / (60 * 24)) + " d ago";
    }
}