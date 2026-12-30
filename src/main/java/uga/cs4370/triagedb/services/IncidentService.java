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

import uga.cs4370.triagedb.models.Incident;
import uga.cs4370.triagedb.models.TimelineRow;

/**
 * Incidents and their timelines (the timeline rows are what will later be sent to Gemini).
 */
@Service
public class IncidentService {

    private static final String INCIDENT_SELECT = """
        SELECT i.incident_id, i.title, i.severity, i.status,
               DATE_FORMAT(i.opened_at, '%Y-%m-%d %H:%i:%s') AS opened_at,
               an.full_name AS lead_analyst,
               (SELECT COUNT(*) FROM alert a WHERE a.incident_id = i.incident_id) AS alert_count,
               i.ai_summary
          FROM incident i
          LEFT JOIN analyst an ON an.analyst_id = i.lead_analyst_id
        """;

    private final DataSource dataSource;

    @Autowired
    public IncidentService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public List<Incident> getIncidents() throws SQLException {
        String sql = INCIDENT_SELECT
            + " ORDER BY FIELD(i.status, 'open', 'investigating', 'contained', 'closed'), i.opened_at DESC";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            return readIncidents(pstmt);
        }
    }

    /** One incident, or null if the id does not exist. */
    public Incident getIncident(long incidentId) throws SQLException {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(INCIDENT_SELECT + " WHERE i.incident_id = ?")) {
            pstmt.setLong(1, incidentId);
            List<Incident> rows = readIncidents(pstmt);
            return rows.isEmpty() ? null : rows.get(0);
        }
    }

    /** Alerts and analyst decisions for the incident, in time order. */
    public List<TimelineRow> getTimeline(long incidentId) throws SQLException {
        final String sql = """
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
             ORDER BY sort_ts
            """;
        List<TimelineRow> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setLong(1, incidentId);
            pstmt.setLong(2, incidentId);
            try (ResultSet rs = pstmt.executeQuery()) {
                while (rs.next()) {
                    String ts = rs.getString("sort_ts");
                    // Trim fractional seconds ("2017-07-04 09:26:00.000000" -> "2017-07-04 09:26:00")
                    if (ts != null && ts.length() > 19) {
                        ts = ts.substring(0, 19);
                    }
                    rows.add(new TimelineRow(rs.getString("kind"), ts, rs.getString("detail")));
                }
            }
        }
        return rows;
    }

    private List<Incident> readIncidents(PreparedStatement pstmt) throws SQLException {
        List<Incident> rows = new ArrayList<>();
        try (ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                String summary = rs.getString("ai_summary");
                rows.add(new Incident(
                    rs.getLong("incident_id"), rs.getString("title"), rs.getString("severity"),
                    rs.getString("status"), rs.getString("opened_at"),
                    AlertService.nz(rs.getString("lead_analyst")), rs.getLong("alert_count"),
                    summary == null ? "No summary generated yet." : summary));
            }
        }
        return rows;
    }

    public boolean deleteIncident(long incidentId) throws SQLException {
        try (Connection conn = dataSource.getConnection()) {
            conn.setAutoCommit(false);
            try (PreparedStatement unlink = conn.prepareStatement(
                    "UPDATE alert SET incident_id = NULL WHERE incident_id = ?");
                PreparedStatement del = conn.prepareStatement(
                    "DELETE FROM incident WHERE incident_id = ?")) {
                unlink.setLong(1, incidentId);
                unlink.executeUpdate();
                del.setLong(1, incidentId);
                boolean deleted = del.executeUpdate() > 0;
                conn.commit();
                return deleted;
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        }
    }

    public boolean updateStatus(long incidentId, String status) throws SQLException {
        // closed_at is set exactly when status = 'closed' (CHECK ck_incident_closed)
        String sql = """
            UPDATE incident
               SET status = ?,
                   closed_at = CASE WHEN ? = 'closed' THEN COALESCE(closed_at, NOW()) ELSE NULL END
             WHERE incident_id = ?
            """;
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setString(1, status);
            pstmt.setString(2, status);
            pstmt.setLong(3, incidentId);
            return pstmt.executeUpdate() > 0;
        }
    }

    /** Prompt built from the incident and its timeline (now including status changes), or null if the id is unknown. */
    public String buildSummaryPrompt(long incidentId) throws SQLException {
        Incident incident = getIncident(incidentId);
        if (incident == null) {
            return null;
        }
        List<TimelineRow> timeline = getTimeline(incidentId);
        int from = Math.max(0, timeline.size() - 60);   // keep the prompt small

        StringBuilder sb = new StringBuilder();
        sb.append("You are a SOC analyst assistant. In 4 to 6 sentences, summarize this security ")
        .append("incident for a manager: what happened, how severe it is, its current status, ")
        .append("and the recommended next step. Use only the facts below.\n\n")
        .append("Title: ").append(incident.getTitle()).append('\n')
        .append("Severity: ").append(incident.getSeverity()).append('\n')
        .append("Status: ").append(incident.getStatus()).append("\n\nTimeline:\n");
        for (TimelineRow row : timeline.subList(from, timeline.size())) {
            sb.append("- ").append(row.getTs()).append(" [").append(row.getKind()).append("] ")
            .append(row.getDetail()).append('\n');
        }
        return sb.toString();
    }

    /** True if a summary is already saved for this incident. */
    public boolean hasAiSummary(long incidentId) throws SQLException {
        String sql = "SELECT ai_summary IS NOT NULL AND ai_summary <> '' FROM incident WHERE incident_id = ?";
        try (Connection conn = dataSource.getConnection();
            PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setLong(1, incidentId);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next() && rs.getBoolean(1);
            }
        }
    }

    /** Saves the generated summary. */
    public void saveAiSummary(long incidentId, String summary) throws SQLException {
        String sql = "UPDATE incident SET ai_summary = ?, ai_summary_at = NOW() WHERE incident_id = ?";
        try (Connection conn = dataSource.getConnection();
            PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setString(1, summary);
            pstmt.setLong(2, incidentId);
            pstmt.executeUpdate();
        }
    }
}
