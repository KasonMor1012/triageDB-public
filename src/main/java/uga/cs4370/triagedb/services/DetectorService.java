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

import uga.cs4370.triagedb.models.DetectorStat;

/**
 * Detector quality measured against the ground-truth labels in attack_category.
 */
@Service
public class DetectorService {

    private final DataSource dataSource;

    @Autowired
    public DetectorService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    /**
     * Event-level precision per detector: of the events behind its alerts,
     * what fraction are truly malicious. Detectors with no alerts show 0 / "—".
     */
    public List<DetectorStat> getStats() throws SQLException {
        final String sql = """
            SELECT CONCAT(d.name, ' ', d.version) AS name, d.detector_type,
                   COUNT(DISTINCT a.alert_id)     AS alerts,
                   COALESCE(SUM(ac.is_malicious), 0) AS malicious_events,
                   COUNT(ae.event_id)             AS total_events,
                   ROUND(AVG(ac.is_malicious), 2) AS event_precision
              FROM detector d
              LEFT JOIN alert a            ON a.detector_id = d.detector_id
              LEFT JOIN alert_event ae     ON ae.alert_id = a.alert_id
              LEFT JOIN log_event e        ON e.event_id = ae.event_id
              LEFT JOIN attack_category ac ON ac.category = e.attack_category
             GROUP BY d.detector_id, d.name, d.version, d.detector_type
             ORDER BY d.name, d.version
            """;
        List<DetectorStat> rows = new ArrayList<>();
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                rows.add(new DetectorStat(
                    rs.getString("name"), rs.getString("detector_type"),
                    rs.getLong("alerts"), rs.getLong("malicious_events"), rs.getLong("total_events"),
                    AlertService.nz(rs.getString("event_precision"))));
            }
        }
        return rows;
    }
}
