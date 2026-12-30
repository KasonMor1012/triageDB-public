package uga.cs4370.triagedb.models;

/**
 * One alert as shown in the triage queue and on the alert page.
 */
public class AlertSummary {

    private final long alertId;
    private final String detector;
    private final String createdAt;
    private final String score;
    private final String severity;
    private final String status;
    private final String cluster;
    private final int iocHits;
    private final String latestVerdict;
    private final long incidentId;     // 0 = not part of an incident
    private final String incident;

    public AlertSummary(long alertId, String detector, String createdAt, String score, String severity,
                        String status, String cluster, int iocHits, String latestVerdict,
                        long incidentId, String incident) {
        this.alertId = alertId;
        this.detector = detector;
        this.createdAt = createdAt;
        this.score = score;
        this.severity = severity;
        this.status = status;
        this.cluster = cluster;
        this.iocHits = iocHits;
        this.latestVerdict = latestVerdict;
        this.incidentId = incidentId;
        this.incident = incident;
    }

    public long getAlertId() {
        return alertId;
    }

    public String getDetector() {
        return detector;
    }

    public String getCreatedAt() {
        return createdAt;
    }

    public String getScore() {
        return score;
    }

    public String getSeverity() {
        return severity;
    }

    public String getStatus() {
        return status;
    }

    public String getCluster() {
        return cluster;
    }

    public int getIocHits() {
        return iocHits;
    }

    public String getLatestVerdict() {
        return latestVerdict;
    }

    public long getIncidentId() {
        return incidentId;
    }

    public String getIncident() {
        return incident;
    }

    /** Used by templates: {{#hasIncident}} ... {{/hasIncident}} */
    public boolean getHasIncident() {
        return incidentId > 0;
    }
}
