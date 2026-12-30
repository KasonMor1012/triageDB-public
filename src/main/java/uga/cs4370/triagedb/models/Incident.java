package uga.cs4370.triagedb.models;

/**
 * One incident.
 */
public class Incident {

    private final long incidentId;
    private final String title;
    private final String severity;
    private final String status;
    private final String openedAt;
    private final String leadAnalyst;
    private final long alertCount;
    private final String aiSummary;

    public Incident(long incidentId, String title, String severity, String status, String openedAt, String leadAnalyst, long alertCount, String aiSummary) {
        this.incidentId = incidentId;
        this.title = title;
        this.severity = severity;
        this.status = status;
        this.openedAt = openedAt;
        this.leadAnalyst = leadAnalyst;
        this.alertCount = alertCount;
        this.aiSummary = aiSummary;
    }

    public long getIncidentId() {
        return incidentId;
    }

    public String getTitle() {
        return title;
    }

    public String getSeverity() {
        return severity;
    }

    public String getStatus() {
        return status;
    }

    public String getOpenedAt() {
        return openedAt;
    }

    public String getLeadAnalyst() {
        return leadAnalyst;
    }

    public long getAlertCount() {
        return alertCount;
    }

    public String getAiSummary() {
        return aiSummary;
    }
}
