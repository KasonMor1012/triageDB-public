package uga.cs4370.triagedb.models;

/** Headline numbers for the home page. */
public class KpiSummary {

    private final long openAlerts;
    private final long urgentAlerts;
    private final long untriagedAlerts;
    private final long openIncidents;
    private final long events24h;
    private final long decisions24h;

    public KpiSummary(long openAlerts, long urgentAlerts, long untriagedAlerts,
                      long openIncidents, long events24h, long decisions24h) {
        this.openAlerts = openAlerts;
        this.urgentAlerts = urgentAlerts;
        this.untriagedAlerts = untriagedAlerts;
        this.openIncidents = openIncidents;
        this.events24h = events24h;
        this.decisions24h = decisions24h;
    }

    public long getOpenAlerts() { return openAlerts; }
    public long getUrgentAlerts() { return urgentAlerts; }
    public long getUntriagedAlerts() { return untriagedAlerts; }
    public long getOpenIncidents() { return openIncidents; }
    public long getEvents24h() { return events24h; }
    public long getDecisions24h() { return decisions24h; }
}