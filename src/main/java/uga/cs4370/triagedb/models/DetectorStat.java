package uga.cs4370.triagedb.models;

/**
 * Precision of one detector against ground-truth labels.
 */
public class DetectorStat {

    private final String name;
    private final String type;
    private final long alerts;
    private final long maliciousEvents;
    private final long totalEvents;
    private final String precision;

    public DetectorStat(String name, String type, long alerts, long maliciousEvents, long totalEvents, String precision) {
        this.name = name;
        this.type = type;
        this.alerts = alerts;
        this.maliciousEvents = maliciousEvents;
        this.totalEvents = totalEvents;
        this.precision = precision;
    }

    public String getName() {
        return name;
    }

    public String getType() {
        return type;
    }

    public long getAlerts() {
        return alerts;
    }

    public long getMaliciousEvents() {
        return maliciousEvents;
    }

    public long getTotalEvents() {
        return totalEvents;
    }

    public String getPrecision() {
        return precision;
    }
}
