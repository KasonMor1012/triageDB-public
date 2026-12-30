package uga.cs4370.triagedb.models;

/** One analyst decision in the home-page activity feed. */
public class ActivityRow {

    private final String when;
    private final String analyst;
    private final String verdict;
    private final long alertId;

    public ActivityRow(String when, String analyst, String verdict, long alertId) {
        this.when = when;
        this.analyst = analyst;
        this.verdict = verdict;
        this.alertId = alertId;
    }

    public String getWhen() { return when; }
    public String getAnalyst() { return analyst; }
    public String getVerdict() { return verdict; }
    public long getAlertId() { return alertId; }
}