package uga.cs4370.triagedb.models;

/**
 * One analyst decision on an alert.
 */
public class DecisionRow {

    private final String analyst;
    private final String verdict;
    private final String notes;
    private final String decidedAt;

    public DecisionRow(String analyst, String verdict, String notes, String decidedAt) {
        this.analyst = analyst;
        this.verdict = verdict;
        this.notes = notes;
        this.decidedAt = decidedAt;
    }

    public String getAnalyst() {
        return analyst;
    }

    public String getVerdict() {
        return verdict;
    }

    public String getNotes() {
        return notes;
    }

    public String getDecidedAt() {
        return decidedAt;
    }
}
