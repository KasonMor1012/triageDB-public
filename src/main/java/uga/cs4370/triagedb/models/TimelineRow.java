package uga.cs4370.triagedb.models;

/**
 * One entry of an incident timeline (an alert or a decision).
 */
public class TimelineRow {

    private final String kind;
    private final String ts;
    private final String detail;

    public TimelineRow(String kind, String ts, String detail) {
        this.kind = kind;
        this.ts = ts;
        this.detail = detail;
    }

    public String getKind() {
        return kind;
    }

    public String getTs() {
        return ts;
    }

    public String getDetail() {
        return detail;
    }
}
