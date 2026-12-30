package uga.cs4370.triagedb.models;

/** A labelled count with a bar width (0-100) for simple CSS bar charts. */
public class CountRow {

    private final String label;
    private final String detail;
    private final long count;
    private final int percent;
    private final String cssClass;

    public CountRow(String label, String detail, long count, int percent, String cssClass) {
        this.label = label;
        this.detail = detail;
        this.count = count;
        this.percent = percent;
        this.cssClass = cssClass;
    }

    public String getLabel() { return label; }
    public String getDetail() { return detail; }
    public long getCount() { return count; }
    public int getPercent() { return percent; }
    public String getCssClass() { return cssClass; }
}