package uga.cs4370.triagedb.models;

/**
 * One row of the dashboard: table name and its row count.
 */
public class TableCount {

    private final String tableName;
    private final long rowCount;

    public TableCount(String tableName, long rowCount) {
        this.tableName = tableName;
        this.rowCount = rowCount;
    }

    public String getTableName() {
        return tableName;
    }

    public long getRowCount() {
        return rowCount;
    }
}
