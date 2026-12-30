package uga.cs4370.triagedb.models;

/**
 * One host/port an account contacted before an alert (look-back query).
 */
public class TouchRow {

    private final String username;
    private final String ip;
    private final String host;
    private final String port;
    private final String service;
    private final long flows;
    private final String firstSeen;
    private final String lastSeen;
    private final long bytesSent;

    public TouchRow(String username, String ip, String host, String port, String service, long flows, String firstSeen, String lastSeen, long bytesSent) {
        this.username = username;
        this.ip = ip;
        this.host = host;
        this.port = port;
        this.service = service;
        this.flows = flows;
        this.firstSeen = firstSeen;
        this.lastSeen = lastSeen;
        this.bytesSent = bytesSent;
    }

    public String getUsername() {
        return username;
    }

    public String getIp() {
        return ip;
    }

    public String getHost() {
        return host;
    }

    public String getPort() {
        return port;
    }

    public String getService() {
        return service;
    }

    public long getFlows() {
        return flows;
    }

    public String getFirstSeen() {
        return firstSeen;
    }

    public String getLastSeen() {
        return lastSeen;
    }

    public long getBytesSent() {
        return bytesSent;
    }
}
