package uga.cs4370.triagedb.models;

/**
 * One log event (network flow) with resolved host IPs and account.
 */
public class EventRow {

    private final long eventId;
    private final String eventTs;
    private final String srcIp;
    private final String srcPort;
    private final String dstIp;
    private final String dstPort;
    private final String protocol;
    private final String service;
    private final long bytesOut;
    private final long bytesIn;
    private final String username;
    private final String category;

    public EventRow(long eventId, String eventTs, String srcIp, String srcPort, String dstIp, String dstPort, String protocol, String service, long bytesOut, long bytesIn, String username, String category) {
        this.eventId = eventId;
        this.eventTs = eventTs;
        this.srcIp = srcIp;
        this.srcPort = srcPort;
        this.dstIp = dstIp;
        this.dstPort = dstPort;
        this.protocol = protocol;
        this.service = service;
        this.bytesOut = bytesOut;
        this.bytesIn = bytesIn;
        this.username = username;
        this.category = category;
    }

    public long getEventId() {
        return eventId;
    }

    public String getEventTs() {
        return eventTs;
    }

    public String getSrcIp() {
        return srcIp;
    }

    public String getSrcPort() {
        return srcPort;
    }

    public String getDstIp() {
        return dstIp;
    }

    public String getDstPort() {
        return dstPort;
    }

    public String getProtocol() {
        return protocol;
    }

    public String getService() {
        return service;
    }

    public long getBytesOut() {
        return bytesOut;
    }

    public long getBytesIn() {
        return bytesIn;
    }

    public String getUsername() {
        return username;
    }

    public String getCategory() {
        return category;
    }
}
