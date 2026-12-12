import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class DetectionEngine {

    // RULE 1: Port scan tracking
    private Map<String, Deque<PortRecord>> portTracker = new HashMap<>();
    private Set<String> portScanAlerted = new HashSet<>();

    // RULE 2: Repeated SYN tracking
    private Map<String, Deque<Instant>> synTracker = new HashMap<>();
    private Set<String> synAlerted = new HashSet<>();

    // RULE 3: Traffic volume tracking
    private Map<String, Deque<Instant>> trafficTracker = new HashMap<>();
    private Set<String> trafficAlerted = new HashSet<>();

    // Stores generated alerts
    private List<Alert> alerts = new ArrayList<>();

    // Detection thresholds
    private final int PORT_SCAN_THRESHOLD = 10;
    private final long PORT_SCAN_WINDOW_SECONDS = 10;

    private final int SYN_THRESHOLD = 20;
    private final long SYN_WINDOW_SECONDS = 10;

    private final int TRAFFIC_THRESHOLD = 100;
    private final long TRAFFIC_WINDOW_SECONDS = 10;

    // Stores destination port and packet timestamp
    private static class PortRecord {
        int port;
        Instant timestamp;

        PortRecord(int port, Instant timestamp) {
            this.port = port;
            this.timestamp = timestamp;
        }
    }

    // RULE 3: Unusual traffic volume detection
    
    public void processPacket(
            String sourceIP,
            String destinationIP,
            Instant packetTime,
            String localIP) {

        if (sourceIP == null || destinationIP == null
                || packetTime == null || localIP == null
                || sourceIP.equals("Unknown")
                || destinationIP.equals("Unknown")) {
            return;
        }

        String direction;
        String trackingKey;
        String alertSource;
        String alertDestination;

        // Outgoing: Your computer sends packets to another device.
        if (sourceIP.equals(localIP)) {
            direction = "Outgoing";
            trackingKey = "OUTGOING:" + destinationIP;
            alertSource = sourceIP;
            alertDestination = destinationIP;
        }

        // Incoming: Another device sends packets to your computer.
        else if (destinationIP.equals(localIP)) {
            direction = "Incoming";
            trackingKey = "INCOMING:" + sourceIP;
            alertSource = sourceIP;
            alertDestination = destinationIP;
        }

        // Ignore packets unrelated to your computer.
        else {
            return;
        }

        Deque<Instant> timestamps = trafficTracker.computeIfAbsent(
            trackingKey,
            key -> new ArrayDeque<>()
        );

        timestamps.addLast(packetTime);

        Instant cutoff = packetTime.minusSeconds(
            TRAFFIC_WINDOW_SECONDS
        );

        while (!timestamps.isEmpty()
                && timestamps.peekFirst().isBefore(cutoff)) {
            timestamps.removeFirst();
        }

        int packetCount = timestamps.size();

        if (packetCount >= TRAFFIC_THRESHOLD
                && !trafficAlerted.contains(trackingKey)) {

            Alert alert = new Alert(
                "High Traffic Volume",
                Severity.HIGH,
                alertSource,
                alertDestination,
                direction + " traffic: Detected " + packetCount
                + " packets within "
                + TRAFFIC_WINDOW_SECONDS + " seconds"
            );

            alerts.add(alert);
            DatabaseManager.saveAlert(alert);

            trafficAlerted.add(trackingKey);
        }
    }

    public void processPacket(String sourceIP, Instant packetTime) {

        if (sourceIP == null || packetTime == null
                || sourceIP.equals("Unknown")) {
            return;
        }

        Deque<Instant> timestamps = trafficTracker.computeIfAbsent(
            sourceIP,
            key -> new ArrayDeque<>()
        );

        timestamps.addLast(packetTime);

        Instant cutoff = packetTime.minusSeconds(
            TRAFFIC_WINDOW_SECONDS
        );

        while (!timestamps.isEmpty()
                && timestamps.peekFirst().isBefore(cutoff)) {
            timestamps.removeFirst();
        }

        int packetCount = timestamps.size();

        if (packetCount >= TRAFFIC_THRESHOLD
                && !trafficAlerted.contains(sourceIP)) {

            Alert alert = new Alert(
                "High Traffic Volume",
                Severity.HIGH,
                sourceIP,
                "Multiple",
                "Detected " + packetCount
                + " packets within "
                + TRAFFIC_WINDOW_SECONDS + " seconds"
            );

            alerts.add(alert);
            DatabaseManager.saveAlert(alert);

            trafficAlerted.add(sourceIP);
        }
    }



    // TCP detection rules
    public void processTcpPacket(
            String sourceIP,
            String destinationIP,
            int destinationPort,
            boolean syn,
            boolean ack,
            Instant packetTime) {

        if (sourceIP == null || destinationIP == null
                || packetTime == null) {
            return;
        }

        // RULE 1: Time-based port scan detection
        String connectionKey = sourceIP + " -> " + destinationIP;

        Deque<PortRecord> portRecords = portTracker.computeIfAbsent(
            connectionKey,
            key -> new ArrayDeque<>()
        );

        // Record the current destination port and timestamp
        portRecords.addLast(
            new PortRecord(destinationPort, packetTime)
        );

        // Calculate the beginning of the 10-second window
        Instant cutoff = packetTime.minusSeconds(
            PORT_SCAN_WINDOW_SECONDS
        );

        // Remove old port records
        while (!portRecords.isEmpty()
                && portRecords.peekFirst().timestamp.isBefore(cutoff)) {
            portRecords.removeFirst();
        }

        // Count unique destination ports in the current window
        Set<Integer> uniquePortSet = new HashSet<>();

        for (PortRecord record : portRecords) {
            uniquePortSet.add(record.port);
        }

        int uniquePorts = uniquePortSet.size();

        // Generate one port scan alert per connection during analysis
        if (uniquePorts >= PORT_SCAN_THRESHOLD
                && !portScanAlerted.contains(connectionKey)) {

            Alert alert = new Alert(
                "Port Scan",
                Severity.HIGH,
                sourceIP,
                destinationIP,
                "Contacted " + uniquePorts
                + " unique destination ports within "
                + PORT_SCAN_WINDOW_SECONDS + " seconds"
            );

            alerts.add(alert);
            DatabaseManager.saveAlert(alert);

            portScanAlerted.add(connectionKey);
        }

        
        // RULE 2: Time-based repeated TCP connection attempts
        if (syn && !ack) {

            String synKey = sourceIP + " -> " + destinationIP
                            + " : " + destinationPort;

            // Get or create the timestamp queue for this connection
            Deque<Instant> synTimestamps = synTracker.computeIfAbsent(
                synKey,
                key -> new ArrayDeque<>()
            );

            // Record the current SYN packet timestamp
            synTimestamps.addLast(packetTime);

            // Calculate the beginning of the 10-second window
            Instant synCutoff = packetTime.minusSeconds(
                SYN_WINDOW_SECONDS
            );

            // Remove old SYN timestamps
            while (!synTimestamps.isEmpty()
                    && synTimestamps.peekFirst().isBefore(synCutoff)) {
                synTimestamps.removeFirst();
            }

            int attempts = synTimestamps.size();

            // Generate alert if threshold is reached
            if (attempts >= SYN_THRESHOLD
                    && !synAlerted.contains(synKey)) {

                Alert alert = new Alert(
                    "Repeated Connection Attempts",
                    Severity.MEDIUM,
                    sourceIP,
                    destinationIP,
                    "Detected " + attempts
                    + " initial SYN packets to port "
                    + destinationPort
                    + " within " + SYN_WINDOW_SECONDS + " seconds"
                );

                alerts.add(alert);
                DatabaseManager.saveAlert(alert);

                synAlerted.add(synKey);
            }
        }

    }

    public void displayAlerts() {

        if (alerts.isEmpty()) {
            System.out.println("No suspicious activity detected.");
            return;
        }

        System.out.println("\n========== SECURITY ALERTS ==========");

        for (Alert alert : alerts) {
            alert.displayAlert();
        }
    }

    public List<Alert> getAlerts() {
        return alerts;
    }
}
