
import java.time.Instant;

public class DirectionalTrafficTest {

    public static void main(String[] args) {

        DatabaseManager.initializeDatabase();

        DetectionEngine detectionEngine = new DetectionEngine();

        String localIP = "172.16.73.0";
        String serverIP = "74.144.159.202";
        String remoteIP = "192.168.1.50";

        Instant startTime = Instant.now();

        System.out.println("Starting directional traffic test...");

        for (int i = 0; i < 100; i++) {

            Instant packetTime = startTime.plusMillis(i * 50);

            // Simulate outgoing traffic.
            detectionEngine.processPacket(
                localIP,
                serverIP,
                packetTime,
                localIP
            );

            // Simulate incoming traffic.
            detectionEngine.processPacket(
                remoteIP,
                localIP,
                packetTime,
                localIP
            );
        }

        System.out.println("\nTest completed.");

        System.out.println("\nGenerated Alerts:");

        detectionEngine.displayAlerts();
    }
}
