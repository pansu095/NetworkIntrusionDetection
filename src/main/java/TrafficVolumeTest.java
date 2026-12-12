
import java.time.Instant;

public class TrafficVolumeTest {

    public static void main(String[] args) {

        DatabaseManager.initializeDatabase();

        DetectionEngine engine = new DetectionEngine();

        String sourceIP = "192.168.1.50";

        Instant baseTime = Instant.now();

        // Generate 100 packets within 10 seconds
        for (int i = 0; i < 100; i++) {

            Instant packetTime = baseTime.plusMillis(i * 50);

            engine.processPacket(sourceIP, packetTime);
        }

        System.out.println("\nTraffic Volume Test Results:");

        engine.displayAlerts();
    }
}
