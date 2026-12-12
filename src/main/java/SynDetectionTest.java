
import java.time.Instant;

public class SynDetectionTest {

    public static void main(String[] args) {

        DatabaseManager.initializeDatabase();

        DetectionEngine engine = new DetectionEngine();

        String sourceIP = "192.168.1.10";
        String destinationIP = "192.168.1.20";

        Instant baseTime = Instant.now();

        // Send 20 initial SYN packets within 5 seconds
        for (int i = 0; i < 20; i++) {

            Instant packetTime = baseTime.plusMillis(i * 250);

            engine.processTcpPacket(
                sourceIP,
                destinationIP,
                22,
                true,
                false,
                packetTime
            );
        }

        System.out.println("\nRepeated SYN Detection Test:");

        engine.displayAlerts();
    }
}
