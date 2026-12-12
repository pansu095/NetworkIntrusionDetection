
import java.time.Instant;

public class PortScanTest {

    public static void main(String[] args) {

        DatabaseManager.initializeDatabase();

        DetectionEngine engine = new DetectionEngine();

        String sourceIP = "192.168.1.10";
        String destinationIP = "192.168.1.20";

        Instant baseTime = Instant.now();

        // Send packets to 10 different destination ports
        for (int i = 0; i < 10; i++) {

            int destinationPort = 20 + i;

            Instant packetTime = baseTime.plusMillis(i * 500);

            engine.processTcpPacket(
                sourceIP,
                destinationIP,
                destinationPort,
                false,
                false,
                packetTime
            );
        }

        System.out.println("\nPort Scan Test Results:");

        engine.displayAlerts();
    }
}
