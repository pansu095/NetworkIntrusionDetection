
import java.time.Instant;

public class PortScanTimeWindowTest {

    public static void main(String[] args) {

        DatabaseManager.initializeDatabase();

        DetectionEngine engine = new DetectionEngine();

        String sourceIP = "192.168.1.10";
        String destinationIP = "192.168.1.20";

        Instant baseTime = Instant.now();

        // Send packets to 10 different ports,
        // with a 2-second gap between each packet.
        for (int i = 0; i < 10; i++) {

            int destinationPort = 20 + i;

            Instant packetTime = baseTime.plusSeconds(i * 2);

            engine.processTcpPacket(
                sourceIP,
                destinationIP,
                destinationPort,
                false,
                false,
                packetTime
            );
        }

        System.out.println("\nPort Scan Time Window Test:");

        engine.displayAlerts();
    }
}
