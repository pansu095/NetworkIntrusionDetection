import java.time.Instant;

public class DetectionTest {

    public static void main(String[] args) {
        DatabaseManager.initializeDatabase();
        DetectionEngine engine = new DetectionEngine();

        String sourceIP = "192.168.1.10";
        String destinationIP = "192.168.1.20";

        // TEST 1: Simulate a port scan
        System.out.println("TEST 1: PORT SCAN");
        System.out.println("-----------------------------");

        for (int port = 1; port <= 10; port++) {

            engine.processTcpPacket(
                sourceIP,
                destinationIP,
                22,
                false,
                false,
                Instant.now()
            );
        }

        // TEST 2: Simulate repeated SYN attempts
        System.out.println("\nTEST 2: REPEATED SYN ATTEMPTS");
        System.out.println("-----------------------------");

        for (int i = 1; i <= 20; i++) {

            engine.processTcpPacket(
                sourceIP,
                destinationIP,
                22,
                true,
                false,
                Instant.now()
            );
        }

        // Display generated alerts
        System.out.println("\nTEST RESULTS");
        System.out.println("=============================");
        engine.displayAlerts();
        DatabaseManager.displaySavedAlerts();
    }
}
