
import java.time.Instant;

public class PerformanceTest {

    public static void main(String[] args) {

        final int TOTAL_PACKETS = 100000;

        DetectionEngine engine = new DetectionEngine();

        String localIP = "172.16.73.0";
        String serverIP = "74.144.159.202";

        System.out.println("===== NIDS PERFORMANCE TEST =====");

        // Warm up the JVM before measuring.
        for (int i = 0; i < 10000; i++) {
            engine.processPacket(
                localIP,
                serverIP,
                Instant.now(),
                localIP
            );
        }

        // Allow the garbage collector to settle.
        System.gc();

        Runtime runtime = Runtime.getRuntime();

        long memoryBefore = runtime.totalMemory()
                - runtime.freeMemory();

        long startTime = System.nanoTime();

        Instant packetTime = Instant.now();

        for (int i = 0; i < TOTAL_PACKETS; i++) {

            engine.processPacket(
                localIP,
                serverIP,
                packetTime.plusMillis(i),
                localIP
            );
        }

        long endTime = System.nanoTime();

        long memoryAfter = runtime.totalMemory()
                - runtime.freeMemory();

        long processingTime = endTime - startTime;

        double seconds = processingTime / 1_000_000_000.0;

        double throughput = TOTAL_PACKETS / seconds;

        double memoryUsed = (memoryAfter - memoryBefore)
                / (1024.0 * 1024.0);

        System.out.println("\n========== RESULTS ==========");

        System.out.println("Packets Processed: " + TOTAL_PACKETS);

        System.out.printf(
            "Processing Time: %.3f seconds%n",
            seconds
        );

        System.out.printf(
            "Throughput: %.2f packets/second%n",
            throughput
        );

        System.out.printf(
            "Approximate Memory Change: %.2f MB%n",
            memoryUsed
        );

        System.out.println("\nGenerated Alerts: "
                + engine.getAlerts().size());

        System.out.println("=============================");
    }
}
