
import java.time.Instant;

public class DetectionEvaluationTest {

    private static final String LOCAL_IP = "172.16.73.0";
    private static final String SERVER_IP = "74.144.159.202";

    private static int truePositive = 0;
    private static int trueNegative = 0;
    private static int falsePositive = 0;
    private static int falseNegative = 0;

    public static void main(String[] args) {

        DatabaseManager.initializeDatabase();

        System.out.println("===== NIDS DETECTION EVALUATION =====");

        // Test 1: Suspicious high-volume traffic.
        boolean detected = runTrafficTest(100, 50);

        recordResult(true, detected, "Suspicious high-volume traffic");

        // Test 2: Normal low-volume traffic.
        detected = runTrafficTest(20, 50);

        recordResult(false, detected, "Normal low-volume traffic");

        // Test 3: Benign bulk transfer.
        detected = runTrafficTest(100, 50);

        recordResult(false, detected, "Benign high-volume transfer");

        // Test 4: Suspicious traffic below threshold.
        detected = runTrafficTest(50, 50);

        recordResult(true, detected, "Suspicious traffic below threshold");

        displayResults();
    }

    private static boolean runTrafficTest(
            int packetCount, int intervalMillis) {

        DetectionEngine engine = new DetectionEngine();

        Instant startTime = Instant.now();

        for (int i = 0; i < packetCount; i++) {

            Instant packetTime = startTime.plusMillis(
                (long) i * intervalMillis
            );

            engine.processPacket(
                LOCAL_IP,
                SERVER_IP,
                packetTime,
                LOCAL_IP
            );
        }

        return !engine.getAlerts().isEmpty();
    }

    private static void recordResult(
            boolean suspicious,
            boolean detected,
            String testName) {

        System.out.println("\nTest: " + testName);
        System.out.println("Expected suspicious: " + suspicious);
        System.out.println("Alert generated: " + detected);

        if (suspicious && detected) {
            truePositive++;
            System.out.println("Result: TRUE POSITIVE");
        }
        else if (!suspicious && !detected) {
            trueNegative++;
            System.out.println("Result: TRUE NEGATIVE");
        }
        else if (!suspicious && detected) {
            falsePositive++;
            System.out.println("Result: FALSE POSITIVE");
        }
        else {
            falseNegative++;
            System.out.println("Result: FALSE NEGATIVE");
        }
    }

    private static void displayResults() {

        int total = truePositive + trueNegative
                + falsePositive + falseNegative;

        double accuracy = (double) (truePositive + trueNegative)
                / total * 100;

        double precision = truePositive + falsePositive == 0
                ? 0
                : (double) truePositive
                / (truePositive + falsePositive) * 100;

        double recall = truePositive + falseNegative == 0
                ? 0
                : (double) truePositive
                / (truePositive + falseNegative) * 100;

        System.out.println("\n========== EVALUATION SUMMARY ==========");

        System.out.println("True Positives: " + truePositive);
        System.out.println("True Negatives: " + trueNegative);
        System.out.println("False Positives: " + falsePositive);
        System.out.println("False Negatives: " + falseNegative);

        System.out.printf("Accuracy: %.2f%%%n", accuracy);
        System.out.printf("Precision: %.2f%%%n", precision);
        System.out.printf("Recall: %.2f%%%n", recall);

        System.out.println("Total Tests: " + total);
    }
}
