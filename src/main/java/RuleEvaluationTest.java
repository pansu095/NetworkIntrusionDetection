
import java.time.Instant;

public class RuleEvaluationTest {

    private static int tp = 0;
    private static int tn = 0;
    private static int fp = 0;
    private static int fn = 0;

    public static void main(String[] args) {

        System.out.println("===== PORT SCAN EVALUATION =====");

        // Test 1: Port scan - expected detection.
        DetectionEngine engine = new DetectionEngine();
        Instant start = Instant.now();

        for (int i = 0; i < 10; i++) {
            engine.processTcpPacket(
                "192.168.1.10",
                "192.168.1.20",
                20 + i,
                true,
                false,
                start.plusMillis(i * 400)
            );
        }

        recordResult(true, !engine.getAlerts().isEmpty(),
                "Port scan within 10 seconds");

        // Test 2: Normal connections - expected no detection.
        engine = new DetectionEngine();
        start = Instant.now();

        for (int i = 0; i < 10; i++) {
            engine.processTcpPacket(
                "192.168.1.10",
                "192.168.1.20",
                20 + i,
                true,
                false,
                start.plusSeconds(i * 2L)
            );
        }

        recordResult(false, !engine.getAlerts().isEmpty(),
                "Ports contacted over a longer period");

        System.out.println("\n===== SYN ATTEMPT EVALUATION =====");

        // Test 3: Repeated SYN attempts - expected detection.
        engine = new DetectionEngine();
        start = Instant.now();

        for (int i = 0; i < 20; i++) {
            engine.processTcpPacket(
                "192.168.1.10",
                "192.168.1.20",
                22,
                true,
                false,
                start.plusMillis(i * 250)
            );
        }

        recordResult(true, !engine.getAlerts().isEmpty(),
                "Repeated SYN attempts within 10 seconds");

        // Test 4: SYN attempts spread over a longer period.
        engine = new DetectionEngine();
        start = Instant.now();

        for (int i = 0; i < 20; i++) {
            engine.processTcpPacket(
                "192.168.1.10",
                "192.168.1.20",
                22,
                true,
                false,
                start.plusSeconds(i * 2L)
            );
        }

        recordResult(false, !engine.getAlerts().isEmpty(),
                "SYN attempts spread over a longer period");

        displaySummary();
    }

    private static void recordResult(
            boolean expected,
            boolean detected,
            String testName) {

        System.out.println("\nTest: " + testName);
        System.out.println("Expected detection: " + expected);
        System.out.println("Actual detection: " + detected);

        if (expected && detected) {
            tp++;
            System.out.println("TRUE POSITIVE");
        }
        else if (!expected && !detected) {
            tn++;
            System.out.println("TRUE NEGATIVE");
        }
        else if (!expected && detected) {
            fp++;
            System.out.println("FALSE POSITIVE");
        }
        else {
            fn++;
            System.out.println("FALSE NEGATIVE");
        }
    }

    private static void displaySummary() {

        int total = tp + tn + fp + fn;

        double accuracy = (double) (tp + tn) / total * 100;

        double precision = tp + fp == 0
                ? 0 : (double) tp / (tp + fp) * 100;

        double recall = tp + fn == 0
                ? 0 : (double) tp / (tp + fn) * 100;

        System.out.println("\n========== RULE EVALUATION ==========");
        System.out.println("True Positives: " + tp);
        System.out.println("True Negatives: " + tn);
        System.out.println("False Positives: " + fp);
        System.out.println("False Negatives: " + fn);

        System.out.printf("Accuracy: %.2f%%%n", accuracy);
        System.out.printf("Precision: %.2f%%%n", precision);
        System.out.printf("Recall: %.2f%%%n", recall);
    }
}
