
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class Alert {

    private String type;
    private Severity severity;
    private String sourceIP;
    private String destinationIP;
    private String message;
    private LocalDateTime timestamp;

    public Alert(String type, Severity severity, String sourceIP,
                 String destinationIP, String message) {

        this.type = type;
        this.severity = severity;
        this.sourceIP = sourceIP;
        this.destinationIP = destinationIP;
        this.message = message;

        // Record when the alert is created
        this.timestamp = LocalDateTime.now();
    }

        public Alert(String type, Severity severity,
                String sourceIP, String destinationIP,
                String message, LocalDateTime timestamp) {

        this.type = type;
        this.severity = severity;
        this.sourceIP = sourceIP;
        this.destinationIP = destinationIP;
        this.message = message;
        this.timestamp = timestamp;
    }

    public String getType() {
        return type;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getSourceIP() {
        return sourceIP;
    }

    public String getDestinationIP() {
        return destinationIP;
    }

    public String getMessage() {
        return message;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void displayAlert() {

        DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

        System.out.println("Alert Type: " + type);
        System.out.println("Severity: " + severity);
        System.out.println("Source IP: " + sourceIP);
        System.out.println("Destination IP: " + destinationIP);
        System.out.println("Message: " + message);
        System.out.println("Detected At: "
                + timestamp.format(formatter));

        System.out.println("-----------------------------");
    }
}
