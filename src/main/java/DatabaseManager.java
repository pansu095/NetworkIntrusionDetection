
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

public class DatabaseManager {

    private static final String DB_URL = "jdbc:sqlite:nids.db";

    public static void initializeDatabase() {

        String sql = """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT NOT NULL,
                severity TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                message TEXT,
                timestamp TEXT
            );
            """;

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            Statement statement = connection.createStatement()
        ) {

            statement.execute(sql);

            String statsSql = """
                CREATE TABLE IF NOT EXISTS packet_statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    total_packets INTEGER,
                    tcp_packets INTEGER,
                    udp_packets INTEGER,
                    icmp_packets INTEGER,
                    arp_packets INTEGER,
                    other_packets INTEGER,
                    timestamp TEXT
                );
                """;

            statement.execute(statsSql);

            System.out.println("Database initialized successfully.");

        } catch (SQLException e) {

            System.out.println("Database initialization failed.");
            e.printStackTrace();
        }
    }

    public static void saveAlert(Alert alert) {
        System.out.println("DEBUG: saveAlert() was called.");
        String sql = """
            INSERT INTO alerts
            (type, severity, source_ip, destination_ip, message, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """;

        DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            PreparedStatement statement = connection.prepareStatement(sql)
        ) {

            statement.setString(1, alert.getType());
            statement.setString(2, alert.getSeverity().toString());
            statement.setString(3, alert.getSourceIP());
            statement.setString(4, alert.getDestinationIP());
            statement.setString(5, alert.getMessage());
            statement.setString(
                6,
                alert.getTimestamp().format(formatter)
            );

            statement.executeUpdate();

            System.out.println("Alert saved to database.");

        } catch (SQLException e) {

            System.out.println("Failed to save alert.");
            e.printStackTrace();
        }
    }
    public static void displaySavedAlerts() {

        String sql = "SELECT * FROM alerts ORDER BY id";

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            Statement statement = connection.createStatement();
            ResultSet resultSet = statement.executeQuery(sql)
        ) {

            System.out.println("\n========== SAVED DATABASE ALERTS ==========");

            int count = 0;

            while (resultSet.next()) {

                count++;

                System.out.println("Alert ID: " + resultSet.getInt("id"));
                System.out.println("Alert Type: " + resultSet.getString("type"));
                System.out.println("Severity: " + resultSet.getString("severity"));
                System.out.println("Source IP: " + resultSet.getString("source_ip"));
                System.out.println("Destination IP: " + resultSet.getString("destination_ip"));
                System.out.println("Message: " + resultSet.getString("message"));
                System.out.println("Timestamp: " + resultSet.getString("timestamp"));

                System.out.println("-----------------------------");
            }

            System.out.println("Total saved alerts: " + count);

        } catch (SQLException e) {

            System.out.println("Failed to retrieve alerts.");
            e.printStackTrace();
        }
    }
    public static List<Alert> getSavedAlerts() {

        List<Alert> alerts = new ArrayList<>();

        String sql = "SELECT * FROM alerts ORDER BY id DESC";

        DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            Statement statement = connection.createStatement();
            ResultSet resultSet = statement.executeQuery(sql)
        ) {

            while (resultSet.next()) {

                Alert alert = new Alert(
                    resultSet.getString("type"),
                    Severity.valueOf(resultSet.getString("severity")),
                    resultSet.getString("source_ip"),
                    resultSet.getString("destination_ip"),
                    resultSet.getString("message"),
                    java.time.LocalDateTime.parse(
                        resultSet.getString("timestamp"), formatter
                    )
                );

                alerts.add(alert);
            }

        } catch (SQLException e) {

            System.out.println("Failed to retrieve alerts.");
            e.printStackTrace();

        }

        return alerts;
    }
    public static void savePacketStatistics(
            int total, int tcp, int udp,
            int icmp, int arp, int other) {

        String sql = """
            INSERT INTO packet_statistics
            (total_packets, tcp_packets, udp_packets,
            icmp_packets, arp_packets, other_packets, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """;

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            PreparedStatement statement = connection.prepareStatement(sql)
        ) {

            statement.setInt(1, total);
            statement.setInt(2, tcp);
            statement.setInt(3, udp);
            statement.setInt(4, icmp);
            statement.setInt(5, arp);
            statement.setInt(6, other);
            statement.setString(7, java.time.LocalDateTime.now().toString());

            statement.executeUpdate();

            System.out.println("New packet statistics saved at: "
                + java.time.LocalDateTime.now());

            System.out.println("Packet statistics saved successfully.");

        } catch (SQLException e) {

            System.out.println("Failed to save packet statistics.");
            e.printStackTrace();
        }
    }

    public static int[] getLatestPacketStatistics() {

        String sql = """
            SELECT * FROM packet_statistics
            ORDER BY id DESC LIMIT 1
            """;

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            Statement statement = connection.createStatement();
            ResultSet resultSet = statement.executeQuery(sql)
        ) {

            if (resultSet.next()) {

                return new int[] {
                    resultSet.getInt("total_packets"),
                    resultSet.getInt("tcp_packets"),
                    resultSet.getInt("udp_packets"),
                    resultSet.getInt("icmp_packets"),
                    resultSet.getInt("arp_packets"),
                    resultSet.getInt("other_packets")
                };
            }

        } catch (SQLException e) {

            System.out.println("Failed to retrieve packet statistics.");
            e.printStackTrace();
        }

        return null;
    }


    public static String getLatestPacketStatisticsTime() {

        String sql = """
            SELECT timestamp FROM packet_statistics
            ORDER BY id DESC LIMIT 1
            """;

        System.out.println("Database location: "
                + System.getProperty("user.dir"));

        try (
            Connection connection = DriverManager.getConnection(DB_URL);
            Statement statement = connection.createStatement();
            ResultSet resultSet = statement.executeQuery(sql)
        ) {

            if (resultSet.next()) {

                String timestamp = resultSet.getString("timestamp");

                System.out.println("Retrieved timestamp: " + timestamp);

                return timestamp;
            }

        } catch (SQLException e) {

            e.printStackTrace();
        }

        return "No analysis found";
    }
}
