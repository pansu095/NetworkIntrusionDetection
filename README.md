# Network Intrusion Detection System (NIDS)

A Java-based Network Intrusion Detection System that captures and analyzes network packets, identifies suspicious traffic patterns, stores security alerts, and visualizes network activity through a JavaFX dashboard.

## Features

### Network Monitoring
- **Live Packet Capture:** Captures network traffic using Pcap4J and Npcap.
- **Network Adapter Selection:** Automatically discovers available network interfaces and allows users to select their preferred Wi-Fi or Ethernet adapter.
- **Packet Analysis:** Extracts source IP, destination IP, protocol information, port numbers, and packet details.
- **Protocol Statistics:** Tracks TCP, UDP, ICMP, ARP, and other packets.
- **Offline PCAP Analysis:** Supports analysis of previously captured network traffic.

### Intrusion Detection
- **TCP Port Scan Detection:** Identifies a source contacting multiple destination ports within a defined time window.
- **Repeated TCP SYN Detection:** Detects repeated initial TCP SYN packets to the same destination port.
- **High Traffic Volume Detection:** Identifies unusually high incoming or outgoing packet volumes.
- **Alert Severity:** Assigns severity levels to detected suspicious activities.

### Database and Dashboard
- **SQLite Integration:** Stores packet statistics and security alerts.
- **JavaFX Dashboard:** Displays network statistics and traffic visualizations.
- **Alert Management:** Provides alert searching, severity filtering, and detailed alert information.
- **CSV Export:** Allows users to export security alerts.
- **Capture Controls:** Start and stop live packet capture directly from the dashboard.

### Evaluation
- Synthetic detection rule evaluation.
- Detection performance benchmarking using simulated packet events.

## Technologies Used

| Technology | Purpose |
|---|---|
| Java 21 | Core programming language |
| Maven | Build and dependency management |
| Pcap4J | Network packet capture and analysis |
| Npcap | Windows packet capture support |
| SQLite | Database for alerts and statistics |
| JavaFX | Graphical dashboard |
| Wireshark | Optional packet inspection |
| VS Code | Development environment |

## Project Architecture

```text
             Network Traffic
                    |
                    v
              Pcap4J / Npcap
                    |
                    v
              Packet Capture
                    |
                    v
               Packet Analysis
                    |
                    v
              Detection Engine
                    |
             +------+------+
             |             |
             v             v
        Security Alerts   Statistics
             |             |
             v             v
                SQLite
                   |
                   v
             JavaFX Dashboard
                   |
          +--------+--------+
          |        |        |
          v        v        v
        Charts   Alerts   CSV Export
```

## Detection Rules

| Detection Rule | Description | Severity |
|---|---|---|
| TCP Port Scan | Detects 10 unique destination ports within 10 seconds | HIGH |
| Repeated TCP SYN | Detects 20 initial SYN packets within 10 seconds | MEDIUM |
| High Traffic Volume | Detects 100 packets from a source within 10 seconds | HIGH |

These thresholds are configurable educational detection settings. Alerts indicate suspicious patterns and do not independently prove malicious activity.

## Performance Evaluation

The detection engine was benchmarked using 100,000 simulated packet events.

| Metric | Result |
|---|---:|
| Packets processed | 100,000 |
| Average throughput | Approximately 6.78 million packets/second |
| Benchmark runs | 3 |

*This measures synthetic detection-engine throughput, not real-world network capture speed.*

## Requirements

- Java Development Kit (JDK) 21
- Apache Maven
- Npcap installed on Windows
- A supported network interface
- Appropriate permissions for live packet capture

Wireshark is optional and can be used to inspect captured network traffic.

## Running the Project

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### 2. Open the project directory

```bash
cd NetworkIntrusionDetection
```

### 3. Compile the project

```bash
mvn clean compile
```

### 4. Run the JavaFX dashboard

```bash
mvn clean javafx:run
```

### 5. Start live packet capture

1. Open the JavaFX dashboard.
2. Select an available network adapter from the dropdown.
3. Click **Start Capture**.
4. Monitor the packet statistics and detected alerts.
5. Click **Stop Capture** to finish the session.
6. The captured packet statistics are saved to SQLite and the dashboard refreshes.

**Note:** Npcap must be installed for Windows packet capture. Administrator privileges may be required depending on the system configuration and Npcap settings.

### 6. Run the offline packet analyzer

```bash
mvn exec:java
```

The offline analyzer uses the configured capture file. Make sure the required PCAP/PCAPNG file is available in the expected location.

## Project Structure

```text
NetworkIntrusionDetection/
│
├── src/
│   └── main/
│       └── java/
│           ├── Alert.java
│           ├── Dashboard.java
│           ├── DatabaseManager.java
│           ├── DetectionEngine.java
│           ├── DetectionEvaluationTest.java
│           ├── DetectionTest.java
│           ├── DirectionalTrafficTest.java
│           ├── LiveCaptureService.java
│           ├── LiveCaptureTest.java
│           ├── Main.java
│           ├── PerformanceTest.java
│           ├── PortScanTest.java
│           ├── PortScanTimeWindowTest.java
│           ├── RuleEvaluationTest.java
│           ├── Severity.java
│           ├── SynDetectionTest.java
│           └── TrafficVolumeTest.java
│
├── pom.xml
├── README.md
└── .gitignore
```

## Future Improvements

- Additional intrusion detection rules.
- Improved detection accuracy and false-positive reduction.
- Configurable detection thresholds.
- More advanced network traffic analysis.
- Automated unit and integration testing.
- Enhanced reporting and visualization.

## Disclaimer

This project is intended for educational purposes and authorized network monitoring only. Detection results are heuristic indicators and should be investigated before treating them as confirmed security incidents.