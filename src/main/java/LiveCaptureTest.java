
import java.time.Instant;
import java.util.List;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IcmpV6CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

public class LiveCaptureTest {

    public static void main(String[] args) throws Exception {

        // Initialize the database
        DatabaseManager.initializeDatabase();

        // Find available network interfaces
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();

        // Find the Realtek Wi-Fi adapter by description
        PcapNetworkInterface device = null;

        for (PcapNetworkInterface d : devices) {
            if (d.getDescription() != null
                    && d.getDescription().contains("Realtek RTL8852BE")) {
                device = d;
                break;
            }
        }

        if (device == null) {
            System.out.println("Wi-Fi adapter not found.");
            return;
        }

        System.out.println("Starting live NIDS...");
        System.out.println("Interface: " + device.getDescription());

        PcapHandle handle = device.openLive(
            65536,
            PromiscuousMode.PROMISCUOUS,
            10
        );

        int packetCount = 0;
        int tcpCount = 0;
        int udpCount = 0;
        int icmpCount = 0;
        int arpCount = 0;
        int otherCount = 0;


        int displayLimit = 30;

        long startTime = System.currentTimeMillis();

        System.out.println("\nCapturing live traffic for 15 seconds...\n");

        try {

            while (System.currentTimeMillis() - startTime < 15000) {

                Packet packet = handle.getNextPacket();

                if (packet == null) {
                    continue;
                }

                packetCount++;

                // Get the timestamp of the captured packet
                Instant packetTime = Instant.now();

                String sourceIP = "Unknown";
                String destinationIP = "Unknown";
                String protocol = "OTHER";
                String sourcePort = "N/A";
                String destinationPort = "N/A";

                // Check IPv4
                IpV4Packet ipv4 = packet.get(IpV4Packet.class);

                if (ipv4 != null) {
                    sourceIP = ipv4.getHeader()
                            .getSrcAddr().getHostAddress();

                    destinationIP = ipv4.getHeader()
                            .getDstAddr().getHostAddress();
                }

                // Check IPv6
                IpV6Packet ipv6 = packet.get(IpV6Packet.class);

                if (ipv6 != null) {
                    sourceIP = ipv6.getHeader()
                            .getSrcAddr().getHostAddress();

                    destinationIP = ipv6.getHeader()
                            .getDstAddr().getHostAddress();
                }

                // RULE 3: High traffic volume detection
                String localIP = "172.16.73.0";

                if (!sourceIP.equals("Unknown")
                        && !destinationIP.equals("Unknown")
                        && packetTime != null) {

                    detectionEngine.processPacket(
                        sourceIP,
                        destinationIP,
                        packetTime,
                        localIP
                    );
                }
                // Check TCP
                TcpPacket tcp = packet.get(TcpPacket.class);

                if (tcp != null) {

                    protocol = "TCP";

                    sourcePort = String.valueOf(
                        tcp.getHeader().getSrcPort().valueAsInt()
                    );

                    destinationPort = String.valueOf(
                        tcp.getHeader().getDstPort().valueAsInt()
                    );

                    if (!sourceIP.equals("Unknown")
                            && !destinationIP.equals("Unknown")
                            && packetTime != null) {

                        boolean syn = tcp.getHeader().getSyn();
                        boolean ack = tcp.getHeader().getAck();

                        int destPort = tcp.getHeader()
                                .getDstPort().valueAsInt();

                        // RULES 1 AND 2
                        detectionEngine.processTcpPacket(
                            sourceIP,
                            destinationIP,
                            destPort,
                            syn,
                            ack,
                            packetTime
                        );
                    }
                }

                // Check UDP
                UdpPacket udp = packet.get(UdpPacket.class);

                if (udp != null) {

                    protocol = "UDP";

                    sourcePort = String.valueOf(
                        udp.getHeader().getSrcPort().valueAsInt()
                    );

                    destinationPort = String.valueOf(
                        udp.getHeader().getDstPort().valueAsInt()
                    );
                }

                // Check ICMP
                if (packet.get(IcmpV4CommonPacket.class) != null) {
                    protocol = "ICMP";
                } else if (packet.get(IcmpV6CommonPacket.class) != null) {
                    protocol = "ICMPv6";
                }

                // Check ARP
                ArpPacket arp = packet.get(ArpPacket.class);

                if (arp != null) {
                    protocol = "ARP";

                    sourceIP = arp.getHeader()
                            .getSrcProtocolAddr().getHostAddress();

                    destinationIP = arp.getHeader()
                            .getDstProtocolAddr().getHostAddress();
                }

                // Update protocol statistics
                switch (protocol) {

                    case "TCP":
                        tcpCount++;
                        break;

                    case "UDP":
                        udpCount++;
                        break;

                    case "ICMP":
                    case "ICMPv6":
                        icmpCount++;
                        break;

                    case "ARP":
                        arpCount++;
                        break;

                    default:
                        otherCount++;
                }

                // Display only the first 30 packets
                if (packetCount <= displayLimit) {

                    System.out.println("Packet Number: " + packetCount);
                    System.out.println("Source IP: " + sourceIP);
                    System.out.println("Destination IP: " + destinationIP);
                    System.out.println("Protocol: " + protocol);
                    System.out.println("Source Port: " + sourcePort);
                    System.out.println("Destination Port: " + destinationPort);
                    System.out.println("Packet Length: " + packet.length()
                            + " bytes");

                    System.out.println("---------------------------------------------");
                }
            }

        } finally {
            handle.close();
        }

        // Save live capture statistics to SQLite
        DatabaseManager.savePacketStatistics(
            packetCount,
            tcpCount,
            udpCount,
            icmpCount,
            arpCount,
            otherCount
        );

        // Display detection results
        System.out.println("\n========== LIVE CAPTURE RESULTS ==========");

        System.out.println("Total packets captured: " + packetCount);
        System.out.println("TCP Packets: " + tcpCount);
        System.out.println("UDP Packets: " + udpCount);
        System.out.println("ICMP Packets: " + icmpCount);
        System.out.println("ARP Packets: " + arpCount);
        System.out.println("Other Packets: " + otherCount);

        System.out.println("\n========== SECURITY ALERTS ==========");

        detectionEngine.displayAlerts();

        System.out.println("\nLive NIDS analysis completed.");
    }

    // Reuse the existing DetectionEngine
    static DetectionEngine detectionEngine = new DetectionEngine();
}
