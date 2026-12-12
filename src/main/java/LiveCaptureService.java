
import java.time.Instant;
import java.util.function.Consumer;

import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IcmpV6CommonPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV6Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;

public class LiveCaptureService {

    private volatile boolean stopRequested = false;
    private volatile boolean capturing = false;

    private final String localIP = "172.16.73.0";

    private final Consumer<String> statusCallback;
    private final Consumer<CaptureStats> finishedCallback;

    private final DetectionEngine detectionEngine =
        new DetectionEngine();

    private final PcapNetworkInterface selectedDevice;
    private PcapHandle handle;

    private volatile int packetCount = 0;
    private volatile int tcpCount = 0;
    private volatile int udpCount = 0;
    private volatile int icmpCount = 0;
    private volatile int arpCount = 0;
    private volatile int otherCount = 0;

    public LiveCaptureService(
            PcapNetworkInterface selectedDevice,
            Consumer<String> statusCallback,
            Consumer<CaptureStats> finishedCallback) {

        this.selectedDevice = selectedDevice;
        this.statusCallback = statusCallback;
        this.finishedCallback = finishedCallback;
    }

    // ================= START CAPTURE =================

    public void startCapture() {

        if (capturing) {
            return;
        }

        stopRequested = false;
        capturing = true;

        Thread captureThread = new Thread(
            this::capturePackets,
            "NIDS-Live-Capture"
        );

        captureThread.setDaemon(true);
        captureThread.start();
    }

    // ================= STOP CAPTURE =================

    public void stopCapture() {
        stopRequested = true;
    }

    public boolean isCapturing() {
        return capturing;
    }


    // ================= CAPTURE PACKETS =================

    private void capturePackets() {

        boolean captureStarted = false;

        try {

            DatabaseManager.initializeDatabase();

            statusCallback.accept("Opening selected network adapter...");

            PcapNetworkInterface device = selectedDevice;

            if (device == null) {
                throw new Exception("No network adapter selected.");
            }

            statusCallback.accept("Opening network adapter...");

            handle = device.openLive(
                65536,
                PromiscuousMode.PROMISCUOUS,
                10
            );

            captureStarted = true;

            statusCallback.accept("Live capture running");

            while (!stopRequested) {

                Packet packet = handle.getNextPacket();

                if (packet == null) {
                    continue;
                }

                packetCount++;


                Instant packetTime = Instant.now();

                String sourceIP = "Unknown";
                String destinationIP = "Unknown";
                String protocol = "OTHER";

                // IPv4
                IpV4Packet ipv4 =
                    packet.get(IpV4Packet.class);

                if (ipv4 != null) {

                    sourceIP = ipv4.getHeader()
                        .getSrcAddr().getHostAddress();

                    destinationIP = ipv4.getHeader()
                        .getDstAddr().getHostAddress();
                }

                // IPv6
                IpV6Packet ipv6 =
                    packet.get(IpV6Packet.class);

                if (ipv6 != null) {

                    sourceIP = ipv6.getHeader()
                        .getSrcAddr().getHostAddress();

                    destinationIP = ipv6.getHeader()
                        .getDstAddr().getHostAddress();
                }

                // High traffic volume detection
                if (!sourceIP.equals("Unknown")
                        && !destinationIP.equals("Unknown")) {

                    detectionEngine.processPacket(
                        sourceIP,
                        destinationIP,
                        packetTime,
                        localIP
                    );
                }

                // TCP
                TcpPacket tcp =
                    packet.get(TcpPacket.class);

                if (tcp != null) {

                    protocol = "TCP";

                    if (!sourceIP.equals("Unknown")
                            && !destinationIP.equals("Unknown")) {

                        boolean syn = tcp.getHeader().getSyn();
                        boolean ack = tcp.getHeader().getAck();

                        int destinationPort =
                            tcp.getHeader().getDstPort()
                                .valueAsInt();

                        detectionEngine.processTcpPacket(
                            sourceIP,
                            destinationIP,
                            destinationPort,
                            syn,
                            ack,
                            packetTime
                        );
                    }
                }

                // UDP
                UdpPacket udp =
                    packet.get(UdpPacket.class);

                if (udp != null) {
                    protocol = "UDP";
                }

                // ICMP
                if (packet.get(IcmpV4CommonPacket.class) != null
                        || packet.get(IcmpV6CommonPacket.class) != null) {

                    protocol = "ICMP";
                }

                // ARP
                ArpPacket arp =
                    packet.get(ArpPacket.class);

                if (arp != null) {
                    protocol = "ARP";
                }

                // Update protocol counts
                switch (protocol) {

                    case "TCP":
                        tcpCount++;
                        break;

                    case "UDP":
                        udpCount++;
                        break;

                    case "ICMP":
                        icmpCount++;
                        break;

                    case "ARP":
                        arpCount++;
                        break;

                    default:
                        otherCount++;
                }
            }

        } catch (Exception e) {

            statusCallback.accept(
                "Capture error: " + e.getMessage()
            );

            e.printStackTrace();

        } finally {

            if (handle != null) {
                handle.close();
            }

            if (captureStarted) {
                DatabaseManager.savePacketStatistics(
                    packetCount,
                    tcpCount,
                    udpCount,
                    icmpCount,
                    arpCount,
                    otherCount
                );
            }

            capturing = false;

            CaptureStats stats = new CaptureStats(
                packetCount,
                tcpCount,
                udpCount,
                icmpCount,
                arpCount,
                otherCount
            );

            finishedCallback.accept(stats);

            if (captureStarted) {
                statusCallback.accept("Capture stopped");
            }
        }
    }

    // ================= CAPTURE STATISTICS =================

    public static class CaptureStats {

        private final int total;
        private final int tcp;
        private final int udp;
        private final int icmp;
        private final int arp;
        private final int other;

        public CaptureStats(
                int total,
                int tcp,
                int udp,
                int icmp,
                int arp,
                int other) {

            this.total = total;
            this.tcp = tcp;
            this.udp = udp;
            this.icmp = icmp;
            this.arp = arp;
            this.other = other;
        }

        public int getTotal() {
            return total;
        }

        public int getTcp() {
            return tcp;
        }

        public int getUdp() {
            return udp;
        }

        public int getIcmp() {
            return icmp;
        }

        public int getArp() {
            return arp;
        }

        public int getOther() {
            return other;
        }
    }
}
