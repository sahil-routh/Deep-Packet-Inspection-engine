package com.sahil.dpi.parser;

import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.IpNumber;

public class PacketParser {

    public static PacketInfo parse(Packet packet) {

        PacketInfo info = new PacketInfo();

        // Check if packet contains IPv4
        IpV4Packet ipPacket = packet.get(IpV4Packet.class);

        if (ipPacket == null) {
            return null;
        }

        info.sourceIP = ipPacket.getHeader().getSrcAddr().getHostAddress();
        info.destinationIP = ipPacket.getHeader().getDstAddr().getHostAddress();

        IpNumber protocol = ipPacket.getHeader().getProtocol();

        if (protocol.equals(IpNumber.TCP)) {

            TcpPacket tcpPacket = packet.get(TcpPacket.class);

            info.protocol = "TCP";

            if (tcpPacket != null) {
                info.sourcePort = tcpPacket.getHeader().getSrcPort().valueAsInt();
                info.destinationPort = tcpPacket.getHeader().getDstPort().valueAsInt();
            }

        } else if (protocol.equals(IpNumber.UDP)) {

            UdpPacket udpPacket = packet.get(UdpPacket.class);

            info.protocol = "UDP";

            if (udpPacket != null) {
                info.sourcePort = udpPacket.getHeader().getSrcPort().valueAsInt();
                info.destinationPort = udpPacket.getHeader().getDstPort().valueAsInt();
            }
        }

        return info;
    }
}