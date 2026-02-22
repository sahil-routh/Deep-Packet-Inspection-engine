package com.sahil.dpi.dpi;

import org.pcap4j.packet.Packet;
import org.pcap4j.packet.TcpPacket;

public class SNIExtractor {

    public static String extract(Packet packet) {

        TcpPacket tcpPacket = packet.get(TcpPacket.class);

        if (tcpPacket == null || tcpPacket.getPayload() == null) {
            return null;
        }

        String payload = new String(tcpPacket.getPayload().getRawData());

        if (payload.contains("youtube")) return "YouTube";
        if (payload.contains("google")) return "Google";
        if (payload.contains("facebook")) return "Facebook";
        if (payload.contains("twitter")) return "Twitter";

        return null;
    }
}