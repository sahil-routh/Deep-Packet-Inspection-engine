package com.sahil.dpi.capture;

import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import com.sahil.dpi.tracker.ConnectionTracker;

import com.sahil.dpi.dpi.SNIExtractor;
import com.sahil.dpi.parser.PacketParser;
import com.sahil.dpi.parser.PacketInfo;

public class PcapReader {

    private String filePath;

    public PcapReader(String filePath) {
        this.filePath = filePath;
    }

    public void readPackets() {

        try {

            // Open PCAP file
            PcapHandle handle = Pcaps.openOffline(filePath);

            Packet packet;
            int count = 0;

            // Read packets
            while ((packet = handle.getNextPacket()) != null) {

                count++;

                System.out.println("Packet #" + count);

                // Parse packet
                PacketInfo info = PacketParser.parse(packet);

                if (info != null) {

                    System.out.println("Source IP: " + info.sourceIP);
                    System.out.println("Destination IP: " + info.destinationIP);
                    System.out.println("Protocol: " + info.protocol);
                    System.out.println("Source Port: " + info.sourcePort);
                    System.out.println("Destination Port: " + info.destinationPort);

                    // Extract Application using SNI
                    String app = SNIExtractor.extract(packet);
                    ConnectionTracker.track(info, app);


                } else {

                    System.out.println("Non-IP Packet");
                }

                System.out.println("--------------------------");
            }

            handle.close();

            System.out.println("Total packets read: " + count);

        } catch (Exception e) {

            System.out.println("Error reading PCAP file:");
            e.printStackTrace();
        }
    }
}