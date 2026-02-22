package com.sahil.dpi;

import com.sahil.dpi.capture.PcapReader;

public class Main {

    public static void main(String[] args) {

        String filePath = "test_dpi.pcap";

        PcapReader reader = new PcapReader(filePath);

        reader.readPackets();
    }
}