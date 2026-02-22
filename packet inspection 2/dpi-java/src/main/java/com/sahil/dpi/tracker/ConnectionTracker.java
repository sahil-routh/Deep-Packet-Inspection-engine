package com.sahil.dpi.tracker;

import java.util.HashMap;
import java.util.Map;

import com.sahil.dpi.rules.RuleManager;
import com.sahil.dpi.parser.PacketInfo;

public class ConnectionTracker {

    // stores packet count per connection
    private static Map<String, Integer> packetCountMap = new HashMap<>();

    // stores application per connection
    private static Map<String, String> appMap = new HashMap<>();

    public static void track(PacketInfo info, String detectedApp) {

        // create connection key
        String key =
                info.sourceIP + ":" + info.sourcePort +
                        " -> " +
                        info.destinationIP + ":" + info.destinationPort;

        // update packet count
        int count = packetCountMap.getOrDefault(key, 0) + 1;
        packetCountMap.put(key, count);

        // store application if detected
        if (detectedApp != null) {
            appMap.put(key, detectedApp);
        }

        // get stored application
        String app = appMap.getOrDefault(key, "Unknown");

        // check firewall rules
        boolean blocked = RuleManager.isBlocked(info, app);

        // print connection info
        System.out.println("Connection: " + key);
        System.out.println("Application: " + app);
        System.out.println("Packet count: " + count);

        // print firewall decision
        if (blocked) {
            System.out.println("Status: BLOCKED");
        } else {
            System.out.println("Status: ALLOWED");
        }
    }
}