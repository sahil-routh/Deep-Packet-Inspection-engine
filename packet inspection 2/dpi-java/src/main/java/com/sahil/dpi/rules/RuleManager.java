package com.sahil.dpi.rules;

import java.util.HashSet;
import java.util.Set;

import com.sahil.dpi.parser.PacketInfo;

public class RuleManager {

    // blocked applications
    private static Set<String> blockedApps = new HashSet<>();

    // blocked IPs
    private static Set<String> blockedIPs = new HashSet<>();

    static {

        // Add rules here
        blockedApps.add("YouTube");
        blockedApps.add("Facebook");

        // example blocked IP
        // blockedIPs.add("142.250.185.206");
    }

    public static boolean isBlocked(PacketInfo info, String app) {

        if (app != null && blockedApps.contains(app)) {
            return true;
        }

        if (blockedIPs.contains(info.destinationIP)) {
            return true;
        }

        return false;
    }
}