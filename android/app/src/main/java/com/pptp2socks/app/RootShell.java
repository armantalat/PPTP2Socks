package com.pptp2socks.app;

import java.io.File;

public final class RootShell {
    private RootShell() {}

    public static String findSu() {
        for (String candidate : new String[]{"/debug_ramdisk/su", "/sbin/su"}) {
            File f = new File(candidate);
            if (f.exists()) {
                return f.getAbsolutePath();
            }
        }
        return "su";
    }

    public static Process execRoot(String cmd) throws Exception {
        return new ProcessBuilder(findSu(), "-c", cmd)
                .redirectErrorStream(true)
                .start();
    }
}
