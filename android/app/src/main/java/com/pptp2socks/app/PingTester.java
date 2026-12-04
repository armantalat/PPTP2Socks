package com.pptp2socks.app;

import java.net.Authenticator;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.URL;

public final class PingTester {
    public interface Callback {
        void onResult(boolean ok, long ms, int code, String error);
    }

    private PingTester() {}

    public static void testAsync(String mode, Profile profile, Callback cb) {
        new Thread(() -> {
            long start = System.currentTimeMillis();
            HttpURLConnection conn = null;
            try {
                URL url = new URL("https://www.gstatic.com/generate_204");
                if (ProfileStore.MODE_PROXY.equals(mode) && profile != null) {
                    String listen = profile.listen.trim().isEmpty() ? "127.0.0.1:10870" : profile.listen.trim();
                    String[] parts = listen.split(":");
                    String host = parts[0];
                    int port = parts.length > 1 ? Integer.parseInt(parts[1]) : 10870;
                    if (!profile.socksUser.isEmpty()) {
                        Authenticator.setDefault(new Authenticator() {
                            @Override
                            protected PasswordAuthentication getPasswordAuthentication() {
                                return new PasswordAuthentication(profile.socksUser, profile.socksPass.toCharArray());
                            }
                        });
                    } else {
                        Authenticator.setDefault(null);
                    }
                    Proxy proxy = new Proxy(Proxy.Type.SOCKS, new InetSocketAddress(host, port));
                    conn = (HttpURLConnection) url.openConnection(proxy);
                } else {
                    conn = (HttpURLConnection) url.openConnection();
                }
                conn.setConnectTimeout(6000);
                conn.setReadTimeout(6000);
                conn.setInstanceFollowRedirects(false);
                int code = conn.getResponseCode();
                long ms = System.currentTimeMillis() - start;
                cb.onResult(code == 204 || (code >= 200 && code < 400), ms, code, "");
            } catch (Exception e) {
                long ms = System.currentTimeMillis() - start;
                cb.onResult(false, ms, 0, e.getMessage());
            } finally {
                if (conn != null) conn.disconnect();
            }
        }, "ping-test").start();
    }
}
