package com.pptp2socks.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.service.quicksettings.TileService;

import androidx.core.app.NotificationCompat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.util.HashSet;
import java.util.Set;

public class ProxyService extends VpnService {
    public static final String ACTION_START = "com.pptp2socks.app.START";
    public static final String ACTION_STOP = "com.pptp2socks.app.STOP";
    public static final String ACTION_RESTART = "com.pptp2socks.app.RESTART";
    public static final String ACTION_STATE = "com.pptp2socks.app.STATE";
    public static final String EXTRA_STATE = "state";
    public static final String EXTRA_DETAIL = "detail";

    public static final int STATE_STOPPED = 0;
    public static final int STATE_CONNECTING = 1;
    public static final int STATE_CONNECTED = 2;
    public static final int STATE_ERROR = 3;
    public static final int STATE_SWITCHING = 4;

    private static final String CHANNEL_ID = "pptp2socks_channel";
    private static final int NOTIF_ID = 10870;

    private static volatile int currentState = STATE_STOPPED;
    private static volatile String currentDetail = "";
    private static volatile String currentLocalIp = "";
    private static volatile long connectedAtMs = 0;
    private static volatile long rxBytes = 0;
    private static volatile long txBytes = 0;

    private volatile boolean stopping = false;
    private volatile boolean restarting = false;
    private volatile Process proc;
    private volatile ParcelFileDescriptor tunPfd;
    private Thread worker;
    private ConnectivityManager.NetworkCallback wifiCallback;
    private final Set<Network> activeWifiNets = new HashSet<>();
    private long lastNotifUpdateMs = 0;

    public static int getCurrentState() { return currentState; }
    public static String getCurrentDetail() { return currentDetail; }
    public static String getCurrentLocalIp() { return currentLocalIp; }
    public static long getConnectedAtMs() { return connectedAtMs; }
    public static long getRxBytes() { return rxBytes; }
    public static long getTxBytes() { return txBytes; }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_STOP.equals(action)) {
            stopProxy();
            return START_NOT_STICKY;
        }
        if (ACTION_RESTART.equals(action)) {
            restartProxy();
            return START_STICKY;
        }
        startForegroundCompat(getString(R.string.status_connecting));
        registerWifiWatcherIfNeeded();
        if (worker == null || !worker.isAlive()) {
            stopping = false;
            worker = new Thread(this::runLoop, "pptp2socks-worker");
            worker.start();
        }
        return START_STICKY;
    }

    private void restartProxy() {
        updateState(STATE_SWITCHING, getString(R.string.status_switching), true);
        new Thread(() -> {
            restarting = true;
            stopping = true;
            closeTun();
            terminateCoreProcess();
            if (worker != null) {
                try { worker.join(3000); } catch (InterruptedException ignored) {}
            }
            // Brief cooldown so RADIUS servers clear the previous session before re-auth
            try { Thread.sleep(2500); } catch (InterruptedException ignored) {}
            restarting = false;
            stopping = false;
            registerWifiWatcherIfNeeded();
            worker = new Thread(this::runLoop, "pptp2socks-worker");
            worker.start();
        }, "pptp2socks-restart").start();
    }

    private void runLoop() {
        rxBytes = 0;
        txBytes = 0;
        connectedAtMs = 0;
        currentLocalIp = "";
        updateState(STATE_CONNECTING, getString(R.string.status_connecting), true);

        try {
            Profile active = ProfileStore.getActiveProfile(this);
            String mode = ProfileStore.getMode(this);
            if (active == null) {
                updateState(STATE_ERROR, getString(R.string.err_no_profile), true);
                stopSelf();
                return;
            }
            ProfileStore.writeActiveConfig(this, active, mode);

            File bin = new File(getApplicationInfo().nativeLibraryDir, "libpptp2socks.so");
            File cfg = ProfileStore.activeConfigFile(this);
            File ctrlSock = ProfileStore.controlSockFile(this);
            if (!bin.exists()) {
                updateState(STATE_ERROR, getString(R.string.err_missing_binary), true);
                stopSelf();
                return;
            }

            StringBuilder cmd = new StringBuilder();
            cmd.append("\"").append(bin.getAbsolutePath()).append("\"")
                    .append(" -config \"").append(cfg.getAbsolutePath()).append("\"")
                    .append(" -mode ").append(mode)
                    .append(" -v");
            if (ProfileStore.MODE_TUN.equals(mode)) {
                cmd.append(" -control-sock \"").append(ctrlSock.getAbsolutePath()).append("\"");
            }

            LogStore.append("--- Starting PPTP2Socks (" + mode + ") ---");
            proc = RootShell.execRoot(cmd.toString());

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.contains(" EVENT ")) {
                        handleEventLine(line.substring(line.indexOf(" EVENT ") + 7), mode, ctrlSock);
                        if (stopping) break;
                        continue;
                    }
                    LogStore.append(line);
                    if (line.contains("tunnel: ready")) {
                        if (connectedAtMs == 0) connectedAtMs = System.currentTimeMillis();
                        String sub = ProfileStore.MODE_TUN.equals(mode)
                                ? getString(R.string.status_connected_tun, currentLocalIp)
                                : getString(R.string.status_connected_proxy, active.listen);
                        updateState(STATE_CONNECTED, sub, true);
                    } else if (line.contains("authentication failed")) {
                        updateState(STATE_ERROR, getString(R.string.err_auth_failed), true);
                    } else if (line.contains("session ended")) {
                        connectedAtMs = 0;
                        closeTun();
                        updateState(STATE_CONNECTING, getString(R.string.status_reconnecting), true);
                    }
                    if (stopping) break;
                }
            }

            int code = proc.waitFor();
            if (!stopping) {
                LogStore.append("Core exited with code " + code);
                updateState(STATE_ERROR, getString(R.string.err_exited, code), true);
            }
        } catch (Exception e) {
            if (!stopping) {
                LogStore.append("Error: " + e.getMessage());
                updateState(STATE_ERROR, e.getMessage(), true);
            }
        } finally {
            closeTun();
            if (!restarting) {
                unregisterWifiWatcher();
                if (stopping) {
                    updateState(STATE_STOPPED, getString(R.string.status_stopped), false);
                }
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
            }
        }
    }

    private void handleEventLine(String jsonStr, String mode, File ctrlSock) {
        try {
            JSONObject obj = new JSONObject(jsonStr.trim());
            String type = obj.optString("type");
            if ("stats".equals(type)) {
                rxBytes = obj.optLong("rx", 0);
                txBytes = obj.optLong("tx", 0);
                long now = System.currentTimeMillis();
                boolean refreshNotif = (currentState == STATE_CONNECTED && now - lastNotifUpdateMs >= 2000);
                if (refreshNotif) {
                    lastNotifUpdateMs = now;
                }
                updateState(currentState, currentDetail, refreshNotif);
            } else if ("ipcp".equals(type)) {
                currentLocalIp = obj.optString("local_ip", "");
                int mtu = obj.optInt("mtu", 1400);
                JSONArray dnsArr = obj.optJSONArray("dns");
                if (ProfileStore.MODE_TUN.equals(mode)) {
                    establishAndSendTun(currentLocalIp, dnsArr, mtu, ctrlSock);
                }
            }
        } catch (Exception e) {
            LogStore.append("Event error: " + e.getMessage());
        }
    }

    private void establishAndSendTun(String localIp, JSONArray dnsArr, int mtu, File ctrlSock) throws Exception {
        closeTun();
        Builder b = new Builder();
        b.setSession("PPTP2Socks");
        b.setMtu(mtu > 0 ? mtu : 1400);
        b.addAddress(localIp, 32);
        b.addRoute("0.0.0.0", 0);
        boolean hasDns = false;
        if (dnsArr != null) {
            for (int i = 0; i < dnsArr.length(); i++) {
                String d = dnsArr.optString(i, "");
                if (!d.isEmpty() && !"0.0.0.0".equals(d)) {
                    b.addDnsServer(d);
                    hasDns = true;
                }
            }
        }
        if (!hasDns) {
            b.addDnsServer("1.1.1.1");
            b.addDnsServer("8.8.8.8");
        }
        // Do NOT disallow our own package: libpptp2socks.so runs as root with SO_MARK + non-VPN UID,
        // so keeping our app inside the TUN lets the built-in PingTester test the TUN directly!
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            b.setMetered(false);
        }

        ParcelFileDescriptor pfd = b.establish();
        if (pfd == null) {
            throw new IllegalStateException("VpnService.Builder.establish() returned null");
        }
        tunPfd = pfd;

        // Wait briefly for root process to create the Unix socket
        for (int i = 0; i < 40; i++) {
            if (ctrlSock.exists()) break;
            Thread.sleep(50);
        }
        try (LocalSocket sock = new LocalSocket()) {
            sock.connect(new LocalSocketAddress(ctrlSock.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
            sock.setFileDescriptorsForSend(new FileDescriptor[]{pfd.getFileDescriptor()});
            OutputStream os = sock.getOutputStream();
            os.write(1);
            os.flush();
        }
    }

    private void stopProxy() {
        stopping = true;
        LogStore.append("--- Stopping PPTP2Socks ---");
        new Thread(() -> {
            closeTun();
            terminateCoreProcess();
            unregisterWifiWatcher();
            updateState(STATE_STOPPED, getString(R.string.status_stopped), false);
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }, "pptp2socks-stop").start();
    }

    private void terminateCoreProcess() {
        try {
            Process p = RootShell.execRoot("killall -TERM libpptp2socks.so 2>/dev/null || true");
            p.waitFor();
        } catch (Exception ignored) {
        }
        if (proc != null) {
            proc.destroy();
        }
    }

    private void closeTun() {
        ParcelFileDescriptor pfd = tunPfd;
        tunPfd = null;
        if (pfd != null) {
            try { pfd.close(); } catch (Exception ignored) {}
        }
    }

    private void registerWifiWatcherIfNeeded() {
        unregisterWifiWatcher();
        if (!ProfileStore.isAutoStopWifi(this)) return;
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return;
        NetworkRequest req = new NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build();
        wifiCallback = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                synchronized (activeWifiNets) {
                    activeWifiNets.add(network);
                }
            }

            @Override
            public void onLost(Network network) {
                boolean empty;
                synchronized (activeWifiNets) {
                    activeWifiNets.remove(network);
                    empty = activeWifiNets.isEmpty();
                }
                if (empty && currentState != STATE_STOPPED && !stopping) {
                    LogStore.append("Wi-Fi lost -> auto-stopping service");
                    stopProxy();
                }
            }
        };
        cm.registerNetworkCallback(req, wifiCallback);
    }

    private void unregisterWifiWatcher() {
        if (wifiCallback != null) {
            try {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) cm.unregisterNetworkCallback(wifiCallback);
            } catch (Exception ignored) {}
            wifiCallback = null;
        }
        synchronized (activeWifiNets) {
            activeWifiNets.clear();
        }
    }

    @Override
    public void onDestroy() {
        stopping = true;
        closeTun();
        terminateCoreProcess();
        unregisterWifiWatcher();
        updateState(STATE_STOPPED, getString(R.string.status_stopped), false);
        super.onDestroy();
    }

    @Override
    public void onRevoke() {
        stopProxy();
        super.onRevoke();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return super.onBind(intent);
    }

    private void updateState(int state, String detail, boolean notify) {
        currentState = state;
        currentDetail = detail;
        if (notify) {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) {
                nm.notify(NOTIF_ID, buildNotification(detail));
            }
        }
        Intent b = new Intent(ACTION_STATE);
        b.setPackage(getPackageName());
        b.putExtra(EXTRA_STATE, state);
        b.putExtra(EXTRA_DETAIL, detail);
        sendBroadcast(b);

        try {
            TileService.requestListeningState(this, new ComponentName(this, PptpTileService.class));
        } catch (Exception ignored) {}
    }

    private void startForegroundCompat(String text) {
        Notification n = buildNotification(text);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIF_ID, n);
        }
    }

    private Notification buildNotification(String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent contentPi = PendingIntent.getActivity(
                this, 0, openIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        Intent stopIntent = new Intent(this, ProxyService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(
                this, 1, stopIntent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);

        String sub = text;
        if (currentState == STATE_CONNECTED) {
            sub = text + " • ↓" + TrafficUtils.formatBytes(rxBytes) + " ↑" + TrafficUtils.formatBytes(txBytes);
        }

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_tile)
                .setContentTitle(getString(R.string.app_name))
                .setContentText(sub)
                .setContentIntent(contentPi)
                .setOngoing(true)
                .addAction(android.R.drawable.ic_media_pause, getString(R.string.action_stop), stopPi)
                .build();
    }

    private void createNotificationChannel() {
        NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID, getString(R.string.app_name), NotificationManager.IMPORTANCE_LOW);
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.createNotificationChannel(ch);
        }
    }
}
