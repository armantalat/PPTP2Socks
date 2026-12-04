package com.pptp2socks.app;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public final class ProfileStore {
    public static final String MODE_PROXY = "proxy";
    public static final String MODE_TUN = "tun";

    private static final String PREFS = "pptp2socks_prefs";
    private static final String KEY_ACTIVE_ID = "active_profile_id";
    private static final String KEY_MODE = "mode";
    private static final String KEY_AUTO_STOP_WIFI = "auto_stop_wifi";
    private static final String KEY_LANG = "lang";
    private static final String PROFILES_FILE = "profiles.json";
    private static final String ACTIVE_CONFIG_FILE = "config.json";

    private ProfileStore() {}

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static String getMode(Context ctx) {
        String m = prefs(ctx).getString(KEY_MODE, MODE_PROXY);
        return MODE_TUN.equals(m) ? MODE_TUN : MODE_PROXY;
    }

    public static void setMode(Context ctx, String mode) {
        prefs(ctx).edit().putString(KEY_MODE, MODE_TUN.equals(mode) ? MODE_TUN : MODE_PROXY).apply();
    }

    public static boolean isAutoStopWifi(Context ctx) {
        return prefs(ctx).getBoolean(KEY_AUTO_STOP_WIFI, false);
    }

    public static void setAutoStopWifi(Context ctx, boolean enabled) {
        prefs(ctx).edit().putBoolean(KEY_AUTO_STOP_WIFI, enabled).apply();
    }

    public static String getLang(Context ctx) {
        return prefs(ctx).getString(KEY_LANG, "system");
    }

    public static void setLang(Context ctx, String lang) {
        prefs(ctx).edit().putString(KEY_LANG, lang).apply();
    }

    public static String getActiveId(Context ctx) {
        return prefs(ctx).getString(KEY_ACTIVE_ID, "");
    }

    public static void setActiveId(Context ctx, String id) {
        prefs(ctx).edit().putString(KEY_ACTIVE_ID, id).apply();
    }

    public static List<Profile> loadAll(Context ctx) {
        List<Profile> list = new ArrayList<>();
        File f = new File(ctx.getFilesDir(), PROFILES_FILE);
        if (!f.exists()) {
            return list;
        }
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[(int) f.length()];
            int n = in.read(buf);
            if (n <= 0) return list;
            JSONArray arr = new JSONArray(new String(buf, 0, n, StandardCharsets.UTF_8));
            for (int i = 0; i < arr.length(); i++) {
                list.add(Profile.fromJson(arr.getJSONObject(i)));
            }
        } catch (Exception ignored) {
        }
        return list;
    }

    public static void saveAll(Context ctx, List<Profile> list) throws Exception {
        JSONArray arr = new JSONArray();
        for (Profile p : list) {
            arr.put(p.toJson());
        }
        try (FileOutputStream out = ctx.openFileOutput(PROFILES_FILE, Context.MODE_PRIVATE)) {
            out.write(arr.toString(2).getBytes(StandardCharsets.UTF_8));
        }
    }

    public static Profile getActiveProfile(Context ctx) {
        List<Profile> list = loadAll(ctx);
        if (list.isEmpty()) return null;
        String activeId = getActiveId(ctx);
        for (Profile p : list) {
            if (p.id.equals(activeId)) return p;
        }
        setActiveId(ctx, list.get(0).id);
        return list.get(0);
    }

    public static Profile findById(Context ctx, String id) {
        for (Profile p : loadAll(ctx)) {
            if (p.id.equals(id)) return p;
        }
        return null;
    }

    public static void upsert(Context ctx, Profile p) throws Exception {
        List<Profile> list = loadAll(ctx);
        boolean found = false;
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).id.equals(p.id)) {
                list.set(i, p);
                found = true;
                break;
            }
        }
        if (!found) {
            list.add(p);
        }
        saveAll(ctx, list);
        if (getActiveId(ctx).isEmpty() || list.size() == 1) {
            setActiveId(ctx, p.id);
        }
    }

    public static void delete(Context ctx, String id) throws Exception {
        List<Profile> list = loadAll(ctx);
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).id.equals(id)) {
                list.remove(i);
                break;
            }
        }
        saveAll(ctx, list);
        if (id.equals(getActiveId(ctx))) {
            setActiveId(ctx, list.isEmpty() ? "" : list.get(0).id);
        }
    }

    public static File activeConfigFile(Context ctx) {
        return new File(ctx.getFilesDir(), ACTIVE_CONFIG_FILE);
    }

    public static File controlSockFile(Context ctx) {
        return new File(ctx.getFilesDir(), "tun_ctrl.sock");
    }

    public static void writeActiveConfig(Context ctx, Profile p, String mode) throws Exception {
        JSONObject obj = new JSONObject();
        obj.put("server", p.server.trim());
        obj.put("server_ip", p.serverIp.trim());
        obj.put("username", p.username.trim());
        obj.put("password", p.password);
        obj.put("mode", MODE_TUN.equals(mode) ? MODE_TUN : MODE_PROXY);
        obj.put("listen", p.listen.trim().isEmpty() ? "127.0.0.1:10870" : p.listen.trim());
        obj.put("socks_user", p.socksUser.trim());
        obj.put("socks_pass", p.socksPass);
        JSONArray dns = new JSONArray();
        dns.put("1.1.1.1");
        dns.put("8.8.8.8");
        obj.put("dns", dns);
        obj.put("interface", p.iface.trim().isEmpty() ? "auto" : p.iface.trim());
        obj.put("fwmark", p.fwmark.trim().isEmpty() ? "auto" : p.fwmark.trim());
        obj.put("mru", p.mru >= 576 && p.mru <= 1500 ? p.mru : 1400);

        try (FileOutputStream out = ctx.openFileOutput(ACTIVE_CONFIG_FILE, Context.MODE_PRIVATE)) {
            out.write(obj.toString(2).getBytes(StandardCharsets.UTF_8));
        }
    }
}
