package com.pptp2socks.app;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.UUID;

public class Profile {
    public String id = UUID.randomUUID().toString();
    public String name = "";
    public String server = "";
    public String serverIp = "";
    public String username = "";
    public String password = "";
    public String listen = "127.0.0.1:10870";
    public String socksUser = "";
    public String socksPass = "";
    public String iface = "auto";
    public String fwmark = "auto";
    public int mru = 1400;

    public Profile copy() {
        Profile p = new Profile();
        p.id = UUID.randomUUID().toString();
        p.name = name + " (Copy)";
        p.server = server;
        p.serverIp = serverIp;
        p.username = username;
        p.password = password;
        p.listen = listen;
        p.socksUser = socksUser;
        p.socksPass = socksPass;
        p.iface = iface;
        p.fwmark = fwmark;
        p.mru = mru;
        return p;
    }

    public JSONObject toJson() throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", id);
        o.put("name", name);
        o.put("server", server);
        o.put("server_ip", serverIp);
        o.put("username", username);
        o.put("password", password);
        o.put("listen", listen);
        o.put("socks_user", socksUser);
        o.put("socks_pass", socksPass);
        o.put("interface", iface);
        o.put("fwmark", fwmark);
        o.put("mru", mru);
        return o;
    }

    public static Profile fromJson(JSONObject o) {
        Profile p = new Profile();
        p.id = o.optString("id", p.id);
        p.name = o.optString("name", "");
        p.server = o.optString("server", "");
        p.serverIp = o.optString("server_ip", "");
        p.username = o.optString("username", "");
        p.password = o.optString("password", "");
        p.listen = o.optString("listen", "127.0.0.1:10870");
        p.socksUser = o.optString("socks_user", "");
        p.socksPass = o.optString("socks_pass", "");
        p.iface = o.optString("interface", "auto");
        p.fwmark = o.optString("fwmark", "auto");
        p.mru = o.optInt("mru", 1400);
        return p;
    }

    public String displayTitle() {
        if (!name.trim().isEmpty()) return name.trim();
        if (!server.trim().isEmpty()) return server.trim();
        if (!serverIp.trim().isEmpty()) return serverIp.trim();
        return "Profile";
    }
}
