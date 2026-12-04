package com.pptp2socks.app;

import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

import androidx.core.content.ContextCompat;

public class PptpTileService extends TileService {
    @Override
    public void onStartListening() {
        super.onStartListening();
        Tile tile = getQsTile();
        if (tile == null) return;
        int st = ProxyService.getCurrentState();
        if (st == ProxyService.STATE_CONNECTED) {
            tile.setState(Tile.STATE_ACTIVE);
        } else if (st == ProxyService.STATE_CONNECTING) {
            tile.setState(Tile.STATE_ACTIVE);
        } else {
            tile.setState(Tile.STATE_INACTIVE);
        }
        Profile active = ProfileStore.getActiveProfile(this);
        String label = active != null ? active.displayTitle() : getString(R.string.app_name);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.setSubtitle(ProfileStore.MODE_TUN.equals(ProfileStore.getMode(this)) ? "TUN" : "SOCKS5");
        }
        tile.setLabel(label);
        tile.updateTile();
    }

    @Override
    public void onClick() {
        super.onClick();
        int st = ProxyService.getCurrentState();
        if (st == ProxyService.STATE_CONNECTED || st == ProxyService.STATE_CONNECTING) {
            Intent i = new Intent(this, ProxyService.class);
            i.setAction(ProxyService.ACTION_STOP);
            startService(i);
            return;
        }
        Profile active = ProfileStore.getActiveProfile(this);
        if (active == null) {
            openApp();
            return;
        }
        if (ProfileStore.MODE_TUN.equals(ProfileStore.getMode(this))) {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                openApp();
                return;
            }
        }
        Intent i = new Intent(this, ProxyService.class);
        i.setAction(ProxyService.ACTION_START);
        ContextCompat.startForegroundService(this, i);
    }

    private void openApp() {
        Intent i = new Intent(this, MainActivity.class);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(android.app.PendingIntent.getActivity(
                    this, 0, i, android.app.PendingIntent.FLAG_IMMUTABLE));
        } else {
            startActivityAndCollapse(i);
        }
    }
}
