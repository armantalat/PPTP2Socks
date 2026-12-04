package com.pptp2socks.app;

import android.Manifest;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.LayoutInflater;
import android.view.Menu;
import android.view.MenuItem;
import android.view.View;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.app.AppCompatDelegate;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import androidx.core.os.LocaleListCompat;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.android.material.materialswitch.MaterialSwitch;

import java.util.List;

public class MainActivity extends AppCompatActivity {
    private TextView tvStatus, tvStatusSub, tvUptime, tvRx, tvTx, tvPingResult, tvEmptyProfiles;
    private ProgressBar progressStatus;
    private View layoutStats;
    private MaterialButton btnToggle, btnPing, btnCopyProxy, btnAddProfile;
    private MaterialButtonToggleGroup toggleMode;
    private MaterialSwitch switchAutoWifi;
    private LinearLayout listProfiles;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable statsTick = new Runnable() {
        @Override
        public void run() {
            refreshStats();
            handler.postDelayed(this, 1000);
        }
    };

    private final ActivityResultLauncher<Intent> vpnPrepLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), res -> {
                if (res.getResultCode() == RESULT_OK) {
                    startOrRestartService(false);
                } else {
                    Toast.makeText(this, R.string.err_vpn_denied, Toast.LENGTH_SHORT).show();
                }
            });

    private final BroadcastReceiver stateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            int st = intent.getIntExtra(ProxyService.EXTRA_STATE, ProxyService.STATE_STOPPED);
            String detail = intent.getStringExtra(ProxyService.EXTRA_DETAIL);
            updateStatusUI(st, detail != null ? detail : "");
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        MaterialToolbar toolbar = findViewById(R.id.toolbar);
        setSupportActionBar(toolbar);

        tvStatus = findViewById(R.id.tvStatus);
        progressStatus = findViewById(R.id.progressStatus);
        tvStatusSub = findViewById(R.id.tvStatusSub);
        tvUptime = findViewById(R.id.tvUptime);
        tvRx = findViewById(R.id.tvRx);
        tvTx = findViewById(R.id.tvTx);
        tvPingResult = findViewById(R.id.tvPingResult);
        tvEmptyProfiles = findViewById(R.id.tvEmptyProfiles);
        layoutStats = findViewById(R.id.layoutStats);

        btnToggle = findViewById(R.id.btnToggle);
        btnPing = findViewById(R.id.btnPing);
        btnCopyProxy = findViewById(R.id.btnCopyProxy);
        btnAddProfile = findViewById(R.id.btnAddProfile);
        toggleMode = findViewById(R.id.toggleMode);
        switchAutoWifi = findViewById(R.id.switchAutoWifi);
        listProfiles = findViewById(R.id.listProfiles);

        String mode = ProfileStore.getMode(this);
        toggleMode.check(ProfileStore.MODE_TUN.equals(mode) ? R.id.btnModeTun : R.id.btnModeProxy);
        toggleMode.addOnButtonCheckedListener((group, checkedId, isChecked) -> {
            if (!isChecked) return;
            String newMode = (checkedId == R.id.btnModeTun) ? ProfileStore.MODE_TUN : ProfileStore.MODE_PROXY;
            if (!newMode.equals(ProfileStore.getMode(this))) {
                ProfileStore.setMode(this, newMode);
                updateCopyButtonVisibility();
                clearPing();
                int st = ProxyService.getCurrentState();
                if (st == ProxyService.STATE_CONNECTED || st == ProxyService.STATE_CONNECTING || st == ProxyService.STATE_SWITCHING) {
                    updateStatusUI(ProxyService.STATE_SWITCHING, getString(R.string.status_switching));
                    launchWithVpnCheck(true);
                }
            }
        });
        updateCopyButtonVisibility();

        switchAutoWifi.setChecked(ProfileStore.isAutoStopWifi(this));
        switchAutoWifi.setOnCheckedChangeListener((btn, isChecked) -> ProfileStore.setAutoStopWifi(this, isChecked));

        btnToggle.setOnClickListener(v -> {
            int st = ProxyService.getCurrentState();
            clearPing();
            if (st == ProxyService.STATE_CONNECTED || st == ProxyService.STATE_CONNECTING || st == ProxyService.STATE_SWITCHING) {
                Intent i = new Intent(this, ProxyService.class);
                i.setAction(ProxyService.ACTION_STOP);
                startService(i);
            } else {
                if (ProfileStore.getActiveProfile(this) == null) {
                    Toast.makeText(this, R.string.err_no_profile, Toast.LENGTH_SHORT).show();
                    startActivity(new Intent(this, ProfileEditActivity.class));
                    return;
                }
                launchWithVpnCheck(false);
            }
        });

        btnPing.setOnClickListener(v -> {
            tvPingResult.setVisibility(View.VISIBLE);
            tvPingResult.setText(R.string.ping_testing);
            tvPingResult.setTextColor(Color.parseColor("#546E7A"));
            btnPing.setEnabled(false);
            PingTester.testAsync(ProfileStore.getMode(this), ProfileStore.getActiveProfile(this), (ok, ms, code, err) -> {
                runOnUiThread(() -> {
                    btnPing.setEnabled(true);
                    if (ProxyService.getCurrentState() != ProxyService.STATE_CONNECTED) {
                        clearPing();
                        return;
                    }
                    if (ok) {
                        tvPingResult.setText(getString(R.string.ping_ok, code, ms));
                        tvPingResult.setTextColor(Color.parseColor("#2E7D32"));
                    } else {
                        tvPingResult.setText(R.string.ping_fail);
                        tvPingResult.setTextColor(Color.parseColor("#C62828"));
                    }
                });
            });
        });

        btnCopyProxy.setOnClickListener(v -> {
            Profile active = ProfileStore.getActiveProfile(this);
            String addr = (active != null && !active.listen.trim().isEmpty()) ? active.listen.trim() : "127.0.0.1:10870";
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("SOCKS5 Proxy", addr));
                Toast.makeText(this, getString(R.string.copied_addr, addr), Toast.LENGTH_SHORT).show();
            }
        });

        btnAddProfile.setOnClickListener(v -> startActivity(new Intent(this, ProfileEditActivity.class)));

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                    != PackageManager.PERMISSION_GRANTED) {
                ActivityCompat.requestPermissions(this,
                        new String[]{Manifest.permission.POST_NOTIFICATIONS}, 100);
            }
        }
    }

    @Override
    public boolean onCreateOptionsMenu(Menu menu) {
        getMenuInflater().inflate(R.menu.main_menu, menu);
        return true;
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        int id = item.getItemId();
        if (id == R.id.action_logs) {
            startActivity(new Intent(this, LogActivity.class));
            return true;
        }
        if (id == R.id.action_lang) {
            String cur = getResources().getConfiguration().getLocales().get(0).getLanguage();
            String next = "fa".equals(cur) ? "en" : "fa";
            ProfileStore.setLang(this, next);
            AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(next));
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    @Override
    protected void onResume() {
        super.onResume();
        IntentFilter f = new IntentFilter(ProxyService.ACTION_STATE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(stateReceiver, f, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(stateReceiver, f);
        }
        renderProfiles();
        updateStatusUI(ProxyService.getCurrentState(), ProxyService.getCurrentDetail());
        refreshStats();
        handler.postDelayed(statsTick, 1000);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(statsTick);
        unregisterReceiver(stateReceiver);
    }

    private void launchWithVpnCheck(boolean restart) {
        if (ProfileStore.MODE_TUN.equals(ProfileStore.getMode(this))) {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                vpnPrepLauncher.launch(prep);
                return;
            }
        }
        startOrRestartService(restart);
    }

    private void startOrRestartService(boolean restart) {
        Intent i = new Intent(this, ProxyService.class);
        i.setAction(restart ? ProxyService.ACTION_RESTART : ProxyService.ACTION_START);
        ContextCompat.startForegroundService(this, i);
    }

    private void updateCopyButtonVisibility() {
        btnCopyProxy.setVisibility(
                ProfileStore.MODE_PROXY.equals(ProfileStore.getMode(this)) ? View.VISIBLE : View.GONE);
    }

    private void clearPing() {
        tvPingResult.setText("");
        tvPingResult.setVisibility(View.GONE);
    }

    private void updateStatusUI(int state, String detail) {
        String sub = detail.isEmpty() ? getString(R.string.status_stopped) : detail;
        tvStatusSub.setText(sub);
        switch (state) {
            case ProxyService.STATE_CONNECTED:
                progressStatus.setVisibility(View.GONE);
                tvStatus.setText(R.string.state_connected);
                tvStatus.setTextColor(Color.parseColor("#2E7D32"));
                btnToggle.setText(R.string.action_stop);
                layoutStats.setVisibility(View.VISIBLE);
                btnPing.setEnabled(true);
                break;
            case ProxyService.STATE_SWITCHING:
                progressStatus.setVisibility(View.VISIBLE);
                tvStatus.setText(R.string.state_switching);
                tvStatus.setTextColor(Color.parseColor("#1565C0"));
                btnToggle.setText(R.string.action_stop);
                layoutStats.setVisibility(View.GONE);
                btnPing.setEnabled(false);
                clearPing();
                break;
            case ProxyService.STATE_CONNECTING:
                progressStatus.setVisibility(View.VISIBLE);
                tvStatus.setText(R.string.state_connecting);
                tvStatus.setTextColor(Color.parseColor("#ED6C02"));
                btnToggle.setText(R.string.action_stop);
                layoutStats.setVisibility(View.VISIBLE);
                btnPing.setEnabled(false);
                clearPing();
                break;
            case ProxyService.STATE_ERROR:
                progressStatus.setVisibility(View.GONE);
                tvStatus.setText(R.string.state_error);
                tvStatus.setTextColor(Color.parseColor("#C62828"));
                btnToggle.setText(R.string.action_start);
                layoutStats.setVisibility(View.GONE);
                btnPing.setEnabled(false);
                clearPing();
                break;
            default:
                progressStatus.setVisibility(View.GONE);
                tvStatus.setText(R.string.state_stopped);
                tvStatus.setTextColor(Color.parseColor("#546E7A"));
                btnToggle.setText(R.string.action_start);
                layoutStats.setVisibility(View.GONE);
                btnPing.setEnabled(false);
                clearPing();
                break;
        }
    }

    private void refreshStats() {
        long connAt = ProxyService.getConnectedAtMs();
        long sec = connAt > 0 ? (System.currentTimeMillis() - connAt) / 1000 : 0;
        tvUptime.setText(TrafficUtils.formatDuration(sec));
        tvRx.setText("↓ " + TrafficUtils.formatBytes(ProxyService.getRxBytes()));
        tvTx.setText("↑ " + TrafficUtils.formatBytes(ProxyService.getTxBytes()));
    }

    private void renderProfiles() {
        listProfiles.removeAllViews();
        List<Profile> profiles = ProfileStore.loadAll(this);
        if (profiles.isEmpty()) {
            tvEmptyProfiles.setVisibility(View.VISIBLE);
            return;
        }
        tvEmptyProfiles.setVisibility(View.GONE);
        String activeId = ProfileStore.getActiveId(this);
        if (activeId.isEmpty()) {
            activeId = profiles.get(0).id;
            ProfileStore.setActiveId(this, activeId);
        }

        LayoutInflater inflater = LayoutInflater.from(this);
        for (Profile p : profiles) {
            View row = inflater.inflate(R.layout.item_profile, listProfiles, false);
            ImageView ivActive = row.findViewById(R.id.ivActive);
            TextView tvTitle = row.findViewById(R.id.tvProfileTitle);
            TextView tvSub = row.findViewById(R.id.tvProfileSub);
            MaterialButton btnMore = row.findViewById(R.id.btnProfileMore);

            boolean isActive = p.id.equals(activeId);
            ivActive.setVisibility(isActive ? View.VISIBLE : View.INVISIBLE);
            tvTitle.setText(p.displayTitle());
            tvSub.setText(p.username + " @ " + (p.server.isEmpty() ? p.serverIp : p.server));

            row.setOnClickListener(v -> {
                if (!p.id.equals(ProfileStore.getActiveId(this))) {
                    ProfileStore.setActiveId(this, p.id);
                    renderProfiles();
                    int st = ProxyService.getCurrentState();
                    if (st == ProxyService.STATE_CONNECTED || st == ProxyService.STATE_CONNECTING) {
                        launchWithVpnCheck(true);
                    }
                }
            });

            btnMore.setOnClickListener(v -> {
                PopupMenu pm = new PopupMenu(this, btnMore);
                pm.getMenu().add(0, 1, 0, R.string.menu_edit);
                pm.getMenu().add(0, 2, 1, R.string.menu_duplicate);
                pm.getMenu().add(0, 3, 2, R.string.menu_delete);
                pm.setOnMenuItemClickListener(mi -> {
                    int itemId = mi.getItemId();
                    if (itemId == 1) {
                        Intent i = new Intent(this, ProfileEditActivity.class);
                        i.putExtra(ProfileEditActivity.EXTRA_PROFILE_ID, p.id);
                        startActivity(i);
                    } else if (itemId == 2) {
                        try {
                            ProfileStore.upsert(this, p.copy());
                            renderProfiles();
                        } catch (Exception ignored) {}
                    } else if (itemId == 3) {
                        try {
                            ProfileStore.delete(this, p.id);
                            renderProfiles();
                        } catch (Exception ignored) {}
                    }
                    return true;
                });
                pm.show();
            });

            listProfiles.addView(row);
        }
    }
}
