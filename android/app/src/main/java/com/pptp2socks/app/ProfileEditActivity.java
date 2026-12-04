package com.pptp2socks.app;

import android.os.Bundle;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.textfield.TextInputEditText;

public class ProfileEditActivity extends AppCompatActivity {
    public static final String EXTRA_PROFILE_ID = "profile_id";

    private Profile editing;
    private TextInputEditText etName, etServer, etServerIp, etUser, etPass, etListen, etSocksUser, etSocksPass, etIface, etFwmark, etMru;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_profile_edit);

        MaterialToolbar tb = findViewById(R.id.toolbar);
        tb.setNavigationOnClickListener(v -> finish());

        etName = findViewById(R.id.etName);
        etServer = findViewById(R.id.etServer);
        etServerIp = findViewById(R.id.etServerIp);
        etUser = findViewById(R.id.etUser);
        etPass = findViewById(R.id.etPass);
        etListen = findViewById(R.id.etListen);
        etSocksUser = findViewById(R.id.etSocksUser);
        etSocksPass = findViewById(R.id.etSocksPass);
        etIface = findViewById(R.id.etIface);
        etFwmark = findViewById(R.id.etFwmark);
        etMru = findViewById(R.id.etMru);

        String pid = getIntent().getStringExtra(EXTRA_PROFILE_ID);
        if (pid != null) {
            editing = ProfileStore.findById(this, pid);
        }
        if (editing == null) {
            editing = new Profile();
            tb.setTitle(R.string.title_new_profile);
        } else {
            tb.setTitle(R.string.title_edit_profile);
        }

        etName.setText(editing.name);
        etServer.setText(editing.server);
        etServerIp.setText(editing.serverIp);
        etUser.setText(editing.username);
        etPass.setText(editing.password);
        etListen.setText(editing.listen);
        etSocksUser.setText(editing.socksUser);
        etSocksPass.setText(editing.socksPass);
        etIface.setText(editing.iface);
        etFwmark.setText(editing.fwmark);
        etMru.setText(String.valueOf(editing.mru));

        MaterialButton btnSave = findViewById(R.id.btnSaveProfile);
        btnSave.setOnClickListener(v -> save());
    }

    private void save() {
        editing.name = txt(etName);
        editing.server = txt(etServer);
        editing.serverIp = txt(etServerIp);
        editing.username = txt(etUser);
        editing.password = txt(etPass);
        editing.listen = txt(etListen).isEmpty() ? "127.0.0.1:10870" : txt(etListen);
        editing.socksUser = txt(etSocksUser);
        editing.socksPass = txt(etSocksPass);
        editing.iface = txt(etIface).isEmpty() ? "auto" : txt(etIface);
        editing.fwmark = txt(etFwmark).isEmpty() ? "auto" : txt(etFwmark);
        try {
            editing.mru = Integer.parseInt(txt(etMru));
        } catch (Exception e) {
            editing.mru = 1400;
        }

        if (editing.server.isEmpty() && editing.serverIp.isEmpty()) {
            Toast.makeText(this, R.string.err_need_server, Toast.LENGTH_SHORT).show();
            return;
        }
        if (editing.username.isEmpty() || editing.password.isEmpty()) {
            Toast.makeText(this, R.string.err_need_creds, Toast.LENGTH_SHORT).show();
            return;
        }
        try {
            ProfileStore.upsert(this, editing);
            ProfileStore.setActiveId(this, editing.id);
            finish();
        } catch (Exception e) {
            Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private static String txt(TextInputEditText et) {
        return et.getText() != null ? et.getText().toString().trim() : "";
    }
}
