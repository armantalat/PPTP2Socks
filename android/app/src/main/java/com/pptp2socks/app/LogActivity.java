package com.pptp2socks.app;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.appbar.MaterialToolbar;
import com.google.android.material.button.MaterialButton;

public class LogActivity extends AppCompatActivity {
    private TextView tvLog;
    private ScrollView svLog;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable tick = new Runnable() {
        @Override
        public void run() {
            refresh();
            handler.postDelayed(this, 1000);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_log);

        MaterialToolbar tb = findViewById(R.id.toolbar);
        tb.setNavigationOnClickListener(v -> finish());

        tvLog = findViewById(R.id.tvLog);
        svLog = findViewById(R.id.svLog);
        MaterialButton btnCopy = findViewById(R.id.btnCopyLog);
        MaterialButton btnClear = findViewById(R.id.btnClearLog);

        btnCopy.setOnClickListener(v -> {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("PPTP2Socks Logs", LogStore.dump()));
                Toast.makeText(this, R.string.copied_logs, Toast.LENGTH_SHORT).show();
            }
        });

        btnClear.setOnClickListener(v -> {
            LogStore.clear();
            tvLog.setText("");
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
        handler.postDelayed(tick, 1000);
    }

    @Override
    protected void onPause() {
        super.onPause();
        handler.removeCallbacks(tick);
    }

    private void refresh() {
        String s = LogStore.dump();
        if (!s.equals(tvLog.getText().toString())) {
            tvLog.setText(s);
            svLog.post(() -> svLog.fullScroll(View.FOCUS_DOWN));
        }
    }
}
