package com.pptp2socks.app;

import android.app.Application;

import com.google.android.material.color.DynamicColors;

public class PptpApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        DynamicColors.applyToActivitiesIfAvailable(this);
    }
}
