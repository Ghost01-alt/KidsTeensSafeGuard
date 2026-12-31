package com.kidsteenssafeguard.app;

import android.accessibilityservice.AccessibilityService;
import android.content.Intent;
import android.view.accessibility.AccessibilityEvent;

/** Watches foreground app changes to show the Blocked by parent screen immediately for locked apps. */
public class AppLockAccessibilityService extends AccessibilityService {
    public static volatile boolean connected = false;
    private String lastPkg = "";
    private long lastLaunchMs = 0L;

    @Override
    protected void onServiceConnected() {
        super.onServiceConnected();
        connected = true;
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        if (event == null || event.getEventType() != AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED) return;
        CharSequence cs = event.getPackageName();
        if (cs == null) return;
        String pkg = cs.toString();
        if (pkg.isEmpty() || pkg.equals(getPackageName()) || "com.android.systemui".equals(pkg)) return;
        if (!Store.isAppLockedNow(this, pkg)) return;
        long now = System.currentTimeMillis();
        if (pkg.equals(lastPkg) && (now - lastLaunchMs) < 400L) return;
        lastPkg = pkg;
        lastLaunchMs = now;
        launchBlockedScreen(pkg);
    }

    void launchBlockedScreen(String pkg) {
        try {
            Intent i = new Intent(this, BlockedAppActivity.class);
            i.putExtra(BlockedAppActivity.EXTRA_PACKAGE, pkg);
            i.putExtra(BlockedAppActivity.EXTRA_LABEL, AppInventory.resolveLabel(this, pkg));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_NO_ANIMATION);
            startActivity(i);
        } catch (Throwable ignored) { }
    }

    @Override
    public void onInterrupt() {
    }

    @Override
    public void onDestroy() {
        connected = false;
        super.onDestroy();
    }
}
