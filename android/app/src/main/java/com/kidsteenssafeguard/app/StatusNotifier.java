package com.kidsteenssafeguard.app;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Kids/Teens SafeGuard status notifications (1.2.1).
 * Uses the phone's persistent device token (SharedPreferences "safeguard", key "token"),
 * which survives the 5-minute parent logout, to read the account overview.
 * Checks about every 15 minutes in the background, every 2 minutes while the VPN
 * service is running, and shortly after the phone connects to an account.
 */
public final class StatusNotifier {
    static final String SERVER = "https://kidsteens-safeguard.kidsteenssafeguard.workers.dev";
    static final String CHANNEL = "safeguard_status";
    static final String PREFS = "safeguard_notify";
    static final String ACTION = "com.kidsteenssafeguard.app.STATUS_CHECK";
    static final long INTERVAL_MS = 15 * 60 * 1000L;
    static final long SERVICE_INTERVAL_S = 120L;
    static final long OFFLINE_AFTER_MS = 10 * 60 * 1000L;
    static final long MIN_GAP_MS = 45 * 1000L;

    private static volatile Context appContext;
    private static ScheduledExecutorService serviceLoop;
    private static ScheduledFuture<?> serviceTask;
    private static volatile long lastCheckMs;

    private StatusNotifier() {}

    static Context app(Context c) {
        if (c != null) appContext = c.getApplicationContext();
        return appContext;
    }

    /** Called from MainActivity.onCreate. Does not request permissions. */
    public static void start(Context context) {
        try {
            app(context);
            schedule(context);
            checkAsync(context);
        } catch (Throwable ignored) {
        }
    }

    /** Called from MainActivity.onResume, so returning to the app refreshes soon. */
    public static void onResume(Context context) {
        try {
            app(context);
            checkAsync(context);
        } catch (Throwable ignored) {
        }
    }

    /** Called from the boot receiver. */
    public static void onBoot(Context context) {
        try {
            app(context);
            schedule(context);
            checkAsync(context);
        } catch (Throwable ignored) {
        }
    }

    /** Called from Store.saveRemote after the device token is saved (connect or sync). */
    public static void onTokenSaved() {
        try {
            final Context c = appContext;
            if (c == null) return;
            Thread t = new Thread(new Runnable() {
                public void run() {
                    try {
                        Thread.sleep(1500);
                        check(c, true);
                    } catch (Throwable ignored) {
                    }
                }
            }, "SafeGuardStatusConnect");
            t.setDaemon(true);
            t.start();
        } catch (Throwable ignored) {
        }
    }

    /** Called when the VPN service starts: check every 2 minutes while it runs. */
    public static synchronized void onServiceStart(Context context) {
        try {
            final Context c = app(context);
            if (serviceLoop == null) serviceLoop = Executors.newSingleThreadScheduledExecutor();
            if (serviceTask != null && !serviceTask.isCancelled()) return;
            serviceTask = serviceLoop.scheduleWithFixedDelay(new Runnable() {
                public void run() {
                    try {
                        check(c, false);
                    } catch (Throwable ignored) {
                    }
                }
            }, 20, SERVICE_INTERVAL_S, TimeUnit.SECONDS);
        } catch (Throwable ignored) {
        }
    }

    /** Called when the VPN service is destroyed. */
    public static synchronized void onServiceStop() {
        try {
            if (serviceTask != null) serviceTask.cancel(false);
            serviceTask = null;
        } catch (Throwable ignored) {
        }
    }

    static void schedule(Context context) {
        try {
            AlarmManager am = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            Intent i = new Intent(context, Receiver.class).setAction(ACTION);
            PendingIntent pi = PendingIntent.getBroadcast(context, 0x4b54, i,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            am.setInexactRepeating(AlarmManager.RTC_WAKEUP, System.currentTimeMillis() + INTERVAL_MS, INTERVAL_MS, pi);
        } catch (Throwable ignored) {
        }
    }

    static void checkAsync(Context context) {
        final Context c = app(context);
        Thread t = new Thread(new Runnable() {
            public void run() {
                try {
                    check(c, false);
                } catch (Throwable ignored) {
                }
            }
        }, "SafeGuardStatus");
        t.setDaemon(true);
        t.start();
    }

    static String sha(String s) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes("UTF-8"));
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 8; i++) b.append(String.format("%02x", d[i]));
        return b.toString();
    }

    static synchronized void check(Context context, boolean force) throws Exception {
        if (context == null) return;
        long t0 = System.currentTimeMillis();
        if (!force && t0 - lastCheckMs < MIN_GAP_MS) return;
        SharedPreferences dev = context.getSharedPreferences("safeguard", Context.MODE_PRIVATE);
        String token = dev.getString("token", "");
        if (token == null || token.isEmpty()) return;
        lastCheckMs = t0;
        String body = get(SERVER + "/api/device/overview", token);
        if (body == null) return;
        JSONObject root = new JSONObject(body);
        String account = root.optString("account_id", "");
        JSONArray list = root.optJSONArray("computers");
        if (list == null || account.isEmpty()) return;
        long now = root.optLong("server_time_ms", System.currentTimeMillis());
        SharedPreferences p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        boolean sameAccount = account.equals(p.getString("account_id", "")) && p.getBoolean("has_baseline", false);
        SharedPreferences.Editor e = p.edit();
        if (!sameAccount) e.clear();
        e.putString("account_id", account);
        e.putBoolean("has_baseline", true);
        StringBuilder msg = new StringBuilder();
        int changes = 0;
        for (int i = 0; i < list.length(); i++) {
            JSONObject c = list.getJSONObject(i);
            String id = c.optString("id", "");
            String name = c.optString("profile_name", "Computer");
            boolean on = c.optBoolean("protection_on", false);
            boolean windows = c.optBoolean("windows", false);
            long seen = c.optLong("last_seen_ms", 0L);
            boolean online = windows && seen > 0 && (now - seen) < OFFLINE_AFTER_MS;
            String kp = "p_" + id;
            String ko = "o_" + id;
            if (sameAccount && p.contains(kp)) {
                boolean wasOn = p.getBoolean(kp, on);
                if (wasOn != on) {
                    msg.append(name).append(": protection turned ").append(on ? "ON" : "OFF").append(". ");
                    changes++;
                }
                if (windows && p.contains(ko)) {
                    boolean wasOnline = p.getBoolean(ko, online);
                    if (wasOnline && !online) {
                        msg.append(name).append(" went offline. ");
                        changes++;
                    } else if (!wasOnline && online) {
                        msg.append(name).append(" is online again. ");
                        changes++;
                    }
                }
            }
            e.putBoolean(kp, on);
            if (windows) e.putBoolean(ko, online);
        }
        e.apply();
        if (changes > 0) {
            notify(context, changes == 1 ? "SafeGuard update" : "SafeGuard updates", msg.toString().trim());
        }
    }

    static String get(String url, String token) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
        try {
            c.setConnectTimeout(15000);
            c.setReadTimeout(15000);
            c.setRequestProperty("Authorization", "Bearer " + token);
            c.setRequestProperty("Accept", "application/json");
            c.setRequestProperty("User-Agent", "KidsTeensSafeGuardAndroid/1.2.1");
            int code = c.getResponseCode();
            if (code != 200) return null;
            InputStream in = c.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            in.close();
            return out.toString("UTF-8");
        } finally {
            c.disconnect();
        }
    }

    static void notify(Context context, String title, String text) {
        try {
            if (Build.VERSION.SDK_INT >= 33
                    && context.checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
                return;
            }
            NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (Build.VERSION.SDK_INT >= 26) {
                NotificationChannel ch = new NotificationChannel(CHANNEL, "SafeGuard status updates", NotificationManager.IMPORTANCE_DEFAULT);
                ch.setDescription("Protection changes and computers going offline or online");
                nm.createNotificationChannel(ch);
            }
            Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(context, CHANNEL) : new Notification.Builder(context);
            Intent open = context.getPackageManager().getLaunchIntentForPackage(context.getPackageName());
            if (open != null) {
                b.setContentIntent(PendingIntent.getActivity(context, 0x4b55, open,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
            }
            int icon = context.getResources().getIdentifier("ic_notification", "drawable", context.getPackageName());
            b.setSmallIcon(icon != 0 ? icon : android.R.drawable.stat_notify_sync)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setStyle(new Notification.BigTextStyle().bigText(text))
                    .setAutoCancel(true);
            nm.notify(0x4b54, b.build());
        } catch (Throwable ignored) {
        }
    }

    public static final class Receiver extends BroadcastReceiver {
        @Override
        public void onReceive(final Context context, Intent intent) {
            final PendingResult pending = goAsync();
            final Context app = context.getApplicationContext();
            appContext = app;
            new Thread(new Runnable() {
                public void run() {
                    try {
                        check(app, false);
                    } catch (Throwable ignored) {
                    } finally {
                        pending.finish();
                    }
                }
            }, "SafeGuardStatusAlarm").start();
        }
    }
}
