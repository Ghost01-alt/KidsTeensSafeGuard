package com.kidsteenssafeguard.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.provider.Settings;
import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** Saved state for 2.1.0. Keeps the safeguard_v200 prefs file so upgrading from 2.0.0 keeps the activation key. */
public final class Store {
    public static final String PREFS = "safeguard_v200";
    public static final String APP_VERSION = "2.1.0";
    public static final String MODE_LOCK = "lock";
    public static final String MODE_INTERNET = "internet";
    private static final Object LOCK = new Object();

    private Store() {}

    public static final class BlockedApp {
        public final String packageName;
        public final String mode;
        public BlockedApp(String packageName, String mode) {
            this.packageName = packageName;
            this.mode = MODE_INTERNET.equals(mode) ? MODE_INTERNET : MODE_LOCK;
        }
    }

    static SharedPreferences p(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static String token(Context c) { return p(c).getString("device_token", ""); }
    public static boolean activated(Context c) { return !token(c).isEmpty(); }
    public static String profile(Context c) { return p(c).getString("profile_name", ""); }
    public static String keyHint(Context c) { return p(c).getString("key_hint", ""); }
    public static boolean remoteProtectionOn(Context c) { return p(c).getBoolean("protection_on", true); }
    public static boolean desiredRunning(Context c) { return p(c).getBoolean("desired_running", false); }
    public static boolean stoppedByParent(Context c) { return p(c).getBoolean("stopped_by_parent", false); }
    public static long pauseUntil(Context c) { return p(c).getLong("pause_until", 0L); }
    public static long lastSync(Context c) { return p(c).getLong("last_sync", 0L); }
    public static String syncError(Context c) { return p(c).getString("sync_error", ""); }
    public static boolean tokenInvalid(Context c) { return p(c).getBoolean("token_invalid", false); }
    public static String pinSalt(Context c) { return p(c).getString("pin_salt", ""); }
    public static String pinHash(Context c) { return p(c).getString("pin_hash", ""); }
    public static boolean vpnPermissionNeeded(Context c) { return p(c).getBoolean("vpn_permission_needed", false); }

    public static boolean paused(Context c) { return pauseUntil(c) > System.currentTimeMillis(); }

    public static long pauseRemainingMs(Context c) {
        return Math.max(0L, pauseUntil(c) - System.currentTimeMillis());
    }

    /** True when website and app blocking must be enforced right now. */
    public static boolean filtering(Context c) {
        return activated(c) && desiredRunning(c) && !stoppedByParent(c) && remoteProtectionOn(c) && !paused(c);
    }

    public static List<String> list(Context c, String key) {
        List<String> out = new ArrayList<String>();
        try {
            JSONArray a = new JSONArray(p(c).getString(key, "[]"));
            for (int i = 0; i < a.length(); i++) out.add(a.getString(i));
        } catch (Exception ignored) {
        }
        return out;
    }

    public static List<String> blockedSites(Context c) { return list(c, "blocked_sites"); }
    public static List<String> allowedSites(Context c) { return list(c, "allowed_websites"); }

    /** Structured list of per-app blocks: [{package, mode: "lock"|"internet"}]. */
    public static List<BlockedApp> blockedAppEntries(Context c) {
        List<BlockedApp> out = new ArrayList<BlockedApp>();
        Set<String> seen = new HashSet<String>();
        String self = c.getApplicationContext().getPackageName();
        try {
            JSONArray a = new JSONArray(p(c).getString("blocked_apps", "[]"));
            for (int i = 0; i < a.length(); i++) {
                Object item = a.opt(i);
                String pkg = "";
                String mode = MODE_LOCK;
                if (item instanceof JSONObject) {
                    JSONObject o = (JSONObject) item;
                    pkg = o.optString("package", "").trim();
                    mode = o.optString("mode", MODE_LOCK).trim();
                } else if (item instanceof String) {
                    pkg = ((String) item).trim();
                    mode = MODE_LOCK;
                }
                if (!pkg.isEmpty() && !pkg.equals(self) && seen.add(pkg)) {
                    out.add(new BlockedApp(pkg, mode));
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    public static Set<String> lockAppPackages(Context c) {
        Set<String> out = new HashSet<String>();
        for (BlockedApp a : blockedAppEntries(c)) {
            if (MODE_LOCK.equals(a.mode)) out.add(a.packageName);
        }
        return out;
    }

    public static Set<String> cutInternetPackages(Context c) {
        Set<String> out = new HashSet<String>();
        for (BlockedApp a : blockedAppEntries(c)) {
            if (MODE_INTERNET.equals(a.mode)) out.add(a.packageName);
        }
        return out;
    }

    public static boolean isAppLockedNow(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty() || !filtering(c)) return false;
        if (pkg.equals(c.getApplicationContext().getPackageName())) return false;
        return lockAppPackages(c).contains(pkg);
    }

    public static void removeBlockedAppLocal(Context c, String pkg) {
        synchronized (LOCK) {
            List<BlockedApp> cur = blockedAppEntries(c);
            JSONArray next = new JSONArray();
            for (BlockedApp a : cur) {
                if (a.packageName.equals(pkg)) continue;
                try {
                    JSONObject o = new JSONObject();
                    o.put("package", a.packageName);
                    o.put("mode", a.mode);
                    next.put(o);
                } catch (Exception ignored) { }
            }
            p(c).edit().putString("blocked_apps", next.toString()).commit();
        }
    }

    static JSONArray arr(JSONObject o, String key) {
        JSONArray a = o.optJSONArray(key);
        if (a != null) return a;
        try {
            String s = o.optString(key, "");
            if (s.startsWith("[")) return new JSONArray(s);
        } catch (Exception ignored) {
        }
        return new JSONArray();
    }

    static List<String> toList(JSONArray a) {
        List<String> raw = new ArrayList<String>();
        for (int i = 0; i < a.length(); i++) raw.add(a.optString(i, ""));
        return DomainFilter.normalizeList(raw);
    }

    static String json(List<String> l) { return new JSONArray(l).toString(); }

    /** Save the answer from /api/device/activate. */
    public static void saveActivation(Context c, JSONObject r, String key) {
        synchronized (LOCK) {
            SharedPreferences.Editor e = p(c).edit();
            e.putString("device_token", r.optString("device_token", ""));
            e.putString("profile_id", r.optString("id", ""));
            String norm = Api.normalizeKey(key);
            e.putString("key_hint", norm.length() >= 4 ? "KTSG-****-****-" + norm.substring(norm.length() - 4) : "");
            e.putBoolean("token_invalid", false);
            e.putBoolean("stopped_by_parent", false);
            e.putLong("pause_until", 0L);
            e.putBoolean("desired_running", true);
            applySettings(e, r);
            e.commit();
            c.getApplicationContext().getSharedPreferences("safeguard", Context.MODE_PRIVATE)
                    .edit().putString("token", r.optString("device_token", "")).apply();
        }
    }

    /** Save the answer from /api/device/settings. Returns true if protection_on changed from off to on. */
    public static boolean saveSettings(Context c, JSONObject r) {
        synchronized (LOCK) {
            boolean was = remoteProtectionOn(c);
            boolean now = r.optBoolean("protection_on", was);
            SharedPreferences.Editor e = p(c).edit();
            applySettings(e, r);
            e.putLong("last_sync", System.currentTimeMillis());
            e.putString("sync_error", "");
            e.putBoolean("token_invalid", false);
            if (!was && now) {
                e.putBoolean("stopped_by_parent", false);
                e.putBoolean("desired_running", true);
            }
            e.commit();
            return !was && now;
        }
    }

    static void applySettings(SharedPreferences.Editor e, JSONObject r) {
        if (r.has("profile_name")) e.putString("profile_name", r.optString("profile_name", ""));
        if (r.has("protection_on")) e.putBoolean("protection_on", r.optBoolean("protection_on", true));
        if (r.has("blocked_sites")) e.putString("blocked_sites", json(toList(arr(r, "blocked_sites"))));
        if (r.has("allowed_websites")) e.putString("allowed_websites", json(toList(arr(r, "allowed_websites"))));
        if (r.has("blocked_apps")) {
            JSONArray ba = arr(r, "blocked_apps");
            e.putString("blocked_apps", ba != null ? ba.toString() : "[]");
        }
        String salt = r.optString("pin_salt", "");
        String hash = r.optString("pin_hash", "");
        if (!salt.isEmpty() && !hash.isEmpty() && !"null".equals(salt) && !"null".equals(hash)) {
            e.putString("pin_salt", salt);
            e.putString("pin_hash", hash);
        }
    }

    public static void setSyncError(Context c, String msg) { p(c).edit().putString("sync_error", msg == null ? "" : msg).apply(); }
    public static void setTokenInvalid(Context c, boolean v) { p(c).edit().putBoolean("token_invalid", v).apply(); }
    public static void setDesiredRunning(Context c, boolean v) { p(c).edit().putBoolean("desired_running", v).commit(); }
    public static void setVpnPermissionNeeded(Context c, boolean v) { p(c).edit().putBoolean("vpn_permission_needed", v).apply(); }

    public static void stopByParent(Context c) {
        p(c).edit().putBoolean("stopped_by_parent", true).putBoolean("desired_running", false).putLong("pause_until", 0L).commit();
    }

    public static void startByParent(Context c) {
        p(c).edit().putBoolean("stopped_by_parent", false).putBoolean("desired_running", true).putLong("pause_until", 0L).commit();
    }

    public static void pause(Context c, int minutes) {
        p(c).edit().putLong("pause_until", System.currentTimeMillis() + minutes * 60_000L).commit();
    }

    public static void endPause(Context c) { p(c).edit().putLong("pause_until", 0L).commit(); }

    // ---------------- Parent code (PBKDF2-HMAC-SHA256, 100000 rounds) ----------------

    public static boolean hasParentCode(Context c) { return !pinSalt(c).isEmpty() && !pinHash(c).isEmpty(); }

    public static boolean checkParentCode(Context c, String code) {
        if (code == null || !hasParentCode(c)) return false;
        try {
            byte[] salt = Base64.decode(pinSalt(c), Base64.DEFAULT);
            PBEKeySpec spec = new PBEKeySpec(code.trim().toCharArray(), salt, 100_000, 256);
            byte[] dk = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            byte[] expected = Base64.decode(pinHash(c), Base64.DEFAULT);
            if (dk.length != expected.length) return false;
            int diff = 0;
            for (int i = 0; i < dk.length; i++) diff |= dk[i] ^ expected[i];
            return diff == 0;
        } catch (Exception e) {
            return false;
        }
    }

    public static int pinFailures(Context c) { return p(c).getInt("pin_failures", 0); }
    public static long pinLockedUntil(Context c) { return p(c).getLong("pin_locked_until", 0L); }

    public static void recordPinFailure(Context c) {
        int f = pinFailures(c) + 1;
        SharedPreferences.Editor e = p(c).edit();
        if (f >= 5) {
            e.putInt("pin_failures", 0);
            e.putLong("pin_locked_until", System.currentTimeMillis() + 60_000L);
        } else {
            e.putInt("pin_failures", f);
        }
        e.apply();
    }

    public static void resetPinFailures(Context c) { p(c).edit().putInt("pin_failures", 0).apply(); }

    public static String deviceName(Context c) {
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        String brand = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String name = model;
        if (!brand.isEmpty() && !model.toLowerCase().startsWith(brand.toLowerCase())) name = brand + " " + model;
        try {
            String dn = Settings.Global.getString(c.getContentResolver(), "device_name");
            if (dn != null && !dn.trim().isEmpty() && model.isEmpty()) name = dn.trim();
        } catch (Throwable ignored) {
        }
        name = name.replaceAll("[\\p{Cntrl}]", "").trim();
        if (name.isEmpty()) name = "Android phone";
        if (name.length() > 50) name = name.substring(0, 50);
        return name;
    }
}
