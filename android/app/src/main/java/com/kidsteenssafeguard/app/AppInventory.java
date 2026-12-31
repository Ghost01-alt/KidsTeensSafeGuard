package com.kidsteenssafeguard.app;

import android.app.AppOpsManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;
import android.os.Process;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Collects installed launchable apps and checks Lock screen permission state. */
public final class AppInventory {
    private AppInventory() {}

    public static JSONArray listLaunchableApps(Context c) {
        PackageManager pm = c.getPackageManager();
        String self = c.getApplicationContext().getPackageName();

        // Skip home launchers so a parent never accidentally locks themselves out of the home screen.
        Set<String> launchers = new HashSet<String>();
        try {
            Intent home = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME);
            List<ResolveInfo> hs = pm.queryIntentActivities(home, 0);
            if (hs != null) {
                for (ResolveInfo ri : hs) {
                    if (ri.activityInfo != null && ri.activityInfo.packageName != null) {
                        launchers.add(ri.activityInfo.packageName);
                    }
                }
            }
        } catch (Throwable ignored) { }

        Map<String, String> byPkg = new HashMap<String, String>();
        try {
            Intent main = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
            List<ResolveInfo> list = pm.queryIntentActivities(main, 0);
            if (list != null) {
                for (ResolveInfo ri : list) {
                    if (ri.activityInfo == null || ri.activityInfo.packageName == null) continue;
                    String pkg = ri.activityInfo.packageName;
                    if (pkg.equals(self) || launchers.contains(pkg)) continue;
                    if (byPkg.containsKey(pkg)) continue;
                    CharSequence lbl = ri.loadLabel(pm);
                    String name = lbl == null ? pkg : lbl.toString().trim();
                    if (name.isEmpty()) name = pkg;
                    if (name.length() > 80) name = name.substring(0, 80);
                    byPkg.put(pkg, name);
                }
            }
        } catch (Throwable ignored) { }

        List<Map.Entry<String, String>> entries = new ArrayList<Map.Entry<String, String>>(byPkg.entrySet());
        Collections.sort(entries, new Comparator<Map.Entry<String, String>>() {
            public int compare(Map.Entry<String, String> a, Map.Entry<String, String> b) {
                int r = a.getValue().toLowerCase(Locale.ROOT).compareTo(b.getValue().toLowerCase(Locale.ROOT));
                return r != 0 ? r : a.getKey().compareTo(b.getKey());
            }
        });

        JSONArray out = new JSONArray();
        for (Map.Entry<String, String> e : entries) {
            try {
                JSONObject o = new JSONObject();
                o.put("package", e.getKey());
                o.put("label", e.getValue());
                out.put(o);
            } catch (Exception ignored) { }
        }
        return out;
    }

    public static String resolveLabel(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return "";
        try {
            PackageManager pm = c.getPackageManager();
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            CharSequence lbl = pm.getApplicationLabel(ai);
            if (lbl != null && lbl.length() > 0) return lbl.toString();
        } catch (Throwable ignored) { }
        return pkg;
    }

    public static boolean isAccessibilityEnabled(Context c) {
        if (AppLockAccessibilityService.connected) return true;
        try {
            String enabled = Settings.Secure.getString(c.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (enabled == null || enabled.isEmpty()) return false;
            String pkg = c.getApplicationContext().getPackageName();
            String full = pkg + "/" + AppLockAccessibilityService.class.getName();
            String shortName = pkg + "/." + AppLockAccessibilityService.class.getSimpleName();
            for (String s : enabled.split(":")) {
                if (full.equalsIgnoreCase(s) || shortName.equalsIgnoreCase(s)) return true;
            }
        } catch (Throwable ignored) { }
        return false;
    }

    public static boolean isUsageAccessGranted(Context c) {
        try {
            AppOpsManager ops = (AppOpsManager) c.getSystemService(Context.APP_OPS_SERVICE);
            if (ops == null) return false;
            int mode;
            if (Build.VERSION.SDK_INT >= 29) {
                mode = ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.getPackageName());
            } else {
                mode = ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.getPackageName());
            }
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isOverlayGranted(Context c) {
        try {
            return Settings.canDrawOverlays(c);
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isLockReady(Context c) {
        return isAccessibilityEnabled(c) || (isUsageAccessGranted(c) && isOverlayGranted(c));
    }

    public static JSONObject permissionsJson(Context c) {
        JSONObject o = new JSONObject();
        try {
            o.put("accessibility", isAccessibilityEnabled(c));
            o.put("usage_access", isUsageAccessGranted(c));
            o.put("overlay", isOverlayGranted(c));
        } catch (Exception ignored) { }
        return o;
    }

    public static String lockStatusLabel(Context c) {
        if (isAccessibilityEnabled(c)) return "Ready (Accessibility)";
        if (isUsageAccessGranted(c) && isOverlayGranted(c)) return "Ready (Usage access + Overlay)";
        if (isUsageAccessGranted(c)) return "Needs Display over other apps (or Accessibility)";
        return "OFF - tap Set up Lock screen permission";
    }
}
