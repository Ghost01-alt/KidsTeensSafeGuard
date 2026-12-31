package com.kidsteenssafeguard.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputFilter;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONObject;

import java.text.DateFormat;
import java.util.Date;
import java.util.List;

/** Screens: activation key, numbered menu (1 Status, 2 Activation key, 3 Blocked apps & websites, 4 Parent options), 0 Exit. */
public class MainActivity extends Activity {
    static final int REQ_VPN = 10;
    static final int REQ_NOTIFY = 11;

    static final int SCREEN_ACTIVATE = 0, SCREEN_MENU = 1, SCREEN_STATUS = 2, SCREEN_KEY = 3,
            SCREEN_SITES = 4, SCREEN_PARENT = 5, SCREEN_VPN = 6, SCREEN_LOCK_SETUP = 7;

    final Handler ui = new Handler(Looper.getMainLooper());
    int screen = SCREEN_MENU;
    boolean askedNotify = false;
    String verifiedParentCode = "";
    Typeface heading, body, bodyBold;

    final Runnable refresher = new Runnable() {
        public void run() {
            if (screen == SCREEN_STATUS || screen == SCREEN_MENU || screen == SCREEN_LOCK_SETUP) render();
            ui.postDelayed(this, 3000);
        }
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        heading = Typeface.createFromAsset(getAssets(), "fonts/baloo2_bold.ttf");
        body = Typeface.createFromAsset(getAssets(), "fonts/nunito.ttf");
        bodyBold = Typeface.createFromAsset(getAssets(), "fonts/nunito_bold.ttf");
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        StatusNotifier.start(this);
        screen = Store.activated(this) ? SCREEN_MENU : SCREEN_ACTIVATE;
    }

    @Override
    protected void onResume() {
        super.onResume();
        StatusNotifier.onResume(this);
        if (!Store.activated(this)) screen = SCREEN_ACTIVATE;
        else if (screen == SCREEN_ACTIVATE) screen = SCREEN_MENU;
        if (Store.activated(this)) {
            FilterVpnService.ensureRunning(this);
            syncInBackground();
        }
        render();
        ui.removeCallbacks(refresher);
        ui.postDelayed(refresher, 3000);
    }

    @Override
    protected void onPause() {
        ui.removeCallbacks(refresher);
        super.onPause();
    }

    @Override
    public void onBackPressed() {
        if (screen == SCREEN_MENU || screen == SCREEN_ACTIVATE || screen == SCREEN_VPN) {
            super.onBackPressed();
        } else {
            screen = SCREEN_MENU;
            render();
        }
    }

    void syncInBackground() {
        new Thread(new Runnable() { public void run() {
            FilterVpnService.pollOnce(getApplicationContext());
            ui.post(new Runnable() { public void run() {
                if (screen == SCREEN_STATUS || screen == SCREEN_MENU || screen == SCREEN_LOCK_SETUP) render();
            } });
        } }, "SafeGuardSync").start();
    }

    // ---------------- look ----------------

    int dp(float v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    TextView text(String s, float sp, boolean head, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTypeface(head ? heading : bodyBold);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.1f);
        return t;
    }

    GradientDrawable rounded(int fill, int stroke, float radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radius));
        if (stroke != 0) g.setStroke(dp(1.5f), stroke);
        return g;
    }

    Button bigButton(String label, final Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(21);
        b.setTypeface(heading);
        b.setTextColor(Color.WHITE);
        b.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        b.setPadding(dp(22), dp(14), dp(18), dp(14));
        b.setBackground(rounded(0xE61B4F9C, 0xFF6EA8FF, 18));
        b.setStateListAnimator(null);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(7), 0, dp(7));
        b.setLayoutParams(lp);
        b.setMinHeight(dp(64));
        b.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { action.run(); } });
        return b;
    }

    Button smallButton(String label, final Runnable action) {
        Button b = bigButton(label, action);
        b.setTextSize(17);
        b.setGravity(Gravity.CENTER);
        b.setBackground(rounded(0xCC12305C, 0xFF6EA8FF, 14));
        b.setMinHeight(dp(50));
        return b;
    }

    Button warnButton(String label, final Runnable action) {
        Button b = smallButton(label, action);
        b.setBackground(rounded(0xE67A3E00, 0xFFFFB74D, 14));
        b.setTextColor(0xFFFFF4E0);
        return b;
    }

    LinearLayout card() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(20), dp(22), dp(20), dp(22));
        l.setBackground(rounded(0xD90A1A33, 0x666EA8FF, 22));
        return l;
    }

    void setScreen(LinearLayout content) {
        FrameLayout root = new FrameLayout(this);
        ImageView bg = new ImageView(this);
        bg.setImageResource(R.drawable.background);
        bg.setScaleType(ImageView.ScaleType.CENTER_CROP);
        root.addView(bg, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        View shade = new View(this);
        shade.setBackgroundColor(0x99030A18);
        root.addView(shade, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout outer = new LinearLayout(this);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setGravity(Gravity.CENTER_HORIZONTAL);
        outer.setPadding(dp(16), dp(28), dp(16), dp(28));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(92), dp(92));
        lp.bottomMargin = dp(6);
        outer.addView(logo, lp);
        TextView title = text("Kids/Teens SafeGuard", 30, true, Color.WHITE);
        title.setGravity(Gravity.CENTER);
        outer.addView(title);
        TextView ver = text("Android " + Store.APP_VERSION, 13, false, 0xFFB9DCFF);
        ver.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams vp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vp.bottomMargin = dp(14);
        outer.addView(ver, vp);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        content.setLayoutParams(cp);
        outer.addView(content);
        sv.addView(outer);
        root.addView(sv, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(root);
    }

    void render() {
        switch (screen) {
            case SCREEN_ACTIVATE: showActivate(false); break;
            case SCREEN_KEY: showActivate(true); break;
            case SCREEN_STATUS: showStatus(); break;
            case SCREEN_SITES: showSites(); break;
            case SCREEN_PARENT: showParent(); break;
            case SCREEN_VPN: showVpnExplain(); break;
            case SCREEN_LOCK_SETUP: showLockSetup(); break;
            default: showMenu();
        }
    }

    void go(int s) { screen = s; render(); }

    // ---------------- activation ----------------

    void showActivate(final boolean change) {
        LinearLayout c = card();
        c.addView(text(change ? "2  Activation key" : "Activate this phone", 24, true, Color.WHITE));
        if (change && Store.activated(this)) {
            c.addView(text("This phone is activated" + (Store.profile(this).isEmpty() ? "" : " as \"" + Store.profile(this) + "\"")
                    + (Store.keyHint(this).isEmpty() ? "" : ".\nKey used: " + Store.keyHint(this))
                    + (Store.tokenInvalid(this) ? "\n\nThe website no longer accepts this phone's connection. Enter the activation key again." : "."), 16, false, 0xFFE6F0FF));
            c.addView(text("To link it again, type or paste the activation key below.", 15, false, 0xFFB9DCFF));
        } else {
            c.addView(text("Type or paste the activation key from the email sent to the parent's sign-up email address.\n\nThe key looks like KTSG-XXXX-XXXX-XXXX.", 16, false, 0xFFE6F0FF));
        }
        final EditText in = new EditText(this);
        in.setHint("KTSG-XXXX-XXXX-XXXX");
        in.setHintTextColor(0xFF8FB3DD);
        in.setTextColor(Color.WHITE);
        in.setTextSize(22);
        in.setTypeface(bodyBold);
        in.setSingleLine(true);
        in.setGravity(Gravity.CENTER);
        in.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        in.setFilters(new InputFilter[]{new InputFilter.LengthFilter(40)});
        in.setBackground(rounded(0xFF061226, 0xFF6EA8FF, 12));
        in.setPadding(dp(12), dp(12), dp(12), dp(12));
        in.setImeOptions(EditorInfo.IME_ACTION_DONE);
        LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ip.setMargins(0, dp(14), 0, dp(6));
        c.addView(in, ip);
        c.addView(smallButton("Paste from clipboard", new Runnable() { public void run() {
            try {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                ClipData cd = cm == null ? null : cm.getPrimaryClip();
                if (cd != null && cd.getItemCount() > 0 && cd.getItemAt(0).coerceToText(MainActivity.this) != null) {
                    String t = cd.getItemAt(0).coerceToText(MainActivity.this).toString().trim();
                    java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?i)KTSG[\\s\\-]*[A-Z0-9]{4}[\\s\\-]*[A-Z0-9]{4}[\\s\\-]*[A-Z0-9]{4}").matcher(t);
                    if (m.find()) t = m.group();
                    in.setText(t);
                    in.setSelection(in.getText().length());
                } else {
                    toast("The clipboard is empty.");
                }
            } catch (Exception e) {
                toast("Could not read the clipboard. Press and hold the box and choose Paste.");
            }
        } }));
        final TextView msg = text("", 15, false, 0xFFFFC9C9);
        final Button goBtn = bigButton("Activate", new Runnable() { public void run() { } });
        goBtn.setGravity(Gravity.CENTER);
        c.addView(goBtn);
        c.addView(msg);
        if (change) c.addView(smallButton("0  Back to menu", new Runnable() { public void run() { go(SCREEN_MENU); } }));
        goBtn.setOnClickListener(new View.OnClickListener() { public void onClick(View v) {
            final String key = in.getText().toString().trim();
            if (Api.normalizeKey(key).isEmpty()) { msg.setText("Please type or paste the activation key."); return; }
            goBtn.setEnabled(false);
            msg.setTextColor(0xFFB9DCFF);
            msg.setText("Checking the key...");
            new Thread(new Runnable() { public void run() {
                try {
                    final JSONObject r = Api.activate(key, Store.deviceName(MainActivity.this));
                    Store.saveActivation(getApplicationContext(), r, key);
                    FilterVpnService.maybeReportApps(getApplicationContext(), Store.token(getApplicationContext()), true);
                    ui.post(new Runnable() { public void run() {
                        StatusNotifier.onTokenSaved();
                        afterActivation();
                    } });
                } catch (final Api.ApiException e) {
                    ui.post(new Runnable() { public void run() {
                        goBtn.setEnabled(true);
                        msg.setTextColor(0xFFFFC9C9);
                        String m = e.getMessage();
                        if (e.status == 409) m = "This account already has 5 devices. Remove one on the parent website, then try again.";
                        msg.setText(m);
                    } });
                }
            } }, "SafeGuardActivate").start();
        } });
        setScreen(c);
    }

    void afterActivation() {
        askNotifications();
        if (VpnService.prepare(this) != null) {
            go(SCREEN_VPN);
        } else {
            FilterVpnService.ensureRunning(this);
            toast("Activated. Protection is starting.");
            go(SCREEN_MENU);
        }
    }

    void askNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && !askedNotify
                && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
            askedNotify = true;
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIFY);
        }
    }

    void showVpnExplain() {
        LinearLayout c = card();
        c.addView(text("Allow the VPN connection", 24, true, Color.WHITE));
        c.addView(text("Kids/Teens SafeGuard filters websites and cuts internet for chosen apps using a local VPN on this phone. It does not send your browsing to anyone else.\n\n"
                + "Next, Android will ask \"Connection request\" or \"Kids/Teens SafeGuard wants to set up a VPN connection\". Tap OK (or Allow).", 16, false, 0xFFE6F0FF));
        c.addView(bigButton("Continue", new Runnable() { public void run() { requestVpn(); } }));
        c.addView(smallButton("Not now", new Runnable() { public void run() { go(SCREEN_MENU); } }));
        setScreen(c);
    }

    void requestVpn() {
        Intent i = VpnService.prepare(this);
        if (i == null) {
            FilterVpnService.ensureRunning(this);
            go(SCREEN_MENU);
            return;
        }
        try {
            startActivityForResult(i, REQ_VPN);
        } catch (Exception e) {
            toast("Android could not open the VPN permission screen.");
        }
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_VPN) {
            if (res == RESULT_OK) {
                Store.setVpnPermissionNeeded(this, false);
                FilterVpnService.ensureRunning(this);
                toast("Protection started.");
            } else {
                Store.setVpnPermissionNeeded(this, true);
                toast("VPN permission was not allowed. Protection cannot filter websites until it is allowed.");
            }
            go(SCREEN_MENU);
        }
    }

    // ---------------- Lock screen permission setup ----------------

    void showLockSetup() {
        LinearLayout c = card();
        c.addView(text("Lock screen permission", 24, true, Color.WHITE));
        boolean a11y = AppInventory.isAccessibilityEnabled(this);
        boolean usage = AppInventory.isUsageAccessGranted(this);
        boolean overlay = AppInventory.isOverlayGranted(this);
        boolean ready = AppInventory.isLockReady(this);

        TextView st = text("Status: " + AppInventory.lockStatusLabel(this), 16, false, ready ? 0xFF8CF0B0 : 0xFFFFD27A);
        st.setPadding(0, dp(6), 0, dp(10));
        c.addView(st);

        c.addView(text("This permission is ONLY needed for apps set to \"Lock screen\" on the parent website (Cut internet works without it).\n\n"
                + "Recommended (fastest): Turn on Accessibility\n"
                + "1. Tap Open Accessibility settings below.\n"
                + "2. Tap Kids/Teens SafeGuard App Lock (under Downloaded apps).\n"
                + "3. Turn ON Use Kids/Teens SafeGuard App Lock and tap Allow.\n\n"
                + "If it is grayed out (\"Restricted setting\" on Android 13/14):\n"
                + "1. Tap Open App Info below.\n"
                + "2. Tap the 3 dots at top-right and tap Allow restricted settings.\n"
                + "3. Come back here and tap Open Accessibility settings again.", 15, false, 0xFFE6F0FF));

        c.addView(bigButton(a11y ? "Accessibility: ON" : "Open Accessibility settings", new Runnable() { public void run() {
            try { startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)); }
            catch (Exception e) { toast("Could not open Accessibility settings."); }
        } }));
        c.addView(smallButton("Open App Info (for Restricted setting)", new Runnable() { public void run() {
            try {
                Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName()));
                startActivity(i);
            } catch (Exception e) { toast("Could not open App Info."); }
        } }));

        TextView alt = text("\nAlternative (if you prefer Usage access instead of Accessibility): turn on BOTH buttons below.", 14, false, 0xFFB9DCFF);
        c.addView(alt);
        c.addView(smallButton(usage ? "Usage access: ON" : "Open Usage access settings", new Runnable() { public void run() {
            try { startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)); }
            catch (Exception e) { toast("Could not open Usage access settings."); }
        } }));
        c.addView(smallButton(overlay ? "Display over other apps: ON" : "Open Display over other apps", new Runnable() { public void run() {
            try {
                Intent i = new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:" + getPackageName()));
                startActivity(i);
            } catch (Exception e) { toast("Could not open Display over other apps."); }
        } }));

        c.addView(smallButton("0  Back to menu", new Runnable() { public void run() { go(SCREEN_MENU); } }));
        setScreen(c);
    }

    // ---------------- menu ----------------

    void showMenu() {
        LinearLayout c = card();
        TextView st = text(FilterVpnService.statusText(this), 17, false, statusColor());
        st.setPadding(0, 0, 0, dp(8));
        c.addView(st);
        if (Store.activated(this) && VpnService.prepare(this) != null && Store.desiredRunning(this)) {
            c.addView(warnButton("Allow VPN permission to start protection", new Runnable() { public void run() { go(SCREEN_VPN); } }));
        }
        if (Store.activated(this) && !Store.lockAppPackages(this).isEmpty() && !AppInventory.isLockReady(this)) {
            c.addView(warnButton("Lock screen permission is OFF - Tap to set up", new Runnable() { public void run() { go(SCREEN_LOCK_SETUP); } }));
        }
        c.addView(bigButton("1   Status", new Runnable() { public void run() { go(SCREEN_STATUS); } }));
        c.addView(bigButton("2   Activation key", new Runnable() { public void run() { go(SCREEN_KEY); } }));
        c.addView(bigButton("3   Blocked apps and websites", new Runnable() { public void run() { go(SCREEN_SITES); } }));
        c.addView(bigButton("4   Parent options", new Runnable() { public void run() { askParentCode(); } }));
        c.addView(smallButton("0   Exit", new Runnable() { public void run() { finish(); } }));
        setScreen(c);
    }

    int statusColor() {
        return Store.filtering(this) && FilterVpnService.tunnelUp ? 0xFF8CF0B0 : 0xFFFFD27A;
    }

    String privateDnsNote() {
        try {
            String mode = Settings.Global.getString(getContentResolver(), "private_dns_mode");
            if ("hostname".equals(mode)) {
                return "\n\nNote: Android Private DNS is set to a specific provider, which can bypass this filter. Set Private DNS to Automatic or Off.";
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    void showStatus() {
        LinearLayout c = card();
        c.addView(text("1  Status", 24, true, Color.WHITE));
        int lockCnt = Store.lockAppPackages(this).size();
        int netCnt = Store.cutInternetPackages(this).size();
        StringBuilder s = new StringBuilder();
        s.append(FilterVpnService.statusText(this));
        s.append("\n\nPhone: ").append(Store.profile(this).isEmpty() ? Store.deviceName(this) : Store.profile(this));
        s.append("\nActivated: ").append(Store.activated(this) ? "yes" : "no");
        s.append("\nBackground service: ").append(FilterVpnService.running ? "running" : "not running");
        s.append("\nVPN filter: ").append(FilterVpnService.tunnelUp ? "connected" : "not connected");
        s.append("\nParent website setting: protection ").append(Store.remoteProtectionOn(this) ? "ON" : "OFF");
        if (Store.paused(this)) s.append("\nPaused for ").append((Store.pauseRemainingMs(this) + 59_999) / 60_000).append(" more minute(s)");
        if (Store.stoppedByParent(this)) s.append("\nStopped from Parent options");
        long ls = Store.lastSync(this);
        s.append("\nLast sync: ").append(ls == 0 ? "never" : DateFormat.getTimeInstance(DateFormat.MEDIUM).format(new Date(ls)));
        String err = Store.syncError(this);
        if (!err.isEmpty()) s.append("\nSync problem: ").append(err);
        s.append("\n\nBlocked websites: ").append(Store.blockedSites(this).size());
        s.append("\nAllowed websites: ").append(Store.allowedSites(this).size());
        s.append("\nBlocked apps: ").append(lockCnt + netCnt).append(" (").append(lockCnt).append(" lock screen, ").append(netCnt).append(" cut internet)");
        s.append("\nLock screen permission: ").append(AppInventory.lockStatusLabel(this));
        s.append(privateDnsNote());
        c.addView(text(s.toString(), 16, false, 0xFFE6F0FF));
        if (!AppInventory.isLockReady(this)) {
            c.addView(warnButton("Set up Lock screen permission", new Runnable() { public void run() { go(SCREEN_LOCK_SETUP); } }));
        }
        c.addView(smallButton("Sync now", new Runnable() { public void run() { syncInBackground(); toast("Syncing..."); } }));
        c.addView(smallButton("0  Back to menu", new Runnable() { public void run() { go(SCREEN_MENU); } }));
        setScreen(c);
    }

    void showSites() {
        LinearLayout c = card();
        c.addView(text("3  Blocked apps and websites", 22, true, Color.WHITE));
        List<Store.BlockedApp> apps = Store.blockedAppEntries(this);
        List<String> blocked = Store.blockedSites(this);
        List<String> allowed = Store.allowedSites(this);
        StringBuilder s = new StringBuilder();
        s.append("Blocked apps (").append(apps.size()).append("):\n");
        if (apps.isEmpty()) {
            s.append("  (none - add apps manually on the parent website)\n");
        } else {
            for (Store.BlockedApp a : apps) {
                String lbl = AppInventory.resolveLabel(this, a.packageName);
                String modeTxt = Store.MODE_INTERNET.equals(a.mode) ? "Cut internet" : "Lock screen";
                s.append("  - ").append(lbl).append(" [").append(modeTxt).append("]\n");
            }
        }
        s.append("\nAdult websites are blocked automatically (family-safe DNS and an adult-word check).\n");
        s.append("\nBlocked websites by parent (").append(blocked.size()).append("):\n");
        if (blocked.isEmpty()) s.append("  (none)\n");
        for (String b : blocked) s.append("  - ").append(b).append("\n");
        s.append("\nAllowed websites by parent (").append(allowed.size()).append("):\n");
        if (allowed.isEmpty()) s.append("  (none)\n");
        for (String a : allowed) s.append("  + ").append(a).append("\n");
        s.append("\nTo change these lists, use the parent website.");
        c.addView(text(s.toString(), 16, false, 0xFFE6F0FF));
        c.addView(smallButton("0  Back to menu", new Runnable() { public void run() { go(SCREEN_MENU); } }));
        setScreen(c);
    }

    // ---------------- parent options ----------------

    void askParentCode() {
        if (!Store.hasParentCode(this)) {
            new AlertDialog.Builder(this).setTitle("Parent code")
                    .setMessage("No parent code is saved on this phone yet. Create your parent code on the parent website, then tap Sync now on the Status screen.")
                    .setPositiveButton("OK", null).show();
            syncInBackground();
            return;
        }
        long locked = Store.pinLockedUntil(this) - System.currentTimeMillis();
        if (locked > 0) {
            toast("Too many wrong codes. Wait " + ((locked + 999) / 1000) + " seconds.");
            return;
        }
        final EditText in = new EditText(this);
        in.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        in.setHint("Parent code");
        in.setFilters(new InputFilter[]{new InputFilter.LengthFilter(8)});
        LinearLayout box = new LinearLayout(this);
        box.setPadding(dp(24), dp(8), dp(24), 0);
        box.addView(in, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        final AlertDialog d = new AlertDialog.Builder(this).setTitle("Parent options")
                .setMessage("Enter the parent code.")
                .setView(box)
                .setPositiveButton("OK", null)
                .setNegativeButton("Cancel", null)
                .create();
        d.show();
        d.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                String entered = in.getText().toString().trim();
                if (Store.checkParentCode(MainActivity.this, entered)) {
                    Store.resetPinFailures(MainActivity.this);
                    verifiedParentCode = entered;
                    d.dismiss();
                    go(SCREEN_PARENT);
                } else {
                    Store.recordPinFailure(MainActivity.this);
                    if (Store.pinLockedUntil(MainActivity.this) > System.currentTimeMillis()) {
                        d.dismiss();
                        toast("Too many wrong codes. Wait 60 seconds.");
                    } else {
                        in.setText("");
                        in.setError("Wrong parent code.");
                    }
                }
            }
        });
    }

    void showParent() {
        LinearLayout c = card();
        c.addView(text("4  Parent options", 24, true, Color.WHITE));
        c.addView(text(FilterVpnService.statusText(this), 16, false, statusColor()));
        if (Store.paused(this)) {
            c.addView(bigButton("1   End pause now", new Runnable() { public void run() {
                Store.endPause(MainActivity.this);
                FilterVpnService.notifySettingsChanged(MainActivity.this);
                toast("Pause ended.");
                render();
            } }));
        } else {
            c.addView(bigButton("1   Pause for X minutes", new Runnable() { public void run() { askPauseMinutes(); } }));
        }
        c.addView(bigButton("2   Sync now", new Runnable() { public void run() {
            toast("Syncing...");
            new Thread(new Runnable() { public void run() {
                final String err = FilterVpnService.pollOnce(getApplicationContext());
                FilterVpnService.maybeReportApps(getApplicationContext(), Store.token(getApplicationContext()), true);
                ui.post(new Runnable() { public void run() {
                    toast(err.isEmpty() ? "Synced with the parent website." : err);
                    if (screen == SCREEN_PARENT) render();
                } });
            } }).start();
        } }));
        if (Store.stoppedByParent(this) || !Store.desiredRunning(this)) {
            c.addView(bigButton("3   Start protection", new Runnable() { public void run() {
                Store.startByParent(MainActivity.this);
                if (VpnService.prepare(MainActivity.this) != null) go(SCREEN_VPN);
                else { FilterVpnService.ensureRunning(MainActivity.this); toast("Protection started."); render(); }
            } }));
        } else {
            c.addView(bigButton("3   Stop protection", new Runnable() { public void run() {
                new AlertDialog.Builder(MainActivity.this).setTitle("Stop protection?")
                        .setMessage("Websites and apps will no longer be blocked on this phone until protection is started again here, or turned off and on again on the website.")
                        .setPositiveButton("Stop", new DialogInterface.OnClickListener() { public void onClick(DialogInterface d, int w) {
                            FilterVpnService.stopCompletely(MainActivity.this);
                            toast("Protection stopped.");
                            render();
                        } })
                        .setNegativeButton("Cancel", null).show();
            } }));
        }
        c.addView(bigButton("4   Lock screen permission setup", new Runnable() { public void run() { go(SCREEN_LOCK_SETUP); } }));
        final List<Store.BlockedApp> blockedApps = Store.blockedAppEntries(this);
        if (!blockedApps.isEmpty()) {
            c.addView(bigButton("5   Unblock an app (" + blockedApps.size() + ")", new Runnable() { public void run() {
                showUnblockAppDialog(blockedApps);
            } }));
        }
        c.addView(smallButton("0  Back to menu", new Runnable() { public void run() { verifiedParentCode = ""; go(SCREEN_MENU); } }));
        setScreen(c);
    }

    void showUnblockAppDialog(final List<Store.BlockedApp> apps) {
        final String[] labels = new String[apps.size()];
        for (int i = 0; i < apps.size(); i++) {
            Store.BlockedApp a = apps.get(i);
            String m = Store.MODE_INTERNET.equals(a.mode) ? "Cut internet" : "Lock screen";
            labels[i] = AppInventory.resolveLabel(this, a.packageName) + " (" + m + ")";
        }
        new AlertDialog.Builder(this)
                .setTitle("Choose an app to unblock")
                .setItems(labels, new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface dialog, int which) {
                        final Store.BlockedApp chosen = apps.get(which);
                        toast("Unblocking...");
                        new Thread(new Runnable() { public void run() {
                            try {
                                JSONObject r = Api.unblockApp(Store.token(getApplicationContext()), verifiedParentCode, chosen.packageName);
                                Store.saveSettings(getApplicationContext(), r);
                                FilterVpnService.notifySettingsChanged(getApplicationContext());
                                ui.post(new Runnable() { public void run() {
                                    toast("Unblocked " + AppInventory.resolveLabel(MainActivity.this, chosen.packageName) + ".");
                                    if (screen == SCREEN_PARENT) render();
                                } });
                            } catch (final Api.ApiException e) {
                                ui.post(new Runnable() { public void run() { toast(e.getMessage()); } });
                            }
                        } }).start();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    void askPauseMinutes() {
        final EditText in = new EditText(this);
        in.setInputType(InputType.TYPE_CLASS_NUMBER);
        in.setHint("Minutes, for example 30");
        in.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4)});
        LinearLayout box = new LinearLayout(this);
        box.setPadding(dp(24), dp(8), dp(24), 0);
        box.addView(in, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        final AlertDialog d = new AlertDialog.Builder(this).setTitle("Pause protection")
                .setMessage("For how many minutes? (1 to 1440)")
                .setView(box).setPositiveButton("Pause", null).setNegativeButton("Cancel", null).create();
        d.show();
        d.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                int m;
                try { m = Integer.parseInt(in.getText().toString().trim()); } catch (Exception e) { m = 0; }
                if (m < 1 || m > 1440) { in.setError("Enter 1 to 1440."); return; }
                Store.pause(MainActivity.this, m);
                FilterVpnService.notifySettingsChanged(MainActivity.this);
                d.dismiss();
                toast("Protection paused for " + m + " minute(s).");
                render();
            }
        });
    }

    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
}
