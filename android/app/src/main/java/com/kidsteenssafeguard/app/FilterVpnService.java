package com.kidsteenssafeguard.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.usage.UsageEvents;
import android.app.usage.UsageStatsManager;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import android.system.OsConstants;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Local VPN for Kids/Teens SafeGuard 2.1.0.
 * - When no apps are in "Cut internet" mode: lightweight DNS-only tunnel (exact 2.0.0 behavior).
 * - When one or more apps are in "Cut internet" mode (and protection is ON): full-tunnel mode on Android 10+
 *   that keeps Family DNS filtering active for all normal apps, drops + TCP-RSTs all traffic for blocked UIDs,
 *   and forwards normal apps' TCP/UDP via protected sockets. SafeGuard itself is always excluded from the VPN.
 * - Turning protection OFF or removing all Cut internet apps immediately rebuilds back to DNS-only mode.
 * - Also provides UsageStatsManager fallback for Lock screen mode when Accessibility is not enabled.
 */
public class FilterVpnService extends VpnService {
    static final String TAG = "SafeGuardVpn";
    public static final String ACTION_START = "com.kidsteenssafeguard.app.START";
    public static final String ACTION_STOP = "com.kidsteenssafeguard.app.STOP";
    static final String CHANNEL = "protection";
    static final int NOTE_ID = 1;
    static final long POLL_SECONDS = 5;

    static final byte[] DNS_V4 = new byte[]{10, 111, (byte) 222, 2};
    static final byte[] DNS_V6 = new byte[]{(byte) 0xfd, 0x66, 0x6b, 0x69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};

    public static volatile boolean running = false;
    public static volatile boolean tunnelUp = false;
    public static volatile String lastError = "";
    static volatile FilterVpnService instance;

    private static volatile String lastAppReportFingerprint = "";
    private static volatile long lastAppReportMs = 0L;

    private ParcelFileDescriptor tun;
    private Thread reader;
    private ExecutorService pool;
    private ScheduledExecutorService poller;
    private ScheduledExecutorService usageWatcher;
    private FileOutputStream tunOut;
    private PacketForwarder forwarder;
    private final Object writeLock = new Object();
    private String lastNote = "";
    private Set<String> activeCutPackages = Collections.emptySet();
    private volatile Set<Integer> blockedUids = Collections.emptySet();
    private volatile boolean fullTunnelActive = false;
    private String lastUsageLockedPkg = "";
    private long lastUsageLaunchMs = 0L;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        instance = this;
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            Store.setDesiredRunning(this, false);
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (!Store.activated(this) || !Store.desiredRunning(this)) {
            startForegroundCompat(notification());
            shutdown();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        startForegroundCompat(notification());
        running = true;
        StatusNotifier.onServiceStart(this);
        if (tun == null) openTunnel();
        startPoller();
        startUsageWatcher();
        return START_STICKY;
    }

    void startForegroundCompat(Notification n) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTE_ID, n, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTE_ID, n);
        }
    }

    Notification notification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Website protection", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Shows that Kids/Teens SafeGuard is running");
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Notification.Builder b = Build.VERSION.SDK_INT >= 26 ? new Notification.Builder(this, CHANNEL) : new Notification.Builder(this);
        Intent open = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        b.setContentIntent(PendingIntent.getActivity(this, 1, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
        String text = statusText(this);
        lastNote = text;
        b.setSmallIcon(R.drawable.ic_notification)
                .setContentTitle("Kids/Teens SafeGuard")
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setOngoing(true)
                .setOnlyAlertOnce(true);
        return b.build();
    }

    public static String statusText(Context c) {
        if (!Store.activated(c)) return "Not activated yet. Enter the activation key.";
        if (Store.stoppedByParent(c) || !Store.desiredRunning(c)) return "Protection stopped by the parent";
        if (!tunnelUp) {
            if (Store.vpnPermissionNeeded(c)) return "VPN permission needed. Open the app to allow it.";
            return "Starting protection...";
        }
        if (!Store.remoteProtectionOn(c)) return "Protection off - turned off on the parent website";
        if (Store.paused(c)) {
            long m = (Store.pauseRemainingMs(c) + 59_999) / 60_000;
            return "Protection paused by the parent (" + m + " min left)";
        }
        int appCount = Store.blockedAppEntries(c).size();
        if (appCount > 0) {
            return "Protection on - filtering websites and " + appCount + (appCount == 1 ? " blocked app" : " blocked apps");
        }
        return "Protection on - blocking inappropriate websites";
    }

    void refreshNotification() {
        try {
            String t = statusText(this);
            if (t.equals(lastNote)) return;
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            nm.notify(NOTE_ID, notification());
        } catch (Throwable ignored) {
        }
    }

    /** Active set of installed packages whose internet should be cut right now. */
    Set<String> effectiveCutInternet() {
        if (!Store.filtering(this)) return Collections.emptySet();
        Set<String> configured = Store.cutInternetPackages(this);
        if (configured.isEmpty()) return Collections.emptySet();
        PackageManager pm = getPackageManager();
        String self = getPackageName();
        Set<String> out = new HashSet<String>();
        for (String pkg : configured) {
            if (pkg.equals(self)) continue;
            try {
                pm.getApplicationInfo(pkg, 0);
                out.add(pkg);
            } catch (Throwable ignored) { }
        }
        return out;
    }

    Set<Integer> resolveUids(Set<String> pkgs) {
        if (pkgs.isEmpty()) return Collections.emptySet();
        PackageManager pm = getPackageManager();
        Set<Integer> uids = new HashSet<Integer>();
        for (String pkg : pkgs) {
            try {
                ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                if (ai.uid > 0 && ai.uid != Process.myUid()) uids.add(ai.uid);
            } catch (Throwable ignored) { }
        }
        return uids;
    }

    synchronized void closeTunnelOnly() {
        tunnelUp = false;
        fullTunnelActive = false;
        Thread t = reader;
        reader = null;
        if (t != null) t.interrupt();
        if (forwarder != null) { forwarder.closeAll(); forwarder = null; }
        if (pool != null) { pool.shutdownNow(); pool = null; }
        synchronized (writeLock) {
            if (tunOut != null) { try { tunOut.close(); } catch (IOException ignored) { } tunOut = null; }
        }
        if (tun != null) { try { tun.close(); } catch (IOException ignored) { } tun = null; }
    }

    synchronized void reopenTunnelIfNeeded() {
        if (!running || !Store.desiredRunning(this)) return;
        Set<String> desiredCut = effectiveCutInternet();
        if (tun == null) {
            if (VpnService.prepare(this) == null) openTunnel();
            return;
        }
        if (!desiredCut.equals(activeCutPackages)) {
            Log.i(TAG, "Cut-internet app list changed (" + activeCutPackages.size() + " -> " + desiredCut.size() + "), rebuilding tunnel");
            closeTunnelOnly();
            openTunnel();
        } else if (fullTunnelActive) {
            blockedUids = resolveUids(desiredCut);
        }
    }

    public static void notifySettingsChanged(Context c) {
        final FilterVpnService s = instance;
        if (s != null) {
            new Thread(new Runnable() { public void run() {
                s.reopenTunnelIfNeeded();
                s.refreshNotification();
            } }, "SafeGuardRebuild").start();
        }
    }

    synchronized void openTunnel() {
        try {
            if (VpnService.prepare(this) != null) {
                lastError = "VPN permission required";
                Store.setVpnPermissionNeeded(this, true);
                tunnelUp = false;
                refreshNotification();
                return;
            }
            Set<String> cut = effectiveCutInternet();
            boolean useFullTunnel = !cut.isEmpty() && Build.VERSION.SDK_INT >= 29;
            boolean useLegacySinkhole = !cut.isEmpty() && Build.VERSION.SDK_INT < 29;

            Builder b = new Builder()
                    .setSession("Kids/Teens SafeGuard")
                    .setMtu(useFullTunnel ? 1500 : 4096)
                    .addAddress("10.111.222.1", 32)
                    .addDnsServer("10.111.222.2")
                    .addAddress("fd66:6b69::1", 128)
                    .addDnsServer("fd66:6b69::2")
                    .setBlocking(true);

            if (useFullTunnel) {
                b.addRoute("0.0.0.0", 0);
                b.addRoute("::", 0);
                try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) { }
            } else if (useLegacySinkhole) {
                b.addRoute("0.0.0.0", 0);
                b.addRoute("::", 0);
                for (String pkg : cut) {
                    try { b.addAllowedApplication(pkg); } catch (Exception ignored) { }
                }
            } else {
                // Exact 2.0.0 DNS-only tunnel
                b.addRoute("10.111.222.2", 32);
                b.addRoute("fd66:6b69::2", 128);
                try { b.addDisallowedApplication(getPackageName()); } catch (Exception ignored) { }
            }

            Intent open = new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            b.setConfigureIntent(PendingIntent.getActivity(this, 2, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false);
            ParcelFileDescriptor fd = b.establish();
            if (fd == null) {
                lastError = "VPN was not established";
                tunnelUp = false;
                return;
            }
            tun = fd;
            tunOut = new FileOutputStream(fd.getFileDescriptor());
            final FileInputStream in = new FileInputStream(fd.getFileDescriptor());
            pool = Executors.newFixedThreadPool(8);
            activeCutPackages = new HashSet<String>(cut);
            blockedUids = useFullTunnel ? resolveUids(cut) : Collections.<Integer>emptySet();
            fullTunnelActive = useFullTunnel;
            forwarder = useFullTunnel ? new PacketForwarder(this, new PacketForwarder.TunWriter() {
                public void write(byte[] packet) { writeTun(packet); }
            }) : null;
            tunnelUp = true;
            Store.setVpnPermissionNeeded(this, false);
            lastError = "";
            reader = new Thread(new Runnable() { public void run() { readLoop(in); } }, "SafeGuard-VPN");
            reader.start();
            refreshNotification();
        } catch (Exception e) {
            Log.e(TAG, "openTunnel failed", e);
            lastError = "Could not start protection: " + e.getMessage();
            tunnelUp = false;
        }
    }

    void readLoop(FileInputStream in) {
        byte[] buf = new byte[4096];
        try {
            while (!Thread.currentThread().isInterrupted()) {
                int n = in.read(buf);
                if (n < 0) break;
                if (n == 0) continue;
                final byte[] pkt = Arrays.copyOf(buf, n);
                if (!fullTunnelActive && !activeCutPackages.isEmpty()) {
                    // Legacy <API 29 sinkhole: drop all packets for blocked apps
                    continue;
                }
                ExecutorService p = pool;
                if (p == null || p.isShutdown()) break;
                p.execute(new Runnable() { public void run() {
                    try { handlePacket(pkt); } catch (Throwable t) { Log.w(TAG, "packet error", t); }
                } });
            }
        } catch (IOException e) {
            // tunnel closed
        }
        if (tun != null && reader == Thread.currentThread()) {
            tunnelUp = false;
        }
    }

    boolean isVirtualDns(byte[] dstIp) {
        return Arrays.equals(dstIp, DNS_V4) || Arrays.equals(dstIp, DNS_V6);
    }

    int lookupOwnerUid(int proto, byte[] srcIp, int srcPort, byte[] dstIp, int dstPort) {
        if (Build.VERSION.SDK_INT < 29) return Process.INVALID_UID;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return Process.INVALID_UID;
            InetSocketAddress local = new InetSocketAddress(InetAddress.getByAddress(srcIp), srcPort);
            InetSocketAddress remote = new InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort);
            return cm.getConnectionOwnerUid(proto, local, remote);
        } catch (Throwable ignored) {
            return Process.INVALID_UID;
        }
    }

    void handlePacket(byte[] pkt) {
        int version = (pkt[0] >> 4) & 0x0f;
        int l4, proto;
        byte[] srcIp, dstIp;
        if (version == 4) {
            if (pkt.length < 20) return;
            int ihl = (pkt[0] & 0x0f) * 4;
            if (ihl < 20 || pkt.length < ihl + 8) return;
            int frag = ((pkt[6] & 0x1f) << 8) | (pkt[7] & 0xff);
            if (frag != 0 || (pkt[6] & 0x20) != 0) return;
            proto = pkt[9] & 0xff;
            l4 = ihl;
            srcIp = Arrays.copyOfRange(pkt, 12, 16);
            dstIp = Arrays.copyOfRange(pkt, 16, 20);
        } else if (version == 6) {
            if (pkt.length < 48) return;
            proto = pkt[6] & 0xff;
            l4 = 40;
            srcIp = Arrays.copyOfRange(pkt, 8, 24);
            dstIp = Arrays.copyOfRange(pkt, 24, 40);
        } else {
            return;
        }

        if (proto != 17 && proto != 6) return;
        int srcPort = ((pkt[l4] & 0xff) << 8) | (pkt[l4 + 1] & 0xff);
        int dstPort = ((pkt[l4 + 2] & 0xff) << 8) | (pkt[l4 + 3] & 0xff);

        // 1. Virtual DNS traffic (10.111.222.2:53 or fd66:6b69::2:53): always handled by our DNS filter
        if (proto == 17 && dstPort == 53 && isVirtualDns(dstIp)) {
            int udpLen = ((pkt[l4 + 4] & 0xff) << 8) | (pkt[l4 + 5] & 0xff);
            int dnsOff = l4 + 8;
            int dnsLen = Math.min(udpLen - 8, pkt.length - dnsOff);
            if (dnsLen < 12) return;
            byte[] dns = Arrays.copyOfRange(pkt, dnsOff, dnsOff + dnsLen);
            byte[] answer = resolve(dns);
            if (answer == null) return;
            writeTun(DnsPackets.wrapUdp(dstIp, 53, srcIp, srcPort, answer));
            return;
        }

        if (!fullTunnelActive) return;

        // 2. Full-tunnel per-app Cut internet check
        Set<Integer> uids = blockedUids;
        if (!uids.isEmpty()) {
            int osProto = (proto == 6) ? OsConstants.IPPROTO_TCP : OsConstants.IPPROTO_UDP;
            int uid = lookupOwnerUid(osProto, srcIp, srcPort, dstIp, dstPort);
            if (uid > 0 && uids.contains(uid)) {
                if (proto == 6) {
                    byte[] rst = PacketForwarder.buildTcpRstForBlocked(pkt, l4, srcIp, srcPort, dstIp, dstPort);
                    if (rst != null) writeTun(rst);
                }
                return; // dropped!
            }
        }

        // 3. Allowed app traffic: forward via protected sockets
        PacketForwarder fwd = forwarder;
        if (fwd == null) return;
        if (proto == 6) {
            fwd.handleTcp(pkt, l4, srcIp, srcPort, dstIp, dstPort);
        } else if (proto == 17) {
            int udpLen = ((pkt[l4 + 4] & 0xff) << 8) | (pkt[l4 + 5] & 0xff);
            int payOff = l4 + 8;
            int payLen = Math.min(udpLen - 8, pkt.length - payOff);
            if (payLen < 0) return;
            fwd.handleUdp(srcIp, srcPort, dstIp, dstPort, Arrays.copyOfRange(pkt, payOff, payOff + payLen));
        }
    }

    byte[] resolve(byte[] dns) {
        DnsPackets.Query q = DnsPackets.parseQuery(dns, dns.length);
        Context c = getApplicationContext();
        boolean filtering = Store.filtering(c);
        List<String> allowed = Store.allowedSites(c);
        boolean allowedName = q != null && DomainFilter.isAllowed(q.name, allowed);
        if (filtering && q != null && !allowedName) {
            if (DomainFilter.shouldBlock(q.name, Store.blockedSites(c), allowed)) {
                return DnsPackets.nxdomain(dns, dns.length, q);
            }
        }
        boolean family = filtering && !allowedName;
        byte[] resp = upstream(dns, family);
        if (resp == null) return servfail(dns);
        if (filtering && q != null && !allowedName) {
            List<String> blocked = Store.blockedSites(c);
            for (String name : DnsPackets.answerNames(resp, resp.length)) {
                if (!name.isEmpty() && !DomainFilter.isAllowed(name, allowed)
                        && (DomainFilter.inList(name, blocked) || DomainFilter.inList(name, DomainFilter.DEFAULT_SITES))) {
                    return DnsPackets.nxdomain(dns, dns.length, q);
                }
            }
        }
        return resp;
    }

    static byte[] servfail(byte[] q) {
        byte[] r = Arrays.copyOf(q, q.length);
        r[2] = (byte) (0x80 | (q[2] & 0x01));
        r[3] = (byte) (0x80 | 2);
        return r;
    }

    byte[] upstream(byte[] dns, boolean family) {
        String[] servers = family ? new String[]{"1.1.1.3", "1.0.0.3"} : new String[]{"1.1.1.1", "8.8.8.8"};
        for (String s : servers) {
            DatagramSocket sock = null;
            try {
                sock = new DatagramSocket();
                protect(sock);
                sock.setSoTimeout(3000);
                InetAddress addr = InetAddress.getByName(s);
                sock.send(new DatagramPacket(dns, dns.length, new InetSocketAddress(addr, 53)));
                byte[] rb = new byte[4096];
                DatagramPacket rp = new DatagramPacket(rb, rb.length);
                sock.receive(rp);
                if (rp.getLength() < 12) continue;
                byte[] resp = Arrays.copyOf(rb, rp.getLength());
                if (DnsPackets.truncated(resp, resp.length)) {
                    byte[] tcp = upstreamTcp(s, dns);
                    if (tcp != null) return tcp;
                }
                return resp;
            } catch (Exception e) {
                // try next server
            } finally {
                if (sock != null) sock.close();
            }
        }
        return null;
    }

    byte[] upstreamTcp(String server, byte[] dns) {
        Socket s = null;
        try {
            s = new Socket();
            protect(s);
            s.connect(new InetSocketAddress(InetAddress.getByName(server), 53), 3000);
            s.setSoTimeout(4000);
            OutputStream out = s.getOutputStream();
            out.write(dns.length >> 8);
            out.write(dns.length & 0xff);
            out.write(dns);
            out.flush();
            InputStream in = s.getInputStream();
            int hi = in.read(), lo = in.read();
            if (hi < 0 || lo < 0) return null;
            int len = (hi << 8) | lo;
            if (len < 12 || len > 65535) return null;
            byte[] resp = new byte[len];
            int got = 0;
            while (got < len) {
                int n = in.read(resp, got, len - got);
                if (n < 0) return null;
                got += n;
            }
            return resp;
        } catch (Exception e) {
            return null;
        } finally {
            if (s != null) try { s.close(); } catch (IOException ignored) { }
        }
    }

    void writeTun(byte[] packet) {
        synchronized (writeLock) {
            FileOutputStream out = tunOut;
            if (out == null) return;
            try { out.write(packet); } catch (IOException e) { Log.w(TAG, "tun write failed: " + e); }
        }
    }

    synchronized void startUsageWatcher() {
        if (usageWatcher != null && !usageWatcher.isShutdown()) return;
        usageWatcher = Executors.newSingleThreadScheduledExecutor();
        usageWatcher.scheduleWithFixedDelay(new Runnable() { public void run() {
            try { checkForegroundUsageFallback(); } catch (Throwable ignored) { }
        } }, 1000, 750, TimeUnit.MILLISECONDS);
    }

    void checkForegroundUsageFallback() {
        if (!Store.filtering(this)) return;
        if (AppInventory.isAccessibilityEnabled(this)) return; // Accessibility handles it instantly
        if (Store.lockAppPackages(this).isEmpty()) return;
        if (!AppInventory.isUsageAccessGranted(this)) return;
        UsageStatsManager usm = (UsageStatsManager) getSystemService(Context.USAGE_STATS_SERVICE);
        if (usm == null) return;
        long now = System.currentTimeMillis();
        UsageEvents ev = usm.queryEvents(now - 5000L, now);
        if (ev == null) return;
        UsageEvents.Event e = new UsageEvents.Event();
        String topPkg = null;
        while (ev.hasNextEvent()) {
            ev.getNextEvent(e);
            if (e.getEventType() == UsageEvents.Event.MOVE_TO_FOREGROUND || e.getEventType() == 1) {
                topPkg = e.getPackageName();
            }
        }
        if (topPkg == null || topPkg.equals(getPackageName())) return;
        if (!Store.isAppLockedNow(this, topPkg)) return;
        if (topPkg.equals(lastUsageLockedPkg) && (now - lastUsageLaunchMs) < 1200L) return;
        lastUsageLockedPkg = topPkg;
        lastUsageLaunchMs = now;
        try {
            Intent i = new Intent(this, BlockedAppActivity.class);
            i.putExtra(BlockedAppActivity.EXTRA_PACKAGE, topPkg);
            i.putExtra(BlockedAppActivity.EXTRA_LABEL, AppInventory.resolveLabel(this, topPkg));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_NO_ANIMATION);
            startActivity(i);
        } catch (Throwable ignored) { }
    }

    synchronized void startPoller() {
        if (poller != null && !poller.isShutdown()) return;
        poller = Executors.newSingleThreadScheduledExecutor();
        poller.scheduleWithFixedDelay(new Runnable() { public void run() {
            try { pollOnce(getApplicationContext()); } catch (Throwable t) { Log.w(TAG, "poll", t); }
            try {
                reopenTunnelIfNeeded();
                refreshNotification();
            } catch (Throwable ignored) { }
        } }, 1, POLL_SECONDS, TimeUnit.SECONDS);
    }

    /** Fetches settings from the website and reports installed apps + Lock screen permission state when changed. */
    public static String pollOnce(Context c) {
        String token = Store.token(c);
        if (token.isEmpty()) return "Not activated";
        try {
            JSONObject r = Api.settings(token, tunnelUp);
            boolean turnedOn = Store.saveSettings(c, r);
            if (turnedOn) ensureRunning(c);
            maybeReportApps(c, token, false);
            FilterVpnService s = instance;
            if (s != null) {
                s.reopenTunnelIfNeeded();
                s.refreshNotification();
            }
            return "";
        } catch (Api.ApiException e) {
            if (e.status == 401) {
                Store.setTokenInvalid(c, true);
                Store.setSyncError(c, "This phone's connection is no longer valid. Enter the activation key again (option 2).");
            } else {
                Store.setSyncError(c, e.getMessage());
            }
            return e.getMessage();
        }
    }

    public static void maybeReportApps(Context c, String token, boolean force) {
        try {
            long now = System.currentTimeMillis();
            JSONObject perms = AppInventory.permissionsJson(c);
            JSONArray apps = AppInventory.listLaunchableApps(c);
            String fp = perms.toString() + "|" + apps.length() + "|" + apps.toString().hashCode();
            if (!force && fp.equals(lastAppReportFingerprint) && (now - lastAppReportMs) < 300_000L) return;
            Api.reportApps(token, apps, perms);
            lastAppReportFingerprint = fp;
            lastAppReportMs = now;
        } catch (Throwable ignored) { }
    }

    synchronized void shutdown() {
        running = false;
        if (poller != null) { poller.shutdownNow(); poller = null; }
        if (usageWatcher != null) { usageWatcher.shutdownNow(); usageWatcher = null; }
        closeTunnelOnly();
    }

    @Override
    public void onRevoke() {
        tunnelUp = false;
        Store.setVpnPermissionNeeded(this, true);
        lastError = "Android disconnected the VPN.";
        closeTunnelOnly();
        refreshNotification();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        StatusNotifier.onServiceStop();
        shutdown();
        if (instance == this) instance = null;
        super.onDestroy();
    }

    public static boolean ensureRunning(Context c) {
        if (!Store.activated(c) || !Store.desiredRunning(c)) return false;
        try {
            Intent i = new Intent(c, FilterVpnService.class).setAction(ACTION_START);
            if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i); else c.startService(i);
            return true;
        } catch (RuntimeException e) {
            lastError = "Could not start protection. Open the app and try again.";
            return false;
        }
    }

    public static void stopCompletely(Context c) {
        Store.stopByParent(c);
        FilterVpnService s = instance;
        if (s != null) s.shutdown();
        try { c.stopService(new Intent(c, FilterVpnService.class)); } catch (RuntimeException ignored) { }
    }

    public static class BootReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            StatusNotifier.onBoot(context);
            if (intent == null) return;
            String a = intent.getAction();
            if (Intent.ACTION_BOOT_COMPLETED.equals(a) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)
                    || "android.intent.action.QUICKBOOT_POWERON".equals(a)) {
                ensureRunning(context);
            }
        }
    }
}
