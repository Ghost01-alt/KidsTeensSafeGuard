package com.kidsteenssafeguard.app;

import android.net.VpnService;
import android.util.Log;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Arrays;
import java.util.Iterator;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Lightweight local TUN <-> protected-socket TCP & UDP forwarder used ONLY when at least one app
 * is in "Cut internet" mode (so blocked apps' packets are dropped while normal apps and DNS filtering
 * continue working seamlessly).
 */
public final class PacketForwarder {
    static final String TAG = "SafeGuardFwd";
    static final int FLAG_FIN = 0x01;
    static final int FLAG_SYN = 0x02;
    static final int FLAG_RST = 0x04;
    static final int FLAG_PSH = 0x08;
    static final int FLAG_ACK = 0x10;
    static final int MAX_TCP_SESSIONS = 160;
    static final int MAX_UDP_SESSIONS = 128;
    static final int TCP_MSS = 1360;

    public interface TunWriter {
        void write(byte[] packet);
    }

    public interface Protector {
        boolean protectSocket(Socket s);
        boolean protectDatagram(DatagramSocket s);
    }

    private final Protector protector;
    private final TunWriter writer;
    private final ExecutorService pool;
    private final ConcurrentHashMap<String, TcpSession> tcpSessions = new ConcurrentHashMap<String, TcpSession>();
    private final ConcurrentHashMap<String, UdpSession> udpSessions = new ConcurrentHashMap<String, UdpSession>();
    private final Random rng = new Random();
    private volatile boolean closed = false;
    private volatile long lastSweepMs = 0L;

    public PacketForwarder(final VpnService vpn, TunWriter writer) {
        this(new Protector() {
            public boolean protectSocket(Socket s) { return vpn.protect(s); }
            public boolean protectDatagram(DatagramSocket s) { return vpn.protect(s); }
        }, writer);
    }

    public PacketForwarder(Protector protector, TunWriter writer) {
        this.protector = protector;
        this.writer = writer;
        this.pool = Executors.newCachedThreadPool();
    }

    public void closeAll() {
        closed = true;
        for (TcpSession s : tcpSessions.values()) s.closeQuiet();
        tcpSessions.clear();
        for (UdpSession s : udpSessions.values()) s.closeQuiet();
        udpSessions.clear();
        pool.shutdownNow();
    }

    private void maybeSweep() {
        long now = System.currentTimeMillis();
        if (now - lastSweepMs < 15_000L) return;
        lastSweepMs = now;
        for (Iterator<Map.Entry<String, UdpSession>> it = udpSessions.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<String, UdpSession> e = it.next();
            if (now - e.getValue().lastActiveMs > 30_000L) {
                e.getValue().closeQuiet();
                it.remove();
            }
        }
        for (Iterator<Map.Entry<String, TcpSession>> it = tcpSessions.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<String, TcpSession> e = it.next();
            if (e.getValue().closed || (now - e.getValue().lastActiveMs > 120_000L)) {
                e.getValue().closeQuiet();
                it.remove();
            }
        }
    }

    private static String key(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort) {
        return Arrays.hashCode(srcIp) + ":" + srcPort + ">" + Arrays.hashCode(dstIp) + ":" + dstPort;
    }

    // ---------------- UDP forwarding ----------------

    public void handleUdp(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort, byte[] payload) {
        if (closed) return;
        maybeSweep();
        final String k = key(srcIp, srcPort, dstIp, dstPort);
        UdpSession s = udpSessions.get(k);
        if (s == null) {
            if (udpSessions.size() >= MAX_UDP_SESSIONS) return;
            try {
                final UdpSession ns = new UdpSession(k, srcIp, srcPort, dstIp, dstPort);
                UdpSession prev = udpSessions.putIfAbsent(k, ns);
                if (prev != null) {
                    ns.closeQuiet();
                    s = prev;
                } else {
                    s = ns;
                    pool.execute(new Runnable() { public void run() { ns.readLoop(); } });
                }
            } catch (Exception e) {
                return;
            }
        }
        s.send(payload);
    }

    final class UdpSession {
        final String key;
        final byte[] srcIp, dstIp;
        final int srcPort, dstPort;
        final DatagramSocket sock;
        final InetAddress remoteAddr;
        volatile long lastActiveMs = System.currentTimeMillis();
        volatile boolean dead = false;

        UdpSession(String key, byte[] srcIp, int srcPort, byte[] dstIp, int dstPort) throws Exception {
            this.key = key;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.remoteAddr = InetAddress.getByAddress(dstIp);
            this.sock = new DatagramSocket();
            if (!protector.protectDatagram(sock)) {
                sock.close();
                throw new IOException("protect failed");
            }
            sock.setSoTimeout(30_000);
        }

        void send(byte[] payload) {
            lastActiveMs = System.currentTimeMillis();
            try {
                sock.send(new DatagramPacket(payload, payload.length, remoteAddr, dstPort));
            } catch (Throwable ignored) { }
        }

        void readLoop() {
            byte[] buf = new byte[4096];
            try {
                while (!closed && !dead) {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    sock.receive(p);
                    lastActiveMs = System.currentTimeMillis();
                    byte[] data = Arrays.copyOf(buf, p.getLength());
                    writer.write(DnsPackets.wrapUdp(dstIp, dstPort, srcIp, srcPort, data));
                }
            } catch (Throwable ignored) {
            } finally {
                closeQuiet();
                udpSessions.remove(key, this);
            }
        }

        void closeQuiet() {
            dead = true;
            try { sock.close(); } catch (Throwable ignored) { }
        }
    }

    // ---------------- TCP forwarding ----------------

    public void handleTcp(byte[] pkt, int l4, byte[] srcIp, int srcPort, byte[] dstIp, int dstPort) {
        if (closed || pkt.length < l4 + 20) return;
        maybeSweep();
        int dataOff = ((pkt[l4 + 12] >> 4) & 0x0f) * 4;
        if (dataOff < 20 || pkt.length < l4 + dataOff) return;
        int flags = pkt[l4 + 13] & 0xff;
        long seq = u32(pkt, l4 + 4);
        long ack = u32(pkt, l4 + 8);
        int payloadOff = l4 + dataOff;
        int payloadLen = pkt.length - payloadOff;

        String k = key(srcIp, srcPort, dstIp, dstPort);
        if ((flags & FLAG_RST) != 0) {
            TcpSession s = tcpSessions.remove(k);
            if (s != null) s.closeQuiet();
            return;
        }

        if ((flags & FLAG_SYN) != 0 && (flags & FLAG_ACK) == 0) {
            TcpSession old = tcpSessions.remove(k);
            if (old != null) old.closeQuiet();
            if (tcpSessions.size() >= MAX_TCP_SESSIONS) {
                writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, 0L, (seq + 1L) & 0xffffffffL, FLAG_RST | FLAG_ACK, null, 0, 0));
                return;
            }
            final TcpSession ns = new TcpSession(k, srcIp, srcPort, dstIp, dstPort, seq);
            tcpSessions.put(k, ns);
            pool.execute(new Runnable() { public void run() { ns.connectAndRead(); } });
            return;
        }

        TcpSession s = tcpSessions.get(k);
        if (s == null) {
            if ((flags & FLAG_ACK) != 0) {
                writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, ack, 0L, FLAG_RST, null, 0, 0));
            }
            return;
        }
        s.onClientSegment(flags, seq, pkt, payloadOff, payloadLen);
    }

    final class TcpSession {
        final String key;
        final byte[] srcIp, dstIp;
        final int srcPort, dstPort;
        final Object stateLock = new Object();
        long clientNextSeq;
        long serverSeq;
        Socket sock;
        OutputStream out;
        volatile boolean connected = false;
        volatile boolean closed = false;
        volatile long lastActiveMs = System.currentTimeMillis();

        TcpSession(String key, byte[] srcIp, int srcPort, byte[] dstIp, int dstPort, long synSeq) {
            this.key = key;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.clientNextSeq = (synSeq + 1L) & 0xffffffffL;
            this.serverSeq = (rng.nextInt() & 0x7fffffffL) + 1000L;
        }

        void connectAndRead() {
            try {
                Socket s = new Socket();
                if (!protector.protectSocket(s)) {
                    s.close();
                    sendRst();
                    return;
                }
                s.setTcpNoDelay(true);
                s.connect(new InetSocketAddress(InetAddress.getByAddress(dstIp), dstPort), 10_000);
                s.setSoTimeout(120_000);
                synchronized (stateLock) {
                    if (closed) { s.close(); return; }
                    this.sock = s;
                    this.out = s.getOutputStream();
                    this.connected = true;
                    long synAckSeq = serverSeq;
                    serverSeq = (serverSeq + 1L) & 0xffffffffL;
                    writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, synAckSeq, clientNextSeq, FLAG_SYN | FLAG_ACK, null, 0, 0));
                }
                InputStream in = s.getInputStream();
                byte[] buf = new byte[TCP_MSS];
                while (!PacketForwarder.this.closed && !closed) {
                    int n = in.read(buf);
                    if (n < 0) {
                        synchronized (stateLock) {
                            if (!closed) {
                                long finSeq = serverSeq;
                                serverSeq = (serverSeq + 1L) & 0xffffffffL;
                                writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, finSeq, clientNextSeq, FLAG_FIN | FLAG_ACK, null, 0, 0));
                            }
                        }
                        break;
                    }
                    if (n == 0) continue;
                    lastActiveMs = System.currentTimeMillis();
                    synchronized (stateLock) {
                        if (closed) break;
                        long segSeq = serverSeq;
                        serverSeq = (serverSeq + n) & 0xffffffffL;
                        writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, segSeq, clientNextSeq, FLAG_PSH | FLAG_ACK, buf, 0, n));
                    }
                }
            } catch (Throwable e) {
                if (!closed) sendRst();
            } finally {
                closeQuiet();
                tcpSessions.remove(key, this);
            }
        }

        void onClientSegment(int flags, long seq, byte[] pkt, int off, int len) {
            lastActiveMs = System.currentTimeMillis();
            if (!connected || closed) return;
            OutputStream os;
            byte[] toWrite = null;
            boolean gotFin = false;
            synchronized (stateLock) {
                if (closed || out == null) return;
                os = out;
                if (len > 0) {
                    if (seq == clientNextSeq) {
                        toWrite = Arrays.copyOfRange(pkt, off, off + len);
                        clientNextSeq = (clientNextSeq + len) & 0xffffffffL;
                        writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, serverSeq, clientNextSeq, FLAG_ACK, null, 0, 0));
                    } else {
                        // Duplicate/retransmit: re-ACK what we have
                        writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, serverSeq, clientNextSeq, FLAG_ACK, null, 0, 0));
                    }
                }
                if ((flags & FLAG_FIN) != 0) {
                    long expectedFinSeq = toWrite != null ? ((seq + len) & 0xffffffffL) : seq;
                    if (expectedFinSeq == clientNextSeq) {
                        clientNextSeq = (clientNextSeq + 1L) & 0xffffffffL;
                        gotFin = true;
                    }
                    writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, serverSeq, clientNextSeq, FLAG_ACK, null, 0, 0));
                }
            }
            if (toWrite != null) {
                try {
                    os.write(toWrite);
                    os.flush();
                } catch (IOException e) {
                    sendRst();
                    closeQuiet();
                    tcpSessions.remove(key, this);
                    return;
                }
            }
            if (gotFin) {
                try { if (sock != null) sock.shutdownOutput(); } catch (Throwable ignored) { }
            }
        }

        void sendRst() {
            synchronized (stateLock) {
                try {
                    writer.write(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, serverSeq, clientNextSeq, FLAG_RST | FLAG_ACK, null, 0, 0));
                } catch (Throwable ignored) { }
            }
        }

        void closeQuiet() {
            closed = true;
            Socket s = sock;
            sock = null;
            out = null;
            if (s != null) { try { s.close(); } catch (Throwable ignored) { } }
        }
    }

    // ---------------- Packet builders & checksums ----------------

    /** Builds a TCP RST response for a dropped TCP packet from a blocked app so it fails immediately. */
    public static byte[] buildTcpRstForBlocked(byte[] pkt, int l4, byte[] srcIp, int srcPort, byte[] dstIp, int dstPort) {
        if (pkt.length < l4 + 20) return null;
        int flags = pkt[l4 + 13] & 0xff;
        if ((flags & FLAG_RST) != 0) return null;
        int dataOff = ((pkt[l4 + 12] >> 4) & 0x0f) * 4;
        if (dataOff < 20 || pkt.length < l4 + dataOff) return null;
        long seq = u32(pkt, l4 + 4);
        long ack = u32(pkt, l4 + 8);
        int payloadLen = pkt.length - (l4 + dataOff);
        if ((flags & FLAG_ACK) != 0) {
            return buildTcpPacket(dstIp, dstPort, srcIp, srcPort, ack, 0L, FLAG_RST, null, 0, 0);
        } else {
            long rstAck = (seq + payloadLen + (((flags & FLAG_SYN) != 0) ? 1L : 0L) + (((flags & FLAG_FIN) != 0) ? 1L : 0L)) & 0xffffffffL;
            return buildTcpPacket(dstIp, dstPort, srcIp, srcPort, 0L, rstAck, FLAG_RST | FLAG_ACK, null, 0, 0);
        }
    }

    public static byte[] buildTcpPacket(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort,
                                        long seq, long ack, int flags, byte[] data, int dataOff, int dataLen) {
        boolean syn = (flags & FLAG_SYN) != 0;
        int tcpHdrLen = syn ? 24 : 20;
        int tcpLen = tcpHdrLen + dataLen;
        boolean v4 = srcIp.length == 4;
        int ipHdrLen = v4 ? 20 : 40;
        byte[] out = new byte[ipHdrLen + tcpLen];

        if (v4) {
            out[0] = 0x45;
            put16(out, 2, out.length);
            out[6] = 0x40; // DF
            out[8] = 64;   // TTL
            out[9] = 6;    // TCP
            System.arraycopy(srcIp, 0, out, 12, 4);
            System.arraycopy(dstIp, 0, out, 16, 4);
            put16(out, 10, ipChecksum(out, 0, 20));
        } else {
            out[0] = 0x60;
            put16(out, 4, tcpLen);
            out[6] = 6;    // TCP
            out[7] = 64;   // Hop limit
            System.arraycopy(srcIp, 0, out, 8, 16);
            System.arraycopy(dstIp, 0, out, 24, 16);
        }

        int t = ipHdrLen;
        put16(out, t, srcPort);
        put16(out, t + 2, dstPort);
        put32(out, t + 4, seq);
        put32(out, t + 8, ack);
        out[t + 12] = (byte) ((tcpHdrLen / 4) << 4);
        out[t + 13] = (byte) (flags & 0xff);
        put16(out, t + 14, 65535); // receive window
        if (syn) {
            out[t + 20] = 2; // MSS option
            out[t + 21] = 4;
            put16(out, t + 22, TCP_MSS);
        }
        if (data != null && dataLen > 0) {
            System.arraycopy(data, dataOff, out, t + tcpHdrLen, dataLen);
        }
        put16(out, t + 16, tcpChecksum(srcIp, dstIp, out, t, tcpLen));
        return out;
    }

    static long u32(byte[] b, int o) {
        return ((b[o] & 0xffL) << 24) | ((b[o + 1] & 0xffL) << 16) | ((b[o + 2] & 0xffL) << 8) | (b[o + 3] & 0xffL);
    }

    static void put16(byte[] b, int o, int v) {
        b[o] = (byte) ((v >> 8) & 0xff);
        b[o + 1] = (byte) (v & 0xff);
    }

    static void put32(byte[] b, int o, long v) {
        b[o] = (byte) ((v >> 24) & 0xff);
        b[o + 1] = (byte) ((v >> 16) & 0xff);
        b[o + 2] = (byte) ((v >> 8) & 0xff);
        b[o + 3] = (byte) (v & 0xff);
    }

    static int sumWords(byte[] b, int off, int len, int sum) {
        int i = off, end = off + len;
        while (i + 1 < end) {
            sum += ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff);
            i += 2;
        }
        if (i < end) sum += (b[i] & 0xff) << 8;
        return sum;
    }

    static int finishChecksum(int sum) {
        while ((sum >>> 16) != 0) sum = (sum & 0xffff) + (sum >>> 16);
        return (~sum) & 0xffff;
    }

    public static int ipChecksum(byte[] b, int off, int len) {
        return finishChecksum(sumWords(b, off, len, 0));
    }

    public static int tcpChecksum(byte[] srcIp, byte[] dstIp, byte[] tcp, int off, int len) {
        int sum = 0;
        sum = sumWords(srcIp, 0, srcIp.length, sum);
        sum = sumWords(dstIp, 0, dstIp.length, sum);
        sum += 6; // IPPROTO_TCP
        sum += len;
        sum = sumWords(tcp, off, len, sum);
        return finishChecksum(sum);
    }
}
