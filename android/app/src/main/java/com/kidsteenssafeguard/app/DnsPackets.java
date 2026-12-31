package com.kidsteenssafeguard.app;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

/** Minimal DNS message helpers (no Android dependencies, so they can be unit tested on the computer). */
public final class DnsPackets {
    private DnsPackets() {}

    public static final class Query {
        public final String name;
        public final int type;
        public final int questionEnd; // offset just after the question
        Query(String name, int type, int end) { this.name = name; this.type = type; this.questionEnd = end; }
    }

    static int u16(byte[] b, int i) { return ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff); }

    /** Reads a (possibly compressed) name. Returns the name and sets end[0] to the offset after the name in place. */
    static String readName(byte[] m, int off, int[] end) throws Exception {
        StringBuilder sb = new StringBuilder();
        int pos = off;
        int jumps = 0;
        boolean jumped = false;
        while (true) {
            if (pos >= m.length) throw new Exception("short name");
            int len = m[pos] & 0xff;
            if (len == 0) {
                pos++;
                if (!jumped) end[0] = pos;
                break;
            }
            if ((len & 0xc0) == 0xc0) {
                if (pos + 1 >= m.length) throw new Exception("short pointer");
                int ptr = ((len & 0x3f) << 8) | (m[pos + 1] & 0xff);
                if (!jumped) end[0] = pos + 2;
                jumped = true;
                if (++jumps > 20 || ptr >= m.length) throw new Exception("bad pointer");
                pos = ptr;
                continue;
            }
            if ((len & 0xc0) != 0) throw new Exception("bad label");
            if (pos + 1 + len > m.length) throw new Exception("short label");
            if (sb.length() > 0) sb.append('.');
            for (int i = 0; i < len; i++) sb.append((char) (m[pos + 1 + i] & 0xff));
            pos += 1 + len;
            if (sb.length() > 255) throw new Exception("long name");
        }
        return sb.toString().toLowerCase(java.util.Locale.ROOT);
    }

    /** Parses a standard query with exactly one question. Returns null otherwise. */
    public static Query parseQuery(byte[] m, int n) {
        try {
            if (n < 12) return null;
            int flags = u16(m, 2);
            if ((flags & 0x8000) != 0) return null;        // a response
            if (((flags >> 11) & 0xf) != 0) return null;   // not a standard query
            if (u16(m, 4) != 1) return null;
            int[] end = new int[1];
            String name = readName(m, 12, end);
            if (end[0] + 4 > n) return null;
            int type = u16(m, end[0]);
            return new Query(name, type, end[0] + 4);
        } catch (Exception e) {
            return null;
        }
    }

    /** Builds an NXDOMAIN response for the query (keeps the question and the EDNS OPT record if present). */
    public static byte[] nxdomain(byte[] q, int n, Query query) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(q[0]); out.write(q[1]);
        int rd = q[2] & 0x01;
        out.write(0x80 | rd);   // QR=1, RD copied
        out.write(0x80 | 3);    // RA=1, RCODE=3 NXDOMAIN
        out.write(0); out.write(1); // QDCOUNT
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        // keep OPT (EDNS) from additional section if present
        byte[] opt = findOpt(q, n, query);
        out.write(0); out.write(opt != null ? 1 : 0);
        out.write(q, 12, query.questionEnd - 12);
        if (opt != null) out.write(opt, 0, opt.length);
        return out.toByteArray();
    }

    static byte[] findOpt(byte[] m, int n, Query query) {
        try {
            int an = u16(m, 6), ns = u16(m, 8), ar = u16(m, 10);
            if (an != 0 || ns != 0 || ar < 1) return null;
            int pos = query.questionEnd;
            int[] end = new int[1];
            for (int i = 0; i < ar; i++) {
                int start = pos;
                readName(m, pos, end);
                pos = end[0];
                if (pos + 10 > n) return null;
                int type = u16(m, pos);
                int rdlen = u16(m, pos + 8);
                int recEnd = pos + 10 + rdlen;
                if (recEnd > n) return null;
                if (type == 41) {
                    // return the record but cap the advertised UDP size at 1232
                    byte[] rec = new byte[recEnd - start];
                    System.arraycopy(m, start, rec, 0, rec.length);
                    return rec;
                }
                pos = recEnd;
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /** Names found in the answer section (CNAME targets and owner names), used to catch blocked CNAMEs. */
    public static List<String> answerNames(byte[] m, int n) {
        List<String> names = new ArrayList<String>();
        try {
            if (n < 12) return names;
            int qd = u16(m, 4), an = u16(m, 6);
            int pos = 12;
            int[] end = new int[1];
            for (int i = 0; i < qd; i++) {
                readName(m, pos, end);
                pos = end[0] + 4;
            }
            for (int i = 0; i < an && i < 64; i++) {
                names.add(readName(m, pos, end));
                pos = end[0];
                if (pos + 10 > n) break;
                int type = u16(m, pos);
                int rdlen = u16(m, pos + 8);
                int rdata = pos + 10;
                if (rdata + rdlen > n) break;
                if (type == 5 || type == 2 || type == 12) names.add(readName(m, rdata, end));
                pos = rdata + rdlen;
            }
        } catch (Exception ignored) {
        }
        return names;
    }

    public static boolean truncated(byte[] m, int n) {
        return n >= 4 && (m[2] & 0x02) != 0;
    }

    // ---------------- IP / UDP wrapping ----------------

    static int checksum(byte[] b, int off, int len, long sum) {
        int i = off;
        while (len > 1) {
            sum += ((b[i] & 0xff) << 8) | (b[i + 1] & 0xff);
            i += 2;
            len -= 2;
        }
        if (len > 0) sum += (b[i] & 0xff) << 8;
        while ((sum >> 16) != 0) sum = (sum & 0xffff) + (sum >> 16);
        return (int) (~sum & 0xffff);
    }

    /** Wraps a DNS reply into an IPv4 or IPv6 UDP packet from dnsIp:53 to clientIp:clientPort. */
    public static byte[] wrapUdp(byte[] srcIp, int srcPort, byte[] dstIp, int dstPort, byte[] payload) {
        if (srcIp.length == 4) {
            int total = 20 + 8 + payload.length;
            byte[] p = new byte[total];
            p[0] = 0x45;
            p[2] = (byte) (total >> 8); p[3] = (byte) total;
            p[6] = 0x40; // don't fragment
            p[8] = 64;
            p[9] = 17;
            System.arraycopy(srcIp, 0, p, 12, 4);
            System.arraycopy(dstIp, 0, p, 16, 4);
            int c = checksum(p, 0, 20, 0);
            p[10] = (byte) (c >> 8); p[11] = (byte) c;
            writeUdp(p, 20, srcPort, dstPort, payload);
            long sum = 0;
            for (int i = 12; i < 20; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
            sum += 17 + (8 + payload.length);
            c = checksum(p, 20, 8 + payload.length, sum);
            if (c == 0) c = 0xffff;
            p[26] = (byte) (c >> 8); p[27] = (byte) c;
            return p;
        } else {
            int udpLen = 8 + payload.length;
            byte[] p = new byte[40 + udpLen];
            p[0] = 0x60;
            p[4] = (byte) (udpLen >> 8); p[5] = (byte) udpLen;
            p[6] = 17;
            p[7] = 64;
            System.arraycopy(srcIp, 0, p, 8, 16);
            System.arraycopy(dstIp, 0, p, 24, 16);
            writeUdp(p, 40, srcPort, dstPort, payload);
            long sum = 0;
            for (int i = 8; i < 40; i += 2) sum += ((p[i] & 0xff) << 8) | (p[i + 1] & 0xff);
            sum += udpLen + 17;
            int c = checksum(p, 40, udpLen, sum);
            if (c == 0) c = 0xffff;
            p[46] = (byte) (c >> 8); p[47] = (byte) c;
            return p;
        }
    }

    static void writeUdp(byte[] p, int off, int srcPort, int dstPort, byte[] payload) {
        p[off] = (byte) (srcPort >> 8); p[off + 1] = (byte) srcPort;
        p[off + 2] = (byte) (dstPort >> 8); p[off + 3] = (byte) dstPort;
        int l = 8 + payload.length;
        p[off + 4] = (byte) (l >> 8); p[off + 5] = (byte) l;
        System.arraycopy(payload, 0, p, off + 8, payload.length);
    }
}
