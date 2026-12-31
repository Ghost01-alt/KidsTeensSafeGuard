import com.kidsteenssafeguard.app.PacketForwarder;
import com.kidsteenssafeguard.app.DnsPackets;
import java.io.*;
import java.net.*;
import java.util.*;
import java.util.concurrent.*;

public class ForwarderTest {
    public static void main(String[] args) throws Exception {
        // 1. Verify IPv4 & IPv6 TCP packet & RST checksums
        byte[] src4 = new byte[]{10, 111, (byte)222, 1};
        byte[] dst4 = new byte[]{127, 0, 0, 1};
        byte[] syn4 = PacketForwarder.buildTcpPacket(src4, 54321, dst4, 443, 1000L, 0L, 0x02, null, 0, 0);
        if (PacketForwarder.ipChecksum(syn4, 0, 20) != 0) throw new RuntimeException("IPv4 header checksum invalid");
        if (PacketForwarder.tcpChecksum(src4, dst4, syn4, 20, syn4.length - 20) != 0) throw new RuntimeException("IPv4 TCP checksum invalid");

        byte[] rst4 = PacketForwarder.buildTcpRstForBlocked(syn4, 20, src4, 54321, dst4, 443);
        if (rst4 == null) throw new RuntimeException("RST4 null");
        if ((rst4[33] & 0x14) != 0x14) throw new RuntimeException("RST4 flags mismatch");
        if (PacketForwarder.tcpChecksum(dst4, src4, rst4, 20, rst4.length - 20) != 0) throw new RuntimeException("IPv4 RST checksum invalid");

        // IPv6 test
        byte[] src6 = InetAddress.getByName("fd66:6b69::1").getAddress();
        byte[] dst6 = InetAddress.getByName("2606:4700:4700::1111").getAddress();
        byte[] syn6 = PacketForwarder.buildTcpPacket(src6, 51234, dst6, 443, 5000L, 0L, 0x02, null, 0, 0);
        if (PacketForwarder.tcpChecksum(src6, dst6, syn6, 40, syn6.length - 40) != 0) throw new RuntimeException("IPv6 TCP checksum invalid");
        byte[] rst6 = PacketForwarder.buildTcpRstForBlocked(syn6, 40, src6, 51234, dst6, 443);
        if (rst6 == null || PacketForwarder.tcpChecksum(dst6, src6, rst6, 40, rst6.length - 40) != 0) throw new RuntimeException("IPv6 RST checksum invalid");

        // 2. Live loopback TCP echo through PacketForwarder!
        final ServerSocket ss = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"));
        final int port = ss.getLocalPort();
        Thread srv = new Thread(new Runnable() {
            public void run() {
                try {
                    Socket s = ss.accept();
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();
                    byte[] b = new byte[1024];
                    int n = in.read(b);
                    if (n > 0) { out.write(b, 0, n); out.flush(); }
                    s.close();
                    ss.close();
                } catch (Exception ignored) {}
            }
        });
        srv.start();

        final BlockingQueue<byte[]> tunRx = new LinkedBlockingQueue<byte[]>();
        PacketForwarder fwd = new PacketForwarder(new PacketForwarder.Protector() {
            public boolean protectSocket(Socket s) { return true; }
            public boolean protectDatagram(DatagramSocket s) { return true; }
        }, new PacketForwarder.TunWriter() {
            public void write(byte[] packet) { tunRx.offer(packet); }
        });

        // Send SYN
        byte[] syn = PacketForwarder.buildTcpPacket(src4, 40001, dst4, port, 100L, 0L, 0x02, null, 0, 0);
        fwd.handleTcp(syn, 20, src4, 40001, dst4, port);
        byte[] synAck = tunRx.poll(3, TimeUnit.SECONDS);
        if (synAck == null || (synAck[33] & 0x12) != 0x12) throw new RuntimeException("Missing SYN-ACK");
        long srvSeq = (((synAck[24]&0xffL)<<24)|((synAck[25]&0xffL)<<16)|((synAck[26]&0xffL)<<8)|(synAck[27]&0xffL));

        // Send PSH|ACK with "HELLO_SAFEGUARD"
        byte[] payload = "HELLO_SAFEGUARD".getBytes("UTF-8");
        byte[] dataPkt = PacketForwarder.buildTcpPacket(src4, 40001, dst4, port, 101L, srvSeq + 1, 0x18, payload, 0, payload.length);
        fwd.handleTcp(dataPkt, 20, src4, 40001, dst4, port);

        // Expect ACK and echoed PSH|ACK
        String echoed = "";
        long deadline = System.currentTimeMillis() + 3000;
        while (System.currentTimeMillis() < deadline) {
            byte[] p = tunRx.poll(500, TimeUnit.MILLISECONDS);
            if (p == null) break;
            int doff = ((p[32] >> 4) & 0x0f) * 4;
            int plen = p.length - (20 + doff);
            if (plen > 0) {
                echoed += new String(p, 20 + doff, plen, "UTF-8");
                if (echoed.equals("HELLO_SAFEGUARD")) break;
            }
        }
        fwd.closeAll();
        if (!"HELLO_SAFEGUARD".equals(echoed)) throw new RuntimeException("Echo mismatch: " + echoed);

        System.out.println("FORWARDER_TESTS_PASSED");
    }
}
