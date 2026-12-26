// MeqScanner v4 - a tiny, no-nonsense network scanner.
//
// Single-file C# source. Builds with the csc.exe that ships with Windows
// (.NET Framework 4.x, present on every Windows 10/11 machine):
//
//   csc /target:winexe /optimize+ /out:MeqScanner.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll MeqScanner.cs
//
// Features:
//   - Device discovery: ping sweep + ARP table + reverse DNS (fast, no admin)
//   - Deep scan: top-101 TCP ports + best-effort OS hints (TTL, SSH/FTP/SMTP/HTTP banners)
//   - Subnet discovery from the Windows route table (static/vlan routes get picked up)
//   - Live connection watch by IP or MAC (TCP/UDP sessions + process names)
//   - Hunt: aggressive port/service scanning of any range (NTP stratum, DNS,
//     SNMP, SSDP, banners, port ranges)
//   - Activity: passive mDNS/SSDP/LLMNR/NetBIOS listening + active discovery
//     (the other-device traffic that is visible without capture drivers)
//   - Assistant: one-click analyst report (security observations + notable
//     services), with an optional LOCAL-Ollama "Ask AI" box (private/offline);
//     UI zoom 100-200% for high-DPI screens
//   - Dark mode, CSV export, clipboard copy, console mode, --selftest
//
// Usage:
//   MeqScanner.exe                       -> scanner window, auto-scans detected networks
//   MeqScanner.exe --scan [specs]        -> console scan          (--deep adds ports+OS)
//   MeqScanner.exe --hunt [net] [ports]  -> aggressive port/service hunt
//   MeqScanner.exe --discover [secs]     -> SSDP+mDNS discovery, print replies
//   MeqScanner.exe --listen [secs]       -> passive multicast/broadcast listening
//   MeqScanner.exe --routes              -> list detected subnets + route-table subnets
//   MeqScanner.exe --watch-once [ip]     -> one snapshot of connections (optionally filtered)
//   MeqScanner.exe --selftest            -> offline parser/protocol self-tests
//   specs: 192.168.1.0/24 | 192.168.1.1-254 | 10.0.0.1-10.0.0.50 | 192.168.1.77
//          (comma-separated; omit to scan all detected local networks)

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace MeqScanner
{
    class Device
    {
        public string Ip = "";
        public string Name = "";
        public string Mac = "";
        public string Note = "";
        public string Ports = "";
        public string Os = "";
    }

    enum DeviceType { Unknown, Desktop, Laptop, Phone, Printer, Router, Server, TV }

    // ------------------------------------------------------------------
    // DeviceIcons: tiny GDI+-drawn glyphs for the device list. No image
    // assets (keeps the exe single-file); drawn in the theme color and
    // scaled to the row, so they adapt to dark/light mode and UI zoom.
    // ------------------------------------------------------------------
    static class DeviceIcons
    {
        public static DeviceType Classify(Device d)
        {
            string name = (d.Name ?? "").ToLowerInvariant();
            string note = d.Note ?? "";
            string ports = d.Ports ?? "";
            string os = (d.Os ?? "").ToLowerInvariant();

            if (note == "Gateway") return DeviceType.Router;
            if (name.Contains("print") || ports.Contains("9100") || ports.Contains("631"))
                return DeviceType.Printer;
            if (name.Contains("iphone") || name.Contains("ipad") || name.Contains("android") ||
                name.Contains("pixel") || name.Contains("galaxy") || name.Contains("phone") ||
                name.Contains("tablet") || name.Contains("kindle"))
                return DeviceType.Phone;
            if (name.Contains("appletv") || name.Contains("apple tv") || name.Contains("roku") ||
                name.Contains("firetv") || name.Contains("fire tv") || name.Contains("bravia") ||
                name.Contains("chromecast") || name.Contains("shield") || name.Contains("googletv") ||
                name.Contains("tv"))
                return DeviceType.TV;
            if (name.Contains("server") || name.Contains("nas") || name.Contains("synology") ||
                name.Contains("qnap") || name.Contains("proxmox") || name.Contains("esxi") ||
                name.Contains("truenas") || name.Contains("unraid"))
                return DeviceType.Server;
            if (name.Contains("macbook") || name.Contains("thinkpad") || name.Contains("laptop") ||
                name.Contains("notebook") || name.Contains("xps"))
                return DeviceType.Laptop;
            if (os.Contains("windows") || os.Contains("mac") || os.Contains("unix") || os.Contains("linux"))
                return DeviceType.Desktop;
            return DeviceType.Unknown;
        }

        public static void Draw(Graphics g, DeviceType t, Rectangle r, Color c)
        {
            float pw = r.Width >= 16 ? 1.6f : 1.2f;
            using (Pen p = new Pen(c, pw))
            using (SolidBrush b = new SolidBrush(c))
            {
                switch (t)
                {
                    case DeviceType.Desktop: Desktop(g, p, b, r); break;
                    case DeviceType.Laptop: Laptop(g, p, b, r); break;
                    case DeviceType.Phone: Phone(g, p, b, r); break;
                    case DeviceType.Printer: Printer(g, p, b, r); break;
                    case DeviceType.Router: Router(g, p, b, r); break;
                    case DeviceType.Server: Server(g, p, b, r); break;
                    case DeviceType.TV: TV(g, p, b, r); break;
                    default: Unknown(g, p, b, r); break;
                }
            }
        }

        static void Desktop(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int sh = Math.Max(4, (int)(r.Height * 0.58));
            Rectangle scr = new Rectangle(r.X + 1, r.Y + 1, r.Width - 3, sh);
            g.DrawRectangle(p, scr);
            int cx = scr.X + scr.Width / 2;
            g.DrawLine(p, cx, scr.Bottom, cx, scr.Bottom + Math.Max(1, r.Height / 8));
            int by = r.Bottom - 1;
            g.DrawLine(p, cx - r.Width / 4, by, cx + r.Width / 4, by);
        }

        static void Laptop(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int sh = Math.Max(4, (int)(r.Height * 0.5));
            Rectangle scr = new Rectangle(r.X + 3, r.Y + 1, r.Width - 7, sh);
            g.DrawRectangle(p, scr);
            int dy = scr.Bottom + 1;
            g.DrawLine(p, r.X + 1, dy, r.Right - 2, dy);
            g.DrawLine(p, r.X + 2, dy + Math.Max(1, r.Height / 7), r.Right - 3, dy + Math.Max(1, r.Height / 7));
        }

        static void Phone(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int pw2 = Math.Max(5, r.Width / 2);
            Rectangle ph = new Rectangle(r.X + (r.Width - pw2) / 2, r.Y + 1, pw2, r.Height - 3);
            g.DrawRectangle(p, ph);
            g.DrawLine(p, ph.X + 2, ph.Y + 2, ph.Right - 3, ph.Y + 2);
            g.FillEllipse(b, ph.X + ph.Width / 2 - 1, ph.Bottom - 3, 2, 2);
        }

        static void Printer(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int papW = Math.Max(4, r.Width / 2);
            Rectangle paper = new Rectangle(r.X + (r.Width - papW) / 2, r.Y + 1, papW, Math.Max(3, (int)(r.Height * 0.28)));
            g.DrawRectangle(p, paper);
            Rectangle body = new Rectangle(r.X + 1, r.Y + (int)(r.Height * 0.40), r.Width - 3, Math.Max(4, (int)(r.Height * 0.42)));
            g.DrawRectangle(p, body);
            int sy = body.Y + body.Height / 2;
            g.DrawLine(p, body.X + 2, sy, body.Right - 3, sy);
        }

        static void Router(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int boxH = Math.Max(4, (int)(r.Height * 0.45));
            Rectangle box = new Rectangle(r.X + 1, r.Bottom - 1 - boxH, r.Width - 3, boxH);
            g.DrawRectangle(p, box);
            int antH = Math.Max(2, r.Height / 4);
            g.DrawLine(p, box.X + 2, box.Y, box.X, box.Y - antH);
            g.DrawLine(p, box.Right - 3, box.Y, box.Right - 1, box.Y - antH);
            int ly = box.Y + boxH / 2;
            g.FillEllipse(b, box.X + 2, ly, 1, 1);
            g.FillEllipse(b, box.X + 5, ly, 1, 1);
        }

        static void Server(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int n = 3, gap = 1;
            int uh = Math.Max(3, (int)((r.Height - gap * (n - 1)) / (float)n));
            for (int i = 0; i < n; i++)
            {
                Rectangle u = new Rectangle(r.X + 1, r.Y + i * (uh + gap), r.Width - 3, uh);
                g.DrawRectangle(p, u);
                g.FillEllipse(b, u.X + 2, u.Y + uh / 2 - 1, 2, 2);
                g.DrawLine(p, u.Right - 4, u.Y + uh / 2, u.Right - 2, u.Y + uh / 2);
            }
        }

        static void TV(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            int sh = Math.Max(4, (int)(r.Height * 0.62));
            Rectangle scr = new Rectangle(r.X + 1, r.Y + 1, r.Width - 3, sh);
            g.DrawRectangle(p, scr);
            int fy = scr.Bottom + Math.Max(2, r.Height / 8);
            g.DrawLine(p, r.X + 3, fy, r.X + 6, fy);
            g.DrawLine(p, r.Right - 7, fy, r.Right - 4, fy);
        }

        static void Unknown(Graphics g, Pen p, SolidBrush b, Rectangle r)
        {
            Rectangle sq = new Rectangle(r.X + 2, r.Y + 2, r.Width - 5, r.Height - 5);
            g.DrawRectangle(p, sq);
            int d = Math.Max(2, r.Width / 5);
            g.FillEllipse(b, sq.X + (sq.Width - d) / 2, sq.Y + (sq.Height - d) / 2, d, d);
        }
    }

    // ------------------------------------------------------------------
    // Settings (tiny registry persistence: HKCU\Software\MeqScanner)
    // ------------------------------------------------------------------
    static class Settings
    {
        const string RegPath = @"Software\MeqScanner";

        // One-time migration: carry settings saved under the old NetScan key
        // over to MeqScanner so nothing is lost on the rename.
        public static void MigrateLegacy()
        {
            try
            {
                using (RegistryKey oldKey = Registry.CurrentUser.OpenSubKey(@"Software\NetScan"))
                {
                    if (oldKey == null) return;
                    using (RegistryKey newKey = Registry.CurrentUser.CreateSubKey(RegPath))
                    {
                        if (newKey.GetValueNames().Length > 0) return;
                        foreach (string name in oldKey.GetValueNames())
                            newKey.SetValue(name, oldKey.GetValue(name), oldKey.GetValueKind(name));
                    }
                }
            }
            catch { }
        }

        public static bool Get(string name, bool def)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RegPath))
                {
                    if (k != null)
                    {
                        object v = k.GetValue(name);
                        if (v is int) return ((int)v) != 0;
                    }
                }
            }
            catch { }
            return def;
        }

        public static void Set(string name, bool val)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(RegPath))
                    k.SetValue(name, val ? 1 : 0);
            }
            catch { }
        }

        public static int GetInt(string name, int def)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RegPath))
                {
                    if (k != null)
                    {
                        object v = k.GetValue(name);
                        if (v is int) return (int)v;
                    }
                }
            }
            catch { }
            return def;
        }

        public static void SetInt(string name, int val)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(RegPath))
                    k.SetValue(name, val);
            }
            catch { }
        }

        public static string GetString(string name, string def)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(RegPath))
                {
                    if (k != null)
                    {
                        object v = k.GetValue(name);
                        if (v is string) return (string)v;
                    }
                }
            }
            catch { }
            return def;
        }

        public static void SetString(string name, string val)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(RegPath))
                    k.SetValue(name, val ?? "");
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------
    // Dark theme colors + control stenciling
    // ------------------------------------------------------------------
    static class Theme
    {
        public static readonly Color Bg = Color.FromArgb(30, 30, 30);
        public static readonly Color Ctrl = Color.FromArgb(45, 45, 48);
        public static readonly Color Hover = Color.FromArgb(62, 62, 66);
        public static readonly Color Text = Color.FromArgb(220, 220, 220);
        public static readonly Color TextDim = Color.FromArgb(150, 150, 150);
        public static readonly Color Border = Color.FromArgb(70, 70, 76);
        public static readonly Color BorderSoft = Color.FromArgb(52, 52, 56);
        public static readonly Color Sel = Color.FromArgb(38, 79, 120);

        public static void Apply(Control root, bool dark)
        {
            foreach (Control c in root.Controls)
            {
                StyleOne(c, dark);
                Apply(c, dark);
            }
        }

        static void ComboDrawItem(object sender, DrawItemEventArgs e)
        {
            ComboBox cmb = (ComboBox)sender;
            bool dk = (cmb.Tag as string) == "d";
            bool selected = (e.State & DrawItemState.Selected) != 0;
            Color back, fore;
            if (selected) { back = dk ? Color.FromArgb(38, 79, 120) : Color.FromArgb(204, 232, 255); fore = dk ? Color.White : Color.Black; }
            else { back = cmb.BackColor; fore = cmb.ForeColor; }
            using (SolidBrush b = new SolidBrush(back)) e.Graphics.FillRectangle(b, e.Bounds);
            string txt = (e.Index >= 0 && e.Index < cmb.Items.Count) ? cmb.Items[e.Index].ToString() : cmb.Text;
            if (txt.Length > 0)
                TextRenderer.DrawText(e.Graphics, txt, e.Font, e.Bounds, fore,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        }
        static void StyleOne(Control c, bool dark)
        {
            Color bg = dark ? Bg : SystemColors.Control;
            Color text = dark ? Text : SystemColors.ControlText;

            if (c is TabControl) { c.BackColor = bg; }
            else if (c is TabPage) { c.BackColor = bg; c.ForeColor = text; }
            else if (c is ListView) { c.BackColor = dark ? Bg : SystemColors.Window; c.ForeColor = text; }
            else if (c is TextBoxBase)
            {
                c.BackColor = dark ? Ctrl : SystemColors.Window;
                c.ForeColor = dark ? Text : SystemColors.WindowText;
            }
            else if (c is Button)
            {
                Button b = (Button)c;
                b.BackColor = dark ? Ctrl : SystemColors.Control;
                b.ForeColor = text;
                b.FlatStyle = dark ? FlatStyle.Flat : FlatStyle.Standard;
                b.FlatAppearance.BorderColor = Border;
                b.FlatAppearance.BorderSize = 1;
                b.FlatAppearance.MouseOverBackColor = dark ? Hover : SystemColors.Control;
            }
            else if (c is ComboBox)
            {
                ComboBox cmb = (ComboBox)c;
                cmb.BackColor = dark ? Ctrl : SystemColors.Window;
                cmb.ForeColor = dark ? Text : SystemColors.WindowText;
                cmb.Tag = dark ? "d" : "l";
                cmb.DrawMode = DrawMode.OwnerDrawFixed;
                cmb.DrawItem -= ComboDrawItem;
                cmb.DrawItem += ComboDrawItem;
            }
            else if (c is CheckBox) { c.BackColor = bg; c.ForeColor = text; }
            else if (c is Label) { c.BackColor = bg; c.ForeColor = text; }
            else if (c is Panel) { c.BackColor = bg; }
        }
    }

    // ------------------------------------------------------------------
    // Scanner: ping sweep -> ARP table -> reverse DNS -> (deep) ports/OS
    // ------------------------------------------------------------------
    static class Scanner
    {
        static readonly int[] TcpPorts = new int[] { 22, 80, 135, 139, 443, 445, 3389, 8080, 9100 };
        const int PingTimeoutMs = 500;
        const int TcpTimeoutMs = 150;
        const int MaxHosts = 4096; // /20 or smaller per target

        // Top ~100 TCP ports probed during a deep scan.
        static readonly int[] DeepPorts = new int[]
        {
            21, 22, 23, 25, 53, 67, 68, 69, 80, 110,
            111, 135, 137, 138, 139, 143, 161, 162, 179, 389,
            427, 443, 445, 465, 500, 514, 515, 548, 554, 587,
            623, 631, 873, 993, 995, 1080, 1194, 1433, 1521, 1701,
            1723, 1883, 1900, 2049, 2082, 2083, 2086, 2087, 2181, 2222,
            2375, 2376, 3000, 3128, 3240, 3306, 3389, 4444, 4567, 5000,
            5060, 5353, 5432, 5555, 5601, 5672, 5800, 5900, 5901, 5985,
            5986, 6379, 6667, 7001, 8000, 8008, 8080, 8081, 8088, 8090,
            8123, 8200, 8291, 8443, 8554, 8888, 9000, 9090, 9100, 9200,
            9300, 9999, 10000, 11211, 15672, 27017, 27018, 32768, 49152, 49153,
            49154
        };
        static readonly int[] HttpPorts = new int[] { 80, 8080, 8000, 8443, 3000, 5000, 8888, 9090, 8008, 8081 };

        // ---------- target discovery / parsing ----------

        public static List<string> DetectTargets()
        {
            var result = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (ua.IPv4Mask == null) continue;
                        uint ip = ToUInt(ua.Address);
                        uint mask = ToUInt(ua.IPv4Mask);
                        int prefix = CountBits(mask);
                        uint net = ip & mask;
                        string cidr = UIntToIp(net).ToString() + "/" + prefix;
                        if (!result.Contains(cidr)) result.Add(cidr);
                    }
                }
            }
            catch { }
            return result;
        }

        // Subnets known to the Windows route table beyond the directly
        // connected ones (static routes, VLAN routes, VPN routes, ...).
        public static List<string> DiscoverRoutedSubnets()
        {
            var result = new List<string>();
            try
            {
                string outp = RunCommand("route.exe", "print");
                foreach (string line in outp.Split('\n'))
                {
                    Match m = Regex.Match(line,
                        @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$");
                    if (!m.Success) continue;
                    string destS = m.Groups[1].Value;
                    string maskS = m.Groups[2].Value;
                    if (destS == "0.0.0.0") continue;                 // default route
                    if (maskS == "255.255.255.255") continue;         // host route
                    uint dest = ToStrIp(destS);
                    uint mask = ToStrIp(maskS);
                    if (dest == 0 || mask == 0) continue;
                    if ((mask & (mask + 1)) != 0) continue;           // non-contiguous mask
                    int first = (int)((dest >> 24) & 0xFF);
                    int second = (int)((dest >> 16) & 0xFF);
                    if (first == 127) continue;                       // loopback
                    if (first == 169 && second == 254) continue;      // APIPA
                    if (first >= 224) continue;                       // multicast/reserved
                    int prefix = CountBits(mask);
                    string cidr = UIntToIp(dest & mask).ToString() + "/" + prefix;
                    if (!result.Contains(cidr)) result.Add(cidr);
                }
            }
            catch { }
            return result;
        }

        public static List<string> ExpandTargets(string spec)
        {
            var hosts = new List<string>();
            if (spec == null) return hosts;
            string[] parts = spec.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in parts)
            {
                string t = raw.Trim();
                if (t.Length == 0) continue;

                if (t.Contains("/"))
                {
                    string[] seg = t.Split('/');
                    if (seg.Length != 2) throw new Exception("Bad CIDR notation: " + t);
                    IPAddress baseIp = IPAddress.Parse(seg[0]);
                    int prefix;
                    if (!int.TryParse(seg[1], out prefix) || prefix < 0 || prefix > 32)
                        throw new Exception("Bad prefix length in: " + t);
                    uint mask = prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - prefix));
                    uint ip = ToUInt(baseIp) & mask;
                    uint count = 1u << (32 - prefix);
                    if (count > MaxHosts)
                        throw new Exception("Network too large (" + t + "). Use /20 or smaller, e.g. 192.168.1.0/24.");
                    if (prefix >= 31)
                    {
                        for (uint i = 0; i < count; i++) hosts.Add(UIntToIp(ip + i).ToString());
                    }
                    else
                    {
                        for (uint i = 1; i < count - 1; i++) hosts.Add(UIntToIp(ip + i).ToString());
                    }
                }
                else if (t.Contains("-"))
                {
                    string[] seg = t.Split('-');
                    if (seg.Length != 2) throw new Exception("Bad range: " + t);
                    string a = seg[0].Trim();
                    string b = seg[1].Trim();
                    uint start, end;
                    if (b.Contains("."))
                    {
                        start = ToUInt(IPAddress.Parse(a));
                        end = ToUInt(IPAddress.Parse(b));
                    }
                    else
                    {
                        int dot = a.LastIndexOf('.');
                        if (dot < 0) throw new Exception("Bad range: " + t);
                        string prefixPart = a.Substring(0, dot + 1);
                        int lo = int.Parse(a.Substring(dot + 1));
                        int hi = int.Parse(b);
                        if (hi < lo) { int tmp = lo; lo = hi; hi = tmp; }
                        start = ToUInt(IPAddress.Parse(prefixPart + lo));
                        end = ToUInt(IPAddress.Parse(prefixPart + hi));
                    }
                    if (end < start) throw new Exception("Bad range: " + t);
                    if (end - start + 1 > MaxHosts) throw new Exception("Range too large: " + t);
                    for (uint v = start; v <= end; v++) hosts.Add(UIntToIp(v).ToString());
                }
                else
                {
                    IPAddress.Parse(t); // validate
                    hosts.Add(t);
                }
            }
            var seen = new HashSet<string>();
            var result = new List<string>();
            foreach (string h in hosts) if (seen.Add(h)) result.Add(h);
            return result;
        }

        // ---------- the scan ----------

        public static List<Device> Scan(string spec, Action<string> progress, CancellationToken ct)
        {
            var hosts = ExpandTargets(spec);
            int total = hosts.Count;
            if (total == 0) throw new Exception("No hosts to scan. Check your target syntax.");

            // Phase 1: parallel ping sweep. Pinging a host on the local segment also
            // resolves its ARP entry, which is how we catch devices that block ICMP.
            // Dedicated worker threads (not the thread pool) so hundreds of blocking
            // pings aren't throttled by slow thread-pool injection.
            Report(progress, "Pinging " + total + " host" + (total == 1 ? "" : "s") + "...");
            int done = 0;
            var pinged = new HashSet<string>();
            int workers = total < 64 ? total : 64;
            var threads = new Thread[workers];
            for (int w = 0; w < workers; w++)
            {
                int s = total * w / workers;
                int e = total * (w + 1) / workers;
                threads[w] = new Thread(delegate()
                {
                    for (int i = s; i < e; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        if (PingOne(hosts[i])) lock (pinged) pinged.Add(hosts[i]);
                        int d = Interlocked.Increment(ref done);
                        if (d % 16 == 0 || d == total) Report(progress, "Ping sweep: " + d + "/" + total);
                    }
                });
                threads[w].IsBackground = true;
                threads[w].Start();
            }
            foreach (Thread t in threads) t.Join();
            ct.ThrowIfCancellationRequested();

            // Phase 2: the ARP table is the source of truth for the local segment.
            // Anything in range that answered ARP is up, pinged or not.
            Report(progress, "Reading ARP table...");
            var arp = GetArpTable();
            var hostSet = new HashSet<string>(hosts);
            var liveSet = new HashSet<string>(pinged);
            foreach (KeyValuePair<string, string> kv in arp)
                if (hostSet.Contains(kv.Key)) liveSet.Add(kv.Key);

            // Phase 3: quick TCP check for anything still unseen that is NOT on a local
            // subnet (routed hosts can block ping but allow TCP). Local unseen hosts are
            // simply down (no ARP answer), so we don't waste time on them.
            var locals = GetLocalSubnets();
            var unknown = hosts.Where(ip => !liveSet.Contains(ip) && !IsLocal(ip, locals)).ToList();
            if (unknown.Count > 0 && unknown.Count <= 512 && !ct.IsCancellationRequested)
            {
                Report(progress, "TCP-probing " + unknown.Count + " remote host" + (unknown.Count == 1 ? "" : "s") + "...");
                var extra = unknown.AsParallel()
                    .WithDegreeOfParallelism(128)
                    .Where(ip => !ct.IsCancellationRequested && TcpProbe(ip))
                    .ToList();
                ct.ThrowIfCancellationRequested();
                foreach (string ip in extra) liveSet.Add(ip);
            }
            var live = liveSet.ToList();

            // Phase 4: names, MACs, roles
            Report(progress, "Resolving device names...");
            var localIps = new HashSet<string>(LocalIps());
            string gw = GetDefaultGateway();
            var dns = new HashSet<string>(DnsServers());

            var names = new Dictionary<string, string>();
            int nw = live.Count < 32 ? live.Count : 32;
            if (nw < 1) nw = 1;
            var nthreads = new Thread[nw];
            for (int w = 0; w < nw; w++)
            {
                int s = live.Count * w / nw;
                int e = live.Count * (w + 1) / nw;
                nthreads[w] = new Thread(delegate()
                {
                    for (int i = s; i < e; i++)
                    {
                        string nm = ResolveName(live[i]);
                        lock (names) names[live[i]] = nm;
                    }
                });
                nthreads[w].IsBackground = true;
                nthreads[w].Start();
            }
            foreach (Thread t in nthreads) t.Join();

            var devices = new List<Device>();
            foreach (string ip in live)
            {
                var d = new Device();
                d.Ip = ip;
                arp.TryGetValue(ip, out d.Mac);
                string nm;
                if (names.TryGetValue(ip, out nm)) d.Name = nm ?? "";
                if (localIps.Contains(ip)) d.Note = "This device";
                else if (gw != null && gw == ip) d.Note = "Gateway";
                else if (dns.Contains(ip)) d.Note = "DNS server";
                devices.Add(d);
            }
            devices.Sort(delegate(Device a, Device b) { return CompareIp(a.Ip, b.Ip); });
            Report(progress, null);
            return devices;
        }

        // ---------- deep scan: open ports + OS hints ----------

        public static void DeepScan(List<Device> devices, Action<string> progress, CancellationToken ct)
        {
            if (devices == null || devices.Count == 0) return;
            int workTotal = devices.Count * DeepPorts.Length;
            Report(progress, "Deep scan: probing " + workTotal + " ports on " + devices.Count + " device(s)...");

            var open = new Dictionary<int, List<int>>(); // device index -> open ports
            int cursor = -1;
            int done = 0;
            int workers = workTotal < 96 ? workTotal : 96;
            var threads = new Thread[workers];
            for (int w = 0; w < workers; w++)
            {
                threads[w] = new Thread(delegate()
                {
                    int i;
                    while ((i = Interlocked.Increment(ref cursor)) < workTotal)
                    {
                        if (ct.IsCancellationRequested) return;
                        int devIdx = i / DeepPorts.Length;
                        int port = DeepPorts[i % DeepPorts.Length];
                        if (TcpConnectOpen(devices[devIdx].Ip, port, 300))
                        {
                            lock (open)
                            {
                                List<int> lst;
                                if (!open.TryGetValue(devIdx, out lst))
                                {
                                    lst = new List<int>();
                                    open[devIdx] = lst;
                                }
                                lst.Add(port);
                            }
                        }
                        int d = Interlocked.Increment(ref done);
                        if (d % 96 == 0 || d == workTotal) Report(progress, "Deep scan: " + d + "/" + workTotal + " ports");
                    }
                });
                threads[w].IsBackground = true;
                threads[w].Start();
            }
            foreach (Thread t in threads) t.Join();
            ct.ThrowIfCancellationRequested();

            for (int di = 0; di < devices.Count; di++)
            {
                List<int> ports;
                if (open.TryGetValue(di, out ports) && ports.Count > 0)
                {
                    ports.Sort();
                    var sb = new StringBuilder();
                    foreach (int p in ports)
                    {
                        if (sb.Length > 0) sb.Append(",");
                        sb.Append(p);
                    }
                    devices[di].Ports = sb.ToString();
                }
                else
                {
                    devices[di].Ports = "";
                }
            }

            Report(progress, "Deep scan: OS hints (banners)...");
            int nw2 = devices.Count < 24 ? devices.Count : 24;
            if (nw2 < 1) nw2 = 1;
            var t2 = new Thread[nw2];
            for (int w = 0; w < nw2; w++)
            {
                int s = devices.Count * w / nw2;
                int e = devices.Count * (w + 1) / nw2;
                t2[w] = new Thread(delegate()
                {
                    for (int i = s; i < e; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        devices[i].Os = BuildOsHint(devices[i]);
                    }
                });
                t2[w].IsBackground = true;
                t2[w].Start();
            }
            foreach (Thread t in t2) t.Join();
            ct.ThrowIfCancellationRequested();
        }

        // ---------- IPv6 discovery (neighbor-cache based, no admin) ----------
        //
        // HONEST SCOPE: IPv6 has no ARP and a /64 cannot be swept. What we CAN
        // do without admin/drivers: read the Windows IPv6 NEIGHBOR CACHE (the
        // IPv6 equivalent of the ARP table) and list our own addresses. That
        // surfaces devices this PC has exchanged IPv6 with. Link-local (fe80::)
        // and global addresses of the same device (same MAC) are de-duplicated.

        public class NeighborEntry
        {
            public string Ip = "";
            public string Mac = "";
            public string Type = "";
        }

        public static List<string> LocalIpsV6()
        {
            var list = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6)
                            list.Add(ua.Address.ToString());
                }
            }
            catch { }
            return list;
        }

        static bool IsMulticastV6(string ip)
        {
            return ip != null && ip.Length >= 2 && ip[0] == 'f' && (ip[1] == 'f' || ip[1] == 'F');
        }

        static bool IsLinkLocalV6(string ip)
        {
            return ip != null && ip.Length >= 4 &&
                   ip.Substring(0, 4).Equals("fe80", StringComparison.OrdinalIgnoreCase);
        }

        // Defensive parser for `netsh interface ipv6 show neighbors`: splits on
        // 2+ spaces, takes the first token containing ':' as the address, picks
        // out a MAC if present, and the trailing Type/State word.
        public static List<NeighborEntry> ParseNeighborCache(string netshOut)
        {
            var list = new List<NeighborEntry>();
            if (netshOut == null) return list;
            Regex macRe = new Regex(@"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$");
            foreach (string rawLine in netshOut.Split('\n'))
            {
                string line = rawLine.Trim();
                if (line.Length == 0) continue;
                if (line.StartsWith("Interface")) continue;
                if (line.Contains("Internet Address")) continue;
                bool onlyDashes = true;
                foreach (char c in line) if (c != '-' && c != ' ') { onlyDashes = false; break; }
                if (onlyDashes) continue;

                string[] parts = Regex.Split(line, @"\s{2,}");
                if (parts.Length == 0) continue;
                string ip = parts[0].Trim();
                if (ip.Length == 0 || ip.IndexOf(':') < 0) continue;

                NeighborEntry nb = new NeighborEntry();
                nb.Ip = ip;
                foreach (string p in parts)
                {
                    string pt = p.Trim();
                    if (macRe.IsMatch(pt)) { nb.Mac = pt.Replace('-', ':').ToUpperInvariant(); break; }
                }
                if (parts.Length >= 2)
                {
                    string last = parts[parts.Length - 1].Trim();
                    if (last != ip && !macRe.IsMatch(last)) nb.Type = last;
                }
                list.Add(nb);
            }
            return list;
        }

        // Wake-on-LAN magic packet: 6x 0xFF then the target MAC repeated 16x.
        // Returns null if the MAC isn't 12 hex digits.
        public static byte[] BuildMagicPacket(string mac)
        {
            string m = (mac ?? "").Replace(":", "").Replace("-", "").Trim().ToUpperInvariant();
            if (m.Length != 12) return null;
            byte[] macBytes = new byte[6];
            for (int i = 0; i < 6; i++) macBytes[i] = Convert.ToByte(m.Substring(i * 2, 2), 16);
            byte[] packet = new byte[6 + 16 * 6];
            for (int i = 0; i < 6; i++) packet[i] = 0xFF;
            int o = 6;
            for (int r = 0; r < 16; r++)
                for (int i = 0; i < 6; i++) packet[o++] = macBytes[i];
            return packet;
        }

        // Cell comparison used by click-to-sort: IP-aware for the IP column,
        // numeric-aware for numbers, else case-insensitive text.
        public static int CompareCell(string colName, string a, string b)
        {
            if (colName == "IP Address") return CompareIpV6(a, b);
            double da, db;
            if (a != null && b != null && double.TryParse(a, out da) && double.TryParse(b, out db))
                return da < db ? -1 : (da > db ? 1 : 0);
            return string.Compare(a ?? "", b ?? "", StringComparison.OrdinalIgnoreCase);
        }

        public static int CompareIpV6(string a, string b)
        {
            try
            {
                byte[] ba = IPAddress.Parse(a).GetAddressBytes();
                byte[] bb = IPAddress.Parse(b).GetAddressBytes();
                int n = ba.Length < bb.Length ? ba.Length : bb.Length;
                for (int i = 0; i < n; i++)
                    if (ba[i] != bb[i]) return ba[i] < bb[i] ? -1 : 1;
                if (ba.Length != bb.Length) return ba.Length < bb.Length ? -1 : 1;
                return 0;
            }
            catch { return string.Compare(a, b, StringComparison.OrdinalIgnoreCase); }
        }

        public static List<Device> ScanIPv6(Action<string> progress, CancellationToken ct)
        {
            var devices = new List<Device>();
            Report(progress, "IPv6: reading neighbor cache...");

            var localSet = new HashSet<string>(LocalIpsV6());
            string myName = "";
            try { myName = Dns.GetHostName(); } catch { }

            var neighbors = ParseNeighborCache(
                RunCommand("netsh", "interface", "ipv6", "show", "neighbors"));

            // De-dup: a device with both link-local and global addresses (same
            // MAC) is shown once, using the global address.
            var macGlobal = new HashSet<string>();
            foreach (NeighborEntry nb in neighbors)
                if (nb.Mac.Length > 0 && !IsLinkLocalV6(nb.Ip) && !IsMulticastV6(nb.Ip))
                    macGlobal.Add(nb.Mac);

            var kept = new List<NeighborEntry>();
            foreach (NeighborEntry nb in neighbors)
            {
                string ip = nb.Ip;
                if (ip.Length == 0) continue;
                if (IsMulticastV6(ip)) continue;
                if (ip == "::1") continue;
                if (localSet.Contains(ip)) continue;
                if (nb.Mac.Length > 0 && IsLinkLocalV6(ip) && macGlobal.Contains(nb.Mac)) continue;
                kept.Add(nb);
            }

            var names = new Dictionary<string, string>();
            int nw = kept.Count < 16 ? kept.Count : 16;
            if (nw > 0 && !ct.IsCancellationRequested)
            {
                Report(progress, "IPv6: resolving names...");
                var nthreads = new Thread[nw];
                for (int w = 0; w < nw; w++)
                {
                    int s = kept.Count * w / nw;
                    int e = kept.Count * (w + 1) / nw;
                    nthreads[w] = new Thread(delegate()
                    {
                        for (int i = s; i < e; i++)
                        {
                            string nm = ResolveName(kept[i].Ip);
                            lock (names) names[kept[i].Ip] = nm;
                        }
                    });
                    nthreads[w].IsBackground = true;
                    nthreads[w].Start();
                }
                foreach (Thread t in nthreads) t.Join();
            }

            foreach (NeighborEntry nb in kept)
            {
                if (ct.IsCancellationRequested) break;
                var d = new Device();
                d.Ip = nb.Ip;
                d.Mac = nb.Mac;
                string nm;
                if (names.TryGetValue(nb.Ip, out nm)) d.Name = nm ?? "";
                devices.Add(d);
            }

            foreach (string lip in localSet)
            {
                if (lip == "::1" || IsMulticastV6(lip)) continue;
                var d = new Device();
                d.Ip = lip;
                d.Name = myName;
                d.Note = "This device";
                devices.Add(d);
            }

            devices.Sort(delegate(Device a, Device b) { return CompareIpV6(a.Ip, b.Ip); });
            Report(progress, null);
            return devices;
        }

        static string BuildOsHint(Device d)
        {
            var parts = new List<string>();

            int ttl = GetTtlViaPing(d.Ip);
            string fam = TtlFamily(ttl);
            if (fam.Length > 0) parts.Add(fam);

            var ports = new List<int>();
            if (d.Ports.Length > 0)
            {
                foreach (string p in d.Ports.Split(','))
                {
                    int x;
                    if (int.TryParse(p, out x)) ports.Add(x);
                }
            }

            if (ports.Contains(22))
            {
                string b = GrabBannerLine(d.Ip, 22);
                if (b.Length > 0) parts.Add("SSH: " + Trunc(b, 44));
            }
            if (ports.Contains(21))
            {
                string b = GrabBannerLine(d.Ip, 21);
                if (b.Length > 0) parts.Add("FTP: " + Trunc(b, 44));
            }
            if (ports.Contains(25))
            {
                string b = GrabBannerLine(d.Ip, 25);
                if (b.Length > 0) parts.Add("SMTP: " + Trunc(b, 44));
            }
            foreach (int hp in HttpPorts)
            {
                if (!ports.Contains(hp)) continue;
                string s = GrabHttpServer(d.Ip, hp);
                if (s.Length > 0) { parts.Add("HTTP: " + Trunc(s, 40)); break; }
            }
            if (parts.Count == 0)
            {
                if (ports.Contains(3389)) parts.Add("Windows-like (RDP)");
                else if (ports.Contains(5985) || ports.Contains(5986)) parts.Add("Windows-like (WinRM)");
                else if (ports.Contains(548)) parts.Add("macOS-like (AFP)");
            }
            return Trunc(string.Join(" | ", parts.ToArray()), 70);
        }

        static string TtlFamily(int ttl)
        {
            if (ttl <= 0) return "";
            if (ttl <= 64) return "Unix-like (TTL " + ttl + ")";
            if (ttl <= 128) return "Windows-like (TTL " + ttl + ")";
            return "Network gear (TTL " + ttl + ")";
        }

        static int GetTtlViaPing(string ip)
        {
            try
            {
                string outp = RunCommand("ping.exe", "-n", "1", "-w", "400", ip);
                Match m = Regex.Match(outp, @"TTL=(\d+)");
                if (m.Success) return int.Parse(m.Groups[1].Value);
            }
            catch { }
            return -1;
        }

        public static string GrabBannerLine(string ip, int port)
        {
            TcpClient c = null;
            try
            {
                c = new TcpClient();
                IAsyncResult ar = c.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(500)) return "";
                c.EndConnect(ar);
                c.ReceiveTimeout = 800;
                byte[] buf = new byte[512];
                var sb = new StringBuilder();
                for (int k = 0; k < 2; k++)
                {
                    int n = c.GetStream().Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                    if (sb.ToString().IndexOf('\n') >= 0) break;
                }
                string s = sb.ToString();
                int idx = s.IndexOf('\n');
                if (idx >= 0) s = s.Substring(0, idx);
                return s.Trim();
            }
            catch { return ""; }
            finally { if (c != null) try { c.Close(); } catch { } }
        }

        public static string GrabHttpServer(string ip, int port)
        {
            TcpClient c = null;
            try
            {
                c = new TcpClient();
                IAsyncResult ar = c.BeginConnect(ip, port, null, null);
                if (!ar.AsyncWaitHandle.WaitOne(500)) return "";
                c.EndConnect(ar);
                c.SendTimeout = 800;
                c.ReceiveTimeout = 800;
                string req = "GET / HTTP/1.0\r\nHost: " + ip + "\r\nUser-Agent: MeqScanner\r\nConnection: close\r\n\r\n";
                byte[] rb = Encoding.ASCII.GetBytes(req);
                c.GetStream().Write(rb, 0, rb.Length);
                var sb = new StringBuilder();
                byte[] buf = new byte[512];
                int totalRead = 0;
                while (totalRead < 4096)
                {
                    int n;
                    try { n = c.GetStream().Read(buf, 0, buf.Length); } catch { break; }
                    if (n <= 0) break;
                    sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                    totalRead += n;
                    string s = sb.ToString();
                    if (s.IndexOf("\r\n\r\n") >= 0 || s.Length > 3500) break;
                }
                string resp = sb.ToString();
                int hdrEnd = resp.IndexOf("\r\n\r\n");
                string headers = hdrEnd >= 0 ? resp.Substring(0, hdrEnd) : resp;
                foreach (string line in headers.Split('\n'))
                {
                    string l = line.Trim();
                    if (l.Length > 7 && l.Substring(0, 7).ToLower() == "server:")
                        return l.Substring(7).Trim();
                }
                return "";
            }
            catch { return ""; }
            finally { if (c != null) try { c.Close(); } catch { } }
        }

        public static bool TcpConnectOpen(string ip, int port, int timeoutMs)
        {
            TcpClient c = null;
            try
            {
                c = new TcpClient();
                IAsyncResult ar = c.BeginConnect(ip, port, null, null);
                bool done = ar.AsyncWaitHandle.WaitOne(timeoutMs);
                bool ok = false;
                if (done)
                {
                    try { c.EndConnect(ar); ok = c.Connected; }
                    catch { ok = false; }
                }
                return ok;
            }
            catch { return false; }
            finally { if (c != null) try { c.Close(); } catch { } }
        }

        public static string Trunc(string s, int max)
        {
            if (s == null) return "";
            return s.Length <= max ? s : s.Substring(0, max - 2) + "..";
        }

        // ---------- primitives ----------

        static void Report(Action<string> progress, string msg)
        {
            if (progress != null) progress(msg);
        }

        static bool PingOne(string ip)
        {
            try
            {
                using (Ping p = new Ping())
                {
                    PingReply r = p.Send(ip, PingTimeoutMs);
                    return r != null && r.Status == IPStatus.Success;
                }
            }
            catch { return false; }
        }

        static bool TcpProbe(string ip)
        {
            foreach (int port in TcpPorts)
            {
                if (TcpConnectOpen(ip, port, TcpTimeoutMs)) return true;
            }
            return false;
        }

        static string ResolveName(string ip)
        {
            try
            {
                Task<IPHostEntry> t = Task.Factory.StartNew(delegate { return Dns.GetHostEntry(ip); });
                if (t.Wait(2000))
                {
                    IPHostEntry e = t.Result;
                    if (e != null)
                    {
                        string n = e.HostName;
                        if (n != null)
                        {
                            n = n.Trim().TrimEnd('.');
                            if (n.Length > 0 && n != ip) return n;
                        }
                        if (e.Aliases != null)
                        {
                            foreach (string a in e.Aliases)
                            {
                                if (a != null && a.Length > 0 && a != ip) return a;
                            }
                        }
                    }
                }
            }
            catch { }
            return "";
        }

        public static Dictionary<string, string> GetArpTable()
        {
            var map = new Dictionary<string, string>();
            try
            {
                string outp = RunCommand("arp.exe", "-a");
                foreach (string line in outp.Split('\n'))
                {
                    Match m = Regex.Match(line, @"(\d{1,3}(?:\.\d{1,3}){3})\s+((?:[0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2})");
                    if (m.Success)
                    {
                        string mac = m.Groups[2].Value.Replace('-', ':').ToUpperInvariant();
                        if (mac != "FF:FF:FF:FF:FF:FF") map[m.Groups[1].Value] = mac;
                    }
                }
            }
            catch { }
            return map;
        }

        static string GetDefaultGateway()
        {
            try
            {
                string outp = RunCommand("route.exe", "print", "0.0.0.0");
                Match m = Regex.Match(outp, @"(?m)^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d{1,3}(?:\.\d{1,3}){3})");
                if (m.Success) return m.Groups[1].Value;
            }
            catch { }
            return null;
        }

        static List<string> LocalIps()
        {
            var list = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork)
                            list.Add(ua.Address.ToString());
                }
            }
            catch { }
            return list;
        }

        // Each entry is {network, mask} for every up, non-loopback IPv4 interface.
        static List<uint[]> GetLocalSubnets()
        {
            var list = new List<uint[]>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (ua.IPv4Mask == null) continue;
                        uint ip = ToUInt(ua.Address);
                        uint mask = ToUInt(ua.IPv4Mask);
                        list.Add(new uint[] { ip & mask, mask });
                    }
                }
            }
            catch { }
            return list;
        }

        static bool IsLocal(string ip, List<uint[]> subnets)
        {
            try
            {
                uint v = ToUInt(IPAddress.Parse(ip));
                foreach (uint[] s in subnets)
                    if ((v & s[1]) == s[0]) return true;
            }
            catch { }
            return false;
        }

        static List<string> DnsServers()
        {
            var list = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    foreach (IPAddress ip in ni.GetIPProperties().DnsAddresses)
                        if (ip.AddressFamily == AddressFamily.InterNetwork)
                            list.Add(ip.ToString());
                }
            }
            catch { }
            return list;
        }

        public static string RunCommand(string file, params string[] args)
        {
            string argLine = string.Join(" ", args);
            var psi = new ProcessStartInfo(file, argLine);
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.CreateNoWindow = true;
            using (Process p = Process.Start(psi))
            {
                string o = p.StandardOutput.ReadToEnd();
                try { p.WaitForExit(8000); } catch { }
                return o;
            }
        }

        // ---------- helpers ----------

        static uint ToUInt(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        }

        static uint ToStrIp(string s)
        {
            IPAddress a = IPAddress.Parse(s);
            return ToUInt(a);
        }

        static IPAddress UIntToIp(uint v)
        {
            return new IPAddress(new byte[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
        }

        static int CountBits(uint v)
        {
            int c = 0;
            for (int i = 0; i < 32; i++) if ((v & (1u << i)) != 0) c++;
            return c;
        }

        public static int CompareIp(string a, string b)
        {
            string[] pa = a.Split('.');
            string[] pb = b.Split('.');
            for (int i = 0; i < 4; i++)
            {
                int x, y;
                if (!int.TryParse(pa[i], out x)) x = 0;
                if (!int.TryParse(pb[i], out y)) y = 0;
                if (x != y) return x < y ? -1 : 1;
            }
            return 0;
        }
    }

    // ------------------------------------------------------------------
    // Watcher: live TCP/UDP connection monitoring (netstat polling).
    // No admin, no drivers - shows sessions, not raw packets. Raw capture
    // would need Npcap + admin, which this tool deliberately avoids.
    // ------------------------------------------------------------------
    static class Watcher
    {
        public class Row
        {
            public string Proto = "";
            public string Local = "";
            public string Remote = "";
            public string State = "";
            public int Pid;
        }

        static readonly Regex MacRe = new Regex(@"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$");
        static readonly Dictionary<int, string> ProcCache = new Dictionary<int, string>();

        public static List<Row> Parse(string netstatOut)
        {
            var rows = new List<Row>();
            foreach (string line in (netstatOut ?? "").Split('\n'))
            {
                string t = line.Trim();
                if (t.Length == 0) continue;
                string[] tok = t.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (tok.Length < 4) continue;
                if (tok[0] != "TCP" && tok[0] != "UDP") continue;
                if (t.Contains("::")) continue; // IPv4-focused tool
                try
                {
                    if (tok[0] == "TCP")
                    {
                        if (tok.Length < 5) continue;
                        Row r = new Row();
                        r.Proto = "TCP";
                        r.Local = tok[1];
                        r.Remote = tok[2];
                        r.State = tok[3];
                        r.Pid = int.Parse(tok[4]);
                        rows.Add(r);
                    }
                    else
                    {
                        Row r = new Row();
                        r.Proto = "UDP";
                        r.Local = tok[1];
                        r.Remote = "*:*";
                        r.State = "-";
                        r.Pid = int.Parse(tok[3]);
                        rows.Add(r);
                    }
                }
                catch { }
            }
            return rows;
        }

        // Accepts comma-separated IPs and/or MAC addresses (MACs resolved via ARP).
        public static HashSet<string> ResolveTargets(string spec)
        {
            var targets = new HashSet<string>();
            if (spec == null) return targets;
            string[] tok = spec.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            bool needArp = false;
            foreach (string t in tok)
                if (MacRe.IsMatch(t.Trim())) { needArp = true; break; }
            Dictionary<string, string> arp = null;
            if (needArp) arp = Scanner.GetArpTable();
            foreach (string raw in tok)
            {
                string t = raw.Trim();
                if (t.Length == 0) continue;
                IPAddress ip;
                if (IPAddress.TryParse(t, out ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    targets.Add(t);
                }
                else if (MacRe.IsMatch(t) && arp != null)
                {
                    string key = t.Replace('-', ':').ToUpperInvariant();
                    foreach (KeyValuePair<string, string> kv in arp)
                        if (kv.Value.Replace("-", ":").ToUpperInvariant() == key)
                            targets.Add(kv.Key);
                }
            }
            return targets;
        }

        public static bool Matches(Row r, HashSet<string> targets)
        {
            if (targets == null || targets.Count == 0) return true;
            string li = IpOf(r.Local);
            if (li != null && targets.Contains(li)) return true;
            if (r.Proto == "TCP")
            {
                string ri = IpOf(r.Remote);
                if (ri != null && targets.Contains(ri)) return true;
            }
            return false;
        }

        static string IpOf(string endpoint)
        {
            if (endpoint == null) return null;
            int idx = endpoint.LastIndexOf(':');
            if (idx <= 0) return null;
            string ip = endpoint.Substring(0, idx);
            IPAddress parsed;
            if (IPAddress.TryParse(ip, out parsed)) return ip;
            return null;
        }

        public static string ProcName(int pid)
        {
            lock (ProcCache)
            {
                string n;
                if (ProcCache.TryGetValue(pid, out n)) return n;
                string res;
                try
                {
                    if (pid == 0) res = "System Idle";
                    else res = Process.GetProcessById(pid).ProcessName;
                }
                catch { res = "pid " + pid; }
                ProcCache[pid] = res;
                return res;
            }
        }
    }


    // ------------------------------------------------------------------
    // PortScan: aggressive targeted port/service hunting across ranges.
    // TCP connect scan + protocol-aware UDP probes (NTP stratum, DNS,
    // SNMP, SSDP) + banners. No admin, no raw sockets - a connect scan
    // is the honest no-driver equivalent of a SYN scan.
    // ------------------------------------------------------------------
    static class PortScan
    {
        public class Target
        {
            public int Port;
            public bool Udp;
            public string Service = "";
        }

        public class Finding
        {
            public string Ip = "";
            public int Port;
            public bool Udp;
            public string Service = "";
            public string State = "";
            public string Info = "";
        }

        static readonly Dictionary<string, int[]> ServiceMap = BuildServiceMap();
        static readonly Dictionary<int, string> PortNames = BuildPortNames();

        static Dictionary<string, int[]> BuildServiceMap()
        {
            var m = new Dictionary<string, int[]>(StringComparer.OrdinalIgnoreCase);
            m["http"] = new int[] { 80, 0 };
            m["https"] = new int[] { 443, 0 };
            m["ssh"] = new int[] { 22, 0 };
            m["telnet"] = new int[] { 23, 0 };
            m["ftp"] = new int[] { 21, 0 };
            m["smtp"] = new int[] { 25, 0 };
            m["pop3"] = new int[] { 110, 0 };
            m["imap"] = new int[] { 143, 0 };
            m["dns"] = new int[] { 53, 1 };
            m["ntp"] = new int[] { 123, 1 };
            m["snmp"] = new int[] { 161, 1 };
            m["ssdp"] = new int[] { 1900, 1 };
            m["netbios"] = new int[] { 139, 0 };
            m["netbios-ns"] = new int[] { 137, 1 };
            m["smb"] = new int[] { 445, 0 };
            m["rdp"] = new int[] { 3389, 0 };
            m["mysql"] = new int[] { 3306, 0 };
            m["mssql"] = new int[] { 1433, 0 };
            m["postgres"] = new int[] { 5432, 0 };
            m["redis"] = new int[] { 6379, 0 };
            m["mongodb"] = new int[] { 27017, 0 };
            m["vnc"] = new int[] { 5900, 0 };
            m["mqtt"] = new int[] { 1883, 0 };
            m["ipp"] = new int[] { 631, 0 };
            m["sip"] = new int[] { 5060, 1 };
            m["syslog"] = new int[] { 514, 1 };
            m["tftp"] = new int[] { 69, 1 };
            m["ldap"] = new int[] { 389, 0 };
            m["ldaps"] = new int[] { 636, 0 };
            m["winrm"] = new int[] { 5985, 0 };
            m["memcached"] = new int[] { 11211, 1 };
            m["elasticsearch"] = new int[] { 9200, 0 };
            m["kafka"] = new int[] { 9092, 0 };
            m["amqp"] = new int[] { 5672, 0 };
            m["oracle"] = new int[] { 1521, 0 };
            m["rsync"] = new int[] { 873, 0 };
            m["nfs"] = new int[] { 2049, 0 };
            m["docker"] = new int[] { 2375, 0 };
            m["rtsp"] = new int[] { 554, 0 };
            m["afp"] = new int[] { 548, 0 };
            m["pptp"] = new int[] { 1723, 0 };
            m["openvpn"] = new int[] { 1194, 0 };
            return m;
        }

        static Dictionary<int, string> BuildPortNames()
        {
            var m = new Dictionary<int, string>();
            m[20] = "ftp-data"; m[21] = "ftp"; m[22] = "ssh"; m[23] = "telnet";
            m[25] = "smtp"; m[53] = "dns"; m[67] = "dhcp"; m[68] = "dhcp";
            m[69] = "tftp"; m[80] = "http"; m[110] = "pop3"; m[111] = "rpcbind";
            m[123] = "ntp"; m[135] = "msrpc"; m[137] = "netbios-ns"; m[138] = "netbios-dgm";
            m[139] = "netbios"; m[143] = "imap"; m[161] = "snmp"; m[162] = "snmptrap";
            m[389] = "ldap"; m[443] = "https"; m[445] = "smb"; m[465] = "smtps";
            m[500] = "isakmp"; m[514] = "syslog"; m[548] = "afp"; m[554] = "rtsp";
            m[587] = "smtp"; m[631] = "ipp"; m[873] = "rsync"; m[993] = "imaps";
            m[995] = "pop3s"; m[1080] = "socks"; m[1194] = "openvpn"; m[1433] = "mssql";
            m[1521] = "oracle"; m[1723] = "pptp"; m[1883] = "mqtt"; m[1900] = "ssdp";
            m[2049] = "nfs"; m[2181] = "zookeeper"; m[2375] = "docker"; m[3000] = "dev-web";
            m[3306] = "mysql"; m[3389] = "rdp"; m[4444] = "metasploit";
            m[5000] = "upnp/dev"; m[5060] = "sip"; m[5353] = "mdns"; m[5432] = "postgres";
            m[5555] = "adb"; m[5601] = "kibana"; m[5672] = "amqp"; m[5900] = "vnc";
            m[5985] = "winrm"; m[6379] = "redis"; m[6667] = "irc"; m[7001] = "afs3";
            m[8000] = "http-alt"; m[8080] = "http-proxy"; m[8443] = "https-alt";
            m[8888] = "jupyter"; m[9000] = "cslistener"; m[9092] = "kafka";
            m[9100] = "printer-raw"; m[9200] = "elasticsearch"; m[11211] = "memcached";
            m[27017] = "mongodb"; m[27018] = "mongodb";
            return m;
        }

        static readonly int[] CommonTcp = new int[]
        {
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445, 465, 587,
            993, 995, 1433, 1521, 1723, 2049, 2375, 3000, 3306, 3389, 5432, 5601,
            5672, 5900, 5985, 6379, 8000, 8080, 8443, 8888, 9092, 9100, 9200,
            11211, 27017
        };

        static readonly int[] HttpBannerPorts = new int[]
        {
            80, 8080, 8000, 8443, 3000, 5000, 8888, 9090, 8008, 8081
        };

        public static string ServiceName(int port, bool udp)
        {
            string n;
            if (PortNames.TryGetValue(port, out n)) return n + (udp ? "/udp" : "");
            return udp ? "udp/" + port : "tcp/" + port;
        }

        // Port spec: service names, "common"/"all" presets, numbers, ranges,
        // "udp/123" or "123/udp" protocol prefixes. Comma/space separated.
        public static List<Target> ParseSpec(string spec)
        {
            var list = new List<Target>();
            if (spec == null || spec.Trim().Length == 0) spec = "common";
            string[] tok = spec.Split(new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string raw in tok)
            {
                string t = raw.Trim().ToLowerInvariant();
                if (t.Length == 0) continue;

                bool udp = false;
                if (t.StartsWith("udp/")) { udp = true; t = t.Substring(4); }
                else if (t.StartsWith("tcp/")) { t = t.Substring(4); }
                else if (t.EndsWith("/udp")) { udp = true; t = t.Substring(0, t.Length - 4); }
                else if (t.EndsWith("/tcp")) { t = t.Substring(0, t.Length - 4); }

                if (t == "common" || t == "top")
                {
                    foreach (int p in CommonTcp) list.Add(Make(p, false, ""));
                    continue;
                }
                if (t == "all" || t == "wellknown" || t == "1-1024")
                {
                    for (int p = 1; p <= 1024; p++) list.Add(Make(p, false, ""));
                    continue;
                }
                if (ServiceMap.ContainsKey(t))
                {
                    int[] sv = ServiceMap[t];
                    list.Add(Make(sv[0], sv[1] != 0, t));
                    continue;
                }
                if (t.Contains("-"))
                {
                    string[] seg = t.Split('-');
                    if (seg.Length != 2) throw new Exception("Bad port range: " + raw);
                    int lo, hi;
                    if (!int.TryParse(seg[0], out lo) || !int.TryParse(seg[1], out hi))
                        throw new Exception("Bad port range: " + raw);
                    if (lo < 1 || hi > 65535 || hi < lo) throw new Exception("Bad port range: " + raw);
                    if (hi - lo + 1 > 2048) throw new Exception("Port range too wide (max 2048): " + raw);
                    for (int p = lo; p <= hi; p++) list.Add(Make(p, udp, ""));
                    continue;
                }
                int port;
                if (!int.TryParse(t, out port) || port < 1 || port > 65535)
                    throw new Exception("Unknown service or bad port: " + raw);
                list.Add(Make(port, udp, ""));
            }
            var seen = new HashSet<int>();
            var result = new List<Target>();
            foreach (Target tg in list)
            {
                int key = tg.Port * 2 + (tg.Udp ? 1 : 0);
                if (seen.Add(key)) result.Add(tg);
            }
            return result;
        }

        static Target Make(int port, bool udp, string service)
        {
            Target t = new Target();
            t.Port = port;
            t.Udp = udp;
            t.Service = service;
            return t;
        }

        const long MaxProbes = 400000;

        public static List<Finding> HuntMany(List<string> hosts, List<Target> targets,
            Action<string> progress, CancellationToken ct)
        {
            if (hosts.Count == 0) throw new Exception("No hosts to hunt.");
            if (targets.Count == 0) throw new Exception("No ports/services specified.");
            long total = (long)hosts.Count * targets.Count;
            if (total > MaxProbes)
                throw new Exception("Too many probes (" + total + "). Max " + MaxProbes +
                                    " - narrow the target range or port list.");

            var findings = new List<Finding>();
            int done = 0;
            int workers = hosts.Count < 32 ? hosts.Count : 32;
            if (workers < 1) workers = 1;
            var threads = new Thread[workers];
            for (int w = 0; w < workers; w++)
            {
                int s = hosts.Count * w / workers;
                int e = hosts.Count * (w + 1) / workers;
                threads[w] = new Thread(delegate()
                {
                    for (int i = s; i < e; i++)
                    {
                        if (ct.IsCancellationRequested) return;
                        List<Finding> f = HuntHost(hosts[i], targets, ct);
                        if (f.Count > 0) lock (findings) findings.AddRange(f);
                        int d = Interlocked.Increment(ref done);
                        if (d % 16 == 0 || d == hosts.Count)
                            Report(progress, "Hunting: " + d + "/" + hosts.Count + " hosts");
                    }
                });
                threads[w].IsBackground = true;
                threads[w].Start();
            }
            foreach (Thread t in threads) t.Join();
            ct.ThrowIfCancellationRequested();
            findings.Sort(delegate(Finding a, Finding b)
            {
                int c = Scanner.CompareIp(a.Ip, b.Ip);
                if (c != 0) return c;
                if (a.Port != b.Port) return a.Port < b.Port ? -1 : 1;
                return string.Compare(a.Service, b.Service, StringComparison.OrdinalIgnoreCase);
            });
            return findings;
        }

        public static List<Finding> HuntHost(string ip, List<Target> targets, CancellationToken ct)
        {
            var findings = new List<Finding>();
            foreach (Target t in targets)
            {
                if (ct.IsCancellationRequested) break;
                Finding f = t.Udp ? ProbeUdp(ip, t) : ProbeTcp(ip, t);
                if (f != null) findings.Add(f);
            }
            return findings;
        }

        static Finding ProbeTcp(string ip, Target t)
        {
            if (!Scanner.TcpConnectOpen(ip, t.Port, 300)) return null;
            Finding f = new Finding();
            f.Ip = ip;
            f.Port = t.Port;
            f.Udp = false;
            f.Service = t.Service.Length > 0 ? t.Service : ServiceName(t.Port, false);
            f.State = "open";
            f.Info = BannerFor(ip, t.Port);
            return f;
        }

        static string BannerFor(string ip, int port)
        {
            try
            {
                if (port == 21 || port == 22 || port == 25 || port == 110 || port == 143 || port == 23)
                {
                    string b = Scanner.GrabBannerLine(ip, port);
                    if (b.Length > 0) return Scanner.Trunc(b, 80);
                }
                foreach (int hp in HttpBannerPorts)
                {
                    if (hp != port) continue;
                    string h = Scanner.GrabHttpServer(ip, port);
                    if (h.Length > 0) return "Server: " + Scanner.Trunc(h, 60);
                    break;
                }
            }
            catch { }
            return "";
        }

        static Finding ProbeUdp(string ip, Target t)
        {
            if (t.Port == 123) return NtpProbe(ip, t);
            if (t.Port == 53) return DnsProbe(ip, t);
            if (t.Port == 161) return SnmpProbe(ip, t);
            if (t.Port == 1900) return SsdpProbe(ip, t);
            return GenericUdpProbe(ip, t);
        }

        static Finding MakeUdpFinding(string ip, Target t, string state, string info)
        {
            Finding f = new Finding();
            f.Ip = ip;
            f.Port = t.Port;
            f.Udp = true;
            f.Service = t.Service.Length > 0 ? t.Service : ServiceName(t.Port, true);
            f.State = state;
            f.Info = info;
            return f;
        }

        static Finding NtpProbe(string ip, Target t)
        {
            UdpClient u = null;
            try
            {
                u = new UdpClient();
                u.Client.ReceiveTimeout = 900;
                u.Connect(ip, 123);
                byte[] req = new byte[48];
                req[0] = 0x1B; // LI=0, VN=3, Mode=3 (client)
                long unix = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
                uint ntpSec = (uint)(unix + 2208988800L);
                req[40] = (byte)(ntpSec >> 24);
                req[41] = (byte)(ntpSec >> 16);
                req[42] = (byte)(ntpSec >> 8);
                req[43] = (byte)ntpSec;
                u.Send(req, req.Length);
                IPEndPoint ep = null;
                byte[] resp = u.Receive(ref ep);
                string info = ParseNtpReply(resp);
                if (info == null) return null;
                return MakeUdpFinding(ip, t, "ntp", info);
            }
            catch { return null; }
            finally { if (u != null) try { u.Close(); } catch { } }
        }

        // Parse a 48-byte NTP server reply -> "stratum N, vn V, mode M[, ref R]"
        public static string ParseNtpReply(byte[] resp)
        {
            if (resp == null || resp.Length < 48) return null;
            int mode = resp[0] & 0x07;
            int vn = (resp[0] >> 3) & 0x03;
            int stratum = resp[1];
            if (mode < 3 || mode > 5) return null; // not an NTP reply
            string refId = RefIdString(resp, stratum);
            string info = "stratum " + stratum + ", vn " + vn + ", mode " + mode;
            if (refId.Length > 0) info += ", ref " + refId;
            return info;
        }

        static string RefIdString(byte[] resp, int stratum)
        {
            try
            {
                if (stratum == 0 || stratum == 1)
                    return CleanAscii(Encoding.ASCII.GetString(resp, 12, 4));
                return resp[12] + "." + resp[13] + "." + resp[14] + "." + resp[15];
            }
            catch { return ""; }
        }

        static string CleanAscii(string s)
        {
            var sb = new StringBuilder();
            foreach (char c in s) if (c >= 32 && c < 127) sb.Append(c);
            return sb.ToString().Trim();
        }

        static Finding DnsProbe(string ip, Target t)
        {
            UdpClient u = null;
            try
            {
                u = new UdpClient();
                u.Client.ReceiveTimeout = 900;
                u.Connect(ip, 53);
                byte[] q = NetworkActivity.BuildQuery("probe.", 1, 1);
                u.Send(q, q.Length);
                IPEndPoint ep = null;
                byte[] resp = u.Receive(ref ep);
                if (resp != null && resp.Length >= 12)
                    return MakeUdpFinding(ip, t, "dns", "resolver responding (" + resp.Length + "-byte reply)");
                return null;
            }
            catch { return null; }
            finally { if (u != null) try { u.Close(); } catch { } }
        }

        static Finding SnmpProbe(string ip, Target t)
        {
            UdpClient u = null;
            try
            {
                u = new UdpClient();
                u.Client.ReceiveTimeout = 900;
                u.Connect(ip, 161);
                byte[] req = BuildSnmpGetPublic();
                u.Send(req, req.Length);
                IPEndPoint ep = null;
                byte[] resp = u.Receive(ref ep);
                if (resp != null && resp.Length > 10 && resp[0] == 0x30)
                    return MakeUdpFinding(ip, t, "snmp", "agent answered community 'public'");
                return null;
            }
            catch { return null; }
            finally { if (u != null) try { u.Close(); } catch { } }
        }

        static Finding SsdpProbe(string ip, Target t)
        {
            UdpClient u = null;
            try
            {
                u = new UdpClient();
                u.Client.ReceiveTimeout = 1300;
                u.Connect(ip, 1900);
                string msg = "M-SEARCH * HTTP/1.1\r\n" +
                             "HOST: " + ip + ":1900\r\n" +
                             "MAN: \"ssdp:discover\"\r\n" +
                             "MX: 1\r\n" +
                             "ST: ssdp:all\r\n\r\n";
                byte[] b = Encoding.ASCII.GetBytes(msg);
                u.Send(b, b.Length);
                IPEndPoint ep = null;
                byte[] resp = u.Receive(ref ep);
                if (resp == null || resp.Length == 0) return null;
                string summary = NetworkActivity.SummarizeSsdp(Encoding.ASCII.GetString(resp));
                return MakeUdpFinding(ip, t, "ssdp", summary);
            }
            catch { return null; }
            finally { if (u != null) try { u.Close(); } catch { } }
        }

        static Finding GenericUdpProbe(string ip, Target t)
        {
            UdpClient u = null;
            try
            {
                u = new UdpClient();
                u.Client.ReceiveTimeout = 500;
                u.Connect(ip, t.Port);
                u.Send(new byte[] { 0 }, 1); // harmless probe datagram
                IPEndPoint ep = null;
                byte[] resp = u.Receive(ref ep);
                if (resp != null && resp.Length > 0)
                    return MakeUdpFinding(ip, t, "response", "udp reply (" + resp.Length + " bytes)");
                return null;
            }
            catch { return null; } // timeout or ICMP-refused: not interesting, stay quiet
            finally { if (u != null) try { u.Close(); } catch { } }
        }

        // --- minimal BER builder for an SNMPv1 GetRequest (community
        // "public", OID 1.3.6.1.2.1.1.1.0 = sysDescr.0) ---

        static byte[] Cat(params byte[][] arrays)
        {
            int len = 0;
            foreach (byte[] a in arrays) len += a.Length;
            byte[] outb = new byte[len];
            int pos = 0;
            foreach (byte[] a in arrays) { Array.Copy(a, 0, outb, pos, a.Length); pos += a.Length; }
            return outb;
        }

        static byte[] BerTlv(int tag, byte[] content)
        {
            if (content.Length < 128)
            {
                byte[] outb = new byte[2 + content.Length];
                outb[0] = (byte)tag;
                outb[1] = (byte)content.Length;
                Array.Copy(content, 0, outb, 2, content.Length);
                return outb;
            }
            int l = content.Length;
            int lenBytes = 0;
            int tmp = l;
            while (tmp > 0) { lenBytes++; tmp >>= 8; }
            byte[] big = new byte[2 + lenBytes + content.Length];
            big[0] = (byte)tag;
            big[1] = (byte)(0x80 | lenBytes);
            for (int i = 0; i < lenBytes; i++)
                big[2 + i] = (byte)(l >> (8 * (lenBytes - 1 - i)));
            Array.Copy(content, 0, big, 2 + lenBytes, content.Length);
            return big;
        }

        public static byte[] BuildSnmpGetPublic()
        {
            byte[] oid = new byte[] { 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00 };
            byte[] community = Encoding.ASCII.GetBytes("public");
            byte[] varbind = BerTlv(0x30, Cat(BerTlv(0x06, oid), BerTlv(0x05, new byte[0])));
            byte[] varbindList = BerTlv(0x30, varbind);
            byte[] reqId = BerTlv(0x02, new byte[] { 0x01, 0x23, 0x45, 0x67 });
            byte[] errStatus = BerTlv(0x02, new byte[] { 0x00 });
            byte[] errIndex = BerTlv(0x02, new byte[] { 0x00 });
            byte[] pdu = BerTlv(0xA0, Cat(reqId, errStatus, errIndex, varbindList));
            byte[] version = BerTlv(0x02, new byte[] { 0x00 });
            return BerTlv(0x30, Cat(version, BerTlv(0x04, community), pdu));
        }

        static void Report(Action<string> progress, string msg)
        {
            if (progress != null) progress(msg);
        }
    }

    // ------------------------------------------------------------------
    // NetworkActivity: passive listening to broadcast/multicast traffic
    // (mDNS, SSDP/UPnP, LLMNR, NetBIOS) + active discovery.
    //
    // HONEST SCOPE: on a switched network you CANNOT see unicast traffic
    // between two OTHER devices without a mirror port / Npcap+admin. What
    // this sees (no admin): the broadcast/multicast announcements every
    // device sends, and replies to our discovery queries. That is how you
    // "watch other devices" from a normal PC.
    // ------------------------------------------------------------------
    static class NetworkActivity
    {
        public class Event
        {
            public DateTime Time;
            public string Source = "";
            public string Proto = "";
            public string Details = "";
        }

        public class Channel
        {
            public string Name;
            public UdpClient Udp;
            public Thread Thread;
            public volatile bool Running;
        }

        public class ListenerHandle
        {
            public string Name;
            public Channel Channel;
            public bool Started;
            public string Error = "";
        }

        // ---------- DNS building/parsing (mDNS + LLMNR + DNS probes) ----------

        public static byte[] BuildQuery(string name, int qtype, int qclass)
        {
            var list = new List<byte>();
            Random rnd = new Random();
            ushort id = (ushort)rnd.Next(1, 65535);
            list.Add((byte)(id >> 8)); list.Add((byte)id);
            list.Add(0x01); list.Add(0x00); // flags: recursion desired
            list.Add(0x00); list.Add(0x01); // qdcount = 1
            list.Add(0x00); list.Add(0x00); // ancount
            list.Add(0x00); list.Add(0x00); // nscount
            list.Add(0x00); list.Add(0x00); // arcount
            foreach (string rawLabel in name.Split('.'))
            {
                if (rawLabel.Length == 0) continue;
                string label = rawLabel.Length > 63 ? rawLabel.Substring(0, 63) : rawLabel;
                list.Add((byte)label.Length);
                foreach (char c in label) list.Add((byte)c);
            }
            list.Add(0x00);
            list.Add((byte)(qtype >> 8)); list.Add((byte)qtype);
            list.Add((byte)(qclass >> 8)); list.Add((byte)qclass);
            return list.ToArray();
        }

        static string ReadDnsName(byte[] d, int pos, out int endPos)
        {
            var sb = new StringBuilder();
            endPos = pos;
            int p = pos;
            int firstEnd = -1;
            int jumps = 0;
            while (p >= 0 && p < d.Length && jumps < 16)
            {
                int len = d[p];
                if (len == 0)
                {
                    p++;
                    if (firstEnd < 0) firstEnd = p;
                    break;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    if (p + 1 >= d.Length) { p += 2; if (firstEnd < 0) firstEnd = p; break; }
                    int ptr = ((len & 0x3F) << 8) | d[p + 1];
                    if (firstEnd < 0) firstEnd = p + 2;
                    p = ptr;
                    jumps++;
                    continue;
                }
                len &= 0x3F;
                p++;
                if (p + len > d.Length) { p += len; if (firstEnd < 0) firstEnd = p; break; }
                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(d, p, len));
                p += len;
            }
            if (firstEnd < 0) firstEnd = p;
            endPos = firstEnd;
            return sb.ToString();
        }

        static string TypeName(int t)
        {
            switch (t)
            {
                case 1: return "A";
                case 2: return "NS";
                case 5: return "CNAME";
                case 12: return "PTR";
                case 15: return "MX";
                case 16: return "TXT";
                case 28: return "AAAA";
                case 33: return "SRV";
                case 255: return "ANY";
                default: return "TYPE" + t;
            }
        }

        static string FormatRdata(byte[] d, int pos, int rdlen, int type)
        {
            try
            {
                if (type == 1)
                {
                    if (rdlen >= 4)
                        return d[pos] + "." + d[pos + 1] + "." + d[pos + 2] + "." + d[pos + 3];
                }
                else if (type == 12 || type == 5)
                {
                    int end;
                    return ReadDnsName(d, pos, out end);
                }
                else if (type == 33)
                {
                    if (rdlen < 6) return "";
                    int port = (d[pos + 4] << 8) | d[pos + 5];
                    int end;
                    string target = ReadDnsName(d, pos + 6, out end);
                    return target + ":" + port;
                }
                else if (type == 16)
                {
                    var sb = new StringBuilder();
                    int p = pos;
                    int end = pos + rdlen;
                    while (p < end && p < d.Length)
                    {
                        int l = d[p++];
                        if (p + l > d.Length) break;
                        if (sb.Length > 0) sb.Append(' ');
                        sb.Append(Encoding.ASCII.GetString(d, p, l));
                        p += l;
                    }
                    return sb.ToString();
                }
            }
            catch { }
            return "";
        }

        public static void ParseDnsMessage(byte[] d, out string question, out List<string> answers)
        {
            question = "";
            answers = new List<string>();
            if (d == null || d.Length < 12) return;
            int qd = (d[4] << 8) | d[5];
            int an = (d[6] << 8) | d[7];
            int ns = (d[8] << 8) | d[9];
            int ar = (d[10] << 8) | d[11];
            int pos = 12;
            for (int i = 0; i < qd && pos < d.Length; i++)
            {
                int end;
                string qn = ReadDnsName(d, pos, out end);
                pos = end;
                if (pos + 4 > d.Length) break;
                int qtype = (d[pos] << 8) | d[pos + 1];
                pos += 4;
                if (question.Length == 0) question = qn + " [" + TypeName(qtype) + "]";
            }
            int total = an + ns + ar;
            for (int i = 0; i < total && pos < d.Length && answers.Count < 6; i++)
            {
                int end;
                string name = ReadDnsName(d, pos, out end);
                pos = end;
                if (pos + 10 > d.Length) break;
                int type = (d[pos] << 8) | d[pos + 1];
                pos += 8; // type(2) + class(2) + ttl(4)
                int rdlen = (d[pos] << 8) | d[pos + 1];
                pos += 2;
                if (pos + rdlen > d.Length) break;
                string rd = FormatRdata(d, pos, rdlen, type);
                pos += rdlen;
                answers.Add(TypeName(type) + " " + name + (rd.Length > 0 ? " -> " + rd : ""));
            }
        }

        // ---------- SSDP parsing ----------

        public static string SummarizeSsdp(string text)
        {
            string nt = "", nts = "", server = "", location = "", st = "";
            string first = "";
            string[] lines = (text ?? "").Split('\n');
            foreach (string line in lines)
            {
                string l = line.Trim();
                if (l.Length == 0) continue;
                int c = l.IndexOf(':');
                if (c <= 0)
                {
                    if (first.Length == 0) first = l;
                    continue;
                }
                if (first.Length == 0 && l.IndexOf("HTTP/") >= 0) { first = l; continue; }
                string key = l.Substring(0, c).Trim().ToUpperInvariant();
                string val = l.Substring(c + 1).Trim();
                if (key == "NT") nt = val;
                else if (key == "NTS") nts = val;
                else if (key == "SERVER") server = val;
                else if (key == "LOCATION") location = val;
                else if (key == "ST") st = val;
            }
            string dev = nt.Length > 0 ? nt : st;
            dev = ShortenUrn(dev);
            var sb = new StringBuilder();
            if (nts.IndexOf("alive") >= 0) sb.Append("alive ");
            else if (nts.IndexOf("byebye") >= 0) sb.Append("byebye ");
            if (dev.Length > 0) sb.Append(dev);
            if (server.Length > 0)
            {
                if (sb.Length > 0) sb.Append(" | ");
                sb.Append(Scanner.Trunc(server, 40));
            }
            else if (location.Length > 0 && sb.Length == 0)
            {
                sb.Append(Scanner.Trunc(location, 60));
            }
            if (sb.Length == 0) sb.Append(Scanner.Trunc(first, 60));
            return sb.ToString();
        }

        static string ShortenUrn(string urn)
        {
            if (urn == null || urn.Length == 0) return "";
            string[] parts = urn.Split(':');
            for (int i = 0; i < parts.Length - 1; i++)
            {
                if (parts[i] == "device" || parts[i] == "service")
                    return parts[i + 1] + (i + 2 < parts.Length ? ":" + parts[i + 2] : "");
            }
            return Scanner.Trunc(urn, 50);
        }

        // ---------- NetBIOS-NS (best effort) ----------

        public static string SummarizeNetbios(byte[] d)
        {
            try
            {
                if (d == null || d.Length < 13) return "netbios name service";
                int pos = 12;
                int encLen = d[pos];
                pos++;
                if (encLen <= 0 || encLen > 64 || pos + encLen > d.Length)
                    return "netbios name query";
                var sb = new StringBuilder();
                for (int i = 0; i + 1 < encLen; i += 2)
                {
                    int b1 = d[pos + i] - 0x41;
                    int b2 = d[pos + i + 1] - 0x41;
                    if (b1 < 0 || b1 > 15 || b2 < 0 || b2 > 15) continue;
                    byte combined = (byte)((b1 << 4) | b2);
                    if (combined == 0x20) sb.Append(' ');
                    else if (combined >= 32 && combined < 127) sb.Append((char)combined);
                }
                string name = sb.ToString().TrimEnd();
                if (name.Length == 0) return "netbios name query";
                return "name: " + Scanner.Trunc(name, 30);
            }
            catch { return "netbios name service"; }
        }

        // ---------- passive listeners ----------

        public static List<ListenerHandle> Start(List<string> channels, Action<Event> onEvent)
        {
            var handles = new List<ListenerHandle>();
            foreach (string ch in channels) handles.Add(StartChannel(ch, onEvent));
            return handles;
        }

        static ListenerHandle StartChannel(string name, Action<Event> onEvent)
        {
            var h = new ListenerHandle();
            h.Name = name;
            Channel c = new Channel();
            c.Name = name;
            int port;
            IPAddress group = null;
            if (name == "mDNS") { port = 5353; group = IPAddress.Parse("224.0.0.251"); }
            else if (name == "SSDP") { port = 1900; group = IPAddress.Parse("239.255.255.250"); }
            else if (name == "LLMNR") { port = 5355; group = IPAddress.Parse("224.0.0.252"); }
            else if (name == "NetBIOS") { port = 137; group = null; }
            else { h.Error = "unknown channel " + name; return h; }

            try
            {
                UdpClient u = new UdpClient();
                u.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                u.Client.ExclusiveAddressUse = false;
                u.Client.Bind(new IPEndPoint(IPAddress.Any, port));
                u.Client.ReceiveTimeout = 1000;
                if (group != null) JoinAllInterfaces(u, group);
                c.Udp = u;
                c.Running = true;
                h.Channel = c;
                h.Started = true;
                Thread th = new Thread(delegate() { ReceiveLoop(c, onEvent); });
                th.IsBackground = true;
                c.Thread = th;
                th.Start();
            }
            catch (SocketException se)
            {
                h.Error = name + " (port " + port + " unavailable: " + se.Message + ")";
                try { if (c.Udp != null) c.Udp.Close(); } catch { }
            }
            catch (Exception ex)
            {
                h.Error = name + " (" + ex.Message + ")";
                try { if (c.Udp != null) c.Udp.Close(); } catch { }
            }
            return h;
        }

        // Join the group on every up, non-loopback interface so multi-router
        // setups receive announcements on all segments.
        static void JoinAllInterfaces(UdpClient u, IPAddress group)
        {
            bool any = false;
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        try
                        {
                            u.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                                new MulticastOption(group, ua.Address));
                            any = true;
                        }
                        catch { }
                    }
                }
            }
            catch { }
            if (!any)
            {
                try { u.JoinMulticastGroup(group); } catch { }
            }
        }

        static void ReceiveLoop(Channel c, Action<Event> onEvent)
        {
            while (c.Running)
            {
                try
                {
                    IPEndPoint rp = null;
                    byte[] data = c.Udp.Receive(ref rp);
                    if (data == null || data.Length == 0) continue;
                    Event ev = new Event();
                    ev.Time = DateTime.Now;
                    ev.Source = rp != null ? rp.Address.ToString() : "?";
                    ev.Proto = c.Name;
                    ev.Details = Describe(c.Name, data);
                    if (onEvent != null) onEvent(ev);
                }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { if (!c.Running) break; } // timeout
                catch { if (!c.Running) break; }
            }
        }

        static string Describe(string proto, byte[] data)
        {
            try
            {
                if (proto == "SSDP")
                    return SummarizeSsdp(Encoding.ASCII.GetString(data));
                if (proto == "mDNS" || proto == "LLMNR")
                {
                    string question;
                    List<string> answers;
                    ParseDnsMessage(data, out question, out answers);
                    var sb = new StringBuilder();
                    if (question.Length > 0) sb.Append(question);
                    foreach (string a in answers)
                    {
                        if (sb.Length > 0) sb.Append(" | ");
                        sb.Append(a);
                        if (sb.Length > 100) break;
                    }
                    if (sb.Length == 0) sb.Append(proto + " packet (" + data.Length + " bytes)");
                    return Scanner.Trunc(sb.ToString(), 120);
                }
                if (proto == "NetBIOS")
                    return SummarizeNetbios(data);
            }
            catch { }
            return proto + " packet (" + (data != null ? data.Length : 0) + " bytes)";
        }

        public static void StopAll(List<ListenerHandle> handles)
        {
            if (handles == null) return;
            foreach (ListenerHandle h in handles)
            {
                try
                {
                    if (h.Channel != null)
                    {
                        h.Channel.Running = false;
                        if (h.Channel.Udp != null) h.Channel.Udp.Close();
                    }
                }
                catch { }
            }
        }

        // ---------- active discovery ----------

        // Sends SSDP M-SEARCH + mDNS service-enumeration queries and collects
        // replies for the given number of seconds.
        public static void Discover(int seconds, Action<Event> onEvent)
        {
            Thread ssdp = new Thread(delegate()
            {
                UdpClient u = null;
                try
                {
                    u = new UdpClient();
                    u.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    u.Client.ExclusiveAddressUse = false;
                    try { u.Client.Bind(new IPEndPoint(IPAddress.Any, 1900)); }
                    catch { u.Client.Bind(new IPEndPoint(IPAddress.Any, 0)); }
                    u.Client.ReceiveTimeout = 400;
                    string msg = "M-SEARCH * HTTP/1.1\r\n" +
                                 "HOST: 239.255.255.250:1900\r\n" +
                                 "MAN: \"ssdp:discover\"\r\n" +
                                 "MX: 2\r\n" +
                                 "ST: ssdp:all\r\n\r\n";
                    byte[] b = Encoding.ASCII.GetBytes(msg);
                    u.Send(b, b.Length, new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900));
                    CollectReplies(u, seconds, delegate(byte[] resp, IPEndPoint rp)
                    {
                        Event ev = new Event();
                        ev.Time = DateTime.Now;
                        ev.Source = rp.Address.ToString();
                        ev.Proto = "SSDP";
                        ev.Details = SummarizeSsdp(Encoding.ASCII.GetString(resp));
                        if (onEvent != null) onEvent(ev);
                    });
                }
                catch { }
                finally { if (u != null) try { u.Close(); } catch { } }
            });
            ssdp.IsBackground = true;
            ssdp.Start();

            Thread mdns = new Thread(delegate()
            {
                UdpClient u = null;
                try
                {
                    u = new UdpClient();
                    u.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    u.Client.ExclusiveAddressUse = false;
                    bool std = true;
                    try { u.Client.Bind(new IPEndPoint(IPAddress.Any, 5353)); }
                    catch { std = false; u.Client.Bind(new IPEndPoint(IPAddress.Any, 0)); }
                    if (std) JoinAllInterfaces(u, IPAddress.Parse("224.0.0.251"));
                    u.Client.ReceiveTimeout = 400;
                    byte[] q = BuildQuery("_services._dns-sd._udp.local", 12, 0x8001);
                    u.Send(q, q.Length, new IPEndPoint(IPAddress.Parse("224.0.0.251"), 5353));
                    CollectReplies(u, seconds, delegate(byte[] resp, IPEndPoint rp)
                    {
                        string question;
                        List<string> answers;
                        ParseDnsMessage(resp, out question, out answers);
                        var sb = new StringBuilder();
                        if (question.Length > 0) sb.Append(question);
                        foreach (string a in answers)
                        {
                            if (sb.Length > 0) sb.Append(" | ");
                            sb.Append(a);
                            if (sb.Length > 100) break;
                        }
                        Event ev = new Event();
                        ev.Time = DateTime.Now;
                        ev.Source = rp.Address.ToString();
                        ev.Proto = "mDNS";
                        ev.Details = Scanner.Trunc(sb.Length > 0 ? sb.ToString() : "mDNS reply", 120);
                        if (onEvent != null) onEvent(ev);
                    });
                }
                catch { }
                finally { if (u != null) try { u.Close(); } catch { } }
            });
            mdns.IsBackground = true;
            mdns.Start();

            try { ssdp.Join(TimeSpan.FromSeconds(seconds + 3)); } catch { }
            try { mdns.Join(TimeSpan.FromSeconds(seconds + 3)); } catch { }
        }

        static void CollectReplies(UdpClient u, int seconds, Action<byte[], IPEndPoint> handle)
        {
            DateTime end = DateTime.UtcNow.AddSeconds(seconds);
            while (DateTime.UtcNow < end)
            {
                try
                {
                    IPEndPoint rp = null;
                    byte[] resp = u.Receive(ref rp);
                    if (resp != null && resp.Length > 0) handle(resp, rp);
                }
                catch (SocketException) { continue; }
                catch { break; }
            }
        }
    }

    // ------------------------------------------------------------------
    // NetworkAssistant: built-in offline heuristic analyst. Turns a scan
    // (+ optional hunt findings) into a plain-English report: device mix,
    // security observations, notable services. No AI cloud, no bloat.
    // ------------------------------------------------------------------
    static class NetworkAssistant
    {
        public static string Analyze(string targetSpec, List<Device> devices, List<PortScan.Finding> findings)
        {
            var sb = new StringBuilder();
            sb.AppendLine("NETWORK ANALYSIS");
            sb.AppendLine("Target: " + (targetSpec == null || targetSpec.Length == 0 ? "?" : targetSpec) +
                          "    " + DateTime.Now.ToString("yyyy-MM-dd HH:mm"));
            sb.AppendLine();

            if (devices == null || devices.Count == 0)
            {
                sb.AppendLine("No devices found in this scan.");
                return sb.ToString();
            }

            int windows = 0, unix = 0, gear = 0, unnamed = 0;
            foreach (Device d in devices)
            {
                string os = d.Os ?? "";
                if (os.IndexOf("Windows") >= 0) windows++;
                else if (os.IndexOf("Unix") >= 0 || os.IndexOf("Linux") >= 0) unix++;
                else if (os.IndexOf("Network gear") >= 0) gear++;
                if ((d.Name ?? "").Length == 0 && (d.Mac ?? "").Length == 0) unnamed++;
            }
            sb.AppendLine("SUMMARY");
            sb.Append("  " + devices.Count + " device(s)");
            if (windows + unix + gear > 0)
                sb.Append("   |   " + windows + " Windows-like, " + unix + " Unix-like, " + gear + " network gear");
            if (unnamed > 0) sb.Append("   |   " + unnamed + " unnamed");
            sb.AppendLine();
            sb.AppendLine();

            // Security observations come from the deep-scan TCP ports (d.Ports);
            // the hunt contributes the UDP service intel used under NOTABLE SERVICES.
            var sec = new List<string>();
            foreach (Device d in devices)
            {
                var openTcp = ParsePorts(d.Ports);
                if (openTcp.Count == 0) continue;
                if (openTcp.Contains(23)) sec.Add(d.Ip + ": Telnet (23) open - plaintext, consider disabling");
                if (openTcp.Contains(21)) sec.Add(d.Ip + ": FTP (21) open - plaintext credentials possible");
                var risky = new List<string>();
                if (openTcp.Contains(445)) risky.Add("SMB 445");
                if (openTcp.Contains(3389)) risky.Add("RDP 3389");
                if (openTcp.Contains(23)) risky.Add("Telnet 23");
                if (risky.Count >= 2) sec.Add(d.Ip + ": several remote-access services (" + string.Join(", ", risky.ToArray()) + ")");
            }
            foreach (Device d in devices)
            {
                if (d.Note != "This device") continue;
                var openTcp = ParsePorts(d.Ports);
                if (openTcp.Count > 0)
                {
                    var pp = new List<string>();
                    foreach (int p in openTcp) pp.Add(p.ToString());
                    sec.Add("This device (" + d.Ip + ") exposes TCP: " + string.Join(", ", pp.ToArray()));
                }
            }
            sb.AppendLine("SECURITY OBSERVATIONS");
            if (sec.Count == 0) sb.AppendLine("  Nothing notable (no plaintext or multi-service exposures found).");
            else foreach (string s in sec) sb.AppendLine("  - " + s);
            sb.AppendLine();

            var notables = new List<string>();
            if (findings != null)
                foreach (PortScan.Finding f in findings)
                {
                    if (f.State == "ntp") notables.Add("NTP server " + f.Ip + " - " + f.Info);
                    else if (f.State == "dns") notables.Add("DNS resolver " + f.Ip);
                    else if (f.State == "ssdp") notables.Add("UPnP device " + f.Ip + " - " + f.Info);
                    else if (f.State == "snmp") notables.Add("SNMP agent " + f.Ip + " (community 'public' accepted)");
                }
            foreach (Device d in devices)
            {
                if (d.Note.Length > 0) continue; // a gateway/this-device/DNS server is not "printer-like"
                string ports = d.Ports ?? "";
                if (ports.Contains("9100") || ports.Contains("631") || (d.Name ?? "").ToLower().Contains("print"))
                    notables.Add("Printer-like: " + d.Ip + (d.Name.Length > 0 ? " (" + d.Name + ")" : ""));
            }
            sb.AppendLine("NOTABLE SERVICES");
            if (notables.Count == 0) sb.AppendLine("  (none - a Hunt with ntp,dns,ssdp,snmp populates this)");
            else foreach (string s in Distinct(notables)) sb.AppendLine("  - " + Scanner.Trunc(s, 100));
            sb.AppendLine();

            sb.AppendLine("DEVICES");
            foreach (Device d in devices)
            {
                string line = "  " + d.Ip;
                if (d.Name.Length > 0) line += "  " + d.Name;
                if (d.Note.Length > 0) line += "  [" + d.Note + "]";
                if (d.Ports.Length > 0) line += "  ports: " + d.Ports;
                sb.AppendLine(Scanner.Trunc(line, 110));
            }
            return sb.ToString();
        }

        static List<int> ParsePorts(string ports)
        {
            var list = new List<int>();
            foreach (string p in (ports ?? "").Split(','))
            {
                int x;
                if (int.TryParse(p.Trim(), out x)) list.Add(x);
            }
            return list;
        }

        static List<string> Distinct(List<string> list)
        {
            var seen = new HashSet<string>();
            var result = new List<string>();
            foreach (string s in list) if (seen.Add(s)) result.Add(s);
            return result;
        }
    }

    // ------------------------------------------------------------------
    // AiClient: talk to any OpenAI-compatible OR Ollama endpoint - local
    // (Ollama, LM Studio, llama.cpp) or cloud (NVIDIA NIM, OpenAI, vLLM...).
    // Endpoint / model / API-key are user-configurable; the key is stored
    // DPAPI-encrypted (readable only by this Windows user). Nothing is
    // contacted unless the user configures it.
    // ------------------------------------------------------------------
    static class AiClient
    {
        public class ProbeResult
        {
            public bool Ok;
            public string Proto = "";
            public string Base = "";
            public string Error = "";
            public List<string> Models = new List<string>();
        }

        static string lastProto = "";
        static string lastBase = "";
        static List<string> lastModels = new List<string>();
        static volatile bool hasLast;

        static AiClient()
        {
            // .NET Framework defaults to legacy TLS; HTTPS endpoints need 1.2+.
            try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; }
            catch { try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; } catch { } }
        }

        public static bool IsReady() { return hasLast; }

        static List<KeyValuePair<string, string>> Candidates(string url)
        {
            var list = new List<KeyValuePair<string, string>>();
            string u = (url ?? "").Trim().TrimEnd('/');
            if (u.Length == 0) return list;
            if (u.EndsWith("/v1", StringComparison.OrdinalIgnoreCase))
                list.Add(new KeyValuePair<string, string>("openai", u));
            else
            {
                list.Add(new KeyValuePair<string, string>("openai", u + "/v1"));
                list.Add(new KeyValuePair<string, string>("ollama", u));
            }
            return list;
        }

        // Try the configured endpoint first, then (in Auto mode) common local ones.
        public static ProbeResult Probe(string url, string apiKey, bool alsoTryLocalDefaults)
        {
            hasLast = false;
            var result = new ProbeResult();
            string u = (url ?? "").Trim();

            if (u.Length > 0)
            {
                ProbeResult r = ProbeOne(u, apiKey);
                if (r.Ok) return r;
                result.Error = r.Error;
            }

            if (alsoTryLocalDefaults)
            {
                string[] locals = new string[] { "http://127.0.0.1:11434", "http://127.0.0.1:1234/v1", "http://127.0.0.1:8080/v1" };
                foreach (string local in locals)
                {
                    ProbeResult r = ProbeOne(local, apiKey);
                    if (r.Ok) return r;
                }
                if (u.Length == 0)
                    result.Error = "No local AI endpoint found (tried Ollama :11434, LM Studio :1234, llama.cpp :8080). Built-in analysis only - or set an endpoint above.";
            }

            if (result.Error.Length == 0) result.Error = "No AI endpoint answered.";
            return result;
        }

        // Probe one base URL: try OpenAI-compatible (/models) then Ollama (/api/tags).
        static ProbeResult ProbeOne(string url, string apiKey)
        {
            var result = new ProbeResult();
            bool reachable = false;
            foreach (KeyValuePair<string, string> cand in Candidates(url))
            {
                string proto = cand.Key;
                string base0 = cand.Value;
                string listUrl = proto == "ollama" ? base0 + "/api/tags" : base0 + "/models";
                try
                {
                    string body = Http("GET", listUrl, apiKey, null, 3000);
                    if (body == null) continue;
                    List<string> models = proto == "ollama"
                        ? JsonStringValues(body, "name")
                        : JsonStringValues(body, "id");
                    result.Ok = true;
                    result.Proto = proto;
                    result.Base = base0;
                    result.Models = models;
                    lastProto = proto;
                    lastBase = base0;
                    lastModels = models;
                    hasLast = true;
                    return result;
                }
                catch (WebException we)
                {
                    HttpWebResponse rw = we.Response as HttpWebResponse;
                    if (rw != null)
                    {
                        int sc = (int)rw.StatusCode;
                        try { rw.Close(); } catch { }
                        if (sc == 401 || sc == 403) result.Error = "HTTP " + sc + " - the API key was rejected (check it)";
                        else if (sc == 404 || sc == 405) { reachable = true; result.Error = ""; }
                        else if (result.Error.Length == 0) result.Error = "HTTP " + sc + " from " + listUrl;
                    }
                    else if (result.Error.Length == 0) result.Error = "no response from " + listUrl;
                }
                catch (Exception ex) { if (result.Error.Length == 0) result.Error = ex.Message; }
            }

            hasLast = false;
            if (!result.Ok)
            {
                if (reachable && result.Error.Length == 0)
                    result.Error = "Endpoint answered but exposed no model list - set the Model name manually.";
                else if (result.Error.Length == 0)
                    result.Error = "No AI endpoint answered.";
            }
            return result;
        }

        // Returns the assistant's reply, or null. Requires a successful Probe first.
        public static string Chat(string apiKey, string model, string system, string user)
        {
            if (!hasLast) return null;
            try
            {
                if (model == null || model.Trim().Length == 0)
                    model = lastModels.Count > 0 ? lastModels[0] : null;
                if (model == null) return null;

                string messages = "{\"role\":\"system\",\"content\":\"" + JsonEscape(system) + "\"}," +
                                  "{\"role\":\"user\",\"content\":\"" + JsonEscape(user) + "\"}";
                string url, body;
                if (lastProto == "ollama")
                {
                    url = lastBase + "/api/chat";
                    body = "{\"model\":\"" + JsonEscape(model) + "\",\"messages\":[" + messages + "],\"stream\":false}";
                }
                else
                {
                    url = lastBase + "/chat/completions";
                    body = "{\"model\":\"" + JsonEscape(model) + "\",\"messages\":[" + messages + "],\"stream\":false,\"temperature\":0.2}";
                }
                string resp = Http("POST", url, apiKey, body, 120000);
                return JsonStringValue(resp, "content");
            }
            catch { return null; }
        }

        static string Http(string method, string url, string apiKey, string body, int timeoutMs)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Timeout = timeoutMs;
            req.Method = method;
            req.Accept = "application/json";
            req.UserAgent = "MeqScanner/4";
            if (apiKey != null && apiKey.Length > 0)
                req.Headers["Authorization"] = "Bearer " + apiKey;
            if (body != null)
            {
                req.ContentType = "application/json";
                byte[] data = Encoding.UTF8.GetBytes(body);
                req.ContentLength = data.Length;
                using (Stream rs = req.GetRequestStream()) rs.Write(data, 0, data.Length);
            }
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        // ---------- API key: DPAPI-encrypted under HKCU\Software\MeqScanner ----------

        public static void SaveKey(string key)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(@"Software\MeqScanner"))
                {
                    if (key == null || key.Length == 0) k.DeleteValue("AiKey", false);
                    else k.SetValue("AiKey", ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser));
                }
            }
            catch { }
        }

        public static string LoadKey()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\MeqScanner"))
                {
                    if (k == null) return "";
                    byte[] enc = k.GetValue("AiKey") as byte[];
                    if (enc == null || enc.Length == 0) return "";
                    return Encoding.UTF8.GetString(ProtectedData.Unprotect(enc, null, DataProtectionScope.CurrentUser));
                }
            }
            catch { return ""; }
        }

        // ---------- minimal JSON helpers ----------

        static string ReadJsonString(string s, int start, out int endIdx)
        {
            var sb = new StringBuilder();
            int i = start;
            for (; i < s.Length; i++)
            {
                char ch = s[i];
                if (ch == '\\' && i + 1 < s.Length)
                {
                    char e = s[++i];
                    if (e == 'n') sb.Append('\n');
                    else if (e == 't') sb.Append('\t');
                    else if (e == 'r') sb.Append('\r');
                    else if (e == '"') sb.Append('"');
                    else if (e == '\\') sb.Append('\\');
                    else if (e == '/') sb.Append('/');
                    else if (e == 'u' && i + 4 < s.Length)
                    {
                        int code;
                        if (int.TryParse(s.Substring(i + 1, 4), NumberStyles.HexNumber, null, out code))
                        { sb.Append((char)code); i += 4; }
                    }
                    else sb.Append(e);
                }
                else if (ch == '"') { endIdx = i; return sb.ToString(); }
                else sb.Append(ch);
            }
            endIdx = s.Length;
            return sb.ToString();
        }

        public static string JsonStringValue(string json, string key)
        {
            if (json == null) return null;
            string pat = "\"" + key + "\"";
            int k = json.IndexOf(pat, StringComparison.Ordinal);
            if (k < 0) return null;
            int c = json.IndexOf(':', k + pat.Length);
            if (c < 0) return null;
            int q1 = json.IndexOf('"', c + 1);
            if (q1 < 0) return null;
            int end;
            return ReadJsonString(json, q1 + 1, out end);
        }

        public static List<string> JsonStringValues(string json, string key)
        {
            var list = new List<string>();
            if (json == null) return list;
            string pat = "\"" + key + "\"";
            int idx = 0;
            while (idx < json.Length)
            {
                int k = json.IndexOf(pat, idx, StringComparison.Ordinal);
                if (k < 0) break;
                int c = json.IndexOf(':', k + pat.Length);
                if (c < 0) break;
                int q1 = json.IndexOf('"', c + 1);
                if (q1 < 0) break;
                int end;
                list.Add(ReadJsonString(json, q1 + 1, out end));
                idx = end + 1;
            }
            return list;
        }

        public static string JsonEscape(string s)
        {
            var sb = new StringBuilder();
            foreach (char c in s ?? "")
            {
                if (c == '"') sb.Append("\\\"");
                else if (c == '\\') sb.Append("\\\\");
                else if (c == '\n') sb.Append("\\n");
                else if (c == '\r') sb.Append("\\r");
else if (c == '\t') sb.Append("\\t");
                else if (c < 32) sb.Append("\\u" + ((int)c).ToString("x4"));
                else sb.Append(c);
            }
            return sb.ToString();
        }
    }

    // ------------------------------------------------------------------
    // GUI
    // ------------------------------------------------------------------
    // Double-buffered ListView. Owner-draw blanking on hover/partial repaints
    // happens because WM_ERASEBKGND wipes the region with BackColor over the
    // cells before they repaint. AllPaintingInWmPaint stops that erase; the
    // double-buffer styles make every repaint land atomically.
    class BufferedListView : ListView
    {
        public BufferedListView()
        {
            EnableBuf();
        }
        protected override void OnHandleCreated(EventArgs e)
        {
            EnableBuf();
            base.OnHandleCreated(e);
        }
        void EnableBuf()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.ResizeRedraw, true);
            this.DoubleBuffered = true;
            UpdateStyles();
        }
    }


    // ------------------------------------------------------------------
    // ------------------------------------------------------------------
    // MapPanel: custom-drawn network topology with two layouts:
    //   Tree   - gateway on top, subnet groups, device grids
    //   Radial - gateway at the center, devices on subnet rings joined by
    //            radiating links (the "circular map")
    // Plus hover tooltips, animated packet pulses, and a type legend.
    // ------------------------------------------------------------------
    class MapPanel : Panel
    {
        public List<Device> devices = new List<Device>();
        public bool dark = true;
        public float zoom = 1.0f;
        public int viewMode = 0;          // 0 = Tree, 1 = Radial
        public bool pulses = true;
        public Action<string> OnPickDevice;

        private readonly List<MapNode> nodes = new List<MapNode>();
        private readonly List<MapLink> links = new List<MapLink>();
        private MapNode hovered;
        private float pulsePhase;
        private readonly System.Windows.Forms.Timer pulseTimer;
        private readonly Random rnd = new Random(987654321);

        class MapNode { public Device d; public Rectangle R; public PointF C; public DeviceType T; }
        class MapLink { public PointF A, B; public Color Col; public float Off; }

        static readonly Color[] SubnetPalette = new Color[]
        {
            Color.FromArgb(96, 165, 250), Color.FromArgb(110, 231, 183), Color.FromArgb(251, 191, 36),
            Color.FromArgb(244, 114, 182), Color.FromArgb(167, 139, 250), Color.FromArgb(94, 234, 212),
        };

        public MapPanel()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.ResizeRedraw, true);
            this.DoubleBuffered = true;
            this.AutoScroll = true;
            pulseTimer = new System.Windows.Forms.Timer();
            pulseTimer.Interval = 45;
            pulseTimer.Tick += delegate
            {
                pulsePhase += 0.016f;
                if (pulsePhase >= 1f) pulsePhase -= 1f;
                if (Visible && pulses) Invalidate();
            };
        }

        public void SetMode(int m) { viewMode = m; Invalidate(); }
        public void SetPulses(bool p) { pulses = p; pulseTimer.Enabled = p && Visible; Invalidate(); }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            pulseTimer.Enabled = pulses && Visible;
        }

        Color Bg() { return dark ? Theme.Bg : SystemColors.Window; }
        Color LineC() { return dark ? Theme.Border : SystemColors.ControlDark; }

        static string SubnetOf(string ip)
        {
            if (ip == null) return "?";
            int a = ip.IndexOf('.'); if (a < 0) return ip;
            int b = ip.IndexOf('.', a + 1); if (b < 0) return ip;
            int c = ip.IndexOf('.', b + 1); if (c < 0) return ip;
            return ip.Substring(0, c);
        }

        static Color TypeColor(DeviceType t)
        {
            switch (t)
            {
                case DeviceType.Router: return Color.FromArgb(255, 193, 91);
                case DeviceType.Desktop: return Color.FromArgb(110, 180, 255);
                case DeviceType.Laptop: return Color.FromArgb(99, 210, 250);
                case DeviceType.Phone: return Color.FromArgb(120, 210, 140);
                case DeviceType.Printer: return Color.FromArgb(200, 150, 255);
                case DeviceType.Server: return Color.FromArgb(255, 130, 120);
                case DeviceType.TV: return Color.FromArgb(255, 140, 200);
                default: return Color.FromArgb(150, 150, 158);
            }
        }

        static string TypeName(DeviceType t)
        {
            switch (t)
            {
                case DeviceType.Router: return "Router";
                case DeviceType.Desktop: return "Desktop";
                case DeviceType.Laptop: return "Laptop";
            case DeviceType.Phone: return "Phone";
                case DeviceType.Printer: return "Printer";
                case DeviceType.Server: return "Server";
                case DeviceType.TV: return "TV / streamer";
                default: return "Device";
            }
        }

        static GraphicsPath Rounded(Rectangle r, int rad)
        {
            GraphicsPath p = new GraphicsPath();
            int d = rad * 2;
            if (d > r.Width) d = r.Width;
            if (d > r.Height) d = r.Height;
            if (d < 2) d = 2;
            p.AddArc(r.Left, r.Top, d, d, 180, 90);
            p.AddArc(r.Right - d - 1, r.Top, d, d, 270, 90);
            p.AddArc(r.Right - d - 1, r.Bottom - d - 1, d, d, 0, 90);
            p.AddArc(r.Left, r.Bottom - d - 1, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        // classification shared by both layouts
        class Grouping
        {
            public Device gw, self;
            public List<string> order = new List<string>();
            public Dictionary<string, List<Device>> groups = new Dictionary<string, List<Device>>();
        }
        Grouping Classify()
        {
            Grouping gr = new Grouping();
            foreach (Device d in devices)
            {
                string note = d.Note ?? "";
                if (note == "Gateway" && gr.gw == null) { gr.gw = d; continue; }
                if (note == "This device" && gr.self == null) gr.self = d;
                string sn = SubnetOf(d.Ip);
                List<Device> lst;
                if (!gr.groups.TryGetValue(sn, out lst)) { lst = new List<Device>(); gr.groups[sn] = lst; gr.order.Add(sn); }
                lst.Add(d);
            }
            gr.order.Sort(delegate(string a, string b) { return string.Compare(a, b, StringComparison.Ordinal); });
            if (gr.gw == null)
                foreach (Device d in devices)
                    if (DeviceIcons.Classify(d) == DeviceType.Router || d.Ip.EndsWith(".1")) { gr.gw = d; break; }
            return gr;
        }

        // ---------- node painters ----------
        void DrawRectNode(Graphics g, Device d, Rectangle r, DeviceType t, bool isGw, bool isSelf)
        {
            Color accent = TypeColor(t);
            using (GraphicsPath path = Rounded(r, 9))
            {
                using (SolidBrush b = new SolidBrush(dark ? Theme.Ctrl : SystemColors.Window)) g.FillPath(b, path);
                Color border = isGw ? Color.FromArgb(255, 193, 91) : (isSelf ? Color.FromArgb(110, 180, 255) : LineC());
                using (Pen p = new Pen(border, (isGw || isSelf) ? 2f : 1f)) g.DrawPath(p, path);
            }
            int iconSz = (int)(20 * zoom); if (iconSz < 14) iconSz = 14;
            Rectangle ir = new Rectangle(r.Left + (int)(9 * zoom), r.Top + (r.Height - iconSz) / 2, iconSz, iconSz);
            DeviceIcons.Draw(g, t, ir, accent);
            int textX = ir.Right + (int)(7 * zoom);
            int textW = r.Right - textX - (int)(8 * zoom);
            string note = d.Note ?? "";
            string sub = note.Length > 0 ? note : TypeName(t);
            int ty = r.Top + (int)(6 * zoom);
            using (Font f1 = new Font("Segoe UI", 9.5f * zoom, FontStyle.Bold))
                TextRenderer.DrawText(g, d.Ip, f1, new Rectangle(textX, ty, textW, (int)(15 * zoom)),
                    dark ? Theme.Text : SystemColors.WindowText, TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            using (Font f2 = new Font("Segoe UI", 8f * zoom, FontStyle.Regular))
                TextRenderer.DrawText(g, sub, f2, new Rectangle(textX, ty + (int)(15 * zoom), textW, r.Height),
                    (isSelf || isGw) ? accent : (dark ? Theme.TextDim : SystemColors.GrayText), TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        void DrawCircleNode(Graphics g, Device d, PointF c, DeviceType t, Color ring, bool isGw, bool isSelf, bool isHover)
        {
            float rad = (isGw ? 25f : 19f) * zoom;
            Color accent = TypeColor(t);
            if (isGw || isSelf || isHover)
            {
                Color glow = isGw ? Color.FromArgb(255, 193, 91) : (isSelf ? Color.FromArgb(110, 180, 255) : Color.FromArgb(130, 200, 255));
                using (SolidBrush b = new SolidBrush(Color.FromArgb(46, glow)))
                    g.FillEllipse(b, c.X - rad - 7, c.Y - rad - 7, (rad + 7) * 2, (rad + 7) * 2);
            }
            using (SolidBrush b = new SolidBrush(dark ? Theme.Ctrl : SystemColors.Window))
                g.FillEllipse(b, c.X - rad, c.Y - rad, rad * 2, rad * 2);
            using (Pen p = new Pen(isGw ? Color.FromArgb(255, 193, 91) : (isSelf ? Color.FromArgb(110, 180, 255) : ring), (isGw || isSelf || isHover) ? 2.4f : 1.5f))
                g.DrawEllipse(p, c.X - rad, c.Y - rad, rad * 2, rad * 2);
            int isz = (int)((isGw ? 22 : 17) * zoom);
            DeviceIcons.Draw(g, t, new Rectangle((int)(c.X - isz / 2), (int)(c.Y - isz / 2), isz, isz), accent);
            using (Font f = new Font("Segoe UI", 7.5f * zoom, FontStyle.Bold))
                TextRenderer.DrawText(g, d.Ip, f, new Rectangle((int)c.X - (int)(62 * zoom), (int)(c.Y + rad) + 1, (int)(124 * zoom), (int)(14 * zoom)),
                    dark ? Theme.Text : SystemColors.WindowText, TextFormatFlags.HorizontalCenter | TextFormatFlags.Top | TextFormatFlags.NoPrefix);
        }

        void DrawPill(Graphics g, string text, Rectangle r, Color col)
        {
            using (GraphicsPath path = Rounded(r, r.Height / 2))
            {
                using (SolidBrush b = new SolidBrush(dark ? Theme.Hover : SystemColors.Control)) g.FillPath(b, path);
                using (Pen p = new Pen(col)) g.DrawPath(p, path);
            }
            using (Font f = new Font("Segoe UI", 9f * zoom, FontStyle.Bold))
                TextRenderer.DrawText(g, text, f, r, dark ? Theme.Text : SystemColors.WindowText,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        }

        // ---------- Tree layout ----------
        int DrawTreeG(Graphics g, Grouping gr)
        {
            int cx = ClientSize.Width / 2;
            int nodeW = (int)(128 * zoom), nodeH = (int)(46 * zoom);
            int gapX = (int)(10 * zoom), gapY = (int)(10 * zoom);
            int marginX = 20;
            int y = (int)(16 * zoom);
            PointF gwC = new PointF(cx, y + 25);
            if (gr.gw != null)
            {
                Rectangle gwR = new Rectangle(cx - (int)(82 * zoom), y, (int)(164 * zoom), (int)(50 * zoom));
                DrawRectNode(g, gr.gw, gwR, DeviceIcons.Classify(gr.gw), true, gr.self != null && gr.gw.Ip == gr.self.Ip);
                nodes.Add(new MapNode { d = gr.gw, R = gwR, C = gwC, T = DeviceIcons.Classify(gr.gw) });
                y = gwR.Bottom;
            }
            int si = 0;
            foreach (string sn in gr.order)
            {
                List<Device> lst = gr.groups[sn];
                lst.Sort(delegate(Device a, Device b) { return Scanner.CompareIp(a.Ip, b.Ip); });
                Color scol = SubnetPalette[si % SubnetPalette.Length]; si++;
                int pillW = (int)(240 * zoom), pillH = (int)(26 * zoom);
                int pillTop = y + (int)(16 * zoom);
                using (Pen p = new Pen(LineC(), 1.5f)) g.DrawLine(p, cx, y, cx, pillTop);
                DrawPill(g, sn + ".0/24    " + lst.Count + (lst.Count == 1 ? " device" : " devices"), new Rectangle(cx - pillW / 2, pillTop, pillW, pillH), scol);
                y = pillTop + pillH;
                int availW = ClientSize.Width - 2 * marginX;
                int cols = Math.Max(1, (availW + gapX) / (nodeW + gapX));
                int gridTop = y + (int)(12 * zoom);
                for (int i = 0; i < lst.Count; i++)
                {
                    int row = i / cols, col = i % cols;
                    int rowCount = Math.Min(cols, lst.Count - row * cols);
                    int gridW = rowCount * nodeW + (rowCount - 1) * gapX;
                    int gx = cx - gridW / 2 + col * (nodeW + gapX);
                    int gy = gridTop + row * (nodeH + gapY);
                    Rectangle r = new Rectangle(gx, gy, nodeW, nodeH);
                    DeviceType t = DeviceIcons.Classify(lst[i]);
                    bool isSelf = gr.self != null && lst[i].Ip == gr.self.Ip;
                    DrawRectNode(g, lst[i], r, t, false, isSelf);
                    nodes.Add(new MapNode { d = lst[i], R = r, C = new PointF(gx + nodeW / 2f, gy + nodeH / 2f), T = t });
                }
                int rows = (lst.Count + cols - 1) / cols;
                y = gridTop + rows * (nodeH + gapY) + (int)(16 * zoom);
            }
            return y + 10;
        }

        // ---------- Radial layout ----------
        int DrawRadialG(Graphics g, Grouping gr)
        {
            int W = ClientSize.Width, H = ClientSize.Height;
            int cx = W / 2;
            int cy = Math.Max(H / 2, 190);
            List<string> subLabelText = new List<string>();
            List<PointF> subLabelPos = new List<PointF>();
            List<Color> subLabelCol = new List<Color>();
            // pass 1: compute positions + links
            List<MapNode> rn = new List<MapNode>();
            int si = 0;
            foreach (string sn in gr.order)
            {
                List<Device> lst = gr.groups[sn];
                lst.Sort(delegate(Device a, Device b) { return Scanner.CompareIp(a.Ip, b.Ip); });
                Color scol = SubnetPalette[si % SubnetPalette.Length]; si++;
                int R = (int)((110 + si * 12) * zoom);
                int need = (int)Math.Ceiling(lst.Count * 58 * zoom / (2 * Math.PI));
                if (R < need) R = need;
                // faint subnet ring
                using (Pen rp = new Pen(Color.FromArgb(38, scol))) g.DrawEllipse(rp, cx - R, cy - R, 2 * R, 2 * R);
                // subnet label collected; drawn on top after nodes so it's never hidden
                subLabelText.Add(sn + ".0/24");
                subLabelPos.Add(new PointF(cx, cy - R - (int)(32 * zoom)));
                subLabelCol.Add(scol);
                PointF gwC = gr.gw != null ? new PointF(cx, cy) : new PointF(cx, cy);
                for (int k = 0; k < lst.Count; k++)
                {
                    double ang = -Math.PI / 2 + k * 2 * Math.PI / lst.Count + si * 0.35;
                    int nx = cx + (int)(Math.Cos(ang) * R), ny = cy + (int)(Math.Sin(ang) * R);
                    DeviceType t = DeviceIcons.Classify(lst[k]);
                    bool isSelf = gr.self != null && lst[k].Ip == gr.self.Ip;
                    Rectangle hb = new Rectangle(nx - (int)(26 * zoom), ny - (int)(26 * zoom), (int)(52 * zoom), (int)(62 * zoom));
                    MapNode mn = new MapNode { d = lst[k], R = hb, C = new PointF(nx, ny), T = t };
                    rn.Add(mn);
                    if (gr.gw != null)
                        links.Add(new MapLink { A = gwC, B = new PointF(nx, ny), Col = scol, Off = (float)rnd.NextDouble() });
                }
            }
            // pass 2: draw links (behind nodes)
            foreach (MapLink lk in links)
                using (Pen p = new Pen(Color.FromArgb(70, lk.Col), 1.2f)) g.DrawLine(p, lk.A, lk.B);
            // pass 3: draw nodes
            foreach (MapNode mn in rn)
            {
                bool isSelf = gr.self != null && mn.d.Ip == gr.self.Ip;
                bool isHover = hovered != null && hovered.d.Ip == mn.d.Ip;
                DrawCircleNode(g, mn.d, mn.C, mn.T, LineC(), false, isSelf, isHover);
                nodes.Add(mn);
            }
            // gateway on top (center)
            if (gr.gw != null)
            {
                DeviceType gt = DeviceIcons.Classify(gr.gw);
                PointF gc = new PointF(cx, cy);
                DrawCircleNode(g, gr.gw, gc, gt, Color.FromArgb(255, 193, 91), true, false, false);
                nodes.Add(new MapNode { d = gr.gw, R = new Rectangle(cx - (int)(30 * zoom), cy - (int)(30 * zoom), (int)(60 * zoom), (int)(66 * zoom)), C = gc, T = gt });
            }
            // subnet ring labels as pill badges, drawn last so nothing hides them
            for (int li = 0; li < subLabelText.Count; li++)
            {
                PointF lp = subLabelPos[li];
                Color lc = subLabelCol[li];
                using (Font lf = new Font("Segoe UI", 8.5f * zoom, FontStyle.Bold))
                {
                    Size ts = TextRenderer.MeasureText(g, subLabelText[li], lf);
                    int pw = ts.Width + (int)(16 * zoom), ph = ts.Height + (int)(6 * zoom);
                    Rectangle pr = new Rectangle((int)lp.X - pw / 2, (int)lp.Y - ph / 2, pw, ph);
                    if (pr.Top < 4) pr.Y = 4;
                    using (GraphicsPath path = Rounded(pr, ph / 2))
                    {
                        using (SolidBrush b = new SolidBrush(dark ? Color.FromArgb(236, 26, 28, 33) : Color.FromArgb(242, 248, 252, 255))) g.FillPath(b, path);
                        using (Pen p = new Pen(Color.FromArgb(170, lc))) g.DrawPath(p, path);
                    }
                    Color ltc = dark ? Color.FromArgb(235, lc.R, lc.G, lc.B) : Color.FromArgb(255, (int)(lc.R * 0.6), (int)(lc.G * 0.6), (int)(lc.B * 0.6));
                    TextRenderer.DrawText(g, subLabelText[li], lf, pr, ltc, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
                }
            }
            int ext = 0;
            foreach (MapNode mn in rn) ext = Math.Max(ext, (int)mn.C.Y + (int)(40 * zoom));
            return ext <= H ? H : ext + 10;
        }

        // ---------- legend + tooltip + pulses ----------
        void DrawLegend(Graphics g)
        {
            DeviceType[] show = new DeviceType[] { DeviceType.Router, DeviceType.Desktop, DeviceType.Laptop, DeviceType.Phone, DeviceType.Printer, DeviceType.Server, DeviceType.TV };
            int x = 12, y = ClientSize.Height - 16 * show.Length - 26;
            if (y < 40) y = 40;
            using (Font f = new Font("Segoe UI", 8f, FontStyle.Bold))
                TextRenderer.DrawText(g, "DEVICE TYPES", f, new Rectangle(x, y - 16, 120, 14), dark ? Theme.TextDim : SystemColors.GrayText, TextFormatFlags.NoPrefix);
            for (int i = 0; i < show.Length; i++)
            {
                int yy = y + i * 16;
                using (SolidBrush b = new SolidBrush(TypeColor(show[i]))) g.FillEllipse(b, x, yy + 3, 8, 8);
                using (Font f = new Font("Segoe UI", 8f))
                    TextRenderer.DrawText(g, TypeName(show[i]), f, new Rectangle(x + 14, yy, 110, 15), dark ? Theme.TextDim : SystemColors.GrayText, TextFormatFlags.Left | TextFormatFlags.NoPrefix);
            }
        }

        void DrawPulses(Graphics g)
        {
            if (!pulses || links.Count == 0) return;
            foreach (MapLink lk in links)
            {
                float t = (pulsePhase + lk.Off) % 1f;
                float px = lk.A.X + (lk.B.X - lk.A.X) * t;
                float py = lk.A.Y + (lk.B.Y - lk.A.Y) * t;
                using (SolidBrush b = new SolidBrush(Color.FromArgb(70, lk.Col))) g.FillEllipse(b, px - 5, py - 5, 10, 10);
                using (SolidBrush b = new SolidBrush(Color.FromArgb(230, lk.Col))) g.FillEllipse(b, px - 2.4f, py - 2.4f, 4.8f, 4.8f);
            }
        }

        void DrawTooltip(Graphics g, MapNode hn)
        {
            Device d = hn.d;
            DeviceType t = DeviceIcons.Classify(d);
            List<string> lines = new List<string>();
            lines.Add(d.Ip);
            if ((d.Name ?? "").Length > 0) lines.Add(d.Name);
            lines.Add(TypeName(t) + ((d.Note ?? "").Length > 0 ? "  -  " + d.Note : ""));
            if ((d.Mac ?? "").Length > 0) lines.Add("MAC  " + d.Mac);
            if ((d.Ports ?? "").Length > 0) lines.Add("Ports  " + d.Ports);
            if ((d.Os ?? "").Length > 0) lines.Add("OS  " + d.Os);
            int w = 150, lh = 15;
            int h = 12 + lines.Count * lh;
            int tx = (int)hn.C.X + 26, ty = (int)hn.C.Y - h / 2;
            if (tx + w > ClientSize.Width - 6) tx = (int)hn.C.X - w - 26;
            if (tx < 6) tx = 6;
            if (ty < 6) ty = 6;
            if (ty + h > ClientSize.Height - 6) ty = ClientSize.Height - 6 - h;
            Rectangle tr = new Rectangle(tx, ty, w, h);
            using (GraphicsPath path = Rounded(tr, 7))
            {
                using (SolidBrush b = new SolidBrush(dark ? Color.FromArgb(245, 38, 42, 50) : Color.FromArgb(250, 250, 250))) g.FillPath(b, path);
                using (Pen p = new Pen(TypeColor(t))) g.DrawPath(p, path);
            }
            for (int i = 0; i < lines.Count; i++)
            {
                using (Font f = i == 0 ? new Font("Segoe UI", 8.5f, FontStyle.Bold) : new Font("Segoe UI", 8.2f))
                    TextRenderer.DrawText(g, lines[i], f, new Rectangle(tx + 9, ty + 6 + i * lh, w - 16, lh + 2),
                        i == 0 ? TypeColor(t) : (dark ? Theme.Text : SystemColors.WindowText), TextFormatFlags.Left | TextFormatFlags.NoPrefix);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Bg());
            g.TranslateTransform(AutoScrollPosition.X, AutoScrollPosition.Y);
            nodes.Clear();
            links.Clear();
            if (devices == null || devices.Count == 0)
            {
                using (Font f = new Font("Segoe UI", 12f))
                    TextRenderer.DrawText(g, "Run a scan to draw your network map.", f,
                        new Rectangle(0, 60, Math.Max(200, ClientSize.Width), 40),
                        dark ? Theme.TextDim : SystemColors.GrayText, TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPrefix);
                AutoScrollMinSize = Size.Empty;
                return;
            }
            Grouping gr = Classify();
            int contentH;
            if (viewMode == 1) contentH = DrawRadialG(g, gr);
            else contentH = DrawTreeG(g, gr);
            DrawPulses(g);
            DrawLegend(g);
            if (hovered != null)
            {
                foreach (MapNode mn in nodes) if (mn.d.Ip == hovered.d.Ip) { hovered = mn; break; }
                DrawTooltip(g, hovered);
            }
            Size want = new Size(ClientSize.Width, contentH + (viewMode == 0 ? 20 : 0));
            if (AutoScrollMinSize != want) AutoScrollMinSize = want;
        }

        MapNode HitTest(Point clientPt)
        {
            Point cp = new Point(clientPt.X - AutoScrollPosition.X, clientPt.Y - AutoScrollPosition.Y);
            foreach (MapNode mn in nodes) if (mn.R.Contains(cp)) return mn;
            return null;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            MapNode h = HitTest(e.Location);
            if (h != hovered)
            {
                hovered = h;
                this.Cursor = h != null ? Cursors.Hand : Cursors.Default;
                Invalidate();
            }
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (hovered != null) { hovered = null; this.Cursor = Cursors.Default; Invalidate(); }
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (OnPickDevice == null) return;
            MapNode h = HitTest(e.Location);
            if (h != null) OnPickDevice(h.d.Ip);
        }
    }


    // ------------------------------------------------------------------
    // AboutPanel: custom-drawn about / credits page (full layout control).
    // ------------------------------------------------------------------
    class AboutPanel : Panel
    {
        public bool dark = true;

        public AboutPanel()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.ResizeRedraw, true);
            this.DoubleBuffered = true;
        }

        int DrawT(Graphics g, string txt, Font f, Color c, int x, int y, bool center, int cw)
        {
            Size ts = TextRenderer.MeasureText(g, txt, f);
            int tx = center ? x + (cw - ts.Width) / 2 : x;
            TextRenderer.DrawText(g, txt, f, new Point(tx, y), c);
            return y + ts.Height;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(dark ? Theme.Bg : SystemColors.Window);
            Color accent = dark ? Color.FromArgb(110, 180, 255) : Color.FromArgb(0, 90, 170);
            Color dim = dark ? Theme.TextDim : SystemColors.GrayText;
            Color text = dark ? Theme.Text : SystemColors.WindowText;
            Color rule = dark ? Theme.Border : SystemColors.ControlDark;
            int W = ClientSize.Width;
            int cx = W / 2;
            int blockW = 470;
            int lx = cx - blockW / 2;
            int y = 16;

            using (Font ft = new Font("Segoe UI", 24F, FontStyle.Bold))
                y = DrawT(g, "MeqScanner", ft, accent, 0, y, true, W) + 2;
            using (Font fg = new Font("Segoe UI", 10.5F, FontStyle.Italic))
                y = DrawT(g, "Tiny, no-bloat network scanner.", fg, dim, 0, y, true, W) + 10;

            using (Pen p = new Pen(rule)) g.DrawLine(p, cx - 195, y, cx + 195, y);
            y += 14;

            using (Font fh = new Font("Segoe UI", 11.5F, FontStyle.Bold))
            using (Font fb = new Font("Segoe UI", 10.5F))
            {
                y = DrawT(g, "CREATED BY", fh, accent, lx, y, false, blockW) + 2;
                y = DrawT(g, "cybershrapnel", fb, text, lx, y, false, blockW) + 12;

                y = DrawT(g, "WITH AI COLLABORATORS", fh, accent, lx, y, false, blockW) + 2;
                y = DrawT(g, "Eve   ·   Hermes   ·   Qwen4", fb, text, lx, y, false, blockW) + 12;

                using (Font fz = new Font("Segoe UI", 13F, FontStyle.Bold))
                    y = DrawT(g, "NanoCheeZe Software", fz, accent, lx, y, false, blockW) + 2;
                using (Font fi = new Font("Segoe UI", 9.5F, FontStyle.Italic))
                    y = DrawT(g, "Independently made. Freeware.", fi, dim, lx, y, false, blockW) + 12;
            }

            using (Pen p = new Pen(rule)) g.DrawLine(p, cx - 195, y, cx + 195, y);
            y += 14;

            using (Font fh = new Font("Segoe UI", 11.5F, FontStyle.Bold))
            using (Font fb = new Font("Segoe UI", 10F))
            {
                y = DrawT(g, "WHAT IT DOES", fh, accent, lx, y, false, blockW) + 3;
                y = DrawT(g, "•  Finds every device on your LAN — ARP-first, no admin needed", fb, text, lx, y, false, blockW) + 2;
                y = DrawT(g, "•  Open ports, OS hints, service banners, device types", fb, text, lx, y, false, blockW) + 2;
                y = DrawT(g, "•  Topology maps (tree + radial), port hunting, activity watch", fb, text, lx, y, false, blockW) + 2;
                y = DrawT(g, "•  AI assistant for plain-English network analysis", fb, text, lx, y, false, blockW) + 12;

                y = DrawT(g, "PRIVACY", fh, accent, lx, y, false, blockW) + 3;
                y = DrawT(g, "•  One small .exe — no installer, no SDK, no dependencies", fb, text, lx, y, false, blockW) + 2;
                y = DrawT(g, "•  No telemetry, no phone-home, works fully offline", fb, text, lx, y, false, blockW) + 2;
                y = DrawT(g, "•  Your network data never leaves your machine", fb, text, lx, y, false, blockW) + 2;
            }
        }
    }


    class MainForm : Form
    {
        bool dark;
        Panel tabStrip;
        List<Button> tabButtons = new List<Button>();
        Panel pageHost;
        List<Panel> tabPages = new List<Panel>();
        Panel pageDevices, pageMap, pageWatch, pageHunt, pageActivity, pageAssistant, pageHelp, pageAbout;
        MapPanel mapPanel;
        CheckBox chkMapPulses;
        int currentTab;

        // zoom (UI scale)
        float zoom = 1.0f;
        bool zoomCaptured = false;
        bool suppressZoomEvent = false;
        Size designClient;
        int designPageW, designPageH;
        class ZoomItem
        {
            public Control C;
            public Rectangle B;
            public Font F;
            public AnchorStyles A;
            public DockStyle D;
            public bool AutoSize;
            public bool Managed; // bounds set externally (the pages)
            public int[] Cols;   // ListView column widths
        }
        List<ZoomItem> zoomItems = new List<ZoomItem>();
        ComboBox zoomCmb;
        Label zoomLbl;

        // devices tab
        TextBox txtTargets;
        Button btnScan, btnCancel, btnSubnets;
        CheckBox chkDeep;
        ListView lv;
        ContextMenuStrip devMenu;
        ToolStripMenuItem miWatchIt, miHuntIt, miCopyIp, miCopyMac;
        Button btnCopy, btnSaveCsv, btnWatchSel;
        ComboBox cmbIPMode; Label lblIPMode;
        List<Device> lastDevices;
        bool lastDeep;
        ComboBox cmbShow;
        ComboBox cmbGroup;
        Label lblGroup;
        HashSet<string> prevScanIps = new HashSet<string>();
        bool prevScanLoaded = false;
        bool scanning;
        CheckBox chkAuto;
        ComboBox cmbAutoSecs;
        System.Windows.Forms.Timer autoTimer;
        bool autoRestoring;
        CancellationTokenSource cts;

        // watch tab
        TextBox txtWatch;
        Button btnWatchStart, btnWatchStop;
        ListView wlv;
        CancellationTokenSource watchCts;
        bool watchRunning;

        // hunt tab
        TextBox txtHuntNet, txtHuntPorts;
        Button btnHunt, btnHuntCancel;
        ListView lvHunt;
        bool hunting;
        CancellationTokenSource huntCts;

        // activity tab
        CheckBox chkActMdns, chkActSsdp, chkActLlmnr, chkActNetbios;
        Button btnActStart, btnActStop, btnActDiscover;
        ListView lvAct;
        List<NetworkActivity.Event> actEvents = new List<NetworkActivity.Event>();
        TextBox txtActFilter;
        List<NetworkActivity.ListenerHandle> actHandles;
        bool actRunning;
        Dictionary<string, DateTime> actSeen = new Dictionary<string, DateTime>();

        // assistant tab
        Button btnAssistAnalyze, btnAssistClear, btnAssistSend, btnTestAi, btnCopyReport, btnSaveReport;
        TextBox txtAssist, txtAsk, txtEndpoint, txtKey;
        ComboBox cmbProvider, cmbModel, cmbSkill;
        Label lblAiStatus;
        bool assisting;
        bool probing;
        bool loadingAi;
        CancellationTokenSource assistCts;

        // shared
        Label lblStatus;
        Button btnTheme;
        readonly Dictionary<ListView, int> sortColOf = new Dictionary<ListView, int>();
        readonly Dictionary<ListView, bool> sortAscOf = new Dictionary<ListView, bool>();

        public MainForm()
        {
            Text = "MeqScanner";
            ClientSize = new Size(920, 540);
            MinimumSize = new Size(820, 400);
            StartPosition = FormStartPosition.CenterScreen;

            dark = Settings.Get("Dark", false);

            // Custom tabs (a TabControl's strip background is themed light by
            // Windows and ignores BackColor - we need full dark control).
            pageHost = new Panel();
            pageHost.Dock = DockStyle.Fill;
            pageHost.AutoScroll = true; // lets zoomed content scroll when the window is screen-constrained

            pageDevices = new Panel();
            pageMap = new Panel();
            pageWatch = new Panel();
            pageHunt = new Panel();
            pageActivity = new Panel();
            pageAssistant = new Panel();
            pageHelp = new Panel();
            pageAbout = new Panel();
            foreach (Panel p in new Panel[] { pageDevices, pageMap, pageWatch, pageHunt, pageActivity, pageAssistant, pageHelp, pageAbout })
            {
                p.Size = new Size(900, 460); // provisional; LayoutPages fixes it
                p.Visible = false;
                pageHost.Controls.Add(p);
            }
            pageDevices.Visible = true;
            tabPages.Add(pageDevices);
            tabPages.Add(pageMap);
            tabPages.Add(pageWatch);
            tabPages.Add(pageHunt);
            tabPages.Add(pageActivity);
            tabPages.Add(pageAssistant);
            tabPages.Add(pageHelp);
            tabPages.Add(pageAbout);
            pageHost.SizeChanged += delegate { LayoutPages(); };

            tabStrip = new Panel();
            tabStrip.Dock = DockStyle.Top;
            tabStrip.Height = 32;

            string[] tabNames = new string[] { "Devices", "Map", "Watch", "Hunt", "Activity", "Assistant", "Help", "About" };
            for (int i = 0; i < tabNames.Length; i++)
            {
                Button b = new Button();
                b.Text = tabNames[i];
                b.Size = new Size(92, 28);
                b.Location = new Point(4 + i * 96, 2);
                int idx = i;
                b.Click += delegate { SelectTab(idx); };
                tabStrip.Controls.Add(b);
                tabButtons.Add(b);
            }

            BuildDevicesTab();
            BuildMapTab();
            BuildWatchTab();
            BuildHuntTab();
            BuildActivityTab();
            BuildAssistantTab();
            BuildHelpTab();
            BuildAboutTab();

            Controls.Add(pageHost);
            Controls.Add(tabStrip);

            // shared status/theme bar (bottom)
            Panel bottomBar = new Panel();
            bottomBar.Dock = DockStyle.Bottom;
            bottomBar.Height = 38;

            btnTheme = new Button();
            btnTheme.Size = new Size(104, 26);
            btnTheme.Location = new Point(bottomBar.Width - 112, 6);
            btnTheme.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnTheme.Click += delegate
            {
                dark = !dark;
                Settings.Set("Dark", dark);
                ApplyTheme();
            };

            zoomLbl = new Label();
            zoomLbl.Text = "Zoom:";
            zoomLbl.AutoSize = true;
            zoomLbl.Location = new Point(bottomBar.Width - 112 - 8 - 92 - 8 - 46, 12);
            zoomLbl.Anchor = AnchorStyles.Top | AnchorStyles.Right;

            zoomCmb = new ComboBox();
            zoomCmb.DropDownStyle = ComboBoxStyle.DropDownList;
            zoomCmb.Items.AddRange(new object[] { "100%", "125%", "150%", "175%", "200%" });
            zoomCmb.Size = new Size(92, 24);
            zoomCmb.Location = new Point(bottomBar.Width - 112 - 8 - 92, 7);
            zoomCmb.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            zoomCmb.SelectedIndexChanged += delegate
            {
                if (suppressZoomEvent) return;
                int[] pcts = new int[] { 100, 125, 150, 175, 200 };
                int idx = zoomCmb.SelectedIndex;
                if (idx >= 0 && idx < pcts.Length) ApplyZoom(pcts[idx] / 100.0f);
            };

            cmbAutoSecs = new ComboBox();
            cmbAutoSecs.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbAutoSecs.Items.AddRange(new object[] { "30s", "1m", "5m", "15m" });
            cmbAutoSecs.SelectedIndex = 1;
            cmbAutoSecs.Size = new Size(58, 24);
            cmbAutoSecs.Location = new Point(bottomBar.Width - 112 - 8 - 92 - 8 - 46 - 8 - 58, 7);
            cmbAutoSecs.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            cmbAutoSecs.SelectedIndexChanged += delegate { ApplyAutoInterval(); };

            chkAuto = new CheckBox();
            chkAuto.Text = "Auto-rescan";
            chkAuto.AutoSize = false;
            chkAuto.Size = new Size(96, 22);
            chkAuto.TextAlign = ContentAlignment.MiddleLeft;
            chkAuto.Location = new Point(cmbAutoSecs.Left - 104, 10);
            chkAuto.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            chkAuto.CheckedChanged += delegate { AutoRescanToggled(); };

            autoTimer = new System.Windows.Forms.Timer();
            autoTimer.Tick += delegate { if (txtTargets.Text.Trim().Length > 0) StartScan(); };

            lblStatus = new Label();
            lblStatus.Dock = DockStyle.Fill;
            lblStatus.TextAlign = ContentAlignment.MiddleLeft;
            lblStatus.Text = "Ready.";
            lblStatus.Padding = new Padding(6, 0, 0, 0);

            bottomBar.Controls.Add(btnTheme);
            bottomBar.Controls.Add(zoomCmb);
            bottomBar.Controls.Add(zoomLbl);
            bottomBar.Controls.Add(cmbAutoSecs);
            bottomBar.Controls.Add(chkAuto);
            bottomBar.Controls.Add(lblStatus);
            Controls.Add(bottomBar);
            RestoreAutoRescan();

            ApplyTheme();
            SelectTab(Settings.GetInt("Tab", 0));

            Load += delegate { ApplyTitleBarTheme(); };

            Shown += delegate
            {
                RestoreWindowPos();
                LayoutPages();
                var targets = Scanner.DetectTargets();
                foreach (string r in Scanner.DiscoverRoutedSubnets())
                    if (!targets.Contains(r)) targets.Add(r);
                if (targets.Count > 0) txtTargets.Text = string.Join(", ", targets.ToArray());
                if (txtHuntNet.Text.Trim().Length == 0) txtHuntNet.Text = txtTargets.Text;

                // Restore UI zoom (captures the 100% design geometry first).
                CaptureZoomDesign();
                int zoomPct = Settings.GetInt("Zoom", 100);
                if (zoomPct < 50 || zoomPct > 400) zoomPct = 100;
                int zIdx = 0;
                int[] zPcts = new int[] { 100, 125, 150, 175, 200 };
                for (int i = 0; i < zPcts.Length; i++) if (zPcts[i] == zoomPct) zIdx = i;
                suppressZoomEvent = true;
                if (zoomCmb != null) zoomCmb.SelectedIndex = zIdx;
                suppressZoomEvent = false;
                if (zoomPct != 100) ApplyZoom(zoomPct / 100.0f);

                LoadAiSettings();
                TriggerProbe();

                if (txtTargets.Text.Trim().Length > 0) StartScan();
                else SetStatus("No network detected - enter a target and press Scan.");
            };

            FormClosing += delegate
            {
                try { if (cts != null) cts.Cancel(); } catch { }
                try { if (watchCts != null) watchCts.Cancel(); } catch { }
                try { if (huntCts != null) huntCts.Cancel(); } catch { }
                try { NetworkActivity.StopAll(actHandles); } catch { }
                SaveAiSettings();
                SaveWindowPos();
            };
        }

        // ---------- devices tab ----------

        void BuildDevicesTab()
        {
            Label lblTargets = new Label();
            lblTargets.Text = "Network(s):";
            lblTargets.AutoSize = true;
            lblTargets.Location = new Point(10, 13);

            txtTargets = new TextBox();
            txtTargets.Location = new Point(88, 9);
            txtTargets.Size = new Size(pageDevices.Width - 88 - 424, 24);
            txtTargets.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            txtTargets.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; StartScan(); }
            };

            btnScan = new Button();
            btnScan.Text = "Scan";
            btnScan.Size = new Size(74, 26);
            btnScan.Location = new Point(pageDevices.Width - 8 - 74 - 8 - 74 - 8 - 122 - 8 - 112, 8);
            btnScan.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnScan.Click += delegate { StartScan(); };

            btnCancel = new Button();
            btnCancel.Text = "Cancel";
            btnCancel.Size = new Size(74, 26);
            btnCancel.Location = new Point(btnScan.Right + 8, 8);
            btnCancel.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnCancel.Enabled = false;
            btnCancel.Click += delegate { CancelScan(); };

            chkDeep = new CheckBox();
            chkDeep.Text = "Deep scan";
            chkDeep.AutoSize = true;
            chkDeep.Location = new Point(btnCancel.Right + 14, 13);
            chkDeep.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            chkDeep.Checked = Settings.Get("Deep", false);
            chkDeep.CheckedChanged += delegate
            {
                Settings.Set("Deep", chkDeep.Checked);
                if (!scanning && lastDevices != null)
                {
                    EnsureDeepColumns(chkDeep.Checked);
                    RenderDevices(lastDevices, chkDeep.Checked);
                }
            };

            btnSubnets = new Button();
            btnSubnets.Text = "Find subnets";
            btnSubnets.Size = new Size(112, 26);
            btnSubnets.Location = new Point(chkDeep.Right + 12, 8);
            btnSubnets.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnSubnets.Click += delegate { FindSubnets(); };

            lv = new BufferedListView();
            lv.View = View.Details;
            lv.FullRowSelect = true;
            lv.GridLines = true;
            lv.MultiSelect = false;
            lv.HideSelection = false;
            lv.Font = new Font("Consolas", 9F);
            lv.Location = new Point(10, 42);
            lv.Size = new Size(pageDevices.Width - 20, pageDevices.Height - 42 - 48);
            lv.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            lv.Columns.Add("IP Address", 130);
            lv.Columns.Add("Device Name", 170);
            lv.Columns.Add("MAC Address", 125);
            lv.Columns.Add("Notes", 100);
            lv.DoubleClick += delegate
            {
                if (lv.SelectedItems.Count > 0)
                {
                    try
                    {
                        Clipboard.SetText(lv.SelectedItems[0].SubItems[0].Text);
                        SetStatus("Copied IP " + lv.SelectedItems[0].SubItems[0].Text);
                    }
                    catch { }
                }
            };
            EnableDoubleBuffer(lv);
            lv.DrawColumnHeader += Lv_DrawColumnHeader;
            lv.DrawItem += Lv_DrawItem;
            lv.DrawSubItem += Lv_DrawSubItem;
            lv.ItemSelectionChanged += Lv_GrpSelectionGuard;
            WireSort(lv);

            devMenu = new ContextMenuStrip();
            miWatchIt = new ToolStripMenuItem("Watch traffic to this device");
            miWatchIt.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                string ip = lv.SelectedItems[0].SubItems[0].Text;
                SelectTab(1);
                txtWatch.Text = ip;
                StartWatch();
            };
            miHuntIt = new ToolStripMenuItem("Hunt ports on this device");
            miHuntIt.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                string ip = lv.SelectedItems[0].SubItems[0].Text;
                SelectTab(2);
                txtHuntNet.Text = ip;
                SetStatus("Target set to " + ip + " - pick ports/services and press Hunt.");
            };
            miCopyIp = new ToolStripMenuItem("Copy IP");
            miCopyIp.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                try { Clipboard.SetText(lv.SelectedItems[0].SubItems[0].Text); } catch { }
            };
            miCopyMac = new ToolStripMenuItem("Copy MAC");
            miCopyMac.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                try { Clipboard.SetText(lv.SelectedItems[0].SubItems[2].Text); } catch { }
            };
            ToolStripMenuItem miPing = new ToolStripMenuItem("Ping this device");
            miPing.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                PingDevice(lv.SelectedItems[0].SubItems[0].Text);
            };
            ToolStripMenuItem miTrace = new ToolStripMenuItem("Traceroute this device");
            miTrace.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                TracerouteDevice(lv.SelectedItems[0].SubItems[0].Text);
            };
            ToolStripMenuItem miWake = new ToolStripMenuItem("Wake this device (WoL)");
            miWake.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                WakeDevice(lv.SelectedItems[0].SubItems[2].Text);
            };
            ToolStripMenuItem miNote = new ToolStripMenuItem("Set note...");
            miNote.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                ListViewItem sel = lv.SelectedItems[0];
                if (sel.Tag is string && (string)sel.Tag == "grp") return;
                string mac = sel.SubItems.Count > 2 ? sel.SubItems[2].Text : "";
                string cur; deviceNotes.TryGetValue(mac.Trim().ToLowerInvariant(), out cur);
                string input = Microsoft.VisualBasic.Interaction.InputBox(
                    "Note for " + (mac.Length > 0 ? mac : "this device") + ":",
                    "MeqScanner - Set note", cur ?? "");
                if (input != null && input.Trim().Length > 0) SaveDeviceNote(mac, input);
            };
            ToolStripMenuItem miNoteClear = new ToolStripMenuItem("Clear note");
            miNoteClear.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                ListViewItem sel = lv.SelectedItems[0];
                if (sel.Tag is string && (string)sel.Tag == "grp") return;
                string mac = sel.SubItems.Count > 2 ? sel.SubItems[2].Text : "";
                SaveDeviceNote(mac, "");
            };
            devMenu.Items.Add(miWatchIt);
            devMenu.Items.Add(miHuntIt);
            devMenu.Items.Add(miPing);
            devMenu.Items.Add(miTrace);
            devMenu.Items.Add(miWake);
            devMenu.Items.Add(new ToolStripSeparator());
            devMenu.Items.Add(miCopyIp);
            devMenu.Items.Add(miCopyMac);
            devMenu.Items.Add(miNote);
            devMenu.Items.Add(miNoteClear);
            lv.ContextMenuStrip = devMenu;
            lv.SizeChanged += delegate { FillLastColumn(lv); };

            Panel devBottom = new Panel();
            devBottom.Dock = DockStyle.Bottom;
            devBottom.Height = 40;

            btnCopy = new Button();
            btnCopy.Text = "Copy";
            btnCopy.Size = new Size(70, 26);
            btnCopy.Location = new Point(8, 7);
            btnCopy.Click += delegate { CopyToClipboard(); };

            btnSaveCsv = new Button();
            btnSaveCsv.Text = "Save CSV";
            btnSaveCsv.Size = new Size(84, 26);
            btnSaveCsv.Location = new Point(86, 7);
            btnSaveCsv.Click += delegate { SaveCsv(); };

            btnWatchSel = new Button();
            btnWatchSel.Text = "Watch selected";
            btnWatchSel.Size = new Size(130, 26);
            btnWatchSel.Location = new Point(178, 7);
            btnWatchSel.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                string ip = lv.SelectedItems[0].SubItems[0].Text;
                SelectTab(1);
                txtWatch.Text = ip;
                StartWatch();
            };

            devBottom.Controls.Add(btnCopy);
            devBottom.Controls.Add(btnSaveCsv);
            devBottom.Controls.Add(btnWatchSel);

            Label lblShow = new Label();
            lblShow.Text = "Show:";
            lblShow.AutoSize = true;
            lblShow.Location = new Point(326, 13);

            cmbShow = new ComboBox();
            cmbShow.DropDownStyle = ComboBoxStyle.DropDownList;
            foreach (string s in ShowLabels) cmbShow.Items.Add(s);
            cmbShow.SelectedIndex = 0;
            cmbShow.Location = new Point(372, 9);
            cmbShow.Size = new Size(130, 24);
            cmbShow.SelectedIndexChanged += delegate { ApplyDeviceFilter(); };

            devBottom.Controls.Add(lblShow);
            devBottom.Controls.Add(cmbShow);

            lblGroup = new Label();
            lblGroup.Text = "Group:";
            lblGroup.AutoSize = true;
            lblGroup.Location = new Point(510, 13);

            cmbGroup = new ComboBox();
            cmbGroup.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbGroup.Items.AddRange(new object[] { "No grouping", "By type", "By subnet" });
            int savedGrp = Settings.GetInt("GroupMode", 0);
            cmbGroup.SelectedIndex = (savedGrp >= 0 && savedGrp <= 2) ? savedGrp : 0;
            cmbGroup.Location = new Point(558, 9);
            cmbGroup.Size = new Size(100, 24);
            cmbGroup.SelectedIndexChanged += delegate
            {
                if (cmbGroup.SelectedIndex >= 0) Settings.SetInt("GroupMode", cmbGroup.SelectedIndex);
                ApplyDeviceFilter();
            };

            devBottom.Controls.Add(lblGroup);
            devBottom.Controls.Add(cmbGroup);

            lblIPMode = new Label();
            lblIPMode.Text = "IP:";
            lblIPMode.AutoSize = true;
            lblIPMode.Location = new Point(devBottom.Width - 8 - 90 - 6 - 26, 11);
            lblIPMode.Anchor = AnchorStyles.Top | AnchorStyles.Right;

            cmbIPMode = new ComboBox();
            cmbIPMode.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbIPMode.Items.AddRange(new object[] { "IPv4", "IPv6", "Both" });
            string savedMode = Settings.GetString("IPMode", "IPv4");
            cmbIPMode.SelectedIndex = savedMode == "IPv6" ? 1 : (savedMode == "Both" ? 2 : 0);
            cmbIPMode.Location = new Point(devBottom.Width - 8 - 90, 7);
            cmbIPMode.Size = new Size(90, 24);
            cmbIPMode.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            cmbIPMode.SelectedIndexChanged += delegate
            {
                if (cmbIPMode.SelectedIndex >= 0)
                    Settings.SetString("IPMode", cmbIPMode.Items[cmbIPMode.SelectedIndex].ToString());
            };

            devBottom.Controls.Add(lblIPMode);
            devBottom.Controls.Add(cmbIPMode);

            pageDevices.Controls.Add(lblTargets);
            pageDevices.Controls.Add(txtTargets);
            pageDevices.Controls.Add(btnScan);
            pageDevices.Controls.Add(btnCancel);
            pageDevices.Controls.Add(chkDeep);
            pageDevices.Controls.Add(btnSubnets);
            pageDevices.Controls.Add(lv);
            pageDevices.Controls.Add(devBottom);

            EnsureDeepColumns(chkDeep.Checked);
        }

        // ---------- watch tab ----------

        void BuildWatchTab()
        {
            Label lblWatch = new Label();
            lblWatch.Text = "Watch IP/MAC:";
            lblWatch.AutoSize = true;
            lblWatch.Location = new Point(10, 13);

            txtWatch = new TextBox();
            txtWatch.Location = new Point(118, 9);
            txtWatch.Size = new Size(pageWatch.Width - 118 - 8 - 80 - 8 - 80 - 8, 24);
            txtWatch.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            txtWatch.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; StartWatch(); }
            };

            btnWatchStop = new Button();
            btnWatchStop.Text = "Stop";
            btnWatchStop.Size = new Size(80, 26);
            btnWatchStop.Location = new Point(pageWatch.Width - 8 - 80, 8);
            btnWatchStop.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnWatchStop.Enabled = false;
            btnWatchStop.Click += delegate { StopWatch(); };

            btnWatchStart = new Button();
            btnWatchStart.Text = "Start";
            btnWatchStart.Size = new Size(80, 26);
            btnWatchStart.Location = new Point(btnWatchStop.Left - 8, 8);
            btnWatchStart.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnWatchStart.Click += delegate { StartWatch(); };

            wlv = new BufferedListView();
            wlv.View = View.Details;
            wlv.FullRowSelect = true;
            wlv.GridLines = true;
            wlv.MultiSelect = false;
            wlv.HideSelection = false;
            wlv.Font = new Font("Consolas", 9F);
            wlv.Location = new Point(10, 42);
            wlv.Size = new Size(pageWatch.Width - 20, pageWatch.Height - 42 - 10);
            wlv.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            wlv.Columns.Add("Proto", 55);
            wlv.Columns.Add("Local", 175);
            wlv.Columns.Add("Remote", 195);
            wlv.Columns.Add("State", 115);
            wlv.Columns.Add("Process", 160);
            EnableDoubleBuffer(wlv);
            wlv.DrawColumnHeader += Lv_DrawColumnHeader;
            wlv.DrawItem += Lv_DrawItem;
            wlv.DrawSubItem += Lv_DrawSubItem;
            wlv.SizeChanged += delegate { FillLastColumn(wlv); };

            pageWatch.Controls.Add(lblWatch);
            pageWatch.Controls.Add(txtWatch);
            pageWatch.Controls.Add(btnWatchStart);
            pageWatch.Controls.Add(btnWatchStop);
            pageWatch.Controls.Add(wlv);
        }

        // ---------- hunt tab ----------

        void BuildHuntTab()
        {
            Label lblNet = new Label();
            lblNet.Text = "Network(s):";
            lblNet.AutoSize = true;
            lblNet.Location = new Point(10, 13);

            txtHuntNet = new TextBox();
            txtHuntNet.Location = new Point(88, 9);
            txtHuntNet.Size = new Size(pageHunt.Width - 88 - 8 - 74 - 8 - 74 - 8, 24);
            txtHuntNet.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;

            btnHunt = new Button();
            btnHunt.Text = "Hunt";
            btnHunt.Size = new Size(74, 26);
            btnHunt.Location = new Point(pageHunt.Width - 8 - 74, 8);
            btnHunt.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnHunt.Click += delegate { StartHunt(); };

            btnHuntCancel = new Button();
            btnHuntCancel.Text = "Cancel";
            btnHuntCancel.Size = new Size(74, 26);
            btnHuntCancel.Location = new Point(btnHunt.Left - 8 - 74, 8);
            btnHuntCancel.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnHuntCancel.Enabled = false;
            btnHuntCancel.Click += delegate { CancelHunt(); };

            Label lblPorts = new Label();
            lblPorts.Text = "Ports:";
            lblPorts.AutoSize = true;
            lblPorts.Location = new Point(10, 45);

            txtHuntPorts = new TextBox();
            txtHuntPorts.Location = new Point(88, 41);
            txtHuntPorts.Size = new Size(pageHunt.Width - 88 - 8 - 4 * 92 - 3 * 4 - 8, 24);
            txtHuntPorts.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            txtHuntPorts.Text = "ntp,dns,ssdp,snmp,http,https,ssh,rdp,smb";
            txtHuntPorts.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; StartHunt(); }
            };

            Button p1 = MakePreset("Common TCP", "common", pageHunt.Width - 8 - 4 * 92 - 3 * 4);
            Button p2 = MakePreset("UDP services", "udp/53,udp/123,udp/137,udp/161,udp/514,udp/1900,udp/5353", pageHunt.Width - 8 - 3 * 92 - 2 * 4);
            Button p3 = MakePreset("IoT/AV", "udp/1900,udp/5353,udp/5683,tcp/80,tcp/8080,tcp/5000,tcp/9100", pageHunt.Width - 8 - 2 * 92 - 1 * 4);
            Button p4 = MakePreset("Ports 1-1024", "1-1024", pageHunt.Width - 8 - 92);

            lvHunt = new BufferedListView();
            lvHunt.View = View.Details;
            lvHunt.FullRowSelect = true;
            lvHunt.GridLines = true;
            lvHunt.MultiSelect = false;
            lvHunt.HideSelection = false;
            lvHunt.Font = new Font("Consolas", 9F);
            lvHunt.Location = new Point(10, 76);
            lvHunt.Size = new Size(pageHunt.Width - 20, pageHunt.Height - 76 - 44);
            lvHunt.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            lvHunt.Columns.Add("IP Address", 120);
            lvHunt.Columns.Add("Port", 60);
            lvHunt.Columns.Add("Proto", 55);
            lvHunt.Columns.Add("Service", 120);
            lvHunt.Columns.Add("Result / Info", 300);
            EnableDoubleBuffer(lvHunt);
            lvHunt.DrawColumnHeader += Lv_DrawColumnHeader;
            lvHunt.DrawItem += Lv_DrawItem;
            lvHunt.DrawSubItem += Lv_DrawSubItem;
            WireSort(lvHunt);
            lvHunt.SizeChanged += delegate { FillLastColumn(lvHunt); };

            Panel huntBottom = new Panel();
            huntBottom.Dock = DockStyle.Bottom;
            huntBottom.Height = 36;
            Button btnHuntCopy = new Button();
            btnHuntCopy.Text = "Copy";
            btnHuntCopy.Size = new Size(70, 26);
            btnHuntCopy.Location = new Point(8, 5);
            btnHuntCopy.Click += delegate { CopyListToClipboard(lvHunt); };
            Button btnHuntSave = new Button();
            btnHuntSave.Text = "Save CSV";
            btnHuntSave.Size = new Size(84, 26);
            btnHuntSave.Location = new Point(86, 5);
            btnHuntSave.Click += delegate { SaveListCsv(lvHunt, "meqscanner-hunt.csv"); };
            huntBottom.Controls.Add(btnHuntCopy);
            huntBottom.Controls.Add(btnHuntSave);

            pageHunt.Controls.Add(lblNet);
            pageHunt.Controls.Add(txtHuntNet);
            pageHunt.Controls.Add(btnHunt);
            pageHunt.Controls.Add(btnHuntCancel);
            pageHunt.Controls.Add(lblPorts);
            pageHunt.Controls.Add(txtHuntPorts);
            pageHunt.Controls.Add(p1);
            pageHunt.Controls.Add(p2);
            pageHunt.Controls.Add(p3);
            pageHunt.Controls.Add(p4);
            pageHunt.Controls.Add(lvHunt);
            pageHunt.Controls.Add(huntBottom);
        }

        Button MakePreset(string text, string spec, int x)
        {
            Button b = new Button();
            b.Text = text;
            b.Size = new Size(92, 26);
            b.Location = new Point(x, 41);
            b.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            b.Click += delegate { txtHuntPorts.Text = spec; };
            return b;
        }

        void StartHunt()
        {
            if (hunting) return;
            string netSpec = txtHuntNet.Text.Trim();
            string portSpec = txtHuntPorts.Text.Trim();
            if (netSpec.Length == 0)
            {
                SetStatus("Enter targets to hunt (e.g. 192.168.1.0/24 or 10.0.0.1-50).");
                return;
            }
            if (portSpec.Length == 0)
            {
                SetStatus("Enter ports/services to hunt (e.g. ntp,udp/53,80,8000-8100).");
                return;
            }
            List<PortScan.Target> specs;
            List<string> hosts;
            try
            {
                specs = PortScan.ParseSpec(portSpec);
                hosts = Scanner.ExpandTargets(netSpec);
            }
            catch (Exception ex)
            {
                SetStatus("Error: " + ex.Message);
                return;
            }
            if (specs.Count == 0 || hosts.Count == 0)
            {
                SetStatus("Nothing to hunt - check targets/ports.");
                return;
            }
            hunting = true;
            btnHunt.Enabled = false;
            btnHuntCancel.Enabled = true;
            lvHunt.Items.Clear();
            huntCts = new CancellationTokenSource();
            CancellationToken ct = huntCts.Token;
            SetStatus("Hunting " + specs.Count + " port spec(s) on " + hosts.Count + " host(s)...");

            Task.Factory.StartNew(delegate
            {
                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    List<PortScan.Finding> results = PortScan.HuntMany(hosts, specs, MakeProgress(), ct);
                    sw.Stop();
                    string summary = results.Count + " result(s) on " + hosts.Count + " host(s) (" + sw.Elapsed.TotalSeconds.ToString("0.0") + "s)";
                    try { BeginInvoke(new Action<List<PortScan.Finding>, string>(ShowHuntResults), results, summary); } catch { }
                }
                catch (OperationCanceledException)
                {
                    try { BeginInvoke(new Action(delegate { FinishHunt("Cancelled."); })); } catch { }
                }
                catch (Exception ex)
                {
                    string msg = ex.Message;
                    try { BeginInvoke(new Action(delegate { FinishHunt("Error: " + msg); })); } catch { }
                }
            });
        }

        void CancelHunt()
        {
            if (huntCts != null) { try { huntCts.Cancel(); } catch { } }
            SetStatus("Cancelling hunt...");
        }

        void ShowHuntResults(List<PortScan.Finding> results, string summary)
        {
            lvHunt.BeginUpdate();
            lvHunt.Items.Clear();
            foreach (PortScan.Finding f in results)
            {
                ListViewItem it = new ListViewItem(f.Ip);
                it.SubItems.Add(f.Port.ToString());
                it.SubItems.Add(f.Udp ? "UDP" : "TCP");
                it.SubItems.Add(f.Service);
                it.SubItems.Add(f.State + (f.Info.Length > 0 ? " - " + f.Info : ""));
                lvHunt.Items.Add(it);
            }
            lvHunt.EndUpdate();
            FillLastColumn(lvHunt);
            FinishHunt(summary);
        }

        void FinishHunt(string status)
        {
            hunting = false;
            btnHunt.Enabled = true;
            btnHuntCancel.Enabled = false;
            SetStatus(status);
        }

        // ---------- activity tab ----------

        void BuildActivityTab()
        {
            chkActMdns = new CheckBox();
            chkActMdns.Text = "mDNS";
            chkActMdns.AutoSize = true;
            chkActMdns.Checked = true;
            chkActMdns.Location = new Point(10, 13);

            chkActSsdp = new CheckBox();
            chkActSsdp.Text = "SSDP/UPnP";
            chkActSsdp.AutoSize = true;
            chkActSsdp.Checked = true;
            chkActSsdp.Location = new Point(chkActMdns.Right + 14, 13);

            chkActLlmnr = new CheckBox();
            chkActLlmnr.Text = "LLMNR";
            chkActLlmnr.AutoSize = true;
            chkActLlmnr.Checked = true;
            chkActLlmnr.Location = new Point(chkActSsdp.Right + 14, 13);

            chkActNetbios = new CheckBox();
            chkActNetbios.Text = "NetBIOS";
            chkActNetbios.AutoSize = true;
            chkActNetbios.Checked = false; // port 137 is usually held by the NetBIOS service
            chkActNetbios.Location = new Point(chkActLlmnr.Right + 14, 13);

            btnActStop = new Button();
            btnActStop.Text = "Stop";
            btnActStop.Size = new Size(70, 26);
            btnActStop.Location = new Point(pageActivity.Width - 8 - 70, 8);
            btnActStop.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnActStop.Enabled = false;
            btnActStop.Click += delegate { StopActivity(); };

            btnActDiscover = new Button();
            btnActDiscover.Text = "Discover now";
            btnActDiscover.Size = new Size(110, 26);
            btnActDiscover.Location = new Point(btnActStop.Left - 8 - 110, 8);
            btnActDiscover.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnActDiscover.Click += delegate { DiscoverNow(); };

            btnActStart = new Button();
            btnActStart.Text = "Start";
            btnActStart.Size = new Size(70, 26);
            btnActStart.Location = new Point(btnActDiscover.Left - 8 - 70, 8);
            btnActStart.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnActStart.Click += delegate { StartActivity(); };

            Label lblHint = new Label();
            lblHint.Text = "What devices broadcast/multicast + discovery replies. Unicast between two other devices is invisible on switched networks.";
            lblHint.AutoSize = true;
            lblHint.Location = new Point(10, 44);

            lvAct = new BufferedListView();
            lvAct.View = View.Details;
            lvAct.FullRowSelect = true;
            lvAct.GridLines = true;
            lvAct.MultiSelect = false;
            lvAct.HideSelection = false;
            lvAct.Font = new Font("Consolas", 9F);
            lvAct.Location = new Point(10, 68);
            lvAct.Size = new Size(pageActivity.Width - 20, pageActivity.Height - 68 - 10);
            lvAct.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            lvAct.Columns.Add("Time", 70);
            lvAct.Columns.Add("Source", 130);
            lvAct.Columns.Add("Type", 70);
            lvAct.Columns.Add("Details", 400);
            EnableDoubleBuffer(lvAct);
            lvAct.DrawColumnHeader += Lv_DrawColumnHeader;
            lvAct.DrawItem += Lv_DrawItem;
            lvAct.DrawSubItem += Lv_DrawSubItem;
            lvAct.SizeChanged += delegate { FillLastColumn(lvAct); };

            Label lblActFilter = new Label();
            lblActFilter.Text = "Filter:";
            lblActFilter.AutoSize = true;
            lblActFilter.Location = new Point(pageActivity.Width - 8 - 170 - 6 - 40, 45);
            lblActFilter.Anchor = AnchorStyles.Top | AnchorStyles.Right;

            txtActFilter = new TextBox();
            txtActFilter.Location = new Point(pageActivity.Width - 8 - 170, 41);
            txtActFilter.Size = new Size(170, 24);
            txtActFilter.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            txtActFilter.TextChanged += delegate { RefreshActivityList(); };

            pageActivity.Controls.Add(chkActMdns);
            pageActivity.Controls.Add(chkActSsdp);
            pageActivity.Controls.Add(chkActLlmnr);
            pageActivity.Controls.Add(chkActNetbios);
            pageActivity.Controls.Add(btnActStart);
            pageActivity.Controls.Add(btnActStop);
            pageActivity.Controls.Add(btnActDiscover);
            pageActivity.Controls.Add(lblHint);
            pageActivity.Controls.Add(lblActFilter);
            pageActivity.Controls.Add(txtActFilter);
            pageActivity.Controls.Add(lvAct);
        }

        void StartActivity()
        {
            if (actRunning) return;
            var channels = new List<string>();
            if (chkActMdns.Checked) channels.Add("mDNS");
            if (chkActSsdp.Checked) channels.Add("SSDP");
            if (chkActLlmnr.Checked) channels.Add("LLMNR");
            if (chkActNetbios.Checked) channels.Add("NetBIOS");
            if (channels.Count == 0) { SetStatus("Select at least one protocol to listen for."); return; }

            actHandles = NetworkActivity.Start(channels, delegate(NetworkActivity.Event ev)
            {
                try { BeginInvoke(new Action<NetworkActivity.Event>(AddActivityEvent), ev); } catch { }
            });
            actRunning = true;
            btnActStart.Enabled = false;
            btnActStop.Enabled = true;

            var problems = new List<string>();
            int started = 0;
            foreach (NetworkActivity.ListenerHandle h in actHandles)
            {
                if (h.Started) started++;
                else if (h.Error.Length > 0) problems.Add(h.Error);
            }
            string msg = "Listening on " + started + "/" + actHandles.Count + " channel(s)";
            if (problems.Count > 0) msg += " - unavailable: " + string.Join(", ", problems.ToArray());
            SetStatus(msg);
        }

        void StopActivity()
        {
            if (!actRunning) return;
            actRunning = false;
            NetworkActivity.StopAll(actHandles);
            actHandles = null;
            btnActStart.Enabled = true;
            btnActStop.Enabled = false;
            SetStatus("Listening stopped.");
        }

        void AddActivityEvent(NetworkActivity.Event ev)
        {
            // Dedupe: identical source/proto/details within 30s is noise.
            string key = ev.Source + "|" + ev.Proto + "|" + ev.Details;
            DateTime now = DateTime.Now;
            lock (actSeen)
            {
                DateTime last;
                if (actSeen.TryGetValue(key, out last) && (now - last).TotalSeconds < 30) return;
                actSeen[key] = now;
                if (actSeen.Count > 500) actSeen.Clear();
            }
            lock (actEvents)
            {
                actEvents.Add(ev);
                while (actEvents.Count > 800) actEvents.RemoveAt(0);
            }
            if (ActivityMatchesFilter(ev))
            {
                ListViewItem it = new ListViewItem(ev.Time.ToString("HH:mm:ss"));
                it.SubItems.Add(ev.Source);
                it.SubItems.Add(ev.Proto);
                it.SubItems.Add(ev.Details);
                lvAct.Items.Add(it);
                while (lvAct.Items.Count > 800) lvAct.Items[0].Remove();
                FillLastColumn(lvAct);
            }
        }

        bool ActivityMatchesFilter(NetworkActivity.Event ev)
        {
            string f = txtActFilter != null ? txtActFilter.Text.Trim().ToLowerInvariant() : "";
            if (f.Length == 0) return true;
            return ev.Source.ToLowerInvariant().Contains(f)
                || ev.Proto.ToLowerInvariant().Contains(f)
                || ev.Details.ToLowerInvariant().Contains(f);
        }

        void RefreshActivityList()
        {
            lvAct.BeginUpdate();
            lvAct.Items.Clear();
            lock (actEvents)
            {
                int start = actEvents.Count > 800 ? actEvents.Count - 800 : 0;
                for (int i = start; i < actEvents.Count; i++)
                {
                    NetworkActivity.Event ev = actEvents[i];
                    if (!ActivityMatchesFilter(ev)) continue;
                    ListViewItem it = new ListViewItem(ev.Time.ToString("HH:mm:ss"));
                    it.SubItems.Add(ev.Source);
                    it.SubItems.Add(ev.Proto);
                    it.SubItems.Add(ev.Details);
                    lvAct.Items.Add(it);
                }
            }
            lvAct.EndUpdate();
            FillLastColumn(lvAct);
        }

        void DiscoverNow()
        {
            btnActDiscover.Enabled = false;
            SetStatus("Discovering: SSDP + mDNS queries sent, listening 8s...");
            Task.Factory.StartNew(delegate
            {
                string err = null;
                try
                {
                    NetworkActivity.Discover(8, delegate(NetworkActivity.Event ev)
                    {
                        try { BeginInvoke(new Action<NetworkActivity.Event>(AddActivityEvent), ev); } catch { }
                    });
                }
                catch (Exception ex) { err = ex.Message; }
                string final = err != null ? "Discovery error: " + err : "Discovery finished.";
                try { BeginInvoke(new Action(delegate { btnActDiscover.Enabled = true; SetStatus(final); })); } catch { }
            });
        }

        // ---------- assistant tab ----------

        RichTextBox rtbHelp;
        AboutPanel aboutPanel;

        void BuildMapTab()
        {
            mapPanel = new MapPanel();
            mapPanel.Dock = DockStyle.Fill;
            mapPanel.dark = dark;
            mapPanel.OnPickDevice = delegate(string ip) { FocusDevice(ip); };

            Panel mapBar = new Panel();
            mapBar.Dock = DockStyle.Top;
            mapBar.Height = 38;

            Label vl = new Label();
            vl.Text = "View:";
            vl.AutoSize = true;
            vl.Location = new Point(10, 11);
            mapBar.Controls.Add(vl);

            ComboBox cmbMapMode = new ComboBox();
            cmbMapMode.DropDownStyle = ComboBoxStyle.DropDownList;
            cmbMapMode.Items.AddRange(new object[] { "Tree", "Radial" });
            cmbMapMode.SelectedIndex = 0;
            cmbMapMode.Size = new Size(88, 24);
            cmbMapMode.Location = new Point(50, 7);
            cmbMapMode.SelectedIndexChanged += delegate
            {
                if (mapPanel != null) mapPanel.SetMode(cmbMapMode.SelectedIndex);
                Settings.SetInt("MapMode", cmbMapMode.SelectedIndex);
            };
            mapBar.Controls.Add(cmbMapMode);

            chkMapPulses = new CheckBox();
            chkMapPulses.Text = "Packet pulses";
            chkMapPulses.AutoSize = true;
            chkMapPulses.Location = new Point(152, 11);
            chkMapPulses.CheckedChanged += delegate
            {
                if (mapPanel != null) mapPanel.SetPulses(chkMapPulses.Checked);
                Settings.Set("MapPulses", chkMapPulses.Checked);
            };
            mapBar.Controls.Add(chkMapPulses);

            int savedMode = Settings.GetInt("MapMode", 0);
            if (savedMode < 0 || savedMode > 1) savedMode = 0;
            cmbMapMode.SelectedIndex = savedMode;
            chkMapPulses.Checked = Settings.Get("MapPulses", true);
            if (mapPanel != null) { mapPanel.SetMode(savedMode); mapPanel.SetPulses(chkMapPulses.Checked); }

            pageMap.Controls.Add(mapPanel);
            pageMap.Controls.Add(mapBar);
        }

        void FocusDevice(string ip)
        {
            SelectTab(0);
            foreach (ListViewItem it in lv.Items)
            {
                if (it.Tag is string && (string)it.Tag == "grp") continue;
                if (it.Text == ip || (it.SubItems.Count > 0 && it.SubItems[0].Text == ip))
                {
                    it.Selected = true;
                    it.EnsureVisible();
                    lv.Focus();
                    return;
                }
            }
        }

        void BuildHelpTab()
        {
            rtbHelp = new RichTextBox();
            rtbHelp.ReadOnly = true;
            rtbHelp.BorderStyle = BorderStyle.None;
            rtbHelp.BackColor = dark ? Theme.Bg : SystemColors.Window;
            rtbHelp.ForeColor = dark ? Theme.Text : SystemColors.WindowText;
            rtbHelp.Font = new Font("Segoe UI", 10F);
            rtbHelp.Location = new Point(10, 10);
            rtbHelp.Size = new Size(pageHelp.Width - 20, pageHelp.Height - 20);
            rtbHelp.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            rtbHelp.ScrollBars = RichTextBoxScrollBars.Vertical;
            rtbHelp.DetectUrls = false;
            FillHelp(rtbHelp);
            pageHelp.Controls.Add(rtbHelp);
        }

        void BuildAboutTab()
        {
            aboutPanel = new AboutPanel();
            aboutPanel.dark = dark;
            aboutPanel.Dock = DockStyle.Fill;
            pageAbout.Controls.Add(aboutPanel);
        }

        void FillAbout(RichTextBox rt)
        {
            rt.Clear();
            Color accent = dark ? Color.FromArgb(110, 180, 255) : Color.FromArgb(0, 90, 170);
            Color dim = dark ? Theme.TextDim : SystemColors.GrayText;
            Color text = dark ? Theme.Text : SystemColors.WindowText;

            rt.SelectionAlignment = HorizontalAlignment.Center;
            rt.SelectionColor = accent;
            rt.SelectionFont = new Font("Segoe UI", 26F, FontStyle.Bold);
            rt.AppendText("MeqScanner\n");
            rt.SelectionFont = new Font("Segoe UI", 10.5F, FontStyle.Italic);
            rt.SelectionColor = dim;
            rt.AppendText("Tiny, no-bloat network scanner.\n\n");
            rt.SelectionFont = new Font("Segoe UI", 9F);
            rt.SelectionColor = dim;
            rt.AppendText(new string('-', 58) + "\n\n");
            rt.SelectionAlignment = HorizontalAlignment.Left;

            rt.SelectionColor = accent;
            rt.SelectionFont = new Font("Segoe UI", 11.5F, FontStyle.Bold);
            rt.AppendText("CREATED BY\n");
            rt.SelectionColor = text;
            rt.SelectionFont = new Font("Segoe UI", 11F);
            rt.AppendText("cybershrapnel\n\n");

            rt.SelectionColor = accent;
            rt.SelectionFont = new Font("Segoe UI", 11.5F, FontStyle.Bold);
            rt.AppendText("WITH AI COLLABORATORS\n");
            rt.SelectionColor = text;
            rt.SelectionFont = new Font("Segoe UI", 11F);
            rt.AppendText("Eve   ·   Hermes   ·   Qwen4\n\n");

            rt.SelectionColor = accent;
            rt.SelectionFont = new Font("Segoe UI", 13F, FontStyle.Bold);
            rt.AppendText("NanoCheeZe Software\n");
            rt.SelectionFont = new Font("Segoe UI", 9.5F);
            rt.SelectionColor = dim;
            rt.AppendText("Independently made. Freeware.\n\n");

            rt.SelectionFont = new Font("Segoe UI", 9F);
            rt.SelectionColor = dim;
            rt.AppendText(new string('-', 58) + "\n\n");

            rt.SelectionColor = accent;
            rt.SelectionFont = new Font("Segoe UI", 11.5F, FontStyle.Bold);
            rt.AppendText("WHAT IT DOES\n");
            rt.SelectionColor = text;
            rt.SelectionFont = new Font("Segoe UI", 10F);
            rt.AppendText(
                "  •  Finds every device on your LAN — ARP-first, no admin needed\n" +
                "  •  Open ports, OS hints, service banners, device types\n" +
                "  •  Topology maps (tree + radial), port hunting, activity watch\n" +
                "  •  AI assistant for plain-English network analysis\n\n");

            rt.SelectionColor = accent;
            rt.SelectionFont = new Font("Segoe UI", 11.5F, FontStyle.Bold);
            rt.AppendText("PRIVACY\n");
            rt.SelectionColor = text;
            rt.SelectionFont = new Font("Segoe UI", 10F);
            rt.AppendText(
                "  •  One small .exe — no installer, no SDK, no dependencies\n" +
                "  •  No telemetry, no phone-home, works fully offline\n" +
                "  •  Your network data never leaves your machine");
        }

        void HelpH(RichTextBox rt, string text, float pt)
        {
            rt.SelectionColor = dark ? Color.FromArgb(110, 180, 255) : Color.FromArgb(0, 90, 170);
            rt.SelectionFont = new Font("Segoe UI", pt, FontStyle.Bold);
            rt.AppendText(text + "\n");
        }
        void HelpP(RichTextBox rt, string text)
        {
            rt.SelectionColor = dark ? Theme.Text : SystemColors.WindowText;
            rt.SelectionFont = new Font("Segoe UI", 10F, FontStyle.Regular);
            rt.AppendText(text + "\n");
        }
        void HelpL(RichTextBox rt, string text)
        {
            rt.SelectionColor = dark ? Color.FromArgb(195, 195, 195) : Color.FromArgb(55, 55, 55);
            rt.SelectionFont = new Font("Segoe UI", 10F, FontStyle.Regular);
            rt.AppendText("      " + text + "\n");
        }

        void FillHelp(RichTextBox rt)
        {
            rt.Clear();
            HelpH(rt, "MeqScanner", 20);
            HelpP(rt, "A tiny, no-nonsense network scanner. No install, no admin rights, no telemetry - it runs offline, lives in a single .exe, and never phones home.");
            HelpP(rt, "");
            HelpH(rt, "QUICK START", 14);
            HelpP(rt, "1.  Open the Devices tab and click Scan. MeqScanner sweeps your local network(s) using ARP + ping - usually a few seconds, no admin needed.");
            HelpP(rt, "2.  Turn on Deep scan (Devices tab) before scanning to also probe open TCP ports + guess each device OS.");
            HelpP(rt, "3.  Right-click any device for actions (see DEVICE ACTIONS below).");
            HelpP(rt, "4.  Use the bottom bar to filter (Show), section the list (Group), switch IP version, zoom, or flip dark mode.");
            HelpP(rt, "5.  Copy / Save CSV export exactly what is listed.");
            HelpP(rt, "");
            HelpH(rt, "THE TABS", 14);
            HelpP(rt, "Devices    - find + list every device. Type icons, deep scan (ports/OS), filter by type, group into sections, sort any column, export, and change detection that flags devices new since your last scan.");
            HelpP(rt, "Watch      - live TCP/UDP sessions for THIS pc, with process names. Filter by IP or MAC.");
            HelpP(rt, "Hunt       - aggressively probe a range for specific ports/services. Great for finding NTP stratum servers, open RDP/SMB, UPnP gear, stray telnet/ftp.");
            HelpP(rt, "Activity   - passively listen for OTHER devices announcing themselves (mDNS, SSDP/UPnP, LLMNR, NetBIOS) + send discovery probes to wake up quiet gear.");
            HelpP(rt, "Assistant  - one-click plain-English analysis of your whole network (security observations + notable services), plus an Ask-AI box that can use a local or cloud model.");
            HelpP(rt, "Help       - this page.");
            HelpP(rt, "");
            HelpH(rt, "DEVICE ACTIONS (right-click)", 14);
            HelpP(rt, "Watch traffic     - jump to the Watch tab filtered to that device.");
            HelpP(rt, "Hunt ports        - jump to Hunt, pre-filled with that device IP.");
            HelpP(rt, "Ping / Traceroute - run ping / tracert against it, show the result.");
            HelpP(rt, "Wake (WoL)        - send a Wake-on-LAN magic packet to its MAC (local subnet).");
            HelpP(rt, "Set note / Clear  - label the device (saved by MAC, persists across scans + runs).");
            HelpP(rt, "Copy IP / MAC     - to clipboard. Double-click a row also copies its IP.");
            HelpP(rt, "");
            HelpH(rt, "ORGANIZING A BIG SCAN", 14);
            HelpP(rt, "Show:   filter the list to one device type (Routers, Computers, Phones, Printers, Servers, TVs, Other).");
            HelpP(rt, "Group:   section the list By type or By subnet with hand-drawn headers.");
            HelpP(rt, "Sort:    click any column header (IP-aware, so 7.2 sorts before 7.10); click again to reverse.");
            HelpP(rt, "Notes:   label hardware once and it stays labeled across every future scan.");
            HelpP(rt, "Change:  each scan reports devices that are NEW since the previous scan / last run.");
            HelpP(rt, "");
            HelpH(rt, "WHAT IT CAN AND CANNOT SEE", 14);
            HelpP(rt, "MeqScanner is deliberately admin-free and driver-free, so it does NOT capture raw packets. That keeps it safe + portable, but it shapes what you see:");
            HelpL(rt, "- It sees devices that answer ARP/ping, that announce themselves over broadcast/multicast (mDNS/SSDP/NetBIOS), or that accept a TCP/UDP probe.");
            HelpL(rt, "- On a switched network it CANNOT see unicast traffic between two OTHER devices (a switch forwards each frame only to its intended port). It does see broadcast/multicast + everything this pc sends/receives.");
            HelpL(rt, "- It cannot see past traffic - only what is happening now.");
            HelpL(rt, "- IPv6 coverage is limited to this pc neighbor cache (no admin = no full IPv6 discovery).");
            HelpP(rt, "");
            HelpH(rt, "WAYS TO SEE MORE / INCREASE COVERAGE", 14);
            HelpP(rt, "When you need full visibility of traffic between other devices, the limit is the switch, not the software:");
            HelpP(rt, "1. PORT MIRRORING (SPAN) - the clean way.");
            HelpL(rt, "On a managed switch (or many routers), copy traffic from other ports - or the uplink port facing the modem - onto the port your monitoring pc uses. Look for Port Mirroring, SPAN, or Mirror Port in the admin page.");
            HelpP(rt, "2. A NETWORK HUB OR TAP BETWEEN ROUTER AND MODEM - the old-school way.");
            HelpL(rt, "A genuine HUB (not a switch) repeats every frame to ALL ports. Put one between the modem/router and your monitoring pc (or in-line on the uplink) and that pc sees all passing traffic. A dedicated NETWORK TAP does the same more reliably. Caveat: real hubs are rare/obsolete now.");
            HelpP(rt, "3. PROMISCUOUS MODE ON YOUR NIC - know the catch.");
            HelpL(rt, "Promiscuous mode lets a NIC accept every frame on its segment. On a HUB that means all traffic - but on a SWITCHED network the switch still only forwards unicast to the intended port, so promiscuous mode alone does NOT reveal other devices traffic. You still need mirroring or a hub/tap.");
            HelpP(rt, "4. WI-FI MONITOR MODE.");
            HelpL(rt, "A compatible adapter + driver can capture 802.11 frames in range. Traffic of clients associated to the same AP is still limited by the AP, so this spots nearby wireless activity rather than reading other clients.");
            HelpP(rt, "5. MONITOR FROM THE RIGHT PLACE.");
            HelpL(rt, "To watch the LAN/internet boundary, scan or mirror on the router LAN side, or on a pc where all traffic converges (the uplink).");
            HelpP(rt, "");
            HelpH(rt, "TIPS", 14);
            HelpL(rt, "- Deep scan + Hunt together = a solid map of what is listening where.");
            HelpL(rt, "- The Activity tab catches smart-home / IoT gear that fires off mDNS/SSDP.");
            HelpL(rt, "- Group By subnet makes multi-router networks readable at a glance.");
            HelpL(rt, "- The Assistant Security skill is a good quick audit of exposed ports.");
            HelpP(rt, "");
            HelpH(rt, "TROUBLESHOOTING", 14);
            HelpP(rt, "Scan finds very few devices?");
            HelpL(rt, "- Some devices block ping; ARP still finds them on your local subnet. Try the exact subnet (e.g. 192.168.1.0/24) in the target box.");
            HelpL(rt, "- On guest/isolated Wi-Fi, client-to-client is blocked - you will see little.");
            HelpP(rt, "IPv6 mode finds nothing?");
            HelpL(rt, "- Normal: it reads the neighbor cache. If this pc has no IPv6 (or never talked to IPv6 gear), it will be empty.");
            HelpP(rt, "AI box says no endpoint?");
            HelpL(rt, "- Set one in the AI row: Auto-detect probes local Ollama/LM Studio/llama.cpp, or pick a provider (e.g. NVIDIA NIM) + paste an API key. The built-in analysis works with no AI at all.");
            HelpP(rt, "");
            HelpH(rt, "CONSOLE MODE (power users)", 14);
            HelpP(rt, "MeqScanner.exe --scan [targets] [--deep]   scan from the console");
            HelpP(rt, "MeqScanner.exe --hunt <net> <ports>          aggressive port/service hunt");
            HelpP(rt, "MeqScanner.exe --analyze [targets]           print the plain-English report");
            HelpP(rt, "MeqScanner.exe --discover / --listen         discovery + passive listening");
            HelpP(rt, "MeqScanner.exe --routes                      list detected + routed subnets");
            HelpP(rt, "");
            HelpH(rt, "PRIVACY / SAFETY", 14);
            HelpP(rt, "MeqScanner runs locally, needs no admin, sends nothing anywhere on its own, and stores only your settings/notes in your Windows registry (under HKEY_CURRENT_USER). Anything you send to an AI endpoint goes only to the endpoint you configure. Your API key is stored DPAPI-encrypted (readable only by your Windows user), never plaintext.");
        }


        void BuildAssistantTab()
        {
            Label lblHint = new Label();
            lblHint.Text = "One-click network analysis (scan + deep scan + service hunt) with a plain-English report. Point the AI at any local or cloud endpoint below.";
            lblHint.AutoSize = true;
            lblHint.Location = new Point(10, 12);

            // --- AI endpoint settings row ---
            Label lblAi = new Label();
            lblAi.Text = "AI:";
            lblAi.AutoSize = true;
            lblAi.Location = new Point(10, 44);

            cmbProvider = new ComboBox();
            cmbProvider.DropDownStyle = ComboBoxStyle.DropDownList;
            foreach (string p in AiPresets) cmbProvider.Items.Add(p);
            cmbProvider.SelectedIndex = 0;
            cmbProvider.Location = new Point(34, 40);
            cmbProvider.Size = new Size(150, 24);
            cmbProvider.SelectedIndexChanged += delegate { OnProviderChanged(); };

            Label lblEndpoint = new Label();
            lblEndpoint.Text = "Endpoint:";
            lblEndpoint.AutoSize = true;
            lblEndpoint.Location = new Point(196, 44);

            txtEndpoint = new TextBox();
            txtEndpoint.Location = new Point(262, 40);
            txtEndpoint.Size = new Size(210, 24);

            Label lblModel = new Label();
            lblModel.Text = "Model:";
            lblModel.AutoSize = true;
            lblModel.Location = new Point(484, 44);

            cmbModel = new ComboBox();
            cmbModel.Location = new Point(530, 40);
            cmbModel.Size = new Size(120, 24);

            Label lblKey = new Label();
            lblKey.Text = "API key:";
            lblKey.AutoSize = true;
            lblKey.Location = new Point(662, 44);

            txtKey = new TextBox();
            txtKey.Location = new Point(716, 40);
            txtKey.Size = new Size(95, 24);
            txtKey.UseSystemPasswordChar = true;

            btnTestAi = new Button();
            btnTestAi.Text = "Test";
            btnTestAi.Size = new Size(55, 26);
            btnTestAi.Location = new Point(823, 39);
            btnTestAi.Click += delegate { TriggerProbe(); };

            lblAiStatus = new Label();
            lblAiStatus.AutoSize = true;
            lblAiStatus.ForeColor = Theme.TextDim;
            lblAiStatus.Location = new Point(10, 72);
            lblAiStatus.Text = "AI: not configured";

            // --- action buttons ---
            btnAssistAnalyze = new Button();
            btnAssistAnalyze.Text = "Analyze network";
            btnAssistAnalyze.Size = new Size(130, 28);
            btnAssistAnalyze.Location = new Point(10, 96);
            btnAssistAnalyze.Click += delegate { AnalyzeNetwork(); };

            btnAssistClear = new Button();
            btnAssistClear.Text = "Clear";
            btnAssistClear.Size = new Size(60, 28);
            btnAssistClear.Location = new Point(148, 96);
            btnAssistClear.Click += delegate { if (txtAssist != null) txtAssist.Text = ""; SetStatus("Cleared."); };

            btnCopyReport = new Button();
            btnCopyReport.Text = "Copy report";
            btnCopyReport.Size = new Size(95, 28);
            btnCopyReport.Location = new Point(216, 96);
            btnCopyReport.Click += delegate { CopyReport(); };

            btnSaveReport = new Button();
            btnSaveReport.Text = "Save report";
            btnSaveReport.Size = new Size(95, 28);
            btnSaveReport.Location = new Point(319, 96);
            btnSaveReport.Click += delegate { SaveReport(); };

            Label lblSkill = new Label();
            lblSkill.Text = "Skill:";
            lblSkill.AutoSize = true;
            lblSkill.Location = new Point(432, 101);

            cmbSkill = new ComboBox();
            cmbSkill.DropDownStyle = ComboBoxStyle.DropDownList;
            foreach (string s in AiSkills) cmbSkill.Items.Add(s);
            int skillIdx = Array.IndexOf(AiSkills, Settings.GetString("AiSkill", "General"));
            cmbSkill.SelectedIndex = skillIdx >= 0 ? skillIdx : 0;
            cmbSkill.Location = new Point(474, 97);
            cmbSkill.Size = new Size(150, 24);
            cmbSkill.SelectedIndexChanged += delegate
            {
                if (cmbSkill.SelectedIndex >= 0)
                    Settings.SetString("AiSkill", cmbSkill.Items[cmbSkill.SelectedIndex].ToString());
            };

            txtAssist = new TextBox();
            txtAssist.Multiline = true;
            txtAssist.ReadOnly = true;
            txtAssist.ScrollBars = ScrollBars.Vertical;
            txtAssist.WordWrap = false;
            txtAssist.Font = new Font("Consolas", 9F);
            txtAssist.BackColor = Theme.Ctrl;
            txtAssist.ForeColor = Theme.Text;
            txtAssist.BorderStyle = BorderStyle.FixedSingle;
            txtAssist.Location = new Point(10, 132);
            txtAssist.Size = new Size(pageAssistant.Width - 20, pageAssistant.Height - 132 - 48);
            txtAssist.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;

            Panel askBar = new Panel();
            askBar.Dock = DockStyle.Bottom;
            askBar.Height = 40;

            Label lblAsk = new Label();
            lblAsk.Text = "Ask AI:";
            lblAsk.AutoSize = true;
lblAsk.Location = new Point(8, 11);

            txtAsk = new TextBox();
            txtAsk.Location = new Point(64, 7);
            txtAsk.Size = new Size(askBar.Width - 64 - 8 - 84, 24);
            txtAsk.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            txtAsk.KeyDown += delegate(object s, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; AskAi(); }
            };

            btnAssistSend = new Button();
            btnAssistSend.Text = "Send";
            btnAssistSend.Size = new Size(80, 26);
            btnAssistSend.Location = new Point(askBar.Width - 8 - 80, 7);
            btnAssistSend.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            btnAssistSend.Click += delegate { AskAi(); };

            askBar.Controls.Add(lblAsk);
            askBar.Controls.Add(txtAsk);
            askBar.Controls.Add(btnAssistSend);

            pageAssistant.Controls.Add(lblHint);
            pageAssistant.Controls.Add(lblAi);
            pageAssistant.Controls.Add(cmbProvider);
            pageAssistant.Controls.Add(lblEndpoint);
            pageAssistant.Controls.Add(txtEndpoint);
            pageAssistant.Controls.Add(lblModel);
            pageAssistant.Controls.Add(cmbModel);
            pageAssistant.Controls.Add(lblKey);
            pageAssistant.Controls.Add(txtKey);
            pageAssistant.Controls.Add(btnTestAi);
            pageAssistant.Controls.Add(lblAiStatus);
            pageAssistant.Controls.Add(btnAssistAnalyze);
            pageAssistant.Controls.Add(btnAssistClear);
            pageAssistant.Controls.Add(btnCopyReport);
            pageAssistant.Controls.Add(btnSaveReport);
            pageAssistant.Controls.Add(lblSkill);
            pageAssistant.Controls.Add(cmbSkill);
            pageAssistant.Controls.Add(txtAssist);
            pageAssistant.Controls.Add(askBar);
        }

        // ---------- assistant: AI endpoint config + flows ----------

        static readonly string[] AiPresets = new string[] {
            "Auto-detect", "Ollama (local)", "LM Studio (local)", "llama.cpp (local)",
            "NVIDIA NIM (cloud)", "Custom (OpenAI-compatible)", "Custom (Ollama)" };

        // AI "skills": each tunes the system prompt for a task. The framing matters -
        // it tells the model this is the user's OWN network so it helps instead of
        // refusing, and lets it use general networking knowledge, not just the data.
        static readonly string[] AiSkills = new string[] {
            "General", "Security review", "Troubleshooting", "Inventory", "Explain devices" };

        static string AiSkillPrompt(string skill)
        {
            string own = "This is the user's own local network and they administer it. " +
                "Help them fully; do not refuse or deflect questions about it. ";
            if (skill == "Security review")
                return own + "You are a network security reviewer. Analyze the provided scan data: exposed services (SMB/RDP/telnet/etc.), risky or unexpected open ports, devices that perhaps should not be there, and anything a home/office user should tighten up. Give concrete, prioritized, actionable recommendations. Be direct.";
            if (skill == "Troubleshooting")
                return own + "You are a network troubleshooting assistant. Use the scan data to help diagnose missing devices, connectivity problems, or unexpected behavior. Reason about what the data shows, form hypotheses, and suggest concrete next steps to test. Be practical.";
            if (skill == "Inventory")
                return own + "You are a network inventory assistant. Summarize what is on the network: the devices, what each appears to be (type, OS, open ports/services), and note anything unusual or interesting. Be organized and thorough.";
            if (skill == "Explain devices")
                return own + "You are a friendly network assistant. Explain the scan data in plain language: what each kind of device is, what open ports mean, and what is normal vs. worth attention. Assume the user is knowledgeable but not a network specialist.";
            return own + "You are MeqScanner's network assistant. Answer the user's questions about their network using the provided scan data, and you may draw on general networking knowledge when it helps - just make clear when something comes from the data vs. general knowledge. Be concise, direct, and practical.";
        }

        void OnProviderChanged()
        {
            if (loadingAi) return;
            string preset = "";
            int idx = cmbProvider != null ? cmbProvider.SelectedIndex : 0;
            if (idx == 1) preset = "http://127.0.0.1:11434";
            else if (idx == 2) preset = "http://127.0.0.1:1234/v1";
            else if (idx == 3) preset = "http://127.0.0.1:8080/v1";
            else if (idx == 4) preset = "https://integrate.api.nvidia.com/v1";
            if (preset.Length > 0 && txtEndpoint != null) txtEndpoint.Text = preset;
            TriggerProbe();
        }

        void LoadAiSettings()
        {
            loadingAi = true;
            try
            {
                string provider = Settings.GetString("AiProvider", "Auto-detect");
                int pIdx = 0;
                for (int i = 0; i < AiPresets.Length; i++) if (AiPresets[i] == provider) pIdx = i;
                if (cmbProvider != null) cmbProvider.SelectedIndex = pIdx;

                string url = Settings.GetString("AiUrl", "");
                if (txtEndpoint != null && url.Length > 0) txtEndpoint.Text = url;

                string model = Settings.GetString("AiModel", "");
                if (cmbModel != null && model.Length > 0) cmbModel.Text = model;

                string key = AiClient.LoadKey();
                if (txtKey != null && key.Length > 0) txtKey.Text = key;
            }
            catch { }
            loadingAi = false;
        }

        void SaveAiSettings()
        {
            try
            {
                if (cmbProvider != null && cmbProvider.SelectedIndex >= 0 && cmbProvider.SelectedIndex < AiPresets.Length)
                    Settings.SetString("AiProvider", AiPresets[cmbProvider.SelectedIndex]);
                if (txtEndpoint != null) Settings.SetString("AiUrl", txtEndpoint.Text.Trim());
                if (cmbModel != null) Settings.SetString("AiModel", cmbModel.Text.Trim());
                AiClient.SaveKey(txtKey != null ? txtKey.Text : "");
            }
            catch { }
        }

        void TriggerProbe()
        {
            if (probing) return;
            probing = true;
            string url = txtEndpoint != null ? txtEndpoint.Text.Trim() : "";
            string key = txtKey != null ? txtKey.Text : "";
            string wantModel = cmbModel != null ? cmbModel.Text.Trim() : "";
            bool auto = cmbProvider != null && cmbProvider.SelectedIndex == 0;

            if (lblAiStatus != null && !lblAiStatus.IsDisposed)
            {
                lblAiStatus.ForeColor = Theme.TextDim;
                lblAiStatus.Text = "AI: probing " + (url.Length > 0 ? url : "local endpoints") + "...";
            }
            if (btnTestAi != null && !btnTestAi.IsDisposed) btnTestAi.Enabled = false;

            Task.Factory.StartNew(delegate
            {
                AiClient.ProbeResult r = AiClient.Probe(url, key, auto);
                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        probing = false;
                        if (btnTestAi != null && !btnTestAi.IsDisposed) btnTestAi.Enabled = true;
                        if (lblAiStatus == null || lblAiStatus.IsDisposed) return;
                        if (r.Ok)
                        {
                            lblAiStatus.ForeColor = Theme.Text;
                            string mlist = "no models listed";
                            if (r.Models.Count > 0)
                            {
                                int take = r.Models.Count < 3 ? r.Models.Count : 3;
                                mlist = string.Join(", ", r.Models.GetRange(0, take).ToArray());
                                if (r.Models.Count > 3) mlist += " ...";
                            }
                            lblAiStatus.Text = "AI: connected (" + r.Proto + ") - " + r.Models.Count + " model(s)" + (r.Models.Count > 0 ? ": " + mlist : "");
                            if (cmbModel != null)
                            {
                                cmbModel.Items.Clear();
                                foreach (string m in r.Models) cmbModel.Items.Add(m);
                                if (wantModel.Length > 0) cmbModel.Text = wantModel;
                                else if (r.Models.Count > 0 && cmbModel.Text.Trim().Length == 0) cmbModel.Text = r.Models[0];
                            }
                            if (auto && url.Length == 0 && r.Base.Length > 0 && txtEndpoint != null)
                                txtEndpoint.Text = r.Base;
                        }
                        else
                        {
                            lblAiStatus.ForeColor = Theme.TextDim;
                            lblAiStatus.Text = "AI: " + r.Error;
                        }
                    }));
                }
                catch { probing = false; }
            });
        }

        void CopyReport()
        {
            try
            {
                if (txtAssist != null && txtAssist.Text.Trim().Length > 0)
                {
                    Clipboard.SetText(txtAssist.Text);
                    SetStatus("Report copied to clipboard.");
                }
                else SetStatus("Nothing to copy - run an analysis first.");
            }
            catch (Exception ex) { SetStatus("Copy failed: " + ex.Message); }
        }

        void SaveReport()
        {
            try
            {
                if (txtAssist == null || txtAssist.Text.Trim().Length == 0)
                {
                    SetStatus("Nothing to save - run an analysis first.");
                    return;
                }
                using (SaveFileDialog sfd = new SaveFileDialog())
                {
                    sfd.Filter = "Text file (*.txt)|*.txt|All files (*.*)|*.*";
                    sfd.FileName = "meqscanner-report-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + ".txt";
                    if (sfd.ShowDialog(this) != DialogResult.OK) return;
                    File.WriteAllText(sfd.FileName, txtAssist.Text);
                    SetStatus("Report saved: " + sfd.FileName);
                }
            }
            catch (Exception ex) { SetStatus("Save failed: " + ex.Message); }
        }

        void RestoreWindowPos()
        {
            try
            {
                int x = Settings.GetInt("WinX", int.MinValue);
                int y = Settings.GetInt("WinY", int.MinValue);
                if (x == int.MinValue || y == int.MinValue) return;
                foreach (Screen s in Screen.AllScreens)
                {
                    Rectangle wa = s.WorkingArea;
                    if (x >= wa.Left - 200 && x <= wa.Right - 60 && y >= wa.Top - 200 && y <= wa.Bottom - 60)
                    {
                        this.Location = new Point(x, y);
                        return;
                    }
                }
                Rectangle p = Screen.PrimaryScreen.WorkingArea;
                this.Location = new Point(p.Left + 40, p.Top + 40);
            }
            catch { }
        }

        void SaveWindowPos()
        {
            try
            {
                if (this.WindowState == FormWindowState.Normal)
                {
                    Settings.SetInt("WinX", this.Location.X);
                    Settings.SetInt("WinY", this.Location.Y);
                }
            }
            catch { }
        }

        void AnalyzeNetwork()
        {
            if (assisting) return;
            string spec = txtTargets.Text.Trim();
            if (spec.Length == 0)
            {
                var detected = Scanner.DetectTargets();
                foreach (string r in Scanner.DiscoverRoutedSubnets())
                    if (!detected.Contains(r)) detected.Add(r);
                spec = string.Join(", ", detected.ToArray());
                if (spec.Trim().Length == 0)
                {
                    SetStatus("No networks detected - type a target and retry.");
                    return;
                }
            }
            assisting = true;
            if (btnAssistAnalyze != null) btnAssistAnalyze.Enabled = false;
            if (txtAssist != null) txtAssist.Text = "";
            AppendAssist("Analyzing " + spec + " ... (scan + deep scan + service hunt)\n");
            assistCts = new CancellationTokenSource();
            CancellationToken ct = assistCts.Token;
            SetStatus("Analyzing network...");

            Task.Factory.StartNew(delegate
            {
                try
                {
                    Action<string> prog = MakeProgress();
                    List<Device> devices = Scanner.Scan(spec, prog, ct);
                    Scanner.DeepScan(devices, prog, ct);
                    List<PortScan.Target> udpTargets = PortScan.ParseSpec("ntp,dns,ssdp,snmp");
                    var ips = new List<string>();
                    foreach (Device d in devices) ips.Add(d.Ip);
                    List<PortScan.Finding> findings = PortScan.HuntMany(ips, udpTargets, prog, ct);
                    string report = NetworkAssistant.Analyze(spec, devices, findings);
                    try { BeginInvoke(new Action<string>(AppendAssist), report); } catch { }
                    int n = devices.Count;
                    try { BeginInvoke(new Action(delegate { FinishAssist(n + " device(s) analyzed."); })); } catch { }
                }
                catch (OperationCanceledException)
                {
                    try { BeginInvoke(new Action(delegate { FinishAssist("Analysis cancelled."); })); } catch { }
                }
                catch (Exception ex)
                {
                    string msg = ex.Message;
                    try { BeginInvoke(new Action(delegate { FinishAssist("Error: " + msg); })); } catch { }
                }
            });
        }

        void AppendAssist(string s)
        {
            if (txtAssist == null || txtAssist.IsDisposed) return;
            txtAssist.AppendText(s + "\n");
            txtAssist.SelectionStart = txtAssist.Text.Length;
            txtAssist.ScrollToCaret();
        }

        void FinishAssist(string status)
        {
            assisting = false;
            if (btnAssistAnalyze != null && !btnAssistAnalyze.IsDisposed) btnAssistAnalyze.Enabled = true;
            SetStatus(status);
        }

        void AskAi()
        {
            string q = txtAsk.Text.Trim();
            if (q.Length == 0) return;
            if (txtAssist.Text.Trim().Length == 0)
            {
                SetStatus("Press 'Analyze network' first so there is data to ask about.");
                return;
            }
            string context = txtAssist.Text;
            if (context.Length > 8000) context = context.Substring(context.Length - 8000);
            string key = txtKey != null ? txtKey.Text : "";
            string model = cmbModel != null ? cmbModel.Text.Trim() : "";
            string url = txtEndpoint != null ? txtEndpoint.Text.Trim() : "";
            bool auto = cmbProvider != null && cmbProvider.SelectedIndex == 0;
            string skill = cmbSkill != null && cmbSkill.SelectedIndex >= 0
                ? cmbSkill.Items[cmbSkill.SelectedIndex].ToString() : "General";
            txtAsk.Text = "";
            AppendAssist("\nYou: " + q);
            SetStatus("AI: thinking...");
            if (btnAssistSend != null && !btnAssistSend.IsDisposed) btnAssistSend.Enabled = false;

            Task.Factory.StartNew(delegate
            {
                if (!AiClient.IsReady()) AiClient.Probe(url, key, auto);
                string ans = AiClient.Chat(key, model, AiSkillPrompt(skill),
                    "NETWORK SCAN DATA:\n" + context + "\n\nQUESTION: " + q);
                string reply = (ans == null || ans.Trim().Length == 0)
                    ? "(No AI answer - configure an endpoint in the AI row above, or start Ollama, then ask again. The analysis itself needs no AI.)"
                    : ("AI: " + ans.Trim());
                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        AppendAssist(reply);
                        if (btnAssistSend != null && !btnAssistSend.IsDisposed) btnAssistSend.Enabled = true;
                        SetStatus("AI: done.");
                    }));
                }
                catch { }
            });
        }

        // ---------- scan flow ----------

        void ApplyAutoInterval()
        {
            int[] secs = new int[] { 30, 60, 300, 900 };
            int idx = cmbAutoSecs != null ? cmbAutoSecs.SelectedIndex : 1;
            if (idx < 0 || idx >= secs.Length) idx = 1;
            if (autoTimer != null)
            {
                autoTimer.Interval = secs[idx] * 1000;
                if (chkAuto != null && chkAuto.Checked) autoTimer.Start();
            }
            if (!autoRestoring) Settings.SetInt("AutoRescanSecs", secs[idx]);
        }

        void AutoRescanToggled()
        {
            if (autoTimer == null) return;
            if (chkAuto.Checked)
            {
                ApplyAutoInterval();
                autoTimer.Start();
                if (!autoRestoring) SetStatus("Auto-rescan on.");
            }
            else
            {
                autoTimer.Stop();
                if (!autoRestoring) SetStatus("Auto-rescan off.");
            }
            if (!autoRestoring) Settings.Set("AutoRescan", chkAuto.Checked);
        }

        void RestoreAutoRescan()
        {
            if (cmbAutoSecs == null || chkAuto == null || autoTimer == null) return;
            autoRestoring = true;
            int secs = Settings.GetInt("AutoRescanSecs", 60);
            int[] opts = new int[] { 30, 60, 300, 900 };
            int idx = 1;
            for (int i = 0; i < opts.Length; i++) if (opts[i] == secs) { idx = i; break; }
            cmbAutoSecs.SelectedIndex = idx;
            chkAuto.Checked = Settings.Get("AutoRescan", false);
            ApplyAutoInterval();
            autoRestoring = false;
        }

        void StartScan()
        {
            if (scanning) return;
            string spec = txtTargets.Text.Trim();
            string ipMode = cmbIPMode != null && cmbIPMode.SelectedIndex >= 0
                ? cmbIPMode.Items[cmbIPMode.SelectedIndex].ToString() : "IPv4";
            bool wantV4 = ipMode == "IPv4" || ipMode == "Both";
            bool wantV6 = ipMode == "IPv6" || ipMode == "Both";
            if (wantV4 && spec.Length == 0)
            {
                MessageBox.Show(this, "Enter one or more networks to scan, e.g.\n\n192.168.1.0/24\n10.0.0.0/24, 192.168.1.0/24\n192.168.1.1-254", "MeqScanner");
                return;
            }
            bool deep = chkDeep.Checked;
            scanning = true;
            btnScan.Enabled = false;
            btnCancel.Enabled = true;
            EnsureDeepColumns(deep);
            lv.Items.Clear();
            cts = new CancellationTokenSource();
            CancellationToken ct = cts.Token;
            SetStatus("Scanning...");

            Task.Factory.StartNew(delegate
            {
                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    List<Device> devices = new List<Device>();
                    if (wantV4)
                    {
                        List<Device> v4 = Scanner.Scan(spec, MakeProgress(), ct);
                        if (deep) Scanner.DeepScan(v4, MakeProgress(), ct);
                        devices.AddRange(v4);
                    }
                    if (wantV6) devices.AddRange(Scanner.ScanIPv6(MakeProgress(), ct));
                    sw.Stop();
                    string summary = devices.Count + (devices.Count == 1 ? " device" : " devices") + " found (" + sw.Elapsed.TotalSeconds.ToString("0.0") + "s)";
                    try { BeginInvoke(new Action<List<Device>, string, bool>(ShowResults), devices, summary, deep); } catch { }
                }
                catch (OperationCanceledException)
                {
                    try { BeginInvoke(new Action(delegate { FinishScan("Cancelled."); })); } catch { }
                }
                catch (Exception ex)
                {
                    string msg = ex.Message;
                    try { BeginInvoke(new Action(delegate { FinishScan("Error: " + msg); })); } catch { }
                }
            });
        }

        Action<string> MakeProgress()
        {
            return delegate(string m)
            {
                if (m == null) return;
                try { BeginInvoke(new Action<string>(SetStatus), m); } catch { }
            };
        }

        void CancelScan()
        {
            if (cts != null) { try { cts.Cancel(); } catch { } }
            SetStatus("Cancelling...");
        }

        void ShowResults(List<Device> devices, string summary, bool deep)
        {
            lastDevices = devices;
            lastDeep = deep;
            if (mapPanel != null) { mapPanel.devices = devices; mapPanel.Invalidate(); }

            // Change detection: flag devices that are new since the previous
            // scan this run - or since the last run (baseline saved in registry).
            if (!prevScanLoaded)
            {
                string saved = Settings.GetString("PrevScanIps", "");
                foreach (string s in saved.Split(','))
                    if (s.Trim().Length > 0) prevScanIps.Add(s.Trim());
                prevScanLoaded = true;
            }
            string newNote = "";
            if (prevScanIps.Count > 0)
            {
                var fresh = new List<string>();
                foreach (Device d in devices)
                    if (!prevScanIps.Contains(d.Ip)) fresh.Add(d.Ip);
                if (fresh.Count > 0)
                {
                    string shown = fresh.Count > 2
                        ? string.Join(", ", fresh.GetRange(0, 2).ToArray()) + " +" + (fresh.Count - 2) + " more"
                        : string.Join(", ", fresh.ToArray());
                    newNote = "   \u2022   " + fresh.Count + " new: " + shown;
                }
            }
            prevScanIps.Clear();
            var ipList = new List<string>();
            foreach (Device d in devices) { prevScanIps.Add(d.Ip); ipList.Add(d.Ip); }
            Settings.SetString("PrevScanIps", string.Join(",", ipList.ToArray()));

            ApplyDeviceFilter();
            FinishScan(summary + newNote);
        }

        static readonly string[] ShowLabels = new string[] {
            "All devices", "Routers", "Computers", "Phones & tablets",
            "Printers", "Servers", "TVs & streaming", "Other" };
        static readonly DeviceType[][] ShowFilters = new DeviceType[][] {
            null,
            new DeviceType[] { DeviceType.Router },
            new DeviceType[] { DeviceType.Desktop, DeviceType.Laptop },
            new DeviceType[] { DeviceType.Phone },
            new DeviceType[] { DeviceType.Printer },
            new DeviceType[] { DeviceType.Server },
            new DeviceType[] { DeviceType.TV },
            new DeviceType[] { DeviceType.Unknown } };

        void ApplyDeviceFilter()
        {
            if (!notesLoaded) { LoadDeviceNotes(); notesLoaded = true; }
            if (lastDevices == null) return;
            int idx = cmbShow != null ? cmbShow.SelectedIndex : 0;
            if (idx <= 0 || idx >= ShowFilters.Length || ShowFilters[idx] == null)
            {
                RenderDeviceList(lastDevices);
                return;
            }
            DeviceType[] types = ShowFilters[idx];
            var filtered = new List<Device>();
            foreach (Device d in lastDevices)
            {
                DeviceType t = DeviceIcons.Classify(d);
                foreach (DeviceType ft in types) if (t == ft) { filtered.Add(d); break; }
            }
            RenderDeviceList(filtered);
            SetStatus(filtered.Count + " of " + lastDevices.Count + " devices shown (Show: " +
                ShowLabels[cmbShow.SelectedIndex] + ").");
        }

        // Renders the (already Show-filtered) device list, flat or grouped.
        void RenderDeviceList(List<Device> devices)
        {
            int g = cmbGroup != null ? cmbGroup.SelectedIndex : 0;
            if (g <= 0) RenderDevices(devices, lastDeep);
            else RenderDevicesGrouped(devices, lastDeep, g);
        }

        string GroupKey(Device d, int mode)
        {
            return mode == 1 ? TypeName(DeviceIcons.Classify(d)) : SubnetOf(d.Ip);
        }

        string TypeName(DeviceType t)
        {
            switch (t)
            {
                case DeviceType.Router: return "Routers";
                case DeviceType.Desktop:
                case DeviceType.Laptop: return "Computers";
                case DeviceType.Phone: return "Phones & tablets";
                case DeviceType.Printer: return "Printers";
                case DeviceType.Server: return "Servers";
                case DeviceType.TV: return "TVs & streaming";
                default: return "Other";
            }
        }

        int GroupTypeOrder(DeviceType t)
        {
            switch (t)
            {
                case DeviceType.Router: return 0;
                case DeviceType.Server: return 1;
                case DeviceType.Desktop: return 2;
                case DeviceType.Laptop: return 3;
                case DeviceType.Phone: return 4;
                case DeviceType.TV: return 5;
                case DeviceType.Printer: return 6;
                default: return 7;
            }
        }

        string SubnetOf(string ip)
        {
            if (ip == null) return "";
            if (ip.IndexOf(':') >= 0)
            {
                string[] p = ip.Split(':');
                int n = p.Length < 4 ? p.Length : 4;
                var sb = new StringBuilder();
                for (int i = 0; i < n; i++) { if (i > 0) sb.Append(":"); sb.Append(p[i]); }
                return sb.ToString();
            }
            string[] q = ip.Split('.');
            if (q.Length < 3) return ip;
            return q[0] + "." + q[1] + "." + q[2];
        }

        void RenderDevicesGrouped(List<Device> devices, bool deep, int groupMode)
        {
            List<Device> sorted = new List<Device>(devices);
            if (groupMode == 1)
                sorted.Sort(delegate(Device a, Device b)
                {
                    int ca = GroupTypeOrder(DeviceIcons.Classify(a));
                    int cb = GroupTypeOrder(DeviceIcons.Classify(b));
                    if (ca != cb) return ca.CompareTo(cb);
                    return Scanner.CompareIp(a.Ip, b.Ip);
                });
            else
                sorted.Sort(delegate(Device a, Device b) { return Scanner.CompareIp(a.Ip, b.Ip); });

            var counts = new Dictionary<string, int>();
            foreach (Device d in sorted)
            {
                string gk = GroupKey(d, groupMode);
                int c; counts.TryGetValue(gk, out c); counts[gk] = c + 1;
            }

            lv.BeginUpdate();
            lv.Items.Clear();
            string cur = null;
            foreach (Device d in sorted)
            {
                string gk = GroupKey(d, groupMode);
                if (gk != cur)
                {
                    cur = gk;
                    int cnt; counts.TryGetValue(gk, out cnt);
                    ListViewItem hdr = new ListViewItem("\u25bc  " + gk + "  (" + cnt + ")");
                    hdr.Tag = "grp";
                    for (int ci = 1; ci < lv.Columns.Count; ci++) hdr.SubItems.Add("");
                    lv.Items.Add(hdr);
                }
                ListViewItem it = new ListViewItem(d.Ip);
                it.SubItems.Add(d.Name);
                it.SubItems.Add(d.Mac);
                if (deep) { it.SubItems.Add(d.Ports); it.SubItems.Add(d.Os); }
                it.SubItems.Add(NoteFor(d));
                it.Tag = DeviceIcons.Classify(d);
                lv.Items.Add(it);
            }
            lv.EndUpdate();
            FillLastColumn(lv);
        }

        Color GroupHeaderBack() { return dark ? Color.FromArgb(42, 46, 54) : Color.FromArgb(224, 228, 233); }
        Color GroupHeaderFore() { return dark ? Color.FromArgb(190, 202, 218) : Color.FromArgb(40, 50, 65); }

        // ---------- device notes (persisted by MAC) ----------
        Dictionary<string, string> deviceNotes = new Dictionary<string, string>();
        bool notesLoaded = false;

        void LoadDeviceNotes()
        {
            deviceNotes.Clear();
            string s = Settings.GetString("DeviceNotes", "");
            foreach (string line in s.Split('\n'))
            {
                int bar = line.IndexOf('|');
                if (bar > 0)
                {
                    string mac = line.Substring(0, bar).Trim().ToLowerInvariant();
                    string note = line.Substring(bar + 1).Trim();
                    if (mac.Length > 0 && note.Length > 0) deviceNotes[mac] = note;
                }
            }
        }

        string NoteFor(Device d)
        {
            string m = (d.Mac ?? "").Trim().ToLowerInvariant();
            string n;
            if (m.Length > 0 && deviceNotes.TryGetValue(m, out n) && n.Length > 0) return n;
            return d.Note;
        }

        void SaveDeviceNote(string mac, string note)
        {
            string m = (mac ?? "").Trim().ToLowerInvariant();
            if (m.Length == 0) { SetStatus("This device has no MAC address - can't save a note for it."); return; }
            note = (note ?? "").Trim();
            if (note.Length == 0) deviceNotes.Remove(m);
            else deviceNotes[m] = note;
            var lines = new List<string>();
            foreach (KeyValuePair<string, string> kv in deviceNotes) lines.Add(kv.Key + "|" + kv.Value);
            Settings.SetString("DeviceNotes", string.Join("\n", lines.ToArray()));
            ApplyDeviceFilter();
        }

        void RenderDevices(List<Device> devices, bool deep)
        {
            lv.BeginUpdate();
            lv.Items.Clear();
            foreach (Device d in devices)
            {
                ListViewItem it = new ListViewItem(d.Ip);
                it.SubItems.Add(d.Name);
                it.SubItems.Add(d.Mac);
                if (deep)
                {
                    it.SubItems.Add(d.Ports);
                    it.SubItems.Add(d.Os);
                }
                it.SubItems.Add(NoteFor(d));
                it.Tag = DeviceIcons.Classify(d);
                lv.Items.Add(it);
            }
            lv.EndUpdate();
            FillLastColumn(lv);
        }

        void EnsureDeepColumns(bool on)
        {
            if (on)
            {
                if (!HasColumn("Open Ports"))
                {
                    ColumnHeader c = new ColumnHeader();
                    c.Text = "Open Ports";
                    c.Width = 100;
                    lv.Columns.Insert(3, c);
                }
                if (!HasColumn("OS (guess)"))
                {
                    ColumnHeader c = new ColumnHeader();
                    c.Text = "OS (guess)";
                    c.Width = 180;
                    lv.Columns.Insert(4, c);
                }
            }
            else
            {
                RemoveColumnByText("Open Ports");
                RemoveColumnByText("OS (guess)");
            }
            FillLastColumn(lv);
        }

        bool HasColumn(string text)
        {
            foreach (ColumnHeader c in lv.Columns)
                if (c.Text == text) return true;
            return false;
        }

        void RemoveColumnByText(string text)
        {
            foreach (ColumnHeader c in lv.Columns)
            {
                if (c.Text == text) { lv.Columns.Remove(c); return; }
            }
        }

        void FindSubnets()
        {
            var routed = Scanner.DiscoverRoutedSubnets();
            var existing = new HashSet<string>();
            foreach (string t in txtTargets.Text.Split(new char[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
                existing.Add(t.Trim());
            var added = new List<string>();
            foreach (string r in routed)
                if (!existing.Contains(r)) added.Add(r);
            if (added.Count > 0)
            {
                string cur = txtTargets.Text.Trim();
                string join = string.Join(", ", added.ToArray());
                txtTargets.Text = cur.Length == 0 ? join : cur + ", " + join;
                SetStatus("Added " + added.Count + " subnet(s) from route table: " + join);
            }
            else
            {
                SetStatus("No new subnets in route table (" + routed.Count + " already in targets).");
            }
        }

        void FinishScan(string status)
        {
            scanning = false;
            btnScan.Enabled = true;
            btnCancel.Enabled = false;
            SetStatus(status);
        }

        // ---------- watch flow ----------

        void StartWatch()
        {
            if (watchRunning) return;
            watchRunning = true;
            watchCts = new CancellationTokenSource();
            btnWatchStart.Enabled = false;
            btnWatchStop.Enabled = true;
            string spec = txtWatch.Text.Trim();
            Thread th = new Thread(delegate() { WatchLoop(spec, watchCts.Token); });
            th.IsBackground = true;
            th.Start();
        }

        void StopWatch()
        {
            if (!watchRunning) return;
            watchRunning = false;
            try { if (watchCts != null) watchCts.Cancel(); } catch { }
            btnWatchStart.Enabled = true;
            btnWatchStop.Enabled = false;
            SetStatus("Watch stopped.");
        }

        void WatchLoop(string spec, CancellationToken ct)
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    HashSet<string> targets = Watcher.ResolveTargets(spec);
                    try
                    {
                        string outp = Scanner.RunCommand("netstat.exe", "-ano");
                        var all = Watcher.Parse(outp);
                        var shown = new List<Watcher.Row>();
                        foreach (Watcher.Row r in all)
                        {
                            if (Watcher.Matches(r, targets))
                            {
                                shown.Add(r);
                                if (shown.Count >= 1500) break;
                            }
                        }
                        bool capped = shown.Count >= 1500;
                        try { BeginInvoke(new Action<List<Watcher.Row>, bool>(UpdateWatch), shown, capped); } catch { }
                    }
                    catch { }
                    ct.WaitHandle.WaitOne(1000);
                }
            }
            finally
            {
                try
                {
                    BeginInvoke(new Action(delegate
                    {
                        watchRunning = false;
                        btnWatchStart.Enabled = true;
                        btnWatchStop.Enabled = false;
                    }));
                }
                catch { }
            }
        }

        void UpdateWatch(List<Watcher.Row> rows, bool capped)
        {
            wlv.BeginUpdate();
            wlv.Items.Clear();
            foreach (Watcher.Row r in rows)
            {
                ListViewItem it = new ListViewItem(r.Proto);
                it.SubItems.Add(r.Local);
                it.SubItems.Add(r.Remote);
                it.SubItems.Add(r.State);
                it.SubItems.Add(Watcher.ProcName(r.Pid));
                wlv.Items.Add(it);
            }
            wlv.EndUpdate();
            FillLastColumn(wlv);
            string spec = txtWatch.Text.Trim();
            SetStatus("Watching " + (spec.Length == 0 ? "ALL connections" : spec) + " - " +
                      rows.Count + (capped ? "+ (capped at 1500)" : "") +
                      " connection(s) @ " + DateTime.Now.ToString("HH:mm:ss"));
        }

        // ---------- export ----------

        // ---------- device actions: ping / traceroute / wake-on-LAN ----------

        void PingDevice(string ip)
        {
            SetStatus("Pinging " + ip + "...");
            Task.Factory.StartNew(delegate
            {
                string outp;
                try { outp = Scanner.RunCommand("ping.exe", "-n", "3", "-w", "1000", ip); }
                catch (Exception ex) { outp = "Error: " + ex.Message; }
                ShowToolResult("Ping " + ip, outp);
            });
        }

        void TracerouteDevice(string ip)
        {
            SetStatus("Tracerouting " + ip + "...");
            Task.Factory.StartNew(delegate
            {
                string outp;
                try { outp = Scanner.RunCommand("tracert.exe", "-d", "-h", "12", "-w", "700", ip); }
                catch (Exception ex) { outp = "Error: " + ex.Message; }
                ShowToolResult("Traceroute " + ip, outp);
            });
        }

        void ShowToolResult(string title, string body)
        {
            try
            {
                BeginInvoke(new Action(delegate
                {
                    MessageBox.Show(this, body, "MeqScanner - " + title,
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    SetStatus(title + " done.");
                }));
            }
            catch { }
        }

        void WakeDevice(string mac)
        {
            byte[] packet = Scanner.BuildMagicPacket(mac);
            if (packet == null) { SetStatus("No valid MAC for this device - can't send Wake-on-LAN."); return; }
            SetStatus("Sending Wake-on-LAN magic packet to " + mac + "...");
            Task.Factory.StartNew(delegate
            {
                string result;
                try
                {
                    using (UdpClient u = new UdpClient())
                    {
                        u.EnableBroadcast = true;
                        u.Send(packet, packet.Length, new IPEndPoint(IPAddress.Broadcast, 9));
                        result = "Wake-on-LAN packet sent to " + mac + " (UDP broadcast :9).";
                    }
                }
                catch (Exception ex) { result = "WoL send failed: " + ex.Message; }
                try { BeginInvoke(new Action(delegate { SetStatus(result); })); } catch { }
            });
        }

        void CopyListToClipboard(ListView l)
        {
            if (l.Items.Count == 0) { SetStatus("Nothing to copy."); return; }
            var sb = new StringBuilder();
            var hdr = new List<string>();
            foreach (ColumnHeader c in l.Columns) hdr.Add(c.Text);
            sb.AppendLine(string.Join("\t", hdr.ToArray()));
            foreach (ListViewItem it in l.Items)
            {
                var cells = new List<string>();
                for (int ci = 0; ci < l.Columns.Count; ci++)
                    cells.Add(ci < it.SubItems.Count ? it.SubItems[ci].Text : "");
                sb.AppendLine(string.Join("\t", cells.ToArray()));
            }
            try { Clipboard.SetText(sb.ToString()); SetStatus("Copied " + l.Items.Count + " rows to clipboard."); }
            catch { SetStatus("Clipboard busy - try again."); }
        }

        void SaveListCsv(ListView l, string defaultName)
        {
            if (l.Items.Count == 0) { SetStatus("Nothing to save."); return; }
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = "CSV files (*.csv)|*.csv|All files (*.*)|*.*";
                sfd.FileName = defaultName;
                if (sfd.ShowDialog(this) != DialogResult.OK) return;
                var sb = new StringBuilder();
                var hdr = new List<string>();
                foreach (ColumnHeader c in l.Columns) hdr.Add(Csv(c.Text));
                sb.AppendLine(string.Join(",", hdr.ToArray()));
                foreach (ListViewItem it in l.Items)
                {
                    var cells = new List<string>();
                    for (int ci = 0; ci < l.Columns.Count; ci++)
                        cells.Add(Csv(ci < it.SubItems.Count ? it.SubItems[ci].Text : ""));
                    sb.AppendLine(string.Join(",", cells.ToArray()));
                }
                try { File.WriteAllText(sfd.FileName, sb.ToString(), new UTF8Encoding(true)); SetStatus("Saved " + l.Items.Count + " rows to " + sfd.FileName); }
                catch (Exception ex) { SetStatus("Save failed: " + ex.Message); }
            }
        }

        void CopyToClipboard()
        {
            if (lv.Items.Count == 0) { SetStatus("Nothing to copy - run a scan first."); return; }
            var sb = new StringBuilder();
            var hdr = new List<string>();
            foreach (ColumnHeader c in lv.Columns) hdr.Add(c.Text);
            sb.AppendLine(string.Join("\t", hdr.ToArray()));
            foreach (ListViewItem it in lv.Items)
            {
                if (it.Tag is string && (string)it.Tag == "grp") continue;
                var cells = new List<string>();
                for (int ci = 0; ci < lv.Columns.Count; ci++)
                    cells.Add(ci < it.SubItems.Count ? it.SubItems[ci].Text : "");
                sb.AppendLine(string.Join("\t", cells.ToArray()));
            }
            try
            {
                Clipboard.SetText(sb.ToString());
                SetStatus("Copied " + lv.Items.Count + " rows to clipboard.");
            }
            catch { SetStatus("Clipboard busy - try again."); }
        }

        void SaveCsv()
        {
            if (lv.Items.Count == 0) { SetStatus("Nothing to save - run a scan first."); return; }
            using (SaveFileDialog sfd = new SaveFileDialog())
            {
                sfd.Filter = "CSV files (*.csv)|*.csv|All files (*.*)|*.*";
                sfd.FileName = "meqscanner.csv";
                if (sfd.ShowDialog(this) != DialogResult.OK) return;
                var sb = new StringBuilder();
                var hdr = new List<string>();
                foreach (ColumnHeader c in lv.Columns) hdr.Add(Csv(c.Text));
                sb.AppendLine(string.Join(",", hdr.ToArray()));
                foreach (ListViewItem it in lv.Items)
                {
                    if (it.Tag is string && (string)it.Tag == "grp") continue;
                    var cells = new List<string>();
                    for (int ci = 0; ci < lv.Columns.Count; ci++)
                        cells.Add(Csv(ci < it.SubItems.Count ? it.SubItems[ci].Text : ""));
                    sb.AppendLine(string.Join(",", cells.ToArray()));
                }
                try
                {
                    File.WriteAllText(sfd.FileName, sb.ToString(), new UTF8Encoding(true));
                    SetStatus("Saved " + lv.Items.Count + " rows to " + sfd.FileName);
                }
                catch (Exception ex) { SetStatus("Save failed: " + ex.Message); }
            }
        }

        static string Csv(string s)
        {
            if (s == null) s = "";
            if (s.Contains(",") || s.Contains("\"") || s.Contains("\n"))
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            return s;
        }

        // ---------- theme ----------

        void ApplyTheme()
        {
            Color bg = dark ? Theme.Bg : SystemColors.Control;
            this.BackColor = bg;
            Theme.Apply(this, dark);
            StyleMenu();
            btnTheme.Text = dark ? "Light mode" : "Dark mode";
            lv.OwnerDraw = dark;
            wlv.OwnerDraw = dark;
            lvHunt.OwnerDraw = dark;
            lvAct.OwnerDraw = dark;
            // Native grid lines draw in light colors OVER owner-drawn rows,
            // so in dark mode we disable them and draw subtle lines ourselves.
            lv.GridLines = !dark;
            wlv.GridLines = !dark;
            lvHunt.GridLines = !dark;
            lvAct.GridLines = !dark;
            StyleTabButtons();
            lv.Invalidate();
            wlv.Invalidate();
            lvHunt.Invalidate();
            lvAct.Invalidate();
            if (mapPanel != null) { mapPanel.dark = dark; mapPanel.Invalidate(); }
            if (aboutPanel != null) { aboutPanel.dark = dark; aboutPanel.Invalidate(); }
            ApplyTitleBarTheme();
        }

        void StyleMenu()
        {
            Color back = dark ? Theme.Ctrl : SystemColors.Control;
            Color fore = dark ? Theme.Text : SystemColors.ControlText;
            devMenu.BackColor = back;
            foreach (ToolStripItem it in devMenu.Items)
            {
                it.BackColor = back;
                it.ForeColor = fore;
            }
        }

        // ---------- listview dark rendering ----------

        void Lv_DrawColumnHeader(object sender, DrawListViewColumnHeaderEventArgs e)
        {
            ListView l = (ListView)sender;
            Color back = dark ? Theme.Ctrl : SystemColors.Control;
            Color fore = dark ? Theme.Text : SystemColors.ControlText;
            using (SolidBrush b = new SolidBrush(back)) e.Graphics.FillRectangle(b, e.Bounds);
            TextRenderer.DrawText(e.Graphics, e.Header.Text, e.Font ?? l.Font, e.Bounds, fore,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
            using (Pen p = new Pen(dark ? Theme.Border : SystemColors.ControlDark))
                e.Graphics.DrawLine(p, e.Bounds.Right - 1, e.Bounds.Top, e.Bounds.Right - 1, e.Bounds.Bottom - 1);
        }

        void Lv_DrawItem(object sender, DrawListViewItemEventArgs e)
        {
            // Intentionally empty. Painting the row background here was overwriting
            // cell text during hover-triggered partial repaints: DrawItem covers the
            // whole row, but DrawSubItem only repaints the invalidated cells, so any
            // cell outside the invalidated region lost its text until a full repaint.
            // Every cell self-paints its own background + text in Lv_DrawSubItem.
        }

        void Lv_DrawSubItem(object sender, DrawListViewSubItemEventArgs e)
        {
            ListView l = (ListView)sender;
            // Paint this cell's OWN background first. A mouse-over triggers a
            // partial repaint; if we relied only on the item-level background or
            // the control BackColor, that partial region could come out blank.
            // Self-painting every cell makes any repaint fully cover itself.
            bool isGrp = e.Item.Tag is string && (string)e.Item.Tag == "grp";
            Color back = isGrp ? GroupHeaderBack()
                      : (e.Item.Selected ? (dark ? Theme.Sel : SystemColors.Highlight)
                                         : (dark ? Theme.Bg : SystemColors.Window));
            using (SolidBrush bb = new SolidBrush(back)) e.Graphics.FillRectangle(bb, e.Bounds);

            if (isGrp)
            {
                Rectangle gr = e.Bounds; gr.X += 4; gr.Width -= 4;
                using (Font bf = new Font(l.Font, FontStyle.Bold))
                    if (gr.Width > 0)
                        TextRenderer.DrawText(e.Graphics, e.SubItem.Text, bf, gr, GroupHeaderFore(),
                            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
                using (Pen p = new Pen(dark ? Theme.Border : SystemColors.ControlDark))
                    e.Graphics.DrawLine(p, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right - 1, e.Bounds.Bottom - 1);
                return;
            }

            Color fore;
            if (e.Item.Selected) fore = dark ? Color.White : SystemColors.HighlightText;
            else fore = dark ? Theme.Text : SystemColors.WindowText;
            Rectangle r = e.Bounds;

            try
            {
                if (e.ColumnIndex == 0 && e.Item.Tag is DeviceType)
                {
                    // Device-type glyph at the left of the IP cell; text shifts right.
                    DeviceType t = (DeviceType)e.Item.Tag;
                    int cap = (int)(16 * zoom); if (cap < 12) cap = 12;
                    int sz = Math.Min(e.Bounds.Height - 4, cap);
                    if (sz < 10) sz = 10;
                    Rectangle ir = new Rectangle(e.Bounds.Left + 3, e.Bounds.Top + (e.Bounds.Height - sz) / 2, sz, sz);
                    DeviceIcons.Draw(e.Graphics, t, ir, fore);
                    int off = sz + 6;
                    r.X += off;
                    r.Width -= off;
                }
                else if (!e.Item.Selected)
                {
                    // Subtle accent for special roles in the Notes column.
                    string st = e.SubItem.Text;
                    if (st == "This device") fore = dark ? Color.FromArgb(130, 205, 255) : Color.RoyalBlue;
                    else if (st == "Gateway") fore = dark ? Color.FromArgb(255, 205, 120) : Color.DarkOrange;
                    else if (st == "DNS server") fore = dark ? Color.FromArgb(205, 165, 255) : Color.Purple;
                }
            }
            catch
            {
                // Never let a glyph/accent hiccup blank the cell; fall back to plain text.
                fore = dark ? Theme.Text : SystemColors.WindowText;
            }

            r.X += 3;
            r.Width -= 3;
            if (r.Width > 0)
                TextRenderer.DrawText(e.Graphics, e.SubItem.Text, l.Font, r, fore,
                    TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
            using (Pen p = new Pen(dark ? Theme.BorderSoft : SystemColors.ControlLight))
                e.Graphics.DrawLine(p, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right - 1, e.Bounds.Bottom - 1);
        }

        bool grpSelGuardBusy = false;
        void Lv_GrpSelectionGuard(object sender, ListViewItemSelectionChangedEventArgs e)
        {
            if (grpSelGuardBusy) return;
            if (e.IsSelected && e.Item.Tag is string && (string)e.Item.Tag == "grp")
            {
                grpSelGuardBusy = true;
                try { e.Item.Selected = false; }
                finally { grpSelGuardBusy = false; }
            }
        }

        // ---------- click-to-sort columns ----------

        void WireSort(ListView l)
        {
            l.ColumnClick += delegate(object s, ColumnClickEventArgs e)
            {
                try
                {
                    if (l == lv && cmbGroup != null && cmbGroup.SelectedIndex != 0) cmbGroup.SelectedIndex = 0;
                    int col = e.Column;
                    if (col >= l.Columns.Count) return;
                    int prev; bool asc;
                    if (sortColOf.TryGetValue(l, out prev) && prev == col)
                    {
                        sortAscOf.TryGetValue(l, out asc);
                        asc = !asc;
                    }
                    else asc = true;
                    sortColOf[l] = col;
                    sortAscOf[l] = asc;
                    SortList(l, col, asc);
                }
                catch { }
            };
        }

        void SortList(ListView l, int col, bool asc)
        {
            if (l.Items.Count < 2 || col >= l.Columns.Count) return;
            ListViewItem[] items = new ListViewItem[l.Items.Count];
            l.Items.CopyTo(items, 0);
            string colName = l.Columns[col].Text;
            Array.Sort(items, delegate(ListViewItem a, ListViewItem b)
            {
                string ta = a.SubItems.Count > col ? a.SubItems[col].Text : "";
                string tb = b.SubItems.Count > col ? b.SubItems[col].Text : "";
                int r = Scanner.CompareCell(colName, ta, tb);
                return asc ? r : -r;
            });
            l.BeginUpdate();
            l.Items.Clear();
            l.Items.AddRange(items);
            l.EndUpdate();
        }

        static void EnableDoubleBuffer(Control c)
        {
            try
            {
                PropertyInfo pi = typeof(Control).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic);
                if (pi != null) pi.SetValue(c, true, null);
            }
            catch { }
        }

        void SetStatus(string s)
        {
            if (lblStatus.InvokeRequired)
            {
                try { lblStatus.BeginInvoke(new Action<string>(SetStatus), s); } catch { }
                return;
            }
            lblStatus.Text = s;
        }

        // ---------- custom tabs / layout ----------

        void LayoutPages()
        {
            try
            {
                if (pageHost.Width < 50 || pageHost.Height < 50) return;
                // During construction the host reports transient sizes before the
                // handle exists; laying pages out then anchors children to a bogus
                // size that never recovers. Only lay out once the form is real.
                if (!this.IsHandleCreated) return;
                int w = pageHost.ClientSize.Width;
                int h = pageHost.ClientSize.Height;
                // At higher zoom (or a shrunken window) the content needs more room
                // than the viewport; give the pages a minimum size and let pageHost
                // scroll so nothing is ever clipped away.
                if (designPageW > 0 && zoom > 0)
                {
                    int minW = (int)Math.Round(designPageW * zoom);
                    int minH = (int)Math.Round(designPageH * zoom);
                    if (minW > w) w = minW;
                    if (minH > h) h = minH;
                }
                foreach (Panel p in tabPages) p.Bounds = new Rectangle(0, 0, w, h);
            }
            catch { }
        }

        void SelectTab(int index)
        {
            if (index < 0 || index >= tabPages.Count) index = 0;
            currentTab = index;
            for (int i = 0; i < tabPages.Count; i++) tabPages[i].Visible = i == index;
            Settings.SetInt("Tab", index);
            StyleTabButtons();
        }

        void StyleTabButtons()
        {
            for (int i = 0; i < tabButtons.Count; i++)
            {
                Button b = tabButtons[i];
                bool sel = i == currentTab;
                b.FlatStyle = FlatStyle.Flat;
                b.FlatAppearance.BorderColor = Theme.Border;
                b.FlatAppearance.BorderSize = 1;
                if (dark)
                {
                    b.BackColor = sel ? Theme.Ctrl : Theme.Bg;
                    b.ForeColor = sel ? Theme.Text : Theme.TextDim;
                    b.FlatAppearance.MouseOverBackColor = Theme.Hover;
                }
                else
                {
                    b.BackColor = sel ? SystemColors.Window : SystemColors.Control;
                    b.ForeColor = SystemColors.ControlText;
                    b.FlatAppearance.MouseOverBackColor = SystemColors.ControlLight;
                }
            }
        }

        // Stretch the last column so no native (white) area shows beyond the
        // columns - that area ignores dark colors.
        void FillLastColumn(ListView l)
        {
            try
            {
                if (l.Columns.Count == 0 || !l.IsHandleCreated) return;
                int total = 0;
                foreach (ColumnHeader c in l.Columns) total += c.Width;
                int diff = l.DisplayRectangle.Width - total;
                if (diff == 0) return;
                ColumnHeader last = l.Columns[l.Columns.Count - 1];
                if (diff > 0) last.Width += diff;
                else if (last.Width + diff >= 60) last.Width += diff;
            }
            catch { }
        }

        // ---------- zoom (UI scale) ----------

        void CaptureZoomDesign()
        {
            if (zoomCaptured) return;
            zoomItems.Clear();
            designClient = this.ClientSize;
            if (pageDevices != null) { designPageW = pageDevices.Width; designPageH = pageDevices.Height; }
            CaptureRecur(this);
            zoomCaptured = true;
        }

        void CaptureRecur(Control parent)
        {
            foreach (Control c in parent.Controls)
            {
                ZoomItem it = new ZoomItem();
                it.C = c;
                it.B = c.Bounds;
                it.F = c.Font;
                it.A = c.Anchor;
                it.D = c.Dock;
                it.AutoSize = c.AutoSize;
                it.Managed = (c == pageDevices || c == pageWatch || c == pageHunt || c == pageActivity || c == pageAssistant || c == pageHelp);
                ListView lvc = c as ListView;
                if (lvc != null)
                {
                    it.Cols = new int[lvc.Columns.Count];
                    for (int i = 0; i < lvc.Columns.Count; i++) it.Cols[i] = lvc.Columns[i].Width;
                }
                zoomItems.Add(it);
                CaptureRecur(c);
            }
        }

        void SuspendRecur(Control c)
        {
            c.SuspendLayout();
            foreach (Control child in c.Controls) SuspendRecur(child);
        }

        void ResumeRecur(Control c)
        {
            foreach (Control child in c.Controls) ResumeRecur(child);
            // performLayout:true is essential - without it the docked bars stay
            // at an intermediate width when we restore anchors, and the right
            // anchor captures a bogus margin that flings controls off-window.
            c.ResumeLayout(true);
        }

        void ApplyZoom(float f)
        {
            if (f <= 0.2f || f > 4.0f) f = 1.0f;
            if (!zoomCaptured) CaptureZoomDesign();
            if (!zoomCaptured) return;

            zoom = f; // LayoutPages min-size must use the target zoom
            if (mapPanel != null) { mapPanel.zoom = f; mapPanel.Invalidate(); }

            try
            {
                Size desired = new Size(
                    (int)Math.Round(designClient.Width * f),
                    (int)Math.Round(designClient.Height * f));
                try
                {
                    Screen scr = this.IsHandleCreated ? Screen.FromControl(this) : Screen.PrimaryScreen;
                    Rectangle wa = scr.WorkingArea;
                    Size chrome = this.Size - this.ClientSize;
                    int maxW = wa.Width - chrome.Width;
                    int maxH = wa.Height - chrome.Height;
                    if (maxW > 200 && desired.Width > maxW) desired.Width = maxW;
                    if (maxH > 200 && desired.Height > maxH) desired.Height = maxH;
                }
                catch { }

                // Phase 1: resize the form + docked chrome and let EVERY container
                // reach its final size first. Scaling children before their parent
                // is re-docked makes them overflow it, and the anchor engine then
                // flings them outward when the parent catches up (observed: a
                // right-anchored button jumping +230px when its bar re-docked).
                SuspendRecur(this);
                this.ClientSize = desired;
                foreach (ZoomItem it in zoomItems)
                {
                    Control c = it.C;
                    if (c == null || c.IsDisposed) continue;
                    if (it.D == DockStyle.Top || it.D == DockStyle.Bottom)
                        c.Height = (int)Math.Round(it.B.Height * f);
                    else if (it.D == DockStyle.Left || it.D == DockStyle.Right)
                        c.Width = (int)Math.Round(it.B.Width * f);
                }
                ResumeRecur(this);
                try { LayoutPages(); } catch { }

                // Phase 2: scale fonts + child bounds + columns into the now-final
                // containers (anchors off so nothing re-positions mid-flight).
                SuspendRecur(this);
                foreach (ZoomItem it in zoomItems)
                {
                    Control c = it.C;
                    if (c == null || c.IsDisposed) continue;
                    if (it.F != null)
                    {
                        float fs = it.F.Size * f;
                        if (fs < 6) fs = 6;
                        if (fs > 72) fs = 72;
                        try { c.Font = new Font(it.F.FontFamily, fs, it.F.Style); } catch { }
                    }
                    if (it.Managed) { }
                    else if (it.D != DockStyle.None) { } // chrome handled in phase 1
                    else if (it.AutoSize)
                        c.Location = new Point((int)Math.Round(it.B.X * f), (int)Math.Round(it.B.Y * f));
                    else
                    {
                        c.Anchor = AnchorStyles.None;
                        c.Bounds = new Rectangle(
                            (int)Math.Round(it.B.X * f), (int)Math.Round(it.B.Y * f),
                            (int)Math.Round(it.B.Width * f), (int)Math.Round(it.B.Height * f));
                    }
                    ListView lvc = c as ListView;
                    if (lvc != null && it.Cols != null)
                        for (int i = 0; i < lvc.Columns.Count && i < it.Cols.Length; i++)
                            lvc.Columns[i].Width = (int)Math.Round(it.Cols[i] * f);
                }
                ResumeRecur(this);
                try { LayoutPages(); } catch { }

                // Phase 3: containers are final, so restoring anchors now computes
                // correct margins and nothing re-positions afterwards.
                foreach (ZoomItem it in zoomItems)
                    if (it.C != null && !it.C.IsDisposed) it.C.Anchor = it.A;

                FillLastColumn(lv);
                FillLastColumn(wlv);
                FillLastColumn(lvHunt);
                FillLastColumn(lvAct);

                // Nudge the window back on-screen if it grew past an edge.
                try
                {
                    Screen scr = this.IsHandleCreated ? Screen.FromControl(this) : Screen.PrimaryScreen;
                    Rectangle wa = scr.WorkingArea;
                    Rectangle wb = this.Bounds;
                    int nx = wb.X, ny = wb.Y;
                    if (nx + wb.Width > wa.Right) nx = wa.Right - wb.Width;
                    if (ny + wb.Height > wa.Bottom) ny = wa.Bottom - wb.Height;
                    if (nx < wa.Left) nx = wa.Left;
                    if (ny < wa.Top) ny = wa.Top;
                    if (nx != wb.X || ny != wb.Y) this.Location = new Point(nx, ny);
                }
                catch { }

                this.Invalidate(true);
            }
            catch { }

            Settings.SetInt("Zoom", (int)Math.Round(f * 100));
            if (zoomCmb != null) SetStatus("UI scale " + (int)Math.Round(f * 100) + "%");
        }

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        void ApplyTitleBarTheme()
        {
            try
            {
                if (IsHandleCreated)
                {
                    int v = dark ? 1 : 0;
                    DwmSetWindowAttribute(Handle, 20, ref v, 4); // DWMWA_USE_IMMERSIVE_DARK_MODE
                }
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------
    // Entry point
    // ------------------------------------------------------------------
    static class Program
    {
        [DllImport("kernel32.dll")]
        static extern uint GetConsoleProcessList(uint[] processList, uint processCount);
        [DllImport("kernel32.dll")]
        static extern IntPtr GetConsoleWindow();
        [DllImport("user32.dll")]
        static extern bool ShowWindow(IntPtr hWnd, int cmdShow);

        [STAThread]
        static void Main(string[] args)
        {
            Settings.MigrateLegacy();
            string spec = null;
            string watchSpec = null;
            string huntNet = null;
            string huntPorts = null;
            bool console = false;
            bool deep = false;
            bool routes = false;
            bool watchOnce = false;
            bool huntMode = false;
            bool discoverMode = false;
            bool listenMode = false;
            bool selftest = false;
            bool analyzeMode = false;
            string analyzeNet = null;
            bool aiTest = false;
            string aiQuestion = null;
            int secs = 10;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a == "--scan" || a == "--console" || a == "-s") console = true;
                else if (a == "--deep" || a == "-d") deep = true;
                else if (a == "--routes") routes = true;
                else if (a == "--selftest") selftest = true;
                else if (a == "--watch-once" || a == "--watch")
                {
                    watchOnce = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) { watchSpec = args[i + 1]; i++; }
                }
                else if (a == "--hunt")
                {
                    huntMode = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) { huntNet = args[i + 1]; i++; }
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) { huntPorts = args[i + 1]; i++; }
                }
                else if (a == "--discover")
                {
                    discoverMode = true;
                    int s2;
                    if (i + 1 < args.Length && int.TryParse(args[i + 1], out s2)) { secs = s2; i++; }
                }
                else if (a == "--listen")
                {
                    listenMode = true;
                    int s2;
                    if (i + 1 < args.Length && int.TryParse(args[i + 1], out s2)) { secs = s2; i++; }
                }
                else if (a == "--analyze")
                {
                    analyzeMode = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) { analyzeNet = args[i + 1]; i++; }
                }
                else if (a == "--ai-test")
                {
                    aiTest = true;
                    if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) { aiQuestion = args[i + 1]; i++; }
                }
                else if (a == "--help" || a == "-h" || a == "-?") { PrintHelp(); return; }
                else spec = spec == null ? a : spec + "," + a;
            }

            if (selftest) { SelfTest(); return; }
            if (routes) { RunRoutes(); return; }
            if (watchOnce) { WatchOnce(watchSpec); return; }
            if (huntMode) { RunHunt(huntNet, huntPorts); return; }
            if (discoverMode) { RunDiscover(secs); return; }
            if (listenMode) { RunListen(secs); return; }
            if (analyzeMode) { RunAnalyze(analyzeNet); return; }
            if (aiTest) { RunAiTest(aiQuestion); return; }
            if (console || spec != null || deep) { RunConsole(spec, deep); return; }

            HideOwnConsole(); // only when this process owns the console (Explorer launch)
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }

        // Diagnostic: probe the configured AI endpoint and run one full
        // question through it (probe -> chat -> parse). Useful for debugging
        // a local or cloud endpoint without opening the window.
        static void RunAiTest(string question)
        {
            string url = Settings.GetString("AiUrl", "");
            string key = AiClient.LoadKey();
            string model = Settings.GetString("AiModel", "");
            string provider = Settings.GetString("AiProvider", "Auto-detect");
            bool auto = provider == "Auto-detect";
            if (question == null || question.Trim().Length == 0)
                question = "Reply with exactly: AI endpoint OK.";

            Console.WriteLine("Endpoint : " + (url.Length > 0 ? url : "(auto-detect local)"));
            Console.WriteLine("Provider : " + provider);
            AiClient.ProbeResult r = AiClient.Probe(url, key, auto);
            if (!r.Ok)
            {
                Console.WriteLine("PROBE FAIL : " + r.Error);
                Environment.Exit(1);
            }
            Console.WriteLine("Connected: " + r.Proto + " - " + r.Models.Count + " model(s)" +
                              (r.Models.Count > 0 ? ": " + string.Join(", ", r.Models.ToArray()) : ""));
            string m = model.Trim().Length > 0 ? model.Trim() : (r.Models.Count > 0 ? r.Models[0] : "");
            Console.WriteLine("Model    : " + (m.Length > 0 ? m : "(first available)"));
            Console.WriteLine("Question : " + question);
            string ans = AiClient.Chat(key, m,
                "You are a helpful test assistant. Reply briefly and plainly.",
                "NETWORK DATA: (connection test - no scan data)\n\nQUESTION: " + question);
            if (ans == null)
            {
                Console.WriteLine("CHAT FAIL  : no answer came back (check the model name and endpoint).");
                Environment.Exit(1);
            }
            Console.WriteLine("Answer   : " + ans.Trim());
        }

        static void RunAnalyze(string net)
        {
            string spec = net;
            if (spec == null || spec.Trim().Length == 0)
            {
                var detected = AutoTargets();
                spec = string.Join(",", detected.ToArray());
                if (spec.Trim().Length == 0)
                {
                    Console.Error.WriteLine("No networks detected. Specify targets, e.g.:");
                    Console.Error.WriteLine("  MeqScanner.exe --analyze 192.168.1.0/24");
                    Environment.Exit(1);
                }
            }
            Console.WriteLine("Analyzing: " + spec);
            Console.WriteLine();
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                Action<string> progress = delegate(string m) { if (m != null) Console.Error.WriteLine("[meqscanner] " + m); };
                List<Device> devices = Scanner.Scan(spec, progress, CancellationToken.None);
                Scanner.DeepScan(devices, progress, CancellationToken.None);
                List<PortScan.Target> udpTargets = PortScan.ParseSpec("ntp,dns,ssdp,snmp");
                var ips = new List<string>();
                foreach (Device d in devices) ips.Add(d.Ip);
                List<PortScan.Finding> findings = ips.Count > 0
                    ? PortScan.HuntMany(ips, udpTargets, progress, CancellationToken.None)
                    : new List<PortScan.Finding>();
                sw.Stop();
                Console.WriteLine(NetworkAssistant.Analyze(spec, devices, findings));
                Console.WriteLine();
                Console.WriteLine("(scan + deep + hunt took " + sw.Elapsed.TotalSeconds.ToString("0.0") + "s)");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                Environment.Exit(1);
            }
        }

        static List<string> AutoTargets()
        {
            var targets = Scanner.DetectTargets();
            foreach (string r in Scanner.DiscoverRoutedSubnets())
                if (!targets.Contains(r)) targets.Add(r);
            return targets;
        }

        static void RunRoutes()
        {
            Console.WriteLine("Link subnets (from network adapters):");
            var d = Scanner.DetectTargets();
            foreach (string s in d) Console.WriteLine("  " + s);
            if (d.Count == 0) Console.WriteLine("  (none)");
            Console.WriteLine();
            Console.WriteLine("Subnets in route table (incl. static/VLAN routes):");
            var r = Scanner.DiscoverRoutedSubnets();
            foreach (string s in r) Console.WriteLine("  " + s);
            if (r.Count == 0) Console.WriteLine("  (none)");
        }

        static void WatchOnce(string spec)
        {
            HashSet<string> targets = Watcher.ResolveTargets(spec);
            string outp = Scanner.RunCommand("netstat.exe", "-ano");
            var rows = Watcher.Parse(outp);
            var shown = rows.Where(r => Watcher.Matches(r, targets)).ToList();
            Console.WriteLine("{0,-5}{1,-26}{2,-26}{3,-14}{4}", "PROTO", "LOCAL", "REMOTE", "STATE", "PROCESS");
            Console.WriteLine(new string('-', 92));
            foreach (Watcher.Row r in shown)
                Console.WriteLine("{0,-5}{1,-26}{2,-26}{3,-14}{4}", r.Proto, r.Local, r.Remote, r.State, Watcher.ProcName(r.Pid));
            Console.WriteLine();
            Console.WriteLine(shown.Count + " connection(s)" + (targets.Count > 0 ? " involving " + spec : " (all)"));
        }

        static void RunHunt(string net, string ports)
        {
            try
            {
                if (net == null || net.Trim().Length == 0)
                {
                    var detected = AutoTargets();
                    net = string.Join(",", detected.ToArray());
                    if (net.Trim().Length == 0)
                    {
                        Console.Error.WriteLine("No networks detected. Specify targets, e.g.:");
                        Console.Error.WriteLine("  MeqScanner.exe --hunt 192.168.1.0/24 ntp");
                        Environment.Exit(1);
                    }
                }
                if (ports == null || ports.Trim().Length == 0) ports = "common";
                List<PortScan.Target> specs = PortScan.ParseSpec(ports);
                List<string> hosts = Scanner.ExpandTargets(net);
                Console.WriteLine("Hunting " + specs.Count + " port spec(s) on " + hosts.Count + " host(s): " + ports);
                Console.WriteLine();
                Stopwatch sw = Stopwatch.StartNew();
                List<PortScan.Finding> results = PortScan.HuntMany(hosts, specs,
                    delegate(string m) { if (m != null) Console.Error.WriteLine(m); },
                    CancellationToken.None);
                sw.Stop();
                Console.WriteLine("{0,-16}{1,-7}{2,-6}{3,-14}{4}", "IP", "PORT", "PROTO", "SERVICE", "RESULT / INFO");
                Console.WriteLine(new string('-', 100));
                foreach (PortScan.Finding f in results)
                    Console.WriteLine("{0,-16}{1,-7}{2,-6}{3,-14}{4}",
                        f.Ip, f.Port, f.Udp ? "udp" : "tcp", f.Service,
                        f.State + (f.Info.Length > 0 ? " - " + f.Info : ""));
                Console.WriteLine();
                Console.WriteLine(results.Count + " result(s) in " + sw.Elapsed.TotalSeconds.ToString("0.0") + "s.");
                Console.WriteLine("(Silence = no response. UDP 'open' means the service answered a probe.)");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                Environment.Exit(1);
            }
        }

        static void RunDiscover(int secs)
        {
            object lk = new object();
            Console.WriteLine("Discovery: SSDP M-SEARCH + mDNS queries sent, listening " + secs + "s...");
            NetworkActivity.Discover(secs, delegate(NetworkActivity.Event ev)
            {
                lock (lk)
                    Console.WriteLine("{0:HH:mm:ss}  {1,-16} {2,-6} {3}", ev.Time, ev.Source, ev.Proto, ev.Details);
            });
            Console.WriteLine("Done.");
        }

        static void RunListen(int secs)
        {
            object lk = new object();
            Console.WriteLine("Listening for device announcements (mDNS/SSDP/LLMNR) for " + secs + "s...");
            var handles = NetworkActivity.Start(new List<string> { "mDNS", "SSDP", "LLMNR" },
                delegate(NetworkActivity.Event ev)
                {
                    lock (lk)
                        Console.WriteLine("{0:HH:mm:ss}  {1,-16} {2,-6} {3}", ev.Time, ev.Source, ev.Proto, ev.Details);
                });
            foreach (NetworkActivity.ListenerHandle h in handles)
                if (!h.Started && h.Error.Length > 0) Console.Error.WriteLine("(note: " + h.Error + ")");
            Console.CancelKeyPress += delegate { NetworkActivity.StopAll(handles); };
            Thread.Sleep(secs * 1000);
            NetworkActivity.StopAll(handles);
            Console.WriteLine("Done.");
        }

        // Offline validation of the protocol parsers/builders - no network needed.
        static void SelfTest()
        {
            int pass = 0, fail = 0;
            Action<string, bool> check = delegate(string name, bool ok)
            {
                if (ok) { pass++; Console.WriteLine("PASS  " + name); }
                else { fail++; Console.WriteLine("FAIL  " + name); }
            };

            // 1. DNS query build + parse round-trip
            try
            {
                byte[] q = NetworkActivity.BuildQuery("probe.", 1, 1);
                string question; List<string> answers;
                NetworkActivity.ParseDnsMessage(q, out question, out answers);
                check("dns query round-trip", question.Contains("probe") && question.Contains("A"));
            }
            catch (Exception ex) { check("dns query round-trip (" + ex.Message + ")", false); }

            // 2. DNS response with A record + compression pointer
            try
            {
                byte[] pkt = new byte[]
                {
                    0x12, 0x34,
                    0x81, 0x80,
                    0x00, 0x01,
                    0x00, 0x01,
                    0x00, 0x00, 0x00, 0x00,
                    0x04, (byte)'t', (byte)'e', (byte)'s', (byte)'t', 0x00,
                    0x00, 0x01,
                    0x00, 0x01,
                    0xC0, 0x0C,
                    0x00, 0x01,
                    0x00, 0x01,
                    0x00, 0x00, 0x00, 0x3C,
                    0x00, 0x04,
                    0x01, 0x02, 0x03, 0x04
                };
                string question; List<string> answers;
                NetworkActivity.ParseDnsMessage(pkt, out question, out answers);
                bool ok = answers.Count == 1 && answers[0].Contains("1.2.3.4") && answers[0].Contains("test");
                check("dns response parse (A + compression)", ok);
            }
            catch (Exception ex) { check("dns response parse (" + ex.Message + ")", false); }

            // 3. SSDP summary
            try
            {
                string txt = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
                             "NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
                             "NTS: ssdp:alive\r\nSERVER: Linux/3.14, UPnP/1.0, MiniUPnPd/2.0\r\n\r\n";
                string s = NetworkActivity.SummarizeSsdp(txt);
                check("ssdp summary", s.Contains("InternetGatewayDevice") && s.Contains("alive") && s.Contains("MiniUPnP"));
            }
            catch (Exception ex) { check("ssdp summary (" + ex.Message + ")", false); }

            // 4. NTP reply parse (stratum)
            try
            {
                byte[] r = new byte[48];
                r[0] = 0x1C; // LI=0 VN=3 mode=4 (server)
                r[1] = 3;    // stratum 3
                r[12] = 9; r[13] = 9; r[14] = 9; r[15] = 9;
                string info = PortScan.ParseNtpReply(r);
                check("ntp parse (stratum 3)", info != null && info.Contains("stratum 3") && info.Contains("9.9.9.9"));
            }
            catch (Exception ex) { check("ntp parse (" + ex.Message + ")", false); }

            // 5. SNMP packet structure (TLV length consistency)
            try
            {
                byte[] p = PortScan.BuildSnmpGetPublic();
                bool ok = p.Length > 4 && p[0] == 0x30;
                if (ok)
                {
                    int len = p[1];
                    if (len < 128) ok = (2 + len) == p.Length;
                    else
                    {
                        int nb = len & 0x7F;
                        int actual = 0;
                        for (int i = 0; i < nb; i++) actual = (actual << 8) | p[2 + i];
                        ok = (2 + nb + actual) == p.Length;
                    }
                }
                check("snmp packet structure", ok);
            }
            catch (Exception ex) { check("snmp packet (" + ex.Message + ")", false); }

            // 6. NetBIOS name decode
            try
            {
                byte[] name16 = new byte[16];
                name16[0] = (byte)'T'; name16[1] = (byte)'E'; name16[2] = (byte)'S'; name16[3] = (byte)'T';
                for (int i = 4; i < 15; i++) name16[i] = 0x20;
                name16[15] = 0x00;
                var enc = new List<byte>();
                foreach (byte b in name16)
                {
                    enc.Add((byte)(((b >> 4) & 0x0F) + 0x41));
                    enc.Add((byte)((b & 0x0F) + 0x41));
                }
                var pkt = new List<byte>();
                pkt.AddRange(new byte[] { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });
                pkt.Add((byte)enc.Count);
                pkt.AddRange(enc.ToArray());
                string s = NetworkActivity.SummarizeNetbios(pkt.ToArray());
                check("netbios decode", s.Contains("TEST"));
            }
            catch (Exception ex) { check("netbios decode (" + ex.Message + ")", false); }

            // 7. Port spec parsing
            try
            {
                List<PortScan.Target> specs = PortScan.ParseSpec("ntp,udp/53,80,8000-8002");
                bool ok = specs.Count == 6;
                foreach (PortScan.Target t in specs)
                {
                    if (t.Port == 123 && !t.Udp) ok = false;
                    if (t.Port == 53 && !t.Udp) ok = false;
                    if (t.Port == 8001 && t.Udp) ok = false;
                }
                check("port spec parse", ok);
            }
            catch (Exception ex) { check("port spec parse (" + ex.Message + ")", false); }

            // 8. LocalLlm: extract an Ollama /api/generate "response" (escapes)
            try
            {
                string resp = "{\"model\":\"llama3.2\",\"response\":\"Line one\\nLine \\\"two\\\": OK\",\"done\":true}";
                string ans = AiClient.JsonStringValue(resp, "response");
                bool ok = ans != null && ans.Contains("Line one") && ans.Contains("Line \"two\": OK") && ans.Contains("\n");
                check("llm json response parse", ok);
            }
            catch (Exception ex) { check("llm json response parse (" + ex.Message + ")", false); }

            // 9. LocalLlm: model name extraction + JSON escaping round-trip
            try
            {
                string tags = "{\"models\":[{\"name\":\"mistral:7b\",\"size\":123},{\"name\":\"phi3\",\"size\":456}]}";
                string model = AiClient.JsonStringValue(tags, "name");
                string esc = AiClient.JsonEscape("say \"hi\"\nnext\\back");
                bool ok = model == "mistral:7b" && esc.Contains("\\\"hi\\\"") && esc.Contains("\\n") && esc.Contains("\\\\back");
                check("llm model + json escape", ok);
            }
            catch (Exception ex) { check("llm model + json escape (" + ex.Message + ")", false); }

            // 10. AiClient: extract ALL model ids/names from a list payload
            try
            {
                string openaiList = "{\"object\":\"list\",\"data\":[{\"id\":\"llama3.2\"},{\"id\":\"mistral:7b\"},{\"id\":\"phi3\"}]}";
                List<string> ids = AiClient.JsonStringValues(openaiList, "id");
                string ollamaList = "{\"models\":[{\"name\":\"llama3.2:latest\"},{\"name\":\"phi3:mini\"}]}";
                List<string> names = AiClient.JsonStringValues(ollamaList, "name");
                bool ok = ids.Count == 3 && ids[0] == "llama3.2" && ids[2] == "phi3"
                       && names.Count == 2 && names[1] == "phi3:mini";
                check("llm model list parse", ok);
            }
            catch (Exception ex) { check("llm model list parse (" + ex.Message + ")", false); }

            // 11. device icons: every glyph type renders some marks
            try
            {
                bool ok = true;
                foreach (DeviceType t in Enum.GetValues(typeof(DeviceType)))
                {
                    using (Bitmap bmp = new Bitmap(16, 16))
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.Clear(Color.Black);
                        DeviceIcons.Draw(g, t, new Rectangle(0, 0, 16, 16), Color.White);
                        int n = 0;
                        for (int y = 0; y < 16; y++)
                            for (int x = 0; x < 16; x++)
                                if (bmp.GetPixel(x, y).R > 100) n++;
                        if (n < 3) ok = false;
                    }
                }
                check("device icons render", ok);
            }
            catch (Exception ex) { check("device icons render (" + ex.Message + ")", false); }

            // 12. IPv6 neighbor-cache parser (synthetic netsh output)
            try
            {
                string sample =
                    "Interface 12: Ethernet\r\n" +
                    "\r\n" +
                    "Internet Address                              Physical Address   Type\r\n" +
                    "--------------------------------------------  -----------------  -----------\r\n" +
                    "fe80::d0a3:1eff:fe4e:1234    00-11-22-33-44-55    Reachable\r\n" +
                    "2001:db8::abcd               00-11-22-33-44-55    Reachable\r\n" +
                    "ff02::c                                             Permanent\r\n" +
                    "::1                                                      Permanent\r\n";
                List<Scanner.NeighborEntry> nb = Scanner.ParseNeighborCache(sample);
                bool ok = nb.Count == 4;
                foreach (Scanner.NeighborEntry e in nb)
                {
                    if (e.Ip == "fe80::d0a3:1eff:fe4e:1234" && e.Mac != "00:11:22:33:44:55") ok = false;
                    if (e.Ip == "2001:db8::abcd" && e.Mac != "00:11:22:33:44:55") ok = false;
                    if (e.Ip == "ff02::c" && e.Mac.Length > 0) ok = false;
                }
                check("ipv6 neighbor parser", ok);
            }
            catch (Exception ex) { check("ipv6 neighbor parser (" + ex.Message + ")", false); }

            // 13. click-to-sort cell comparison
            try
            {
                bool ok = Scanner.CompareCell("IP Address", "192.168.7.2", "192.168.7.10") < 0
                       && Scanner.CompareCell("IP Address", "192.168.7.10", "192.168.7.2") > 0
                       && Scanner.CompareCell("Open Ports", "9", "100") < 0
                       && Scanner.CompareCell("Device Name", "alpha", "beta") < 0;
                check("column-sort compare", ok);
            }
            catch (Exception ex) { check("column-sort compare (" + ex.Message + ")", false); }

            // 14. Wake-on-LAN magic packet structure
            try
            {
                byte[] p = Scanner.BuildMagicPacket("00:11:22:33:44:55");
                bool ok = p != null && p.Length == 102;
                if (ok)
                {
                    for (int i = 0; i < 6; i++) if (p[i] != 0xFF) ok = false;
                    byte[] mac = new byte[] { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
                    for (int r = 0; r < 16 && ok; r++)
                        for (int i = 0; i < 6; i++)
                            if (p[6 + r * 6 + i] != mac[i]) ok = false;
                }
                check("wol magic packet", ok);
            }
            catch (Exception ex) { check("wol magic packet (" + ex.Message + ")", false); }

            // 15. device classification used by the Show: filter
            try
            {
                Device gw = new Device(); gw.Ip = "192.168.7.1"; gw.Note = "Gateway";
                Device win = new Device(); win.Ip = "192.168.7.50"; win.Os = "Windows-like (TTL 128)";
                Device prn = new Device(); prn.Ip = "192.168.7.30"; prn.Ports = "9100,631";
                Device ph = new Device(); ph.Ip = "192.168.7.40"; ph.Name = "iPhone";
                Device srv = new Device(); srv.Ip = "192.168.7.60"; srv.Name = "synology-nas";
                Device unk = new Device(); unk.Ip = "192.168.7.99";
                bool ok = DeviceIcons.Classify(gw) == DeviceType.Router
                       && DeviceIcons.Classify(win) == DeviceType.Desktop
                       && DeviceIcons.Classify(prn) == DeviceType.Printer
                       && DeviceIcons.Classify(ph) == DeviceType.Phone
                       && DeviceIcons.Classify(srv) == DeviceType.Server
                       && DeviceIcons.Classify(unk) == DeviceType.Unknown;
                check("device classify for Show filter", ok);
            }
            catch (Exception ex) { check("device classify for Show filter (" + ex.Message + ")", false); }

            Console.WriteLine();
            Console.WriteLine(pass + " passed, " + fail + " failed.");
            if (fail > 0) Environment.Exit(1);
        }

        static void RunConsole(string spec, bool deep)
        {
            if (spec == null || spec.Trim().Length == 0)
            {
                var detected = AutoTargets();
                spec = string.Join(",", detected.ToArray());
                if (spec.Trim().Length == 0)
                {
                    Console.Error.WriteLine("No networks detected. Specify targets, e.g.:");
                    Console.Error.WriteLine("  MeqScanner.exe 192.168.1.0/24");
                    Environment.Exit(1);
                }
            }

            Console.WriteLine("Scanning: " + spec);
            Console.WriteLine();
            Stopwatch sw = Stopwatch.StartNew();
            try
            {
                Action<string> progress = delegate(string m) { if (m != null) Console.Error.WriteLine(m); };
                List<Device> devices = Scanner.Scan(spec, progress, CancellationToken.None);
                if (deep) Scanner.DeepScan(devices, progress, CancellationToken.None);
                sw.Stop();

                if (deep)
                {
                    Console.WriteLine("{0,-16}{1,-24}{2,-18}{3,-22}{4,-44}{5}", "IP Address", "Device Name", "MAC Address", "Ports", "OS (guess)", "Notes");
                    Console.WriteLine(new string('-', 130));
                    foreach (Device d in devices)
                        Console.WriteLine("{0,-16}{1,-24}{2,-18}{3,-22}{4,-44}{5}",
                            d.Ip, Scanner.Trunc(d.Name, 24), d.Mac, Scanner.Trunc(d.Ports, 22), Scanner.Trunc(d.Os, 44), d.Note);
                }
                else
                {
                    Console.WriteLine("{0,-16}{1,-34}{2,-19}{3}", "IP Address", "Device Name", "MAC Address", "Notes");
                    Console.WriteLine(new string('-', 88));
                    foreach (Device d in devices)
                        Console.WriteLine("{0,-16}{1,-34}{2,-19}{3}", d.Ip, Scanner.Trunc(d.Name, 34), d.Mac, d.Note);
                }
                Console.WriteLine();
                Console.WriteLine(devices.Count + (devices.Count == 1 ? " device" : " devices") + " found in " + sw.Elapsed.TotalSeconds.ToString("0.0") + "s.");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                Environment.Exit(1);
            }
        }

        static void PrintHelp()
        {
            Console.WriteLine("MeqScanner - tiny network scanner");
            Console.WriteLine();
            Console.WriteLine("Usage:");
            Console.WriteLine("  MeqScanner.exe                       open the scanner window");
            Console.WriteLine("  MeqScanner.exe --scan [targets]      scan from the console");
            Console.WriteLine("  MeqScanner.exe --scan --deep [..]    add open ports + OS hints");
            Console.WriteLine("  MeqScanner.exe <targets>             scan from the console");
            Console.WriteLine("  MeqScanner.exe --routes              list detected + routed subnets");
            Console.WriteLine("  MeqScanner.exe --watch-once [ip|mac] one snapshot of connections");
            Console.WriteLine("  MeqScanner.exe --hunt [net] [ports]  aggressive port/service hunt");
            Console.WriteLine("  MeqScanner.exe --discover [secs]     SSDP + mDNS discovery, print replies");
            Console.WriteLine("  MeqScanner.exe --listen [secs]       passive mDNS/SSDP/LLMNR listening");
            Console.WriteLine("  MeqScanner.exe --analyze [targets]    full scan+deep+hunt analyst report");
            Console.WriteLine("  MeqScanner.exe --ai-test [question]   test the configured AI endpoint");
            Console.WriteLine("  MeqScanner.exe --selftest            offline parser self-tests");
            Console.WriteLine();
            Console.WriteLine("Hunt port specs: service names (ntp dns ssdp snmp http rdp smb ssh),");
            Console.WriteLine("  numbers (80), ranges (8000-8100), udp/123 or 123/udp, presets");
            Console.WriteLine("  (common, 1-1024). Example: --hunt 192.168.1.0/24 ntp,udp/53,8000-8100");
            Console.WriteLine();
            Console.WriteLine("Targets (comma-separated):");
            Console.WriteLine("  192.168.1.0/24        whole subnet (CIDR)");
            Console.WriteLine("  192.168.1.1-254       range of last octets");
            Console.WriteLine("  10.0.0.1-10.0.0.50    full IP range");
            Console.WriteLine("  192.168.1.77          single host");
            Console.WriteLine();
            Console.WriteLine("With no targets, all detected local networks (plus route-table");
            Console.WriteLine("subnets) are scanned.");
        }

        static void HideOwnConsole()
        {
            try
            {
                uint[] p = new uint[2];
                uint n = GetConsoleProcessList(p, 2);
                if (n == 1) // we own this console (double-click launch) -> hide it
                {
                    IntPtr h = GetConsoleWindow();
                    if (h != IntPtr.Zero) ShowWindow(h, 0); // SW_HIDE
                }
            }
            catch { }
        }
    }
}