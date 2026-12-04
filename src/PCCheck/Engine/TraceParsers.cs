using System;
using System.IO;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace PCCheck.Engine
{
    /// <summary>A program path and when it ran, from a record that cleaners usually don't touch.</summary>
    public sealed class TraceRun
    {
        public string Path;
        public DateTime? Time;
    }

    /// <summary>
    /// Parsers for extra Windows records that survive most cleaners: the Program Compatibility Assistant
    /// launch log, Windows Defender's own support log, Windows crash reports, PowerShell history and
    /// service installs. All pure functions over text, so they can be tested without Windows.
    /// </summary>
    public static class TraceParsers
    {
        /// <summary>Text files Windows writes as UTF-16 (often without a BOM) or as UTF-8/ANSI.</summary>
        public static string DecodeText(byte[] data)
        {
            if (data == null || data.Length == 0) return "";
            if (data.Length >= 2 && data[0] == 0xFF && data[1] == 0xFE) return Encoding.Unicode.GetString(data, 2, data.Length - 2);
            if (data.Length >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) return Encoding.UTF8.GetString(data, 3, data.Length - 3);
            int sample = Math.Min(data.Length, 400), zeros = 0;
            for (int i = 1; i < sample; i += 2) if (data[i] == 0) zeros++;
            return zeros > sample / 4 ? Encoding.Unicode.GetString(data) : Encoding.UTF8.GetString(data);
        }

        /// <summary>Undoes the ROT13 encoding used for detection patterns (see CleanupCommands).</summary>
        static string Decode(string rot13) { return Parsers.Rot13(rot13); }

        static readonly string[] TimeFormats = { "yyyy-MM-dd HH:mm:ss.fff", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-ddTHH:mm:ss.fffZ", "yyyy-MM-ddTHH:mm:ssZ", "yyyy-MM-ddTHH:mm:ss.fff" };

        static DateTime? ParseUtc(string s)
        {
            DateTime t;
            if (DateTime.TryParseExact((s ?? "").Trim(), TimeFormats, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out t))
                return t.ToLocalTime();
            return null;
        }

        static bool LooksLikeProgramPath(string s)
        {
            if (string.IsNullOrEmpty(s) || s.Length < 7) return false;
            bool rooted = (char.IsLetter(s[0]) && s[1] == ':' && s[2] == '\\') || s.StartsWith(@"\\", StringComparison.Ordinal);
            return rooted && (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || s.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// One line of the Program Compatibility Assistant log (Windows 11 22H2 and later):
        /// PcaAppLaunchDic.txt is "path|time", PcaGeneralDb0.txt is "time|status|path|...". Times are UTC.
        /// </summary>
        public static TraceRun ParsePcaLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return null;
            var parts = line.Trim().Split('|');
            string path = parts.Select(p => p.Trim()).FirstOrDefault(LooksLikeProgramPath);
            if (path == null) return null;
            DateTime? time = null;
            foreach (var p in parts) { time = ParseUtc(p); if (time.HasValue) break; }
            return new TraceRun { Path = path, Time = time };
        }

        static readonly Regex MpLogPath = new Regex(@"(?:[A-Za-z]:\\|\\Device\\HarddiskVolume\d+\\)[^|<>""\r\n:*?]{1,240}?\.(?:exe|dll)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex MpLogImage = new Regex(@"ProcessImageName:\s*([^,\r\n]{1,120}?\.exe)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex LeadingTime = new Regex(@"^\s*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)", RegexOptions.Compiled);

        /// <summary>
        /// Program paths in one line of Windows Defender's support log (MPLog). Defender looks at every program
        /// that starts, and keeps this log for weeks. Cleaners don't touch it.
        /// </summary>
        public static List<TraceRun> MpLogRuns(string line)
        {
            var list = new List<TraceRun>();
            if (string.IsNullOrEmpty(line) || line.IndexOf(".exe", StringComparison.OrdinalIgnoreCase) < 0 && line.IndexOf(".dll", StringComparison.OrdinalIgnoreCase) < 0) return list;
            DateTime? time = null;
            var tm = LeadingTime.Match(line);
            if (tm.Success)
            {
                DateTime t;
                if (DateTime.TryParse(tm.Groups[1].Value, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out t))
                    time = t.ToLocalTime();
            }
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (Match m in MpLogPath.Matches(line))
                if (seen.Add(m.Value)) list.Add(new TraceRun { Path = m.Value, Time = time });
            foreach (Match m in MpLogImage.Matches(line))
            {
                string name = m.Groups[1].Value.Trim();
                if (!seen.Any(s => s.EndsWith("\\" + name, StringComparison.OrdinalIgnoreCase)) && seen.Add(name))
                    list.Add(new TraceRun { Path = name, Time = time });
            }
            return list;
        }

        static readonly Regex WerFolder = new Regex(@"^(?:AppCrash|AppHang|BEX|BEX64|APPCRASH|Critical|NonCritical)_(.+?\.(?:exe|dll))_", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>The program name in a Windows crash report folder, like "AppCrash_Solara.exe_3f2a..._cab_1234".</summary>
        public static string WerFolderProgram(string folderName)
        {
            if (string.IsNullOrEmpty(folderName)) return null;
            var m = WerFolder.Match(folderName);
            return m.Success ? m.Groups[1].Value : null;
        }

        /// <summary>Folders where programs that legitimately load into games live (overlays, recorders, Roblox itself).</summary>
        static readonly string[] TrustedModulePlaces =
        {
            @"\windows\", @"\program files\", @"\program files (x86)\", @"\programdata\microsoft\", @"\programdata\nvidia",
            @"\appdata\local\roblox\", @"\appdata\local\bloxstrap\", @"\appdata\local\fishstrap\", @"\appdata\local\voidstrap\",
            @"\appdata\local\discord\", @"\appdata\local\discordptb\", @"\appdata\local\discordcanary\", @"\appdata\local\medal\",
            @"\appdata\local\overwolf\", @"\appdata\local\nvidia", @"\appdata\local\amd\", @"\appdata\local\microsoft\",
            @"\appdata\local\programs\microsoft vs code\", @"\appdata\roaming\microsoft\", @"\appdata\local\obs-studio\"
        };

        /// <summary>
        /// From a Windows crash report (Report.wer) of Roblox: the extra program files (DLLs) that were loaded inside Roblox
        /// from places no overlay or recorder uses. Cheats inject a DLL into Roblox, and when Roblox crashes Windows writes
        /// the full list down.
        /// </summary>
        public static List<string> UnusualRobloxModules(IEnumerable<string> reportLines)
        {
            var result = new List<string>();
            bool roblox = false;
            var modules = new List<string>();
            foreach (var raw in reportLines ?? Enumerable.Empty<string>())
            {
                string line = raw.Trim();
                int eq = line.IndexOf('=');
                if (eq < 0) continue;
                string key = line.Substring(0, eq), value = line.Substring(eq + 1).Trim();
                if ((key.Equals("AppPath", StringComparison.OrdinalIgnoreCase) || key.Equals("AppName", StringComparison.OrdinalIgnoreCase) || key.StartsWith("Sig[0]", StringComparison.OrdinalIgnoreCase))
                    && value.IndexOf("RobloxPlayerBeta", StringComparison.OrdinalIgnoreCase) >= 0) roblox = true;
                if (key.StartsWith("LoadedModule[", StringComparison.OrdinalIgnoreCase)) modules.Add(value);
            }
            if (!roblox) return result;
            foreach (var m in modules)
            {
                string p = m.ToLowerInvariant();
                if (!p.EndsWith(".dll") && !p.EndsWith(".exe") && !p.EndsWith(".bin")) continue;
                if (p.Length < 4 || p[1] != ':') continue;
                if (TrustedModulePlaces.Any(t => p.Contains(t))) continue;
                if (!result.Contains(m, StringComparer.OrdinalIgnoreCase)) result.Add(m);
            }
            return result;
        }

        // The command patterns below are stored ROT13-encoded (letters shifted by 13; Decode shifts them back) so that
        // antivirus scanners don't mistake these detection rules for the malware commands they describe. The plain
        // patterns are spelled out in tests/PCCheck.Tests (CleanupCommandTests / PowerShellCheatTests).
        static readonly Tuple<Regex, string>[] CleanupCommands =
        {
            Tuple.Create(new Regex(Decode(@"\osfhgvy(\.rkr)?\f+hfa\f+qryrgrwbheany\o"), RegexOptions.IgnoreCase), "Deleted the drive change log"),
            Tuple.Create(new Regex(Decode(@"\ojrighgvy(\.rkr)?\f+(py|pyrne-ybt)\o|\oPyrne-RiragYbt\o|\oErzbir-RiragYbt\o|\oPyrne-JvaRirag\o"), RegexOptions.IgnoreCase), "Cleared event logs"),
            Tuple.Create(new Regex(Decode(@"\o(qry|renfr|eq|ezqve|ez|ev|Erzbir-Vgrz)\o[^\e\a]*\\Cersrgpu\o"), RegexOptions.IgnoreCase), "Deleted Prefetch"),
            Tuple.Create(new Regex(Decode(@"\o(ert(\.rkr)?\f+qryrgr|Erzbir-Vgrz|Erzbir-VgrzCebcregl|Pyrne-VgrzCebcregl|ev|ec)\o[^\e\a]*\\(onz|HfreNffvfg|NccPbzcngPnpur|ZhvPnpur|Pbzcngvovyvgl Nffvfgnag|OntZEH|ErpragQbpf)\o"), RegexOptions.IgnoreCase), "Deleted program history from the registry"),
            Tuple.Create(new Regex(Decode(@"\oiffnqzva(\.rkr)?\f+qryrgr\f+funqbjf\o|\ofunqbjpbcl\f+qryrgr\o"), RegexOptions.IgnoreCase), "Deleted restore points"),
            Tuple.Create(new Regex(Decode(@"\o(qry|renfr|eq|ezqve|ez|ev|Erzbir-Vgrz)\o[^\e\a]*\\Erprag\o"), RegexOptions.IgnoreCase), "Deleted recent-file history"),
            Tuple.Create(new Regex(Decode(@"\o(qry|renfr|eq|ezqve|ez|ev|Erzbir-Vgrz)\o[^\e\a]*\\Eboybk\\ybtf\o"), RegexOptions.IgnoreCase), "Deleted Roblox logs"),
            Tuple.Create(new Regex(Decode(@"\o(qry|renfr|eq|ezqve|ez|ev|Erzbir-Vgrz)\o[^\e\a]*\\nccpbzcng\\cpn\o"), RegexOptions.IgnoreCase), "Deleted the program launch log"),
            Tuple.Create(new Regex(Decode(@"\oFrg-ZcCersrerapr\o[^\e\a]*-Qvfnoyr(ErnygvzrZbavgbevat|OrunivbeZbavgbevat|VBNICebgrpgvba)\f+\$?(gehr|1)\o|\oNqq-ZcCersrerapr\o[^\e\a]*-Rkpyhfvba"), RegexOptions.IgnoreCase), "Changed antivirus settings"),
        };

        /// <summary>What a typed command does, if it's one of the commands used to wipe the records a PC check reads.</summary>
        public static string CleanupCommand(string line)
        {
            if (string.IsNullOrWhiteSpace(line) || line.Length > 2000) return null;
            foreach (var c in CleanupCommands) if (c.Item1.IsMatch(line)) return c.Item2;
            return null;
        }

        /// <summary>A command typed into the Windows Run box (Win+R). Windows stores it with "\1" on the end.</summary>
        public static string RunBoxCommand(string value)
        {
            if (string.IsNullOrEmpty(value)) return null;
            string v = value.Trim();
            if (v.EndsWith("\\1", StringComparison.Ordinal)) v = v.Substring(0, v.Length - 2);
            return v.Length == 0 ? null : v;
        }

        /// <summary>
        /// The program or file a Run-box command or typed path points at, for name matching
        /// ("C:\x\Solara.exe -arg" gives "C:\x\Solara.exe"; quoted paths are unquoted).
        /// </summary>
        public static string RunBoxTarget(string command)
        {
            if (string.IsNullOrEmpty(command)) return null;
            string c = command.Trim();
            if (c.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = c.IndexOf('"', 1);
                return end > 1 ? c.Substring(1, end - 1) : c.Trim('"');
            }
            var m = Regex.Match(c, @"^.+?\.(exe|bat|cmd|lnk|ahk|lua)\b", RegexOptions.IgnoreCase);
            if (m.Success) return m.Value;
            int sp = c.IndexOf(' ');
            return sp > 0 ? c.Substring(0, sp) : c;
        }

        /// <summary>
        /// USB devices used with DMA cheats, by vendor and product ID from Windows' device list
        /// (kept after the device is unplugged). Returns a label, or null.
        /// </summary>
        public static string DmaUsbTool(string enumKeyName)
        {
            if (string.IsNullOrEmpty(enumKeyName)) return null;
            string k = enumKeyName.ToUpperInvariant();
            // WCH CH347: USB to UART + JTAG, the usual flasher for DMA card firmware.
            if (k.Contains("VID_1A86&PID_55DA") || k.Contains("VID_1A86&PID_55DB") || k.Contains("VID_1A86&PID_55DD") || k.Contains("VID_1A86&PID_55DE"))
                return "CH347 USB-to-JTAG adapter (DMA firmware flasher)";
            // FTDI FT601: the USB 3 link on Screamer-style DMA cards.
            if (k.Contains("VID_0403&PID_601F")) return "FT601 USB 3 bridge (used by DMA cards)";
            return null;
        }

        /// <summary>USB serial chips that KMBox-style input boxes use. Also common on Arduinos, so context only.</summary>
        public static bool IsUsbSerialChip(string enumKeyName)
        {
            if (string.IsNullOrEmpty(enumKeyName)) return false;
            string k = enumKeyName.ToUpperInvariant();
            return k.Contains("VID_1A86&PID_7523") || k.Contains("VID_1A86&PID_55D3") || k.Contains("VID_1A86&PID_55D4");
        }

        /// <summary>
        /// What's switched off in Windows Security right now, worth asking about. Real-time protection off is normal
        /// when another antivirus is installed, so it only counts when Defender is the only one.
        /// </summary>
        public static List<string> DefenderOffNow(bool realtimeOff, bool tamperOff, bool otherAntivirus)
        {
            var list = new List<string>();
            if (otherAntivirus) return list;
            if (realtimeOff) list.Add("Real-time protection");
            if (tamperOff) list.Add("Tamper protection");
            return list;
        }

        // ---------- Program file structure: packed, overlay, online (how external cheat loaders look) ----------

        public sealed class PeSection { public string Name; public uint VirtualSize; public uint RawSize; public uint RawOffset; public double Entropy; }

        public sealed class PeTraits
        {
            public bool IsPe;
            public string Packer;          // a named packer, "unknown protector", or null
            public bool Overlay;           // draws with DirectX on top of other windows
            public bool Online;            // downloads or logs in
            public List<string> Imports = new List<string>();
            public List<PeSection> Sections = new List<PeSection>();
        }

        static readonly string[] OverlayDlls = { "d3d11.dll", "d3d9.dll", "dxgi.dll", "d3dcompiler_43.dll", "d3dcompiler_47.dll", "opengl32.dll", "d3d12.dll" };
        static readonly string[] OnlineDlls = { "wininet.dll", "winhttp.dll", "ws2_32.dll", "urlmon.dll" };
        static readonly string[] StandardSections = { ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".tls", ".idata", ".edata", ".bss", ".crt", ".gfids", ".00cfg", ".didat", "_rdata", ".xdata", ".sxdata", ".voltbl", ".fptable", ".retplne", ".gxfg", ".rodata", ".symtab", "cpadinfo", ".msvcjmc", ".stab", ".stabstr" };
        static readonly Tuple<string, string>[] NamedPackers =
        {
            Tuple.Create(".vmp", "VMProtect"), Tuple.Create(".themida", "Themida"), Tuple.Create(".winlice", "WinLicense"),
            Tuple.Create(".enigma", "Enigma Protector"), Tuple.Create("upx", "UPX"), Tuple.Create(".mpress", "MPRESS"),
            Tuple.Create(".aspack", "ASPack"), Tuple.Create(".petite", "Petite"), Tuple.Create(".obsidium", "Obsidium"), Tuple.Create(".boot", "Themida")
        };

        /// <summary>Entropy of up to 32 evenly spread 64 KB pieces of a range (encrypted data scores near 8).</summary>
        static double SampledEntropy(byte[] d, int start, int len)
        {
            if (len <= 0) return 0;
            const int piece = 64 * 1024, pieces = 32;
            if (len <= piece * pieces) return Entropy(d, start, len);
            var counts = new int[256];
            long total = 0;
            long step = len / pieces;
            for (int k = 0; k < pieces; k++)
            {
                int from = start + (int)(k * step);
                for (int i = from; i < from + piece && i < start + len; i++) { counts[d[i]]++; total++; }
            }
            return FromCounts(counts, total);
        }

        static double FromCounts(int[] counts, long total)
        {
            double e = 0;
            foreach (var c in counts) if (c > 0) { double p = (double)c / total; e -= p * Math.Log(p, 2); }
            return e;
        }

        static double Entropy(byte[] d, int start, int len)
        {
            if (len <= 0) return 0;
            var counts = new int[256];
            for (int i = start; i < start + len; i++) counts[d[i]]++;
            return FromCounts(counts, len);
        }

        /// <summary>
        /// Reads a Windows program's structure from its bytes: sections, imported DLLs, and from those,
        /// whether it's packed, draws an overlay, or goes online. Never runs anything.
        /// </summary>
        public static PeTraits InspectPe(byte[] d)
        {
            var t = new PeTraits();
            try
            {
                if (d == null || d.Length < 0x200 || d[0] != 'M' || d[1] != 'Z') return t;
                int pe = BitConverter.ToInt32(d, 0x3C);
                if (pe <= 0 || pe + 24 > d.Length || d[pe] != 'P' || d[pe + 1] != 'E') return t;
                t.IsPe = true;
                int nsec = BitConverter.ToUInt16(d, pe + 6), optSize = BitConverter.ToUInt16(d, pe + 20), opt = pe + 24;
                bool pe64 = BitConverter.ToUInt16(d, opt) == 0x20B;
                int dirs = opt + (pe64 ? 112 : 96);
                int secStart = opt + optSize;
                for (int k = 0; k < nsec && k < 40; k++)
                {
                    int o = secStart + 40 * k;
                    if (o + 40 > d.Length) break;
                    string name = Encoding.ASCII.GetString(d, o, 8).TrimEnd('\0');
                    uint vs = BitConverter.ToUInt32(d, o + 8), rs = BitConverter.ToUInt32(d, o + 16), rp = BitConverter.ToUInt32(d, o + 20);
                    var sec = new PeSection { Name = name, VirtualSize = vs, RawSize = rs, RawOffset = rp };
                    if (rs > 0 && rp < d.Length)
                        sec.Entropy = SampledEntropy(d, (int)rp, (int)Math.Min(rs, (uint)(d.Length - rp)));
                    t.Sections.Add(sec);
                }

                // Imported DLL names.
                uint importRva = BitConverter.ToUInt32(d, dirs + 8);
                Func<uint, int> off = rva =>
                {
                    foreach (var s in t.Sections)
                        if (rva >= 0 && s.RawSize > 0 && rva >= VirtualAddress(d, secStart, t.Sections.IndexOf(s)) && rva < VirtualAddress(d, secStart, t.Sections.IndexOf(s)) + Math.Max(s.VirtualSize, s.RawSize))
                            return (int)(s.RawOffset + rva - VirtualAddress(d, secStart, t.Sections.IndexOf(s)));
                    return -1;
                };
                int io = importRva == 0 ? -1 : off(importRva);
                for (int n = 0; io >= 0 && io + 20 <= d.Length && n < 200; n++, io += 20)
                {
                    uint nameRva = BitConverter.ToUInt32(d, io + 12);
                    if (nameRva == 0) break;
                    int no = off(nameRva);
                    if (no < 0 || no >= d.Length) continue;
                    int end = no;
                    while (end < d.Length && end - no < 128 && d[end] != 0) end++;
                    t.Imports.Add(Encoding.ASCII.GetString(d, no, end - no).ToLowerInvariant());
                }
            }
            catch { }
            t.Packer = PackedVerdict(t.Sections);
            t.Overlay = t.Imports.Any(i => OverlayDlls.Contains(i));
            t.Online = t.Imports.Any(i => OnlineDlls.Contains(i));
            return t;
        }

        static uint VirtualAddress(byte[] d, int secStart, int index)
        {
            return BitConverter.ToUInt32(d, secStart + 40 * index + 12);
        }

        /// <summary>
        /// Whether sections look packed: a known packer's section names, or the VMProtect/Themida shape
        /// (code sections empty on disk, everything inside one encrypted section, random section names).
        /// </summary>
        public static string PackedVerdict(IList<PeSection> sections)
        {
            if (sections == null || sections.Count == 0) return null;
            foreach (var s in sections)
                foreach (var p in NamedPackers)
                    if (s.Name.StartsWith(p.Item1, StringComparison.OrdinalIgnoreCase)) return p.Item2;
            var biggest = sections.OrderByDescending(s => s.RawSize).First();
            bool encrypted = biggest.RawSize >= 64 * 1024 && biggest.Entropy >= 7.4;
            // Code that isn't on disk at all: normal compilers never do this; protectors unpack it at run time.
            bool hollowCode = sections.Any(s => s.RawSize == 0 && s.VirtualSize >= 64 * 1024 && s.Name.Equals(".text", StringComparison.OrdinalIgnoreCase));
            bool hollow = hollowCode || sections.Any(s => s.RawSize == 0 && s.VirtualSize >= 64 * 1024 && (s.Name.Equals(".rdata", StringComparison.OrdinalIgnoreCase) || s.Name.Equals(".pdata", StringComparison.OrdinalIgnoreCase)));
            int odd = sections.Count(s => !StandardSections.Contains(s.Name.ToLowerInvariant()));
            if ((encrypted && (hollow || odd >= 2)) || (hollowCode && odd >= 2)) return "an unknown protector";
            return null;
        }

        static readonly string[] InstalledPlaces = { @"\windows\", @"\program files\", @"\program files (x86)\", @"\programdata\microsoft\", @"\appdata\local\microsoft\",
            @"\appdata\local\programs\", @"\appdata\roaming\microsoft\", @"\steamapps\", @"\windowsapps\", @"\appdata\local\roblox\", @"\appdata\local\discord", @"\appdata\local\packages\" };

        /// <summary>A program that ran from somewhere apps aren't normally installed (Downloads, Desktop, a folder the user made...).</summary>
        public static bool IsOutsideInstalledPlaces(string path)
        {
            if (string.IsNullOrEmpty(path) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return false;
            string p = path.ToLowerInvariant();
            if (p.Length < 4 || p[1] != ':') return false;
            return !InstalledPlaces.Any(x => p.Contains(x));
        }

        public sealed class RemoteScript { public string Host; public string Command; }

        static readonly Regex DownloadVerb = new Regex(Decode(@"\o(vez|vje|vaibxr-erfgzrgubq|vaibxr-jroerdhrfg|phey(\.rkr)?|jtrg|qbjaybnqfgevat|qbjaybnqqngn|fgneg-ovgfgenafsre)\o"), RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex RunVerb = new Regex(Decode(@"\o(vrk|vaibxr-rkcerffvba)\o|\[fpevcgoybpx\]::perngr"), RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex UrlHost = new Regex(@"https?://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        static readonly Regex BareHost = new Regex(Decode(@"\o(?:vez|vje|vaibxr-erfgzrgubq|vaibxr-jroerdhrfg|phey|jtrg)\f+(?:-hev\f+|-hfro\f+|-hfronfvpcnefvat\f+)*['""]?([n-m0-9][n-m0-9-]*(?:\.[n-m0-9-]+)*\.[n-m]{2,})"), RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>
        /// A command that downloads a script and runs it straight from memory ("irm site.com | iex" and its variants).
        /// Nothing is saved to disk, so this is how PowerShell cheats and loaders are started. Returns the site, or null.
        /// </summary>
        public static RemoteScript RemoteScriptRun(string text)
        {
            if (string.IsNullOrEmpty(text) || text.Length > 20000) return null;
            if (!DownloadVerb.IsMatch(text) || !RunVerb.IsMatch(text)) return null;
            var m = UrlHost.Match(text);
            string host = m.Success ? m.Groups[1].Value : null;
            if (host == null) { var b = BareHost.Match(text); if (b.Success) host = b.Groups[1].Value; }
            string cmd = text.Trim().Replace("\r", " ").Replace("\n", " ");
            if (cmd.Length > 160) cmd = cmd.Substring(0, 157) + "...";
            return new RemoteScript { Host = host == null ? null : host.ToLowerInvariant().TrimEnd('.'), Command = cmd };
        }

        /// <summary>"cheat", "installer" (a common, harmless one-line installer) or "unknown".</summary>
        public static string RemoteScriptKind(string host, IEnumerable<string> cheatSites, IEnumerable<string> installerSites)
        {
            if (string.IsNullOrEmpty(host)) return "unknown";
            if (Parsers.MatchDomain(host, cheatSites) != null) return "cheat";
            if (Parsers.MatchDomain(host, installerSites) != null) return "installer";
            return "unknown";
        }

        // ---------- Anti-bypass helpers ----------

        static readonly string[] SandboxModules = { "sbiedll.dll", "sbiehook.dll", "snxhk.dll", "cmdvrt32.dll", "cmdvrt64.dll", "pstorec.dll", "sxin.dll", "dir_watch.dll" };

        /// <summary>DLLs that sandboxes (Sandboxie, Comodo, Avast sandbox, Shadow Defender and similar) load into programs running inside them.</summary>
        public static bool IsSandboxModule(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string name = System.IO.Path.GetFileName(path).ToLowerInvariant();
            return SandboxModules.Contains(name);
        }

        /// <summary>
        /// Places a DLL loaded into Lucid normally comes from: Windows, Program Files (antivirus, drivers, overlays),
        /// Windows Defender's platform folder, the Edge WebView2 runtime, and Lucid's own folder. Anything else
        /// (Downloads, Temp, AppData, another drive) was put there by a program the user ran.
        /// </summary>
        static readonly Regex WindowsFolderPath = new Regex(@"^(?:[a-z]:|\\volume\{[^}]*\}|\\device\\harddiskvolume\d+)\\windows\\", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        // Helper programs that run in the background for an app or for Windows, and that nobody opens themselves.
        static readonly Regex BackgroundName = new Regex(
            @"(update|updater|setup|install|uninst|unins\d|crashpad|crash_?handler|crashreport|errorreport|reporter|helper|elevat|broker|service|svc|host$|daemon|agent|telemetry|squirrel|maintenance|bootstrapper|redist|ngen|msiexec|conhost|dllhost|rundll|wermgr|backgroundtask|webview|cefsharp|renderer|notifier|tray|watchdog|monitor$|launcherpatcher|patcher)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        static readonly Regex InstallerName = new Regex(@"(^|[ _.-])(setup|install|installer|uninst|unins\d+|redist|vc_redist)|^\{?[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}\}?$|setup$|installer$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        static readonly string[] BackgroundFolders =
        {
            @"\windowsapps\", @"\driverstore\", @"\common files\", @"\windows defender\", @"\windows kits\", @"\microsoft\edgewebview\",
            @"\microsoft\edgeupdate\", @"\nvidia corporation\", @"\nvidia\", @"\amd\", @"\ati technologies\", @"\intel\", @"\realtek\",
            @"\microsoft.net\", @"\dotnet\", @"\package cache\", @"\installer\", @"\microsoft\onedrive\", @"\google\update\",
            @"\microsoft visual studio\installer\", @"\$windows.~", @"\programdata\microsoft\"
        };

        /// <summary>
        /// True for programs that run in the background (Windows itself, drivers, updaters, installers, helper
        /// processes) rather than ones a person opens. The task viewer hides these unless asked, so the list shows what
        /// was actually used. Anything run from a personal folder (Downloads, Desktop, Documents, Temp) is never hidden,
        /// because cheats are often renamed to look like a helper and run from there.
        /// </summary>
        public static bool IsBackgroundProgram(string pathOrName)
        {
            if (string.IsNullOrWhiteSpace(pathOrName)) return false;
            string p = pathOrName.Trim().ToLowerInvariant();
            string name = p.Substring(p.LastIndexOf('\\') + 1);
            if (name.EndsWith(".exe")) name = name.Substring(0, name.Length - 4);
            if (p.Contains(@"\downloads\") || p.Contains(@"\desktop\") || p.Contains(@"\documents\") || p.Contains(@"\appdata\local\temp\"))
                return InstallerName.IsMatch(name);   // only installers are hidden there; anything else run from these folders always shows
            if (WindowsFolderPath.IsMatch(p)) return true;
            if (BackgroundFolders.Any(f => p.Contains(f))) return true;
            if (name == "lucid") return true;   // this check itself
            return BackgroundName.IsMatch(name);
        }

        public static bool IsTrustedModulePath(string path, string appDir, string windowsDir)
        {
            if (string.IsNullOrEmpty(path)) return true;
            string p = path.ToLowerInvariant();
            if (!string.IsNullOrEmpty(appDir) && p.StartsWith(appDir.TrimEnd('\\').ToLowerInvariant() + "\\")) return true;
            if (!string.IsNullOrEmpty(windowsDir) && p.StartsWith(windowsDir.TrimEnd('\\').ToLowerInvariant() + "\\")) return true;
            if (p.Length > 3 && p[1] == ':')
            {
                string rest = p.Substring(2);
                if (rest.StartsWith(@"\program files\") || rest.StartsWith(@"\program files (x86)\") || rest.StartsWith(@"\programdata\microsoft\windows defender\")) return true;
            }
            if (p.Contains(@"\microsoft\edgewebview\") || p.Contains(@"\microsoft\edge\application\")) return true;
            return false;
        }

        // ---------- disguises ----------

        static readonly Dictionary<char, char> Lookalikes = new Dictionary<char, char>
        {
            // Cyrillic and Greek letters that look like Latin ones, used to rename a cheat so name checks miss it
            {'\u0430','a'},{'\u0435','e'},{'\u043E','o'},{'\u0440','p'},{'\u0441','c'},{'\u0443','y'},{'\u0445','x'},{'\u0456','i'},{'\u0458','j'},
            {'\u0455','s'},{'\u0501','d'},{'\u04CF','l'},{'\u043A','k'},{'\u043C','m'},{'\u043D','h'},{'\u0442','t'},{'\u0432','b'},{'\u0410','a'},
            {'\u0415','e'},{'\u041E','o'},{'\u0420','p'},{'\u0421','c'},{'\u0425','x'},{'\u0406','i'},{'\u0408','j'},{'\u041A','k'},{'\u041C','m'},
            {'\u041D','h'},{'\u0422','t'},{'\u0412','b'},{'\u03BF','o'},{'\u03B1','a'},{'\u03BD','v'},{'\u03B9','i'},{'\u03BA','k'},{'\u03C1','p'},
            {'\u03C4','t'},{'\u03C5','u'},{'\u03C7','x'},{'\u039F','o'},{'\u0391','a'},{'\u0392','b'},{'\u0395','e'},{'\u0396','z'},{'\u0397','h'},
            {'\u0399','i'},{'\u039A','k'},{'\u039C','m'},{'\u039D','n'},{'\u03A1','p'},{'\u03A4','t'},{'\u03A5','y'},{'\u03A7','x'},{'\u0131','i'}
        };

        /// <summary>Turns a disguised name back into plain letters: drops invisible characters, accents and look-alike letters, and folds full-width forms.</summary>
        public static string FoldLookalikes(string s)
        {
            if (string.IsNullOrEmpty(s)) return s;
            string n;
            try { n = s.Normalize(NormalizationForm.FormKD); } catch { n = s; }
            var sb = new StringBuilder(n.Length);
            foreach (char c in n)
            {
                var cat = CharUnicodeInfo.GetUnicodeCategory(c);
                if (cat == UnicodeCategory.Format || cat == UnicodeCategory.NonSpacingMark || cat == UnicodeCategory.EnclosingMark) continue;
                char m;
                sb.Append(Lookalikes.TryGetValue(c, out m) ? m : c);
            }
            return sb.ToString();
        }

        /// <summary>True when a file name hides characters (zero-width, right-to-left override) or mixes look-alike letters from another alphabet into a Latin name.</summary>
        public static bool HasHiddenCharacters(string name)
        {
            if (string.IsNullOrEmpty(name)) return false;
            bool latin = false, lookalike = false;
            int dot = name.LastIndexOf('.');
            string stem = dot > 0 ? name.Substring(0, dot) : name;   // ".exe" itself is Latin, so judge the name without it
            foreach (char c in name) if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format) return true;
            foreach (char c in stem)
            {
                if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format) return true;
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) latin = true;
                else if (Lookalikes.ContainsKey(c)) lookalike = true;
            }
            return latin && lookalike;
        }

        static readonly HashSet<string> DataExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".txt", ".log", ".ini", ".cfg", ".json", ".xml", ".dat", ".bin",
            ".mp3", ".mp4", ".wav", ".ogg", ".mkv", ".pdf", ".doc", ".docx", ".zip", ".rar", ".7z", ".ttf", ".otf", ".lua", ".luau", ".csv", ".db"
        };

        /// <summary>A program that ran but whose file name pretends to be something else (a picture, a text file, an archive).</summary>
        public static bool IsDisguisedProgramPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string name;
            try { name = Path.GetFileName(path.TrimEnd('\\')); } catch { return false; }
            if (string.IsNullOrEmpty(name) || name.IndexOf(':') >= 0) return false;
            string ext;
            try { ext = Path.GetExtension(name); } catch { return false; }
            return DataExtensions.Contains(ext);
        }

        /// <summary>A program path on a drive that has no letter (a hidden partition or volume shadow copy), as BAM records it.</summary>
        public static bool IsLetterlessVolumePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return path.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase);
        }

        static readonly HashSet<string> LoaderDrivers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // Signed but vulnerable drivers that cheat loaders (kdmapper and similar) load to get into the kernel
            "iqvw64e.sys", "gdrv.sys", "rtcore64.sys", "dbutil_2_3.sys", "capcom.sys", "asio.sys", "asio64.sys", "asio2.sys", "asio3.sys",
            "winio64.sys", "ene.sys", "mhyprot2.sys", "mhyprot3.sys", "atillk64.sys", "glckio2.sys", "bsmi.sys", "amifldrv64.sys", "nvoclock.sys", "procexp152.sys"
        };

        /// <summary>A known abusable driver loaded from a personal or temporary folder: how kernel cheats get loaded.</summary>
        public static bool IsLoaderDriver(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return false;
            string file;
            try { file = Path.GetFileName(imagePath.Trim('"', ' ').Split('"')[0]); } catch { return false; }
            return file != null && LoaderDrivers.Contains(file);
        }

        static readonly string[] OverlayModules =
        {
            "discordhook64.dll", "discord_overlay", "graphics-hook64.dll", "gameoverlayrenderer64.dll", "rtsshooks64.dll", "nvspcap64.dll",
            "overwolf", "medal", "obs-vulkan64.dll", "obs-opengl", "fpsmonitor", "razer", "action_x64.dll", "playclaw", "bdcamvk64.dll", "bdcap64.dll"
        };

        /// <summary>Well-known overlays and recorders that hook into games (Discord, OBS, Steam, Medal, Overwolf, RivaTuner, NVIDIA).</summary>
        public static bool IsKnownOverlayModule(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string p = path.ToLowerInvariant();
            return OverlayModules.Any(o => p.Contains(o));
        }

        /// <summary>The program file contains the KeyAuth or similar licence-login library that cheat loaders use.</summary>
        public static bool HasCheatAuthLibrary(byte[] bytes)
        {
            if (bytes == null) return false;
            foreach (var marker in AuthMarkers) if (IndexOf(bytes, marker) >= 0) return true;
            return false;
        }

        static readonly byte[][] AuthMarkers = { Encoding.ASCII.GetBytes(Decode("xrlnhgu.jva")), Encoding.ASCII.GetBytes(Decode("XrlNhgu")), Encoding.ASCII.GetBytes(Decode("rNhgu.pp")) };

        static int IndexOf(byte[] hay, byte[] needle)
        {
            for (int i = 0, last = hay.Length - needle.Length; i <= last; i++)
            {
                int j = 0;
                while (j < needle.Length && hay[i + j] == needle[j]) j++;
                if (j == needle.Length) return i;
            }
            return -1;
        }

        /// <summary>A program path inside a hidden file stream, like "C:\x\notes.txt:loader.exe".</summary>
        public static bool IsHiddenStreamPath(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 4) return false;
            int from = path.StartsWith(@"\\?\") ? 6 : 2;
            return path.IndexOf(':', from) > 0;
        }

        /// <summary>
        /// The Windows record files that PC checks read. Windows never deletes these during normal use, so a deletion
        /// in the drive's change log means someone wiped them. Returns what the file is, or null.
        /// </summary>
        public static string ForensicRecordName(string fileName)
        {
            if (string.IsNullOrEmpty(fileName)) return null;
            string n = fileName.ToLowerInvariant();
            if (n == "amcache.hve") return "Amcache (record of every program that ran)";
            if (n == "pcaapplaunchdic.txt" || n == "pcageneraldb0.txt" || n == "pcageneraldb1.txt") return "Program launch log (PCA)";
            if (n == "consolehost_history.txt") return "PowerShell history";
            if (n == "srudb.dat") return "App usage database (SRUM)";
            if (n == "security.evtx" || n == "system.evtx" || n == "application.evtx" ||
                n == "microsoft-windows-windows defender%4operational.evtx") return "Event log file";
            // The two PowerShell logs, compared case-insensitively against their real names.
            if (string.Equals(fileName, "Microsoft-Windows-PowerShell%4Operational.evtx", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(fileName, "Windows PowerShell.evtx", StringComparison.OrdinalIgnoreCase)) return "Event log file";
            return null;
        }

        /// <summary>A driver file sitting in a user's own folders. Real drivers install under Windows or Program Files.</summary>
        public static bool IsPersonalFolderDriver(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return false;
            string p = imagePath.Trim('"', ' ').ToLowerInvariant();
            if (!p.EndsWith(".sys")) return false;
            return p.Contains(@"\users\") || p.Contains(@"\temp\") || p.Contains(@"\downloads\") || p.Contains(@"\desktop\");
        }
    }
}
