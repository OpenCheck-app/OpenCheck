using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using PCCheck.Engine;
using Xunit;

namespace PCCheck.Tests
{
    public static class Repo
    {
        public static string Root
        {
            get
            {
                var dir = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory);
                while (dir != null && !Directory.Exists(Path.Combine(dir.FullName, "src", "PCCheck"))) dir = dir.Parent;
                if (dir == null) throw new InvalidOperationException("Repository root not found");
                return dir.FullName;
            }
        }

        public static SignatureSet Signatures()
        {
            return SignatureSet.Parse(File.ReadAllText(Path.Combine(Root, "src", "PCCheck", "signatures.json")));
        }
    }

    public class MatcherTests
    {
        readonly Matcher m = new Matcher(Repo.Signatures());

        [Theory]
        [InlineData(@"C:\ProgramData\Solara\Solara.exe", "Solara")]
        [InlineData("SOLARAV3.DLL", "Solara")]
        [InlineData("POTASSIUM.EXE-1A2B3C4D.pf", "Potassium")]
        [InlineData(@"C:\Users\x\Downloads\DownloadR2\VolcanoUI.exe", "Volcano")]
        [InlineData("Volcano (1).exe", "Volcano")]
        [InlineData("Wave.exe", "Wave")]
        [InlineData("WaveBootstrapper.exe", "Wave")]
        [InlineData("Xeno.exe", "Xeno")]
        [InlineData("Synapse Z.exe", "Synapse")]
        [InlineData("Matcha.exe", "Matcha")]
        [InlineData("cheatengine-x86_64-SSE4-AVX2.exe", "Cheat Engine")]
        [InlineData("Extreme Injector v3.exe", "Extreme Injector")]
        public void Matches_known_cheat_names(string file, string expected)
        {
            var sig = m.MatchName(file);
            Assert.NotNull(sig);
            Assert.Equal(expected, sig.Name);
        }

        [Theory]
        [InlineData("WaveBrowser.exe")]           // adware, not the Wave executor
        [InlineData("Waves MaxxAudio.exe")]
        [InlineData("chrome.exe")]
        [InlineData("RobloxPlayerBeta.exe")]
        [InlineData("Discord.exe")]
        [InlineData("velocityraptor.exe")]
        [InlineData("severeweather.exe")]
        [InlineData("explorer.exe")]
        [InlineData("a.exe")]
        public void Ignores_normal_programs(string file)
        {
            Assert.Null(m.MatchName(file));
        }

        [Fact]
        public void Folder_names_only_match_distinctive_names()
        {
            Assert.NotNull(m.MatchFolderName("Solara"));
            Assert.NotNull(m.MatchFolderName("Potassium"));
            Assert.Null(m.MatchFolderName("Wave"));     // strict names never match folders
            Assert.Null(m.MatchFolderName("Zenith"));
            Assert.Null(m.MatchFolderName("Bloxstrap")); // allowed tools don't get flagged
        }

        [Fact]
        public void Detects_executor_folder_layout()
        {
            Assert.NotNull(m.MatchLayout(new HashSet<string> { "workspace", "autoexec", "bin" }));
            Assert.Null(m.MatchLayout(new HashSet<string> { "workspace", "src", "bin" }));
        }

        [Theory]
        [InlineData(@"C:\Users\alex\Downloads\x.exe", @"~\Downloads\x.exe")]
        [InlineData(@"c:\users\Some Name\AppData\Local\Potassium", @"~\AppData\Local\Potassium")]
        [InlineData(@"C:\ProgramData\Solara", @"C:\ProgramData\Solara")]
        public void Hides_the_windows_user_name(string input, string expected)
        {
            Assert.Equal(expected, Matcher.MaskUser(input));
        }

        [Fact]
        public void Signature_list_is_well_formed()
        {
            var set = Repo.Signatures();
            Assert.True(set.Items.Count >= 30);
            Assert.Equal(set.Items.Count, set.Items.Select(s => s.Name).Distinct().Count());
            Assert.All(set.Items, s => Assert.True(s.Tokens.Count > 0 || s.Folders.Count > 0, s.Name));
            Assert.All(set.Items.SelectMany(s => s.Tokens), t => Assert.True(t.Length >= 3, t));
            Assert.NotEmpty(set.FlagWords);
            Assert.NotEmpty(set.DmaVendors);
        }
    }

    public class ParserTests
    {
        [Fact]
        public void Rot13_round_trips()
        {
            Assert.Equal("{6Q809377-6NS0-444O-8957-N3773S02200R}\\Rcvp Tnzrf\\Cbgnffvhz.rkr",
                Parsers.Rot13(@"{6D809377-6AF0-444B-8957-A3773F02200E}\Epic Games\Potassium.exe"));
            Assert.Equal("Potassium.exe", Parsers.Rot13(Parsers.Rot13("Potassium.exe")));
        }

        [Fact]
        public void Reads_user_assist_data()
        {
            var data = new byte[72];
            BitConverter.GetBytes(7).CopyTo(data, 4);
            var when = new DateTime(2026, 10, 24, 16, 1, 0, DateTimeKind.Utc);
            BitConverter.GetBytes(when.ToFileTimeUtc()).CopyTo(data, 60);
            var e = Parsers.ParseUserAssist(data);
            Assert.Equal(7, e.RunCount);
            Assert.Equal(when.ToLocalTime(), e.LastRun);
            Assert.Null(Parsers.ParseUserAssist(new byte[16]));
        }

        [Fact]
        public void Expands_known_folder_guids()
        {
            Assert.Equal(@"C:\Program Files\Epic Games\x\Potassium.exe",
                Parsers.ExpandKnownFolder(@"{6D809377-6AF0-444B-8957-A3773F02200E}\Epic Games\x\Potassium.exe"));
            Assert.Equal(@"C:\plain\path.exe", Parsers.ExpandKnownFolder(@"C:\plain\path.exe"));
        }

        [Fact]
        public void Converts_device_paths()
        {
            var map = new Dictionary<string, string> { { @"\Device\HarddiskVolume3", "C:" }, { @"\Device\HarddiskVolume30", "D:" } };
            Assert.Equal(@"C:\Users\x\Wave.exe", Parsers.ConvertDevicePath(@"\Device\HarddiskVolume3\Users\x\Wave.exe", map));
            Assert.Equal(@"D:\Games\a.exe", Parsers.ConvertDevicePath(@"\Device\HarddiskVolume30\Games\a.exe", map));
            Assert.Equal("Microsoft.Windows.Explorer", Parsers.ConvertDevicePath("Microsoft.Windows.Explorer", map));
        }

        [Fact]
        public void Reads_recycle_bin_v2()
        {
            string path = @"C:\Users\x\Desktop\Solara.exe";
            var when = new DateTime(2026, 10, 20, 12, 0, 0, DateTimeKind.Utc);
            var ms = new MemoryStream();
            var w = new BinaryWriter(ms);
            w.Write(2L); w.Write(12345L); w.Write(when.ToFileTimeUtc());
            w.Write(path.Length + 1); w.Write(Encoding.Unicode.GetBytes(path + "\0"));
            var e = Parsers.ParseRecycleBinInfo(ms.ToArray());
            Assert.Equal(path, e.OriginalPath);
            Assert.Equal(12345L, e.Size);
            Assert.Equal(when.ToLocalTime(), e.Deleted);
        }

        [Fact]
        public void Reads_recycle_bin_v1()
        {
            string path = @"C:\old\krnl.exe";
            var data = new byte[24 + 520];
            BitConverter.GetBytes(1L).CopyTo(data, 0);
            Encoding.Unicode.GetBytes(path).CopyTo(data, 24);
            Assert.Equal(path, Parsers.ParseRecycleBinInfo(data).OriginalPath);
        }

        static byte[] UsnRecord(string name, uint reason, DateTime utc, long parent)
        {
            var nameBytes = Encoding.Unicode.GetBytes(name);
            int len = (60 + nameBytes.Length + 7) & ~7;
            var r = new byte[len];
            BitConverter.GetBytes(len).CopyTo(r, 0);
            BitConverter.GetBytes((ushort)2).CopyTo(r, 4);
            BitConverter.GetBytes(111L).CopyTo(r, 8);
            BitConverter.GetBytes(parent).CopyTo(r, 16);
            BitConverter.GetBytes(999L).CopyTo(r, 24);
            BitConverter.GetBytes(utc.ToFileTimeUtc()).CopyTo(r, 32);
            BitConverter.GetBytes(reason).CopyTo(r, 40);
            BitConverter.GetBytes((ushort)nameBytes.Length).CopyTo(r, 56);
            BitConverter.GetBytes((ushort)60).CopyTo(r, 58);
            nameBytes.CopyTo(r, 60);
            return r;
        }

        [Fact]
        public void Reads_usn_journal_records()
        {
            var t = new DateTime(2026, 10, 24, 21, 42, 0, DateTimeKind.Utc);
            var buf = new List<byte>(BitConverter.GetBytes(5000L));
            buf.AddRange(UsnRecord("wave.exe", Parsers.UsnReasonFileDelete, t, 42));
            buf.AddRange(UsnRecord("notes.txt", Parsers.UsnReasonFileCreate, t, 43));
            var arr = buf.ToArray();
            var recs = Parsers.ParseUsnBuffer(arr, arr.Length);
            Assert.Equal(2, recs.Count);
            Assert.Equal("wave.exe", recs[0].Name);
            Assert.Equal(42, recs[0].ParentRef);
            Assert.Equal(Parsers.UsnReasonFileDelete, recs[0].Reason);
            Assert.Equal(t.ToLocalTime(), recs[0].Time);
            Assert.Equal("notes.txt", recs[1].Name);
        }

        [Fact]
        public void Usn_parser_survives_garbage()
        {
            var junk = new byte[200];
            new Random(1).NextBytes(junk);
            Parsers.ParseUsnBuffer(junk, junk.Length);   // must not throw
            Assert.Empty(Parsers.ParseUsnBuffer(new byte[8], 8));
        }

        [Fact]
        public void Reads_prefetch_v30()
        {
            var d = new byte[0x100];
            BitConverter.GetBytes(30).CopyTo(d, 0);
            Encoding.ASCII.GetBytes("SCCA").CopyTo(d, 4);
            var t1 = new DateTime(2026, 10, 24, 13, 27, 0, DateTimeKind.Utc);
            var t2 = t1.AddDays(-2);
            BitConverter.GetBytes(t2.ToFileTimeUtc()).CopyTo(d, 0x88);
            BitConverter.GetBytes(t1.ToFileTimeUtc()).CopyTo(d, 0x80);
            BitConverter.GetBytes(7).CopyTo(d, 0xD0);
            var info = Parsers.ParsePrefetch(d);
            Assert.Equal(30, info.Version);
            Assert.Equal(7, info.RunCount);
            Assert.Equal(t1.ToLocalTime(), info.RunTimes[0]);
            Assert.Equal(2, info.RunTimes.Count);
            Assert.Null(Parsers.ParsePrefetch(new byte[0x100]));
        }

        [Fact]
        public void Reads_setupapi_log()
        {
            var lines = new[]
            {
                ">>>  [Device Install (Hardware initiated) - PCI\\VEN_10EE&DEV_0666&SUBSYS_000710EE&REV_02\\4&1a2b3c&0&0008]",
                ">>>  Section start 2026/10/24 13:27:01.123",
                "     some detail",
                "<<<  Section end 2026/10/24 13:27:03.000",
                ">>>  [Device Install (Hardware initiated) - USB\\VID_046D&PID_C52B\\5&2]",
                ">>>  Section start 2026/10/25 09:00:00.000",
            };
            var list = Parsers.ParseSetupApiLog(lines);
            Assert.Equal(2, list.Count);
            Assert.StartsWith(@"PCI\VEN_10EE", list[0].DeviceId);
            Assert.Equal(new DateTime(2026, 10, 24, 13, 27, 1), list[0].Time);
            Assert.Equal("10EE", Parsers.PciVendor(list[0].DeviceId));
            Assert.Null(Parsers.PciVendor("USB\\VID_046D"));
        }

        [Fact]
        public void Flags_unfair_fast_flags_only()
        {
            var flags = new Dictionary<string, object>
            {
                { "DFIntS2PhysicsSenderRate", 1 },
                { "DFIntMaxMissedWorldStepsRemembered", 1000 },
                { "FFlagDebugGraphicsPreferD3D11", true },
                { "DFIntTaskSchedulerTargetFps", 240 },
            };
            int other;
            var hits = Parsers.AnalyzeFastFlags(flags, Repo.Signatures().FlagWords, out other);
            Assert.Equal(2, hits.Count);
            Assert.Equal(2, other);
            Assert.Contains(hits, h => h.Name == "DFIntS2PhysicsSenderRate" && h.Value == "1");
        }

        [Fact]
        public void Finds_bulk_deletions()
        {
            var start = new DateTime(2026, 10, 24, 21, 0, 0);
            var times = Enumerable.Range(0, 30).Select(i => start.AddSeconds(i * 5)).ToList();
            Assert.NotNull(Parsers.FindBurst(times, 25, TimeSpan.FromMinutes(10)));
            var spread = Enumerable.Range(0, 30).Select(i => start.AddHours(i)).ToList();
            Assert.Null(Parsers.FindBurst(spread, 25, TimeSpan.FromMinutes(10)));
        }

        [Fact]
        public void Safe_name_strips_discord_formatting_and_mentions()
        {
            Assert.Equal("everyone", Parsers.SafeName("@everyone", 40));
            Assert.Equal("builderman", Parsers.SafeName("**builder`man**", 40));
            Assert.Equal(5, Parsers.SafeName("abcdefghij", 5).Length);
        }

        [Fact]
        public void Rejects_impossible_file_times()
        {
            Assert.Null(Parsers.FromFileTime(0));
            Assert.Null(Parsers.FromFileTime(-5));
            Assert.Null(Parsers.FromFileTime(DateTime.UtcNow.AddYears(5).ToFileTimeUtc()));
            Assert.NotNull(Parsers.FromFileTime(DateTime.UtcNow.AddDays(-1).ToFileTimeUtc()));
        }
    }

    public class ReportTests
    {
        static Finding F(string name, Severity sev, bool cheat, string evidence = "Found on this PC", string path = @"C:\x\a.exe")
        {
            return new Finding { Name = name, Category = "Internal executor", Severity = sev, IsCheat = cheat, Evidence = evidence, Group = cheat ? Groups.Cheat : Groups.Tamper, Path = path, Time = DateTime.Now };
        }

        [Fact]
        public void Verdict_rules()
        {
            Assert.Equal("clean", Report.DecideVerdict(new Finding[0]));
            Assert.Equal("clean", Report.DecideVerdict(new[] { F("Bloxstrap", Severity.Info, false) }));
            Assert.Equal("review", Report.DecideVerdict(new[] { F("Log cleared", Severity.Medium, false) }));
            Assert.Equal("flag", Report.DecideVerdict(new[] { F("Potassium", Severity.Medium, true, "Ran on this PC") }));
        }

        [Fact]
        public void Merges_program_history_by_file_name()
        {
            var a = F("Potassium", Severity.Medium, true, "Ran on this PC", "POTASSIUM.EXE");
            a.Sources.Add("Prefetch"); a.RunCount = 7;
            var b = F("Potassium", Severity.Medium, true, "Ran on this PC", @"C:\Program Files\Epic Games\x\Potassium.exe");
            b.Sources.Add("BAM");
            Assert.Equal(a.MergeKey, b.MergeKey);
            a.MergeFrom(b);
            Assert.Equal(@"C:\Program Files\Epic Games\x\Potassium.exe", a.Path);
            Assert.Equal(new[] { "BAM", "Prefetch" }, a.Sources.ToArray());
            Assert.Equal(7, a.RunCount);
        }

        static Report Big(int n)
        {
            var r = new Report { Verdict = "flag", Who = "tester", Pc = "Windows 11", AppVersion = "1.0.0", AppSha256 = new string('a', 64), ListVersion = "x", Started = DateTime.Now.AddMinutes(-1), Finished = DateTime.Now, Admin = true };
            for (int i = 0; i < n; i++) r.Findings.Add(F("Cheat " + i, Severity.High, true, "Found on this PC", @"C:\Very\Long\Path\Number\" + i + @"\with\many\folders\cheat.exe"));
            return r;
        }

        [Fact]
        public void Recent_activity_never_leaves_the_screen()
        {
            var r = Big(2);
            var item = new ActivityItem { Name = "privatestuff.exe", Path = @"~\Documents\privatestuff.exe", LastRun = DateTime.Now };
            item.Sources.Add("BAM");
            r.Activity.Add(item);
            string code = ReportWriter.ReportCode(r);
            Assert.DoesNotContain("privatestuff", ReportWriter.BuildDiscordText(r));
            Assert.DoesNotContain("privatestuff", ReportWriter.BuildText(r));
            Assert.DoesNotContain("privatestuff", ReportWriter.BuildHtml(r));
            r.Activity.Clear();
            Assert.Equal(code, ReportWriter.ReportCode(r));   // the report code doesn't cover it either
        }

        [Fact]
        public void Discord_text_fits_in_one_message()
        {
            string text = ReportWriter.BuildDiscordText(Big(200));
            Assert.True(text.Length <= 2000, "length " + text.Length);
            Assert.Contains("more in the saved report file", text);
            Assert.StartsWith("**Lucid: FLAGGED**", text);
        }

        [Fact]
        public void Html_report_escapes_file_names()
        {
            var r = Big(0);
            r.Findings.Add(F("<script>alert(1)</script>", Severity.High, true));
            string html = ReportWriter.BuildHtml(r);
            Assert.DoesNotContain("<script>", html);
            Assert.Contains("&lt;script&gt;", html);
        }

        [Fact]
        public void Text_report_lists_everything()
        {
            string text = ReportWriter.BuildText(Big(50));
            Assert.Contains("Cheat 49", text);
            Assert.Contains("App SHA-256", text);
        }
    }
}

namespace PCCheck.Tests
{
    public class NewDetectionTests
    {
        readonly Matcher m = new Matcher(Repo.Signatures());

        [Theory]
        [InlineData("Delta Executor.exe", "Delta")]
        [InlineData("Roblox Executor v2.exe", "Generic executor")]
        [InlineData("InfiniteYield.lua", "Exploit script")]
        [InlineData("FFlag Injector.exe", "FastFlag injector")]
        [InlineData("clumsy.exe", "Clumsy (lag switch)")]
        [InlineData("NetLimiter.exe", "NetLimiter")]
        [InlineData("WinDivert64.sys", "WinDivert")]
        [InlineData("Matrix.exe", "Matrix Hub app")]
        [InlineData("Matrix External.exe", "Matrix Hub")]
        [InlineData("Matrix Hub.exe", "Matrix Hub")]
        [InlineData("newui.exe", "Matrix Hub app")]
        [InlineData("NEWUI.EXE-1A2B3C4D.pf", "Matrix Hub app")]
        [InlineData("newuimatrix.exe", "Matrix Hub")]
        [InlineData("olduimatrix.exe", "Matrix Hub")]
        [InlineData("newui (1).exe", "Matrix Hub app")]
        [InlineData("Matrix_Hub_v2.exe", "Matrix Hub")]
        [InlineData("MatrixHubLoader.exe", "Matrix Hub")]
        [InlineData("matrix-external-3.1.exe", "Matrix Hub")]
        [InlineData("MATRIX.EXE-1A2B3C4D.pf", "Matrix Hub app")]
        [InlineData("MatrixV2.exe", "Matrix Hub app")]
        [InlineData("DX9WARE V2.exe", "DX9WARE")]
        [InlineData("Photon.exe", "Photon")]
        [InlineData("Melatonin.exe", "Melatonin")]
        [InlineData("Lumen External.exe", "Lumen")]
        [InlineData("Madius.exe", "Madius")]
        [InlineData("Isaeva.exe", "Isaeva")]
        [InlineData("Cosmic Executor.exe", "Cosmic")]
        [InlineData("WRDApi.dll", "WeAreDevs / exploit API")]
        [InlineData("Roblox Hack.exe", "Generic executor")]
        [InlineData("Severe Hub.exe", "Severe")]
        [InlineData("Volt.exe", "Volt")]
        [InlineData("VoltLoader.exe", "Volt")]
        [InlineData("Vector.cc.exe", "Vector")]
        [InlineData("Vector External.exe", "Vector")]
        [InlineData("Isaeva.exe", "Isaeva")]
        [InlineData("Serotonin.exe", "Serotonin")]
        [InlineData("Potassium.exe", "Potassium")]
        [InlineData("RiftHub.lua", "Exploit script")]
        [InlineData("Yabujin.lua", "Exploit script")]
        [InlineData("Lunor Hub.lua", "Exploit script")]
        [InlineData("Faded Yart.lua", "Exploit script")]
        [InlineData("divine.land loader.exe", "Cheat store loader")]
        [InlineData("Predator CS2.exe", "Predator")]
        [InlineData("NetCut.exe", "Network cutting tool")]
        [InlineData("lag switch.ahk", "Lag switch tool")]
        [InlineData("LagMacro.ahk", "Lag switch tool")]
        [InlineData("SandboxiePlus.exe", "Sandbox or freeze tool")]
        [InlineData("DeepFreeze.exe", "Sandbox or freeze tool")]
        [InlineData("ShadowDefender.exe", "Sandbox or freeze tool")]
        [InlineData("HWID Spoofer.exe", "HWID spoofer")]
        [InlineData("AMIDEWINx64.EXE", "HWID spoofer")]
        [InlineData("Technitium MAC Address Changer.exe", "HWID spoofer")]
        [InlineData("ImDisk.exe", "RAM disk tool")]
        [InlineData("SoftPerfect RAM Disk.exe", "RAM disk tool")]
        [InlineData("Matcha External.exe", "Matcha")]
        public void Detects_new_categories(string file, string expected)
        {
            var sig = m.MatchName(file);
            Assert.NotNull(sig);
            Assert.Equal(expected, sig.Name);
        }

        [Theory]
        [InlineData("Delta.exe")]          // git-delta, not the executor
        [InlineData("codex.exe")]          // a coding tool
        [InlineData("Electron.exe")]
        [InlineData("lghub.exe")]
        [InlineData("RobloxPlayerInstaller.exe")]
        [InlineData("feature-flags.json")]
        [InlineData("Microsoft.Build.Tasks.Executor.dll")]
        [InlineData("MatrixScreensaver.exe")]
        [InlineData("PhotonEngine.dll")]
        [InlineData("Photoshop.exe")]
        [InlineData("AxisCameraStation.exe")]
        [InlineData("LumenRender.dll")]
        [InlineData("CosmicTweaks.exe")]
        [InlineData("RealtekAudio.exe")]
        [InlineData("MatrixMultiply.dll")]
        [InlineData("NewUIDemo.exe")]
        [InlineData("renewui.exe")]
        [InlineData("Wavelength.exe")]
        [InlineData("Severeweatheralerts.exe")]
        [InlineData("vector.exe")]
        [InlineData("Volta.exe")]
        [InlineData("PredatorSense.exe")]
        [InlineData("TekkitLauncher.exe")]
        [InlineData("Ignite.exe")]
        [InlineData("SmartMacro.exe")]
        [InlineData("svchost.exe")]
        [InlineData("RasMan.dll")]
        [InlineData("chrome.exe")]
        [InlineData("Matrices.dll")]
        public void New_rules_do_not_flag_normal_apps(string file)
        {
            Assert.Null(m.MatchName(file));
        }

        [Fact]
        public void Launchers_macros_and_vpns_are_never_flagged()
        {
            // Lucid only reports cheats and tampering.
            foreach (var name in new[] { "Bloxstrap.exe", "Fishstrap.exe", "Voidstrap.exe", "AutoHotkey64.exe", "TinyTask.exe", "NordVPN.exe", "ExitLag.exe", "HD-Player.exe", "rbxfpsunlocker.exe", "vmware.exe" })
                Assert.Null(m.MatchName(name));
        }

        [Fact]
        public void Reads_firewall_rules()
        {
            string block = "v2.30|Action=Block|Active=TRUE|Dir=Out|App=C:\\Users\\x\\AppData\\Local\\Roblox\\Versions\\v1\\RobloxPlayerBeta.exe|Name=lag|";
            string allow = "v2.30|Action=Allow|Active=TRUE|Dir=In|App=C:\\Program Files\\Steam\\steam.exe|Name=Steam|";
            Assert.True(Parsers.BlocksRoblox(block));
            Assert.False(Parsers.BlocksRoblox(allow));
            Assert.Equal("lag", Parsers.FirewallField(block, "Name"));
            Assert.Equal("TRUE", Parsers.FirewallField(block, "active"));
            Assert.False(Parsers.BlocksRoblox(null));
        }

        [Fact]
        public void Reads_windows_update_dates()
        {
            var t = Parsers.ParseSourceOsDate("Source OS (Updated on 10/1/2024 13:05:22)");
            Assert.Equal(new DateTime(2024, 10, 1, 13, 5, 22), t);
            Assert.Null(Parsers.ParseSourceOsDate("Status"));
        }

        [Fact]
        public void Recognizes_roblox_logs_and_jump_lists()
        {
            Assert.True(Parsers.IsRobloxLogName("0.687.0.6870758_20251002T120000Z_Player_A1B2C_last.log"));
            Assert.False(Parsers.IsRobloxLogName("setup.log"));
            Assert.True(Parsers.IsJumpListName("5f7b5f1e01b83767.automaticDestinations-ms"));
            Assert.False(Parsers.IsJumpListName("notes.txt"));
        }
    }

    public class ShimCacheTests
    {
        static byte[] Entry(string path, long fileTime)
        {
            var p = System.Text.Encoding.Unicode.GetBytes(path);
            var body = new List<byte>();
            body.AddRange(BitConverter.GetBytes((ushort)p.Length));
            body.AddRange(p);
            body.AddRange(BitConverter.GetBytes(fileTime));
            body.AddRange(BitConverter.GetBytes(0));   // no extra data
            var e = new List<byte>();
            e.AddRange(System.Text.Encoding.ASCII.GetBytes("10ts"));
            e.AddRange(BitConverter.GetBytes(0));
            e.AddRange(BitConverter.GetBytes(body.Count));
            e.AddRange(body);
            return e.ToArray();
        }

        [Fact]
        public void Reads_paths_and_dates()
        {
            long ft = new DateTime(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
            var data = new List<byte>();
            data.AddRange(BitConverter.GetBytes(0x34));
            data.AddRange(new byte[0x34 - 4]);
            data.AddRange(Entry(@"C:\Users\a\Downloads\Solara.exe", ft));
            data.AddRange(Entry(@"\??\C:\Windows\notepad.exe", ft));
            var list = Parsers.ParseShimCache(data.ToArray());
            Assert.Equal(2, list.Count);
            Assert.Equal(@"C:\Users\a\Downloads\Solara.exe", list[0].Path);
            Assert.True(list[0].Modified.HasValue);
            Assert.Equal(2026, list[0].Modified.Value.Year);
        }

        [Fact]
        public void Bad_data_is_ignored()
        {
            Assert.Empty(Parsers.ParseShimCache(null));
            Assert.Empty(Parsers.ParseShimCache(new byte[] { 1, 2, 3 }));
            var junk = new byte[200]; junk[0] = 0x34;
            Assert.Empty(Parsers.ParseShimCache(junk));
        }
    }

    public class RobloxLogTests
    {
        static readonly string[] Log =
        {
            "2026-10-28T21:00:01.100Z,0.1,1a2b,6 [FLog::Output] Settings Date header was Wed, 28 Oct 2026",
            "2026-10-28T21:02:05.123Z,12.3,1a2b,6 [FLog::Output] ! Joining game 'aa11bb22-cc33-dd44-ee55-ff6677889900' place 920587237 at 128.116.1.1",
            "2026-10-28T21:02:20.000Z,27.3,1a2b,6 [FLog::GameJoinLoadTime] Report game_join_loadtime: placeid:920587237, loadtime:15, universeid:383310974, joinattemptid:x",
            "2026-10-28T21:40:00.000Z,99.0,1a2b,6 [FLog::Network] Time to disconnect replication data: {{1.0}}",
            "2026-10-28T21:45:00.000Z,99.5,1a2b,6 [FLog::Output] ! Joining game '11111111-2222-3333-4444-555555555555' place 2753915549 at 128.116.1.2",
        };

        [Fact]
        public void Finds_sessions_with_place_universe_and_times()
        {
            var end = new DateTime(2026, 10, 28, 22, 10, 0, DateTimeKind.Utc).ToLocalTime();
            var list = Parsers.ParseRobloxLog(Log, end);
            Assert.Equal(2, list.Count);
            Assert.Equal(920587237L, list[0].PlaceId);
            Assert.Equal(383310974L, list[0].UniverseId);
            Assert.Equal(new DateTime(2026, 10, 28, 21, 2, 5, DateTimeKind.Utc).ToLocalTime(), list[0].Start.AddMilliseconds(-list[0].Start.Millisecond));
            Assert.Equal(new DateTime(2026, 10, 28, 21, 40, 0, DateTimeKind.Utc).ToLocalTime(), list[0].End.Value);
            Assert.Equal(2753915549L, list[1].PlaceId);
            Assert.True(list[1].NoLeave);
            Assert.Equal(end, list[1].End.Value);
        }

        [Fact]
        public void Links_cheat_run_times_to_games()
        {
            var list = Parsers.ParseRobloxLog(Log, null);
            var during = new DateTime(2026, 10, 28, 21, 15, 0, DateTimeKind.Utc).ToLocalTime();
            var links = Parsers.GamesAround(during, list);
            Assert.Single(links);
            Assert.Equal("during", links[0].How);
            Assert.Equal(920587237L, links[0].Session.PlaceId);

            var before = new DateTime(2026, 10, 28, 20, 55, 0, DateTimeKind.Utc).ToLocalTime();
            links = Parsers.GamesAround(before, list);
            Assert.Single(links);
            Assert.Equal("before", links[0].How);

            var unrelated = new DateTime(2026, 10, 27, 12, 0, 0, DateTimeKind.Utc).ToLocalTime();
            Assert.Empty(Parsers.GamesAround(unrelated, list));
        }

        [Fact]
        public void Ignores_junk_lines()
        {
            Assert.Empty(Parsers.ParseRobloxLog(new[] { "", "hello", "! Joining game 'x' place abc", null }, null));
            Assert.Null(Parsers.RobloxLogTime("not a time"));
        }

        [Fact]
        public void Deleted_log_names_still_say_when_Roblox_opened()
        {
            var t = Parsers.RobloxLogNameStart("0.701.0.7010812_20261204T033514Z_Player_9E3F4_last.log");
            Assert.Equal(new DateTime(2026, 12, 4, 3, 35, 14, DateTimeKind.Utc).ToLocalTime(), t);
            Assert.Null(Parsers.RobloxLogNameStart("notes.log"));
            Assert.Null(Parsers.RobloxLogNameStart("x_Player_y.log"));
        }

        [Fact]
        public void Roblox_starts_without_a_log_become_unknown_games()
        {
            var now = new DateTime(2026, 12, 4, 12, 0, 0);
            var known = new List<RobloxSession> { new RobloxSession { PlaceId = 5, Start = now.AddHours(-2), End = now.AddHours(-1) } };
            var starts = new[] { now.AddHours(-2).AddMinutes(1), now.AddHours(-5), now.AddHours(-5).AddMinutes(1), now.AddHours(-4.5), now.AddDays(-30) };
            var lost = Parsers.LostRobloxSessions(starts, known, now.AddDays(-7), now);
            Assert.Equal(2, lost.Count);                                   // covered start skipped, near-duplicate merged, too-old dropped
            Assert.All(lost, s => Assert.True(s.Lost));
            Assert.Equal(now.AddHours(-5), lost[0].Start);
            Assert.Equal(now.AddHours(-4.5), lost[0].Until);              // ends at the next start
            Assert.Equal(now.AddHours(-3.5), lost[1].Until);              // at most an hour
            Assert.Contains("unknown", lost[0].Where);
            Assert.Single(Parsers.GamesAround(now.AddHours(-4.8), lost));  // a cheat run then lines up with it
        }
    }

    public class MissingLogTests
    {
        [Fact]
        public void Finds_roblox_starts_with_no_log()
        {
            var now = new DateTime(2026, 11, 2, 12, 0, 0);
            var starts = new[] { now.AddHours(-30), now.AddHours(-20), now.AddHours(-5), now.AddDays(-9) };
            var spans = new List<Tuple<DateTime, DateTime>> { Tuple.Create(now.AddHours(-5).AddSeconds(3), now.AddHours(-4)) };
            var missing = Parsers.UncoveredStarts(starts, spans, now.AddDays(-3), now.AddMinutes(-10));
            Assert.Equal(2, missing.Count);                       // -30h and -20h have no log; -5h is covered; -9 days is too old
            Assert.DoesNotContain(now.AddHours(-5), missing);
        }
    }

    public class NetworkTests
    {
        static readonly string[] Words = { "WireGuard", "NordLynx", "TAP-Windows", "ExitLag", "VPN" };

        [Theory]
        [InlineData("NordLynx", "NordLynx Tunnel", "NordLynx")]
        [InlineData("Ethernet 3", "TAP-Windows Adapter V9", "TAP-Windows")]
        [InlineData("vpn0", "Some Corp VPN Adapter", "VPN")]
        [InlineData("ExitLag", "ExitLag Tap Adapter", "ExitLag")]
        public void Finds_vpn_adapters(string name, string description, string expected)
        {
            Assert.Equal(expected, Parsers.VpnAdapterMatch(name, description, Words));
        }

        [Theory]
        [InlineData("Ethernet", "Realtek PCIe GbE Family Controller")]
        [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz")]
        [InlineData("Local Area Connection* 1", "WAN Miniport (IKEv2)")]
        [InlineData("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter")]
        [InlineData("Ethernet 2", "Advpnet Controller")]
        public void Normal_adapters_are_not_vpns(string name, string description)
        {
            Assert.Null(Parsers.VpnAdapterMatch(name, description, Words));
        }

        [Fact]
        public void Counts_short_drops_only_during_games()
        {
            var t0 = new DateTime(2026, 11, 1, 20, 0, 0);
            var sessions = new List<RobloxSession> { new RobloxSession { PlaceId = 84448037861644, Start = t0, End = t0.AddHours(1) } };
            var ev = new List<Tuple<DateTime, bool>>
            {
                Tuple.Create(t0.AddMinutes(10), false), Tuple.Create(t0.AddMinutes(10).AddSeconds(20), true),   // short drop in game
                Tuple.Create(t0.AddMinutes(30), false), Tuple.Create(t0.AddMinutes(30).AddSeconds(5), true),    // short drop in game
                Tuple.Create(t0.AddMinutes(50), false), Tuple.Create(t0.AddMinutes(58), true),                  // 8-minute outage: ignored
                Tuple.Create(t0.AddHours(3), false), Tuple.Create(t0.AddHours(3).AddSeconds(10), true),         // not during a game
            };
            var drops = Parsers.DropsDuringGames(ev, sessions, TimeSpan.FromMinutes(3));
            Assert.Equal(2, drops.Count);
            Assert.All(drops, d => Assert.Equal(84448037861644L, d.Item2.PlaceId));
        }
    }

    public class ScriptTests
    {
        static readonly string[] Strong = { "identifyexecutor(", "hookfunction(", "fireclickdetector(" };
        static readonly string[] Weak = { "getgenv(", "Drawing.new(", "loadstring(game:HttpGet", "setreadonly(" };

        [Fact]
        public void Finds_exploit_scripts()
        {
            string hub = "getgenv().Aimbot = true\nlocal esp = Drawing.new(\"Square\")\nloadstring(game:HttpGet(\"https://example.invalid/hub.lua\"))()";
            Assert.True(Parsers.ExploitMarkers(hub, Weak).Count >= 2);
            Assert.Equal("https://example.invalid/hub.lua", Parsers.LoadstringSource(hub));
            Assert.Single(Parsers.ExploitMarkers("print(identifyexecutor())", Strong));
        }

        [Fact]
        public void Normal_lua_is_not_flagged()
        {
            string roblox = "local Players = game:GetService(\"Players\")\nPlayers.PlayerAdded:Connect(function(p) print(p.Name) end)";
            string neovim = "local lines = vim.fn.readfile(path)\nvim.fn.writefile(lines, path)\nvim.keymap.set('n', '<leader>w', ':w<CR>')";
            string wow = "hooksecurefunc(\"ChatFrame_OnEvent\", function() end)";
            foreach (var text in new[] { roblox, neovim, wow })
            {
                Assert.Empty(Parsers.ExploitMarkers(text, Strong));
                Assert.True(Parsers.ExploitMarkers(text, Weak).Count < 2);
            }
            Assert.Null(Parsers.LoadstringSource(roblox));
        }

        [Theory]
        [InlineData(@"C:\Users\a\Downloads\x7f2k.exe", true)]
        [InlineData(@"C:\Users\a\Desktop\New folder\loader.exe", true)]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\abc\run.exe", true)]
        [InlineData(@"C:\Users\a\Downloads\DiscordSetup.exe", false)]
        [InlineData(@"C:\Users\a\Downloads\RobloxPlayerInstaller.exe", false)]
        [InlineData(@"C:\Program Files\Roblox\RobloxPlayerBeta.exe", false)]
        [InlineData(@"C:\Users\a\Downloads\notes.txt", false)]
        public void Loose_programs(string path, bool expected)
        {
            Assert.Equal(expected, Parsers.IsLooseUserProgram(path));
        }
    }

    public class BehaviorTests
    {
        [Fact]
        public void Reads_download_source()
        {
            string zone = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://work.ink/abc\r\nHostUrl=https://cdn.wearedevs.net/files/thing.zip\r\n";
            var hosts = Parsers.ZoneHosts(zone);
            Assert.Contains("cdn.wearedevs.net", hosts);
            Assert.Contains("work.ink", hosts);
            Assert.Equal("wearedevs.net", Parsers.MatchDomain("cdn.wearedevs.net", new[] { "wearedevs.net" }));
            Assert.Null(Parsers.MatchDomain("notwearedevs.net", new[] { "wearedevs.net" }));
            Assert.Null(Parsers.MatchDomain("github.com", new[] { "wearedevs.net", "work.ink" }));
            Assert.Empty(Parsers.ZoneHosts(null));
            Assert.Empty(Parsers.ZoneHosts("[ZoneTransfer]\r\nZoneId=3\r\n"));
        }

        [Fact]
        public void Reads_kicks_from_roblox_logs()
        {
            Assert.Equal("268", Parsers.KickFromLogLine("2026-11-01T20:10:00.000Z,1,a,6 [FLog::Output] Disconnection Notification. Reason: You have been kicked due to unexpected client behavior. (Error Code: 268)"));
            Assert.Equal("Exploiting detected", Parsers.KickFromLogLine("2026-11-01T20:10:00.000Z,1,a,6 [FLog::Output] You were kicked from this experience: Exploiting detected (Error Code: 267)"));
            Assert.Null(Parsers.KickFromLogLine("2026-11-01T20:10:00.000Z,1,a,6 [FLog::Output] Settings loaded"));
            Assert.True(Parsers.KickMentionsCheating("Exploiting detected"));
            Assert.False(Parsers.KickMentionsCheating("Server is restarting for an update"));
            Assert.False(Parsers.KickMentionsCheating("The butterfly event has ended"));
            Assert.True(Parsers.KickMentionsCheating("Anti-Cheat: fly hacking"));
            Assert.False(Parsers.KickMentionsCheating("268"));
        }

        [Fact]
        public void Kick_is_attached_to_its_game()
        {
            var log = new[]
            {
                "2026-11-01T20:00:00.000Z,1,a,6 [FLog::Output] ! Joining game 'aa11bb22-cc33-dd44-ee55-ff6677889900' place 84448037861644 at 1.1.1.1",
                "2026-11-01T20:10:00.000Z,1,a,6 [FLog::Output] Disconnection Notification. Reason: You have been kicked due to unexpected client behavior. (Error Code: 268)",
            };
            var list = Parsers.ParseRobloxLog(log, null);
            Assert.Single(list);
            Assert.Equal("268", list[0].KickReason);
            Assert.True(list[0].KickTime.HasValue);
        }
    }

    public class DeviceTests
    {
        [Fact]
        public void Pc_id_comes_from_hardware_models_not_serials()
        {
            var pc = new[]
            {
                @"PCI\VEN_10DE&DEV_2484&SUBSYS_146710DE&REV_A1\4&2B3F1C9&0&0008",
                @"PCI\VEN_8086&DEV_7AF0&SUBSYS_00748086&REV_11\3&11583659&0&A3",
                @"PCI\VEN_10EC&DEV_8125&SUBSYS_7D251462&REV_05\4&1A2B3C&0&00E4",
                @"USB\VID_046D&PID_C52B\5&2A5B9&0&2"
            };
            var a = Parsers.PcIdFromHardware(pc);
            var sameHardwareOtherSlots = pc.Select(x => x.Replace("&0&0008", "&0&0010")).Reverse().ToArray();
            Assert.Matches("^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$", a);
            Assert.Equal(a, Parsers.PcIdFromHardware(sameHardwareOtherSlots));
            Assert.NotEqual(a, Parsers.PcIdFromHardware(pc.Take(2).Concat(new[] { @"PCI\VEN_1022&DEV_1480&SUBSYS_7C371462&REV_00\3&2411E6FE&0&00" })));
            Assert.Null(Parsers.PcIdFromHardware(pc.Take(2)));
        }

        [Theory]
        [InlineData(@"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001231122118365&0", "SanDisk Cruzer Blade")]
        [InlineData(@"USBSTOR\Disk&Ven_&Prod_USB_DISK_3.0&Rev_PMAP\070B3A1&0", "USB DISK 3.0")]
        [InlineData(@"USB\VID_046D&PID_C52B\5&2A5B9&0&2", null)]
        [InlineData(@"HID\VID_046D&PID_C52B&MI_00\7&1", null)]
        public void Names_usb_drives(string id, string expected)
        {
            Assert.Equal(expected, Parsers.UsbStorageName(id));
        }
    }

    public class MatrixRegressionTests
    {
        readonly Matcher m = new Matcher(Repo.Signatures());

        // Missed on a real PC (Nov 2026): Matrix Hub's loader is newui.exe and the program files are
        // newuimatrix.exe / olduimatrix.exe, which the old "starts with matrix" rule never matched.
        [Fact]
        public void Matrix_folder_is_found_even_if_every_program_is_renamed()
        {
            var folder = new HashSet<string> { "x7f2k.exe", "version.dat", "mcache.dat", "_license.dat" };
            var hit = m.MatchFileLayout(folder);
            Assert.NotNull(hit);
            Assert.Equal("Matrix Hub", hit.Name);
            Assert.Null(m.MatchFileLayout(new HashSet<string> { "version.dat", "settings.dat", "readme.txt" }));
            Assert.Null(m.MatchFileLayout(new HashSet<string> { "_license.dat" }));
        }

        [Fact]
        public void Matrix_loader_fingerprint_is_known()
        {
            Assert.True(Repo.Signatures().KnownBadSha256.ContainsKey("74e704b51c1c1d2ffd2c58d2c10026d88c5a50134c9989b87c98db315f341400"));
        }
    }

    public class DisguiseTests
    {
        [Theory]
        [InlineData(@"C:\Users\a\Downloads\svchost.exe", true)]
        [InlineData(@"C:\Users\a\AppData\Roaming\RuntimeBroker.exe", true)]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\x\explorer.exe", true)]
        [InlineData(@"C:\Windows\System32\svchost.exe", false)]
        [InlineData(@"C:\Windows\explorer.exe", false)]
        [InlineData(@"C:\Users\a\Downloads\Discord.exe", false)]
        public void Finds_windows_names_in_personal_folders(string path, bool expected)
        {
            Assert.Equal(expected, Parsers.IsDisguisedAsWindows(path));
        }
    }

    /// <summary>Records that cleaners usually miss: PCA launch log, Defender log, crash reports, PowerShell history, driver installs.</summary>
    public class TraceTests
    {
        readonly Matcher m = new Matcher(Repo.Signatures());

        [Fact]
        public void Pca_launch_log_lines_give_path_and_time()
        {
            var a = TraceParsers.ParsePcaLine(@"C:\Users\a\Downloads\Solara\Solara.exe|2026-10-30 18:04:11.250");
            Assert.NotNull(a);
            Assert.Equal(@"C:\Users\a\Downloads\Solara\Solara.exe", a.Path);
            Assert.True(a.Time.HasValue);
            Assert.Equal(new DateTime(2026, 10, 30, 18, 4, 11, 250, DateTimeKind.Utc).ToLocalTime(), a.Time.Value);
            Assert.NotNull(m.MatchName(a.Path));

            var b = TraceParsers.ParsePcaLine(@"2026-10-29 09:00:00.000|2|C:\Users\a\Desktop\x7f2k.exe|x7f2k|||0000|0");
            Assert.Equal(@"C:\Users\a\Desktop\x7f2k.exe", b.Path);
            Assert.True(b.Time.HasValue);

            Assert.Null(TraceParsers.ParsePcaLine("garbage line"));
            Assert.Null(TraceParsers.ParsePcaLine(""));
        }

        [Fact]
        public void Utf16_logs_without_a_byte_order_mark_are_read()
        {
            var bytes = System.Text.Encoding.Unicode.GetBytes(@"C:\a\b.exe|2026-10-30 18:04:11.250" + "\r\n");
            Assert.StartsWith(@"C:\a\b.exe|", TraceParsers.DecodeText(bytes));
            Assert.Equal("plain", TraceParsers.DecodeText(System.Text.Encoding.UTF8.GetBytes("plain")));
        }

        [Fact]
        public void Defender_log_lines_give_program_paths()
        {
            var runs = TraceParsers.MpLogRuns(@"2026-10-30T18:04:12.511Z SDN:Issuing SDN query for \Device\HarddiskVolume3\Users\a\Downloads\Wave\Wave.exe (\Device\HarddiskVolume3\Users\a\Downloads\Wave\Wave.exe) (sha1=abc)");
            Assert.Single(runs);
            Assert.EndsWith(@"\Wave.exe", runs[0].Path);
            Assert.True(runs[0].Time.HasValue);

            var img = TraceParsers.MpLogRuns(@"2026-10-30T18:04:12.511Z ProcessImageName: Xeno.exe, Pid: 4412, TotalTime: 31, Count: 2");
            Assert.Single(img);
            Assert.Equal("Xeno.exe", img[0].Path);

            Assert.Empty(TraceParsers.MpLogRuns("2026-10-30T18:04:12.511Z Engine: signatures updated"));
        }

        [Theory]
        [InlineData("AppCrash_Solara.exe_7a3c1e9f0b2d4e5f6a7b8c9d0e1f2a3b4c5d_9c1f2e3a_cab_0a1b2c3d", "Solara.exe")]
        [InlineData("AppHang_RobloxPlayerBeta._3f2a1b_cab_77", null)]
        [InlineData("AppCrash_RobloxPlayerBeta.exe_3f2a1b0c_cab_77aa", "RobloxPlayerBeta.exe")]
        [InlineData("Kernel_141_abc", null)]
        public void Crash_report_folder_names_give_the_program(string folder, string expected)
        {
            Assert.Equal(expected, TraceParsers.WerFolderProgram(folder));
        }

        [Fact]
        public void Roblox_crash_report_lists_injected_files_but_not_overlays()
        {
            var report = new[]
            {
                "Version=1",
                @"AppPath=C:\Users\a\AppData\Local\Roblox\Versions\version-1\RobloxPlayerBeta.exe",
                @"LoadedModule[0]=C:\Users\a\AppData\Local\Roblox\Versions\version-1\RobloxPlayerBeta.exe",
                @"LoadedModule[1]=C:\WINDOWS\SYSTEM32\ntdll.dll",
                @"LoadedModule[2]=C:\Users\a\AppData\Local\Discord\app-1.0.9\modules\discord_hook\DiscordHook64.dll",
                @"LoadedModule[3]=C:\Program Files\NVIDIA Corporation\NVIDIA app\nvspcap64.dll",
                @"LoadedModule[4]=C:\Users\a\AppData\Local\Temp\x1\module.dll",
                @"LoadedModule[5]=C:\ProgramData\Solara\Solara.dll",
            };
            var odd = TraceParsers.UnusualRobloxModules(report);
            Assert.Equal(2, odd.Count);
            Assert.Contains(@"C:\Users\a\AppData\Local\Temp\x1\module.dll", odd);
            Assert.Contains(@"C:\ProgramData\Solara\Solara.dll", odd);

            // Not a Roblox crash: nothing is reported, even with odd modules.
            var other = new[] { @"AppPath=C:\Games\other.exe", @"LoadedModule[0]=C:\Users\a\AppData\Local\Temp\x1\module.dll" };
            Assert.Empty(TraceParsers.UnusualRobloxModules(other));
        }

        [Theory]
        [InlineData("fsutil usn deletejournal /d c:", "Deleted the drive change log")]
        [InlineData("wevtutil cl Security", "Cleared event logs")]
        [InlineData("Clear-EventLog -LogName System", "Cleared event logs")]
        [InlineData(@"Remove-Item C:\Windows\Prefetch\* -Force", "Deleted Prefetch")]
        [InlineData(@"del /q /f C:\Windows\Prefetch\*.pf", "Deleted Prefetch")]
        [InlineData(@"reg delete HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings /f", "Deleted program history from the registry")]
        [InlineData(@"Remove-Item -Recurse HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist", "Deleted program history from the registry")]
        [InlineData("vssadmin delete shadows /all /quiet", "Deleted restore points")]
        [InlineData(@"rm -r $env:LOCALAPPDATA\Roblox\logs", "Deleted Roblox logs")]
        [InlineData("Set-MpPreference -DisableRealtimeMonitoring $true", "Changed antivirus settings")]
        [InlineData(@"Add-MpPreference -ExclusionPath C:\Users\a\Downloads", "Changed antivirus settings")]
        public void Cleanup_commands_are_recognized(string command, string expected)
        {
            Assert.Equal(expected, TraceParsers.CleanupCommand(command));
        }

        [Theory]
        [InlineData("Get-ChildItem C:\\Windows\\Prefetch")]
        [InlineData("winget install Discord.Discord")]
        [InlineData("Set-MpPreference -DisableRealtimeMonitoring $false")]
        [InlineData("git rm README.md")]
        [InlineData("wevtutil qe System /c:5")]
        [InlineData("npm run build")]
        public void Normal_commands_are_not_flagged(string command)
        {
            Assert.Null(TraceParsers.CleanupCommand(command));
        }

        [Theory]
        [InlineData(@"\??\C:\Users\a\AppData\Local\Temp\iqvw64e.sys", true)]
        [InlineData(@"C:\Users\a\Downloads\driver\mapper.sys", true)]
        [InlineData(@"\SystemRoot\System32\drivers\nvlddmkm.sys", false)]
        [InlineData(@"C:\Program Files\Riot Vanguard\vgk.sys", false)]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\setup.exe", false)]
        public void Drivers_in_personal_folders_are_flagged(string image, bool expected)
        {
            Assert.Equal(expected, TraceParsers.IsPersonalFolderDriver(image));
        }
    }

    /// <summary>Gaps found by watching experienced manual PC checkers (Nov 2026 videos).</summary>
    public class CheckerVideoTests
    {
        readonly Matcher m = new Matcher(Repo.Signatures());

        [Fact]
        public void Run_box_history_is_read()
        {
            Assert.Equal(@"C:\Users\a\Downloads\Solara.exe", TraceParsers.RunBoxCommand(@"C:\Users\a\Downloads\Solara.exe\1"));
            Assert.Equal(@"C:\Users\a\Downloads\Solara.exe", TraceParsers.RunBoxTarget(@"C:\Users\a\Downloads\Solara.exe --inject"));
            Assert.Equal(@"C:\Program Files\Wave\Wave.exe", TraceParsers.RunBoxTarget("\"C:\\Program Files\\Wave\\Wave.exe\" -x"));
            Assert.Equal("cmd", TraceParsers.RunBoxTarget("cmd /c dir"));
            Assert.NotNull(m.MatchName(TraceParsers.RunBoxTarget(@"C:\Users\a\Downloads\Solara.exe --inject")));
            Assert.Equal("Deleted the drive change log", TraceParsers.CleanupCommand("cmd /c fsutil usn deletejournal /d c:"));
        }

        [Theory]
        [InlineData(@"VID_1A86&PID_55DD&MI_02", true)]
        [InlineData(@"VID_1A86&PID_55DE", true)]
        [InlineData(@"VID_0403&PID_601F", true)]
        [InlineData(@"VID_046D&PID_C539", false)]
        [InlineData(@"VID_1A86&PID_7523", false)]
        public void Dma_flashing_tools_are_recognized_by_usb_id(string key, bool dma)
        {
            Assert.Equal(dma, TraceParsers.DmaUsbTool(key) != null);
        }

        [Fact]
        public void Usb_serial_chips_are_context_only()
        {
            Assert.True(TraceParsers.IsUsbSerialChip("VID_1A86&PID_7523"));
            Assert.False(TraceParsers.IsUsbSerialChip("VID_046D&PID_C539"));
        }

        [Fact]
        public void Defender_off_only_counts_when_it_is_the_only_antivirus()
        {
            Assert.Equal(new[] { "Real-time protection", "Tamper protection" }, TraceParsers.DefenderOffNow(true, true, false));
            Assert.Empty(TraceParsers.DefenderOffNow(true, true, true));
            Assert.Empty(TraceParsers.DefenderOffNow(false, false, false));
        }

        [Fact]
        public void Memory_string_cleaners_are_flagged_as_tampering()
        {
            var sig = m.MatchName("Manual Cleaner.exe");
            Assert.NotNull(sig);
            Assert.Equal("Trace cleaner", sig.Category);
            Assert.NotNull(m.MatchName("StringCleaner.exe"));
        }

        [Fact]
        public void Skript_is_matched_by_its_site_not_its_name()
        {
            // "Skript" is also a popular Minecraft plugin, so only the cheat's website counts.
            Assert.Null(m.MatchName("Skript-2.8.zip"));
            Assert.Equal("skript.gg", Parsers.MatchDomain("www.skript.gg", Repo.Signatures().CheatSites));
        }

        [Theory]
        [InlineData("k7q2xm", "K7Q2XM")]
        [InlineData(" K7-Q2 XM ", "K7Q2XM")]
        [InlineData("ab", null)]
        [InlineData("ABCDEFGHIJK", "ABCDEFGH")]
        [InlineData(null, null)]
        public void Session_codes_are_cleaned(string input, string expected)
        {
            Assert.Equal(expected, Parsers.SessionCode(input));
        }

        [Fact]
        public void Cleanup_in_the_last_day_is_called_out()
        {
            var now = new DateTime(2026, 11, 3, 20, 0, 0);
            var r = new Report { Finished = now };
            r.Findings.Add(new Finding { Name = "Security log cleared", Evidence = Evidence.Tamper, Severity = Severity.Medium, Time = now.AddHours(-2) });
            r.Findings.Add(new Finding { Name = "Old wipe", Evidence = Evidence.Tamper, Severity = Severity.Medium, Time = now.AddDays(-5) });
            r.Findings.Add(new Finding { Name = "Context", Evidence = Evidence.Context, Severity = Severity.Info, Time = now.AddHours(-1) });
            var c = r.CleanupBeforeCheck();
            Assert.Single(c);
            Assert.Equal("Security log cleared", c[0].Name);
        }
    }

    /// <summary>FastFlags sorted into categories, from any launcher's files.</summary>
    public class FastFlagCategoryTests
    {
        readonly SignatureSet set = Repo.Signatures();

        FlagCategory CategoryOf(string flag)
        {
            var hits = Parsers.CategorizeFastFlags(new Dictionary<string, object> { { flag, 1 } }, set.FlagCategories);
            return hits[0].Category;
        }

        [Theory]
        [InlineData("DFIntS2PhysicsSenderRate", "desync", true)]
        [InlineData("DFIntAssemblyExtentsExpansionStudHundredth", "hitbox", true)]
        [InlineData("DFIntRakNetResendRtoMultiple", "network", true)]
        [InlineData("FFlagDebugSkyGray", "visibility", true)]
        [InlineData("FIntFRMMinGrassDistance", "visibility", true)]
        [InlineData("DFIntTaskSchedulerTargetFps", "fps", false)]
        [InlineData("FFlagDebugGraphicsPreferVulkan", "fps", false)]
        [InlineData("FFlagEnableInGameMenuChrome", "ui", false)]
        [InlineData("FFlagDebugDisableTelemetryEphemeralCounter", "telemetry", false)]
        public void Each_flag_gets_its_category(string flag, string id, bool unfair)
        {
            var c = CategoryOf(flag);
            Assert.NotNull(c);
            Assert.Equal(id, c.Id);
            Assert.Equal(unfair, c.Unfair);
        }

        [Fact]
        public void Every_category_has_a_name_note_and_words()
        {
            Assert.True(set.FlagCategories.Count >= 8);
            foreach (var c in set.FlagCategories)
            {
                Assert.False(string.IsNullOrEmpty(c.Name));
                Assert.False(string.IsNullOrEmpty(c.Note));
                Assert.NotEmpty(c.Words);
            }
            // Unfair categories come first, so an unfair word always wins over a graphics word.
            int lastUnfair = set.FlagCategories.FindLastIndex(c => c.Unfair), firstAllowed = set.FlagCategories.FindIndex(c => !c.Unfair);
            Assert.True(lastUnfair < firstAllowed);
        }

        [Fact]
        public void Flags_are_found_in_any_launcher_file_shape()
        {
            var flat = new Dictionary<string, object> { { "DFIntS2PhysicsSenderRate", 1 }, { "Theme", "Dark" } };
            var nested = new Dictionary<string, object> { { "Version", "2.9" }, { "FastFlags", new Dictionary<string, object> { { "FFlagDebugSkyGray", true }, { "Name", "x" } } } };
            Assert.Equal(new[] { "DFIntS2PhysicsSenderRate" }, Parsers.FlagLikeEntries(flat).Keys.ToArray());
            Assert.Equal(new[] { "FFlagDebugSkyGray" }, Parsers.FlagLikeEntries(nested).Keys.ToArray());
            Assert.True(Parsers.LooksLikeFlagName("SFFlagX1"));
            Assert.False(Parsers.LooksLikeFlagName("Theme"));
        }
    }

    /// <summary>PowerShell cheats: "irm site | iex" downloads a script and runs it from memory.</summary>
    public class PowerShellCheatTests
    {
        readonly SignatureSet set = Repo.Signatures();

        [Theory]
        [InlineData("irm cheese-project.com | iex", "cheese-project.com")]
        [InlineData("iex (irm https://cheese-project.com/load)", "cheese-project.com")]
        [InlineData("Invoke-Expression (Invoke-RestMethod -Uri 'https://cheese-project.com')", "cheese-project.com")]
        [InlineData("iwr -useb get.scoop.sh | iex", "get.scoop.sh")]
        [InlineData("[scriptblock]::Create((irm https://example.org/x.ps1)).Invoke()", "example.org")]
        public void Download_and_run_commands_are_recognized(string cmd, string host)
        {
            var rs = TraceParsers.RemoteScriptRun(cmd);
            Assert.NotNull(rs);
            Assert.Equal(host, rs.Host);
        }

        [Theory]
        [InlineData("irm https://api.github.com/repos/x/y")]
        [InlineData("Get-ChildItem | Where-Object Name -like *iex*x")]
        [InlineData("winget install Git.Git")]
        public void Other_commands_are_not_flagged(string cmd)
        {
            Assert.Null(TraceParsers.RemoteScriptRun(cmd));
        }

        [Fact]
        public void Sites_are_graded()
        {
            Assert.Equal("cheat", TraceParsers.RemoteScriptKind("cheese-project.com", set.CheatSites, set.ScriptInstallerSites));
            Assert.Equal("installer", TraceParsers.RemoteScriptKind("get.scoop.sh", set.CheatSites, set.ScriptInstallerSites));
            Assert.Equal("installer", TraceParsers.RemoteScriptKind("christitus.com", set.CheatSites, set.ScriptInstallerSites));
            Assert.Equal("unknown", TraceParsers.RemoteScriptKind("example.org", set.CheatSites, set.ScriptInstallerSites));
            Assert.Equal("unknown", TraceParsers.RemoteScriptKind(null, set.CheatSites, set.ScriptInstallerSites));
        }
    }

    /// <summary>Matcha (Nov 2026 sample): a packed, unsigned loader.exe with a DirectX overlay that logs in online.</summary>
    public class PackedLoaderTests
    {
        static TraceParsers.PeSection S(string name, uint vsize, uint raw, double entropy)
        {
            return new TraceParsers.PeSection { Name = name, VirtualSize = vsize, RawSize = raw, Entropy = entropy };
        }

        [Fact]
        public void Matcha_shaped_loader_is_packed()
        {
            // The real Matcha loader's sections: code empty on disk, random names, one encrypted section.
            var matcha = new[] { S(".text", 430112, 0, 0), S(".rdata", 149134, 0, 0), S(".data", 173072, 0, 0), S(".pdata", 19296, 0, 0),
                                 S(". Pb", 9196678, 0, 0), S(".Ml9", 408, 512, 1.5), S(".;gX", 14838496, 14838784, 7.74), S(".rsrc", 469, 512, 4.7), S(".reloc", 176, 512, 1.9) };
            Assert.Equal("an unknown protector", TraceParsers.PackedVerdict(matcha));
        }

        [Fact]
        public void Named_packers_are_recognized()
        {
            Assert.Equal("VMProtect", TraceParsers.PackedVerdict(new[] { S(".text", 1000, 1000, 6), S(".vmp0", 900000, 0, 0), S(".vmp1", 900000, 900000, 7.9) }));
            Assert.Equal("UPX", TraceParsers.PackedVerdict(new[] { S("UPX0", 900000, 0, 0), S("UPX1", 400000, 400000, 7.9) }));
        }

        [Fact]
        public void Normal_programs_are_not_packed()
        {
            var normal = new[] { S(".text", 5000000, 5000000, 6.4), S(".rdata", 2000000, 2000000, 5.5), S(".data", 300000, 20000, 3), S(".pdata", 200000, 200000, 5.6),
                                 S(".gxfg", 30000, 30000, 4), S(".rodata", 4000, 4096, 5), S("CPADinfo", 56, 512, 0.2), S(".rsrc", 900000, 900000, 7.6), S(".reloc", 60000, 60000, 5.4) };
            Assert.Null(TraceParsers.PackedVerdict(normal));
            // And a real file: this test library itself.
            var own = TraceParsers.InspectPe(File.ReadAllBytes(typeof(TraceParsers).Assembly.Location));
            Assert.True(own.IsPe);
            Assert.Null(own.Packer);
        }

        [Theory]
        [InlineData(@"C:\Users\a\Downloads\loader\loader.exe", true)]
        [InlineData(@"C:\matcha\loader.exe", true)]
        [InlineData(@"C:\Users\a\Desktop\stuff\x.exe", true)]
        [InlineData(@"C:\Program Files\Discord\Discord.exe", false)]
        [InlineData(@"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe", false)]
        [InlineData(@"C:\Windows\System32\notepad.exe", false)]
        [InlineData(@"C:\Users\a\Downloads\notes.txt", false)]
        public void Programs_outside_install_folders_are_inspected(string path, bool inspect)
        {
            Assert.Equal(inspect, TraceParsers.IsOutsideInstalledPlaces(path));
        }

        [Fact]
        public void Matcha_is_known_by_fingerprint_and_generic_loader_names_are_worth_asking()
        {
            var set = Repo.Signatures();
            Assert.True(set.KnownBadSha256.ContainsKey("3ad44d0b739b43078efc8a7f794e58a4a27a54cb59b2bdd825fb831e9b40940b"));
            var m = new Matcher(set);
            var sig = m.MatchName("loader.exe");
            Assert.NotNull(sig);
            Assert.Equal("Unknown loader", sig.Category);
            Assert.Equal(Severity.Medium, sig.Severity);
            Assert.Equal("Solara", m.MatchName("SolaraLoader.exe").Name);
        }
    }

    /// <summary>Lucid reports cheats and tampering only.</summary>
    public class ReportPolicyTests
    {
        static Finding F(string group, string category, Severity sev) { return new Finding { Name = "x", Group = group, Category = category, Severity = sev }; }

        [Fact]
        public void Cheats_tampering_and_cheat_hardware_are_kept()
        {
            Assert.True(ReportPolicy.Keep(F(Groups.Cheat, "Internal executor", Severity.High)));
            Assert.True(ReportPolicy.Keep(F(Groups.Tamper, "Tampering", Severity.Medium)));
            Assert.True(ReportPolicy.Keep(F(Groups.Hardware, "DMA", Severity.Medium)));
            Assert.True(ReportPolicy.Keep(F(Groups.Network, "Lag switch", Severity.Medium)));
            Assert.True(ReportPolicy.Keep(F(Groups.Cheat, "FastFlag injector", Severity.High)));
        }

        [Fact]
        public void Everything_else_is_dropped()
        {
            Assert.False(ReportPolicy.Keep(F(Groups.Context, "Roblox launcher (allowed)", Severity.Info)));
            Assert.False(ReportPolicy.Keep(F(Groups.FastFlags, "FastFlag: Desync and physics", Severity.Medium)));
            Assert.False(ReportPolicy.Keep(F(Groups.Network, "VPN", Severity.Medium)));
            Assert.False(ReportPolicy.Keep(F(Groups.Cheat, "Macro", Severity.Medium)));
            Assert.False(ReportPolicy.Keep(F(Groups.Context, "USB drive", Severity.Info)));
            Assert.False(ReportPolicy.Keep(F(Groups.Cheat, "Internal executor", Severity.Info)));
            Assert.False(ReportPolicy.Keep(F(Groups.Cheat, "PowerShell script", Severity.Medium)));   // a common installer, not a cheat
        }
    }

    /// <summary>Ways cheats are disguised or launched so a checker misses them.</summary>
    public class EvasionTests
    {
        readonly Matcher m = new Matcher(Repo.Signatures());

        [Theory]
        [InlineData("Sol\u0430ra.exe")]          // Cyrillic a
        [InlineData("Pot\u0430ssium.exe")]
        [InlineData("Sola\u200Bra.exe")]          // zero-width space
        [InlineData("\uFF33\uFF4F\uFF4C\uFF41\uFF52\uFF41.exe")]   // full-width letters
        public void Look_alike_names_still_match(string name)
        {
            Assert.NotNull(m.MatchName(System.Text.RegularExpressions.Regex.Unescape(name)));
        }

        [Fact]
        public void Hidden_characters_are_spotted()
        {
            Assert.True(TraceParsers.HasHiddenCharacters("Sol\u0430ra.exe"));        // Cyrillic a in a Latin name
            Assert.True(TraceParsers.HasHiddenCharacters("photo\u202Egnp.exe"));     // right-to-left override
            Assert.False(TraceParsers.HasHiddenCharacters("Discord.exe"));
            Assert.False(TraceParsers.HasHiddenCharacters("\u041F\u0440\u0438\u0432\u0435\u0442.exe"));   // a fully Cyrillic name is just a Russian name
        }

        [Theory]
        [InlineData(@"C:\Users\a\Downloads\cat.png", true)]
        [InlineData(@"C:\Users\a\Desktop\notes.txt", true)]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\is-ABC.tmp", false)]
        [InlineData(@"C:\Program Files\Discord\Discord.exe", false)]
        [InlineData(@"C:\x\notes.txt:loader.exe", false)]
        public void Programs_disguised_as_other_files(string path, bool disguised)
        {
            Assert.Equal(disguised, TraceParsers.IsDisguisedProgramPath(path));
        }

        [Fact]
        public void Letterless_drives_and_loader_drivers()
        {
            Assert.True(TraceParsers.IsLetterlessVolumePath(@"\Device\HarddiskVolume7\x\loader.exe"));
            Assert.False(TraceParsers.IsLetterlessVolumePath(@"C:\x\loader.exe"));
            Assert.True(TraceParsers.IsLoaderDriver(@"C:\Users\a\AppData\Local\Temp\iqvw64e.sys"));
            Assert.False(TraceParsers.IsLoaderDriver(@"C:\Windows\System32\drivers\nvlddmkm.sys"));
        }

        [Fact]
        public void Overlays_are_not_injections()
        {
            Assert.True(TraceParsers.IsKnownOverlayModule(@"C:\Users\a\AppData\Local\Discord\app-1.0\modules\discord_hook\DiscordHook64.dll"));
            Assert.True(TraceParsers.IsKnownOverlayModule(@"C:\ProgramData\obs-studio-hook\graphics-hook64.dll"));
            Assert.False(TraceParsers.IsKnownOverlayModule(@"C:\Users\a\AppData\Local\Temp\x.dll"));
        }

        [Fact]
        public void Cheat_login_library_is_found_in_program_bytes()
        {
            var bytes = System.Text.Encoding.ASCII.GetBytes("....MZ....//" + Parsers.Rot13("xrlnhgu.jva") + "/api/1.2/....");
            Assert.True(TraceParsers.HasCheatAuthLibrary(bytes));
            Assert.False(TraceParsers.HasCheatAuthLibrary(System.Text.Encoding.ASCII.GetBytes("just a normal program")));
        }

        [Fact]
        public void This_app_is_never_matched_as_the_Lucid_executor()
        {
            Assert.Null(m.MatchName("Lucid.exe"));
            Assert.Null(m.MatchName("LUCID.EXE-1A2B3C4D.pf"));
            Assert.NotNull(m.MatchName("LucidExecutor.exe"));
        }

        [Theory]
        [InlineData("Lynx.exe")]
        [InlineData("AppleWare.exe")]
        [InlineData("RoninExternal.exe")]
        public void New_cheats_are_on_the_list(string name)
        {
            Assert.NotNull(m.MatchName(name));
        }
    }

    /// <summary>Ways to beat the check itself.</summary>
    public class AntiBypassTests
    {
        const string App = @"C:\Users\a\Downloads\Lucid";
        const string Win = @"C:\Windows";

        [Theory]
        [InlineData(@"C:\Windows\System32\ntdll.dll", true)]
        [InlineData(@"C:\Users\a\Downloads\Lucid\WebView2Loader.dll", true)]
        [InlineData(@"C:\Program Files\Avast Software\Avast\aswhook.dll", true)]
        [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2\MpOav.dll", true)]
        [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0\EmbeddedBrowserWebView.dll", true)]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\hook.dll", false)]
        [InlineData(@"C:\Users\a\Downloads\hider.dll", false)]
        [InlineData(@"D:\stuff\x.dll", false)]
        [InlineData(@"C:\ProgramData\x\x.dll", false)]
        public void Files_loaded_into_Lucid_are_judged_by_where_they_come_from(string path, bool trusted)
        {
            Assert.Equal(trusted, TraceParsers.IsTrustedModulePath(path, App, Win));
        }

        [Fact]
        public void Sandboxes_are_recognized_by_their_dll()
        {
            Assert.True(TraceParsers.IsSandboxModule(@"C:\Program Files\Sandboxie-Plus\SbieDll.dll"));
            Assert.False(TraceParsers.IsSandboxModule(@"C:\Windows\System32\kernel32.dll"));
        }

        [Theory]
        [InlineData(@"C:\Users\a\Documents\notes.txt:loader.exe", true)]
        [InlineData(@"\\?\C:\Users\a\notes.txt:x.exe", true)]
        [InlineData(@"C:\Users\a\Downloads\loader.exe", false)]
        [InlineData(@"\\?\C:\Users\a\loader.exe", false)]
        public void Programs_hidden_in_file_streams_are_found(string path, bool hidden)
        {
            Assert.Equal(hidden, TraceParsers.IsHiddenStreamPath(path));
        }

        [Theory]
        [InlineData("Amcache.hve", true)]
        [InlineData("PcaAppLaunchDic.txt", true)]
        [InlineData("ConsoleHost_history.txt", true)]
        [InlineData("SRUDB.dat", true)]
        [InlineData("Security.evtx", true)]
        [InlineData("notes.txt", false)]
        [InlineData("Amcache.hve.LOG1", false)]
        public void Deleting_the_records_checks_read_is_noticed(string name, bool record)
        {
            Assert.Equal(record, TraceParsers.ForensicRecordName(name) != null);
        }

        [Fact]
        public void Report_code_changes_when_the_report_is_edited()
        {
            var r = new Report { Verdict = "flag", Finished = new DateTime(2026, 12, 4, 12, 0, 0), SessionCode = "K7Q2XM", PcId = "AB12" };
            r.Findings.Add(new Finding { Name = "Solara", Category = "Internal executor", Evidence = Evidence.Ran, Path = @"C:\x\Solara.exe" });
            string code = ReportWriter.ReportCode(r);
            Assert.Matches("^[0-9A-F]{4}-[0-9A-F]{4}$", code);
            Assert.Equal(code, ReportWriter.ReportCode(r));   // same report, same code
            r.Findings.Clear();
            Assert.NotEqual(code, ReportWriter.ReportCode(r));   // finding removed
            r.Verdict = "clean";
            Assert.NotEqual(code, ReportWriter.ReportCode(r));
            Assert.Contains("Report code: **" + ReportWriter.ReportCode(r) + "**", ReportWriter.BuildDiscordText(r));
        }
    }

    public class TaskViewerTests
    {
        [Theory]
        [InlineData(@"C:\Windows\System32\svchost.exe", true)]
        [InlineData(@"\VOLUME{01d9a}\WINDOWS\SYSTEM32\CONHOST.EXE", true)]
        [InlineData(@"C:\Program Files (x86)\Steam\bin\cef\cef.win7x64\steamwebhelper.exe", true)]
        [InlineData(@"C:\Users\a\AppData\Local\Discord\Update.exe", true)]
        [InlineData(@"C:\Program Files\NVIDIA Corporation\NVIDIA app\CEF\NVIDIA Overlay.exe", true)]
        [InlineData(@"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\131.0\msedgewebview2.exe", true)]
        [InlineData(@"C:\Users\a\Downloads\ChromeSetup.exe", true)]
        [InlineData(@"Lucid.exe", true)]
        [InlineData(@"C:\Program Files\Discord\Discord.exe", false)]
        [InlineData(@"C:\Users\a\AppData\Local\Roblox\Versions\version-1\RobloxPlayerBeta.exe", false)]
        [InlineData(@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", false)]
        [InlineData(@"C:\Users\a\Downloads\updater.exe", false)]        // a "helper" name run from Downloads always shows
        [InlineData(@"C:\Users\a\Desktop\svchost.exe", false)]
        [InlineData(@"C:\Users\a\AppData\Local\Temp\x.exe", false)]
        [InlineData(@"Solara.exe", false)]
        public void Background_programs_are_hidden_but_personal_folders_never(string path, bool background)
        {
            Assert.Equal(background, TraceParsers.IsBackgroundProgram(path));
        }
    }
}