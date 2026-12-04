using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace PCCheck.Engine
{
    /// <summary>
    /// Checks against the ways someone could beat the check itself: tampering with Lucid while it runs,
    /// switching off the Windows records it reads before cheating, hiding a cheat in another Windows install
    /// or a hidden file stream, and wiping program history. Read-only, like everything else.
    /// </summary>
    public sealed partial class Scanner
    {
        readonly Dictionary<string, int> userAssistCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        bool selfReported;

        string ScanIntegrity()
        {
            var found = new List<string>();
            Tick("Checking Lucid itself", 0.2);
            if (CheckSelf()) found.Add("Lucid was tampered with");
            Tick("Checking Windows' activity records are switched on", 0.6);
            ScanRecordingSwitchedOff(found);
            ScanRecordPolicies(found);
            return found.Count == 0 ? "Lucid and Windows' records are intact" : string.Join(", ", found);
        }

        /// <summary>
        /// Files loaded into Lucid's own process from places only programs the user ran can write to, a sandbox
        /// running Lucid, or a debugger attached. Any of these can hide results or fake the report.
        /// </summary>
        bool CheckSelf()
        {
            if (selfReported) return true;
            string appDir = Path.GetDirectoryName(Process.GetCurrentProcess().MainModule.FileName);
            var odd = new List<string>();
            string sandbox = null;
            try
            {
                foreach (ProcessModule m in Process.GetCurrentProcess().Modules)
                {
                    string path = m.FileName ?? "";
                    if (TraceParsers.IsSandboxModule(path)) sandbox = Path.GetFileName(path);
                    else if (WebViewLoader.IsOurLoader(path)) continue;   // Lucid's own copy of Microsoft's loader, checked by fingerprint
                    else if (!TraceParsers.IsTrustedModulePath(path, appDir, windowsDir)) odd.Add(path);
                }
            }
            catch (Exception ex) { notes.Add("Couldn't list Lucid's own modules: " + ex.Message); }

            if (sandbox != null)
            {
                Add(Simple("Lucid is running inside a sandbox", "Check tampered with", Severity.High, Evidence.Tamper, Groups.Tamper, DateTime.Now, sandbox, "Lucid self-check",
                    "Lucid itself is running inside a sandbox (" + sandbox + "), which shows it a fake, empty copy of the PC. This check can't be trusted. Ask for a new check outside the sandbox."));
                selfReported = true;
            }
            foreach (var path in odd.Take(5))
            {
                Add(Simple("Unknown file loaded into Lucid", "Check tampered with", Severity.High, Evidence.Tamper, Groups.Tamper, DateTime.Now, path, "Lucid self-check",
                    "This file was loaded into Lucid while it ran. It isn't part of Windows, Lucid or an installed program, so something injected it, which is how a check gets its results hidden. Ask for a new check after a restart."));
                selfReported = true;
            }
            if (Debugger.IsAttached)
            {
                Add(Simple("A debugger was attached to Lucid", "Check tampered with", Severity.High, Evidence.Tamper, Groups.Tamper, DateTime.Now, "Debugger attached", "Lucid self-check",
                    "Something was controlling Lucid while it ran, so its results could have been changed. Ask for a new check."));
                selfReported = true;
            }
            return selfReported;
        }

        /// <summary>Runs after every area: the self-check again (in case something was injected mid-scan), hidden-stream runs and wiped history.</summary>
        void CheckLucidAfterScan()
        {
            CheckSelf();
            CheckWipedUserAssist();
        }

        /// <summary>The Windows records that show which programs ran, switched off before cheating so nothing is recorded.</summary>
        void ScanRecordingSwitchedOff(List<string> found)
        {
            var services = new[]
            {
                Tuple.Create("bam", "Program activity recording (BAM) is switched off",
                    "Windows' Background Activity Moderator records every program that runs. It's on by default and nothing normal turns it off; switching it off stops those records being written."),
                Tuple.Create("EventLog", "Windows event logging is switched off",
                    "Windows keeps event logs all the time. With the Event Log service off, nothing gets logged, including cleared logs and clock changes."),
                Tuple.Create("SysMain", "Prefetch recording (SysMain) is switched off",
                    "SysMain writes the Prefetch records of which programs ran. Some \"FPS boost\" guides switch it off too, so ask when and why it was done."),
                Tuple.Create("PcaSvc", "Program launch log (PCA) is switched off",
                    "The Program Compatibility Assistant keeps a log of programs started. Some tweak guides switch it off too, so ask when and why.")
            };
            foreach (var svc in services)
            {
                try
                {
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc.Item1))
                    {
                        if (k == null) continue;
                        object start = k.GetValue("Start");
                        if (!(start is int) || (int)start != 4) continue;
                        Add(Simple(svc.Item2, "Records switched off", Severity.Medium, Evidence.Tamper, Groups.Tamper, null,
                            @"HKLM\SYSTEM\CurrentControlSet\Services\" + svc.Item1 + " (disabled)", "Windows services", svc.Item3));
                        found.Add("Records switched off");
                    }
                }
                catch { }
            }

            foreach (var sid in LoadedUserSids())
            {
                try
                {
                    using (var k = Registry.Users.OpenSubKey(sid + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"))
                    {
                        object v = k == null ? null : k.GetValue("Start_TrackProgs");
                        if (!(v is int) || (int)v != 0) continue;
                        Add(Simple("Windows' list of launched programs is switched off", "Records switched off", Severity.Medium, Evidence.Tamper, Groups.Tamper, null,
                            "Settings > Privacy > \"Let Windows track app launches\" is off", "Windows settings",
                            "This stops Windows recording which programs were opened (UserAssist). Some people turn it off for privacy, so ask about it."));
                        if (!found.Contains("Records switched off")) found.Add("Records switched off");
                    }
                }
                catch { }
            }
        }

        /// <summary>
        /// UserAssist (Windows' count of programs opened from the Start menu, taskbar and Explorer) normally holds dozens of
        /// entries. Almost none on an account that's been used for weeks, with tracking on, means it was wiped.
        /// </summary>
        void CheckWipedUserAssist()
        {
            foreach (var kv in userAssistCounts)
            {
                if (kv.Value >= 5) continue;
                bool trackingOff = false;
                try
                {
                    using (var k = Registry.Users.OpenSubKey(kv.Key + @"\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"))
                    {
                        object v = k == null ? null : k.GetValue("Start_TrackProgs");
                        trackingOff = v is int && (int)v == 0;
                    }
                }
                catch { }
                if (trackingOff) continue;   // reported as "switched off" instead
                var profile = profiles.FirstOrDefault(p => p.Sid.Equals(kv.Key, StringComparison.OrdinalIgnoreCase));
                DateTime created;
                try { created = profile == null ? DateTime.Now : Directory.GetCreationTime(profile.Path); } catch { continue; }
                if (created > DateTime.Now.AddDays(-30)) continue;   // a new account really has a short list
                Add(Simple("Program history was wiped", "Tampering", Severity.Medium, Evidence.Tamper, Groups.Tamper, null,
                    "UserAssist: " + kv.Value + (kv.Value == 1 ? " entry" : " entries") + " on an account in use since " + created.ToString("d"), "Registry",
                    "Windows keeps a running list of every program opened on this account, and after weeks of use it has dozens of entries. This one is almost empty, so it was cleared, which cleaners and bypass scripts do to hide cheats."));
            }
        }

        /// <summary>Programs run from a hidden file stream ("notes.txt:loader.exe"), a way to keep a cheat inside an innocent file.</summary>
        void CheckHiddenStreamRuns()
        {
            int added = 0;
            foreach (var run in bamRuns.Where(r => TraceParsers.IsHiddenStreamPath(r.Item1)).OrderByDescending(r => r.Item2))
            {
                if (added++ >= 5) break;
                var f = Simple("Program ran from inside another file", "Hidden cheat", Severity.High, Evidence.Ran, Groups.Cheat, run.Item2, run.Item1, "BAM",
                    "This program was stored in a hidden stream inside another file, so it doesn't show up as its own file anywhere. Normal software never runs like this; it's a way to hide a cheat.");
                f.RunTimes.Add(run.Item2);
                Add(f);
            }
        }

        /// <summary>Another Windows on a second drive or partition: cheat there, then boot the clean one for the check.</summary>
        void ScanOtherWindowsInstalls(List<string> found)
        {
            try
            {
                foreach (var d in DriveInfo.GetDrives())
                {
                    string root;
                    try
                    {
                        if (d.DriveType != DriveType.Fixed || !d.IsReady) continue;
                        root = d.Name.TrimEnd('\\');
                        if (root.Equals(systemDrive, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!File.Exists(Path.Combine(d.Name, @"Windows\System32\config\SYSTEM"))) continue;
                    }
                    catch { continue; }
                    DateTime? used = null;
                    try { used = File.GetLastWriteTime(Path.Combine(d.Name, @"Windows\System32\config\SYSTEM")); } catch { }
                    Add(Simple("Another copy of Windows is on drive " + root, "Second Windows", Severity.Medium, Evidence.Tamper, Groups.Tamper, used,
                        root + @"\Windows", "Drives",
                        "This PC has a second Windows install" + (used.HasValue ? ", last used " + used.Value.ToString("g") : "") +
                        ". Someone can cheat on one Windows and run the check on the other, clean one. Ask which one they play on, and check that one too."));
                    found.Add("Second Windows install");
                }
            }
            catch { }
        }
    }
}
