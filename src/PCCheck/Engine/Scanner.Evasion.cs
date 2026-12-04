using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace PCCheck.Engine
{
    /// <summary>
    /// Checks for the ways cheats are hidden from PC checks: disguised names and file types, hidden drives,
    /// records switched off by policy or quietly paused, locked folders, scheduled-task launches,
    /// files injected into Roblox right now and kernel driver loaders. Read-only, like everything else.
    /// </summary>
    public sealed partial class Scanner
    {
        /// <summary>Programs that ran with a disguised name or file type, or from a drive with no letter. Runs after the program history.</summary>
        void CheckDisguisedRuns()
        {
            int disguised = 0, hiddenChars = 0, letterless = 0;
            foreach (var run in bamRuns.OrderByDescending(r => r.Item2))
            {
                string path = run.Item1;
                if (disguised < 5 && TraceParsers.IsDisguisedProgramPath(path))
                {
                    disguised++;
                    var f = Simple("Program disguised as " + Kind(path), "Hidden cheat", Severity.High, Evidence.Ran, Groups.Cheat, run.Item2, path, "BAM",
                        "Windows recorded this file running as a program, but its name says it's " + Kind(path) + ". Renaming a program to look like a picture or text file is a way to hide a cheat. Normal software never does this.");
                    f.RunTimes.Add(run.Item2);
                    Add(f);
                }
                string name = SafeFileName(path);
                if (hiddenChars < 5 && TraceParsers.HasHiddenCharacters(name))
                {
                    hiddenChars++;
                    var f = Simple("Program name uses hidden or look-alike characters", "Hidden cheat", Severity.High, Evidence.Ran, Groups.Cheat, run.Item2, path, "BAM",
                        "This program's name contains invisible characters or letters from another alphabet that look like normal ones. That's done so name checks miss it. Lucid also reads names with those characters removed.");
                    f.RunTimes.Add(run.Item2);
                    Add(f);
                }
                if (letterless < 5 && TraceParsers.IsLetterlessVolumePath(path))
                {
                    letterless++;
                    var f = Simple("Program ran from a drive with no letter", "Hidden drive", Severity.Medium, Evidence.Ran, Groups.Tamper, run.Item2, path, "BAM",
                        "This program ran from a drive or partition that has no drive letter now, so it doesn't show in File Explorer. Cheats are kept on hidden partitions so the files can't be found. Ask what that drive is.");
                    f.RunTimes.Add(run.Item2);
                    Add(f);
                }
            }

            // Prefetch file names give the program's real name too: CHEAT.PNG-1A2B3C4D.pf
            if (!admin) return;
            try
            {
                foreach (var pf in Directory.EnumerateFiles(Path.Combine(windowsDir, "Prefetch"), "*.pf"))
                {
                    string fn = Path.GetFileName(pf);
                    int dash = fn.LastIndexOf('-');
                    string exe = dash > 0 ? fn.Substring(0, dash) : fn;
                    if (disguised >= 5 || !TraceParsers.IsDisguisedProgramPath(exe)) continue;
                    disguised++;
                    DateTime? last = null; try { last = File.GetLastWriteTime(pf); } catch { }
                    Add(Simple("Program disguised as " + Kind(exe), "Hidden cheat", Severity.High, Evidence.Ran, Groups.Cheat, last, exe, "Prefetch",
                        "Windows recorded \"" + exe + "\" running as a program. Its name says it's " + Kind(exe) + ", which is a way to hide a cheat."));
                }
            }
            catch { }
        }

        static string SafeFileName(string path) { try { return Path.GetFileName(path.TrimEnd('\\')); } catch { return path; } }

        static string Kind(string path)
        {
            string ext = "";
            try { ext = Path.GetExtension(path).ToLowerInvariant(); } catch { }
            switch (ext)
            {
                case ".png": case ".jpg": case ".jpeg": case ".gif": case ".bmp": case ".webp": case ".ico": return "a picture";
                case ".txt": case ".log": case ".ini": case ".cfg": case ".json": case ".xml": case ".csv": return "a text file";
                case ".zip": case ".rar": case ".7z": return "an archive";
                case ".mp3": case ".mp4": case ".wav": case ".ogg": case ".mkv": return "a media file";
                default: return "a " + ext.TrimStart('.') + " file";
            }
        }

        /// <summary>Partitions with a file system but no drive letter: a place to keep a cheat out of sight.</summary>
        void ScanHiddenVolumes(List<string> found)
        {
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT DriveLetter, Label, FileSystem, Capacity, DeviceID FROM Win32_Volume"))
                {
                    foreach (ManagementObject v in searcher.Get())
                    {
                        using (v)
                        {
                            if (v["DriveLetter"] != null) continue;
                            string fs = v["FileSystem"] as string, label = (v["Label"] as string) ?? "";
                            ulong cap = 0; try { cap = Convert.ToUInt64(v["Capacity"] ?? 0); } catch { }
                            if (string.IsNullOrEmpty(fs) || fs.Equals("FAT32", StringComparison.OrdinalIgnoreCase) && cap < (2UL << 30)) continue;   // EFI partitions
                            if (cap < (4UL << 30)) continue;                                                                                    // recovery and system partitions are small
                            string l = label.ToLowerInvariant();
                            if (l.Contains("recovery") || l.Contains("winre") || l.Contains("system") || l.Contains("reserved") || l.Contains("restore")) continue;
                            Add(Simple("A drive is hidden (no drive letter)", "Hidden drive", Severity.Medium, Evidence.Tamper, Groups.Tamper, null,
                                (label.Length > 0 ? "\"" + label + "\", " : "") + fs + ", " + (cap >> 30) + " GB, no letter", "Drives",
                                "This partition has files on it but no drive letter, so it doesn't appear in File Explorer and checkers that only look at lettered drives skip it. Ask what's on it."));
                            if (!found.Contains("Hidden drive")) found.Add("Hidden drive");
                        }
                    }
                }
            }
            catch (Exception ex) { notes.Add("Couldn't list volumes: " + ex.Message); }
        }

        /// <summary>Windows records turned off with policy settings rather than services: the launch log (PCA) and the recent-files list.</summary>
        void ScanRecordPolicies(List<string> found)
        {
            var checks = new[]
            {
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisablePCA", "Program launch log (PCA) is turned off by policy",
                    "A policy setting stops the Program Compatibility Assistant from logging programs that start."),
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableEngine", "Compatibility records are turned off by policy",
                    "A policy setting stops Windows' compatibility engine, which also keeps records of programs that ran."),
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRecentDocsHistory", "Recent files list is turned off for everyone",
                    "A policy setting stops Windows keeping the list of recently opened files."),
                Tuple.Create(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "ClearRecentDocsOnExit", "Recent files are wiped at every sign-out",
                    "A policy setting wipes the recent files list every time the user signs out.")
            };
            foreach (var c in checks) PolicyCheck(c.Item1, c.Item2, c.Item3, c.Item4, c.Item5, found);
            foreach (var sid in LoadedUserSids())
            {
                PolicyCheck(Registry.Users, sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRecentDocsHistory", "Recent files list is turned off",
                    "A policy setting stops Windows keeping this account's list of recently opened files.", found);
                PolicyCheck(Registry.Users, sid + @"\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "ClearRecentDocsOnExit", "Recent files are wiped at every sign-out",
                    "A policy setting wipes this account's recent files list every time it signs out.", found);
            }
        }

        void PolicyCheck(RegistryKey hive, string path, string value, string title, string note, List<string> found)
        {
            try
            {
                using (var k = hive.OpenSubKey(path))
                {
                    object v = k == null ? null : k.GetValue(value);
                    if (!(v is int) || (int)v != 1) return;
                    Add(Simple(title, "Records switched off", Severity.Medium, Evidence.Tamper, Groups.Tamper, null, path + @"\" + value + " = 1", "Windows policy",
                        note + " Nothing normal sets this on a home PC. Bypass scripts do it so cheats leave no record. Ask when and why."));
                    if (!found.Contains("Records switched off")) found.Add("Records switched off");
                }
            }
            catch { }
        }

        /// <summary>
        /// Windows writes a Prefetch record for every program about ten seconds after it starts, Lucid included.
        /// If Prefetch is on but Lucid's own record never appeared, recording was paused (for example by suspending the service).
        /// </summary>
        void CheckPrefetchRecordingNow(DateTime lucidStarted)
        {
            if (!admin || cancelled) return;
            if ((DateTime.Now - lucidStarted).TotalSeconds < 40) return;   // too soon to tell
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"))
                {
                    object v = k == null ? null : k.GetValue("EnablePrefetcher");
                    if (!(v is int) || ((int)v != 1 && (int)v != 3)) return;   // off or boot-only: reported elsewhere or not applicable
                }
                string exe = Path.GetFileName(Process.GetCurrentProcess().MainModule.FileName).ToUpperInvariant();
                string dir = Path.Combine(windowsDir, "Prefetch");
                if (!Directory.Exists(dir)) return;
                bool fresh = Directory.EnumerateFiles(dir, exe + "-*.pf").Any(f => { try { return File.GetLastWriteTime(f) >= lucidStarted.AddSeconds(-5); } catch { return false; } });
                if (fresh) return;
                Add(Simple("Windows isn't recording programs right now", "Records switched off", Severity.Medium, Evidence.Tamper, Groups.Tamper, DateTime.Now,
                    @"C:\Windows\Prefetch (no record of Lucid itself)", "Lucid self-check",
                    "Prefetch is switched on, but Windows didn't record Lucid running during this check. That happens when the recording service is paused or blocked, which hides any program that ran since. Ask for a new check after a restart."));
            }
            catch { }
        }

        /// <summary>Folders in the user's profile that even an administrator can't read: permissions changed to hide what's inside.</summary>
        void CheckLockedFolders(List<string> found)
        {
            if (!admin) return;
            int reported = 0;
            foreach (var p in profiles)
            {
                foreach (var rel in new[] { "Desktop", "Downloads", "Documents", @"AppData\Local", @"AppData\Roaming", @"AppData\Local\Temp", @"AppData\LocalLow" })
                {
                    if (reported >= 5 || cancelled) return;
                    string dir = Path.Combine(p.Path, rel);
                    var toCheck = new List<string> { dir };
                    try
                    {
                        if (!Directory.Exists(dir)) continue;
                        toCheck.AddRange(Directory.EnumerateDirectories(dir).Take(400));
                    }
                    catch (UnauthorizedAccessException) { }
                    catch { continue; }
                    foreach (var d in toCheck)
                    {
                        if (reported >= 5) break;
                        try
                        {
                            var attr = File.GetAttributes(d);
                            if ((attr & FileAttributes.ReparsePoint) != 0) continue;   // old "My Documents"-style links deny listing by design
                            using (var e = Directory.EnumerateFileSystemEntries(d).GetEnumerator()) e.MoveNext();
                        }
                        catch (UnauthorizedAccessException)
                        {
                            reported++;
                            Add(Simple("A folder is locked so it can't be checked", "Locked folder", Severity.Medium, Evidence.Tamper, Groups.Tamper, SafeTime(d),
                                d, "Folder permissions",
                                "This folder's permissions were changed so that even an administrator can't look inside. Normal apps don't do that to folders in a user's profile; it's a way to hide files from a check. Ask what's in it."));
                            if (!found.Contains("Locked folder")) found.Add("Locked folder");
                        }
                        catch { }
                    }
                }
            }
        }

        static DateTime? SafeTime(string path) { try { return Directory.GetLastWriteTime(path); } catch { return null; } }

        static readonly Regex TaskCommand = new Regex(@"<Command>\s*([^<]+?)\s*</Command>", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>Scheduled tasks that start a cheat, or a program from Downloads, Desktop or Temp: a way to launch something without it showing as run by the user.</summary>
        void ScanScheduledTasks(List<string> found)
        {
            string root = Path.Combine(windowsDir, @"System32\Tasks");
            int reported = 0;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).Take(3000).ToList(); }
            catch (Exception ex) { notes.Add("Couldn't read scheduled tasks: " + ex.Message); return; }
            foreach (var file in files)
            {
                if (reported >= 6 || cancelled) break;
                string xml;
                try { var fi = new FileInfo(file); if (fi.Length > 256 * 1024) continue; xml = File.ReadAllText(file); } catch { continue; }
                foreach (Match m in TaskCommand.Matches(xml))
                {
                    string cmd = Environment.ExpandEnvironmentVariables(m.Groups[1].Value.Trim().Trim('"'));
                    DateTime? created = null; try { created = File.GetCreationTime(file); } catch { }
                    var sig = matcher.MatchName(cmd);
                    if (sig != null)
                    {
                        reported++;
                        var f = FromSignature(sig, Evidence.WasHere, cmd, created, "Scheduled task");
                        f.Note = (sig.Note == null ? "" : sig.Note + " ") + "A scheduled task named \"" + Path.GetFileName(file) + "\" starts it.";
                        Add(f);
                        continue;
                    }
                    string low = cmd.ToLowerInvariant();
                    bool personal = low.Contains(@"\downloads\") || low.Contains(@"\desktop\") || low.Contains(@"\appdata\local\temp\") || low.Contains(@"\documents\");
                    if (!personal || !low.EndsWith(".exe") || !created.HasValue || created.Value < DateTime.Now.AddDays(-30)) continue;
                    reported++;
                    Add(Simple("Scheduled task starts a program from a personal folder", "Hidden launch", Severity.Medium, Evidence.WasHere, Groups.Cheat, created,
                        cmd, "Scheduled task",
                        "A scheduled task named \"" + Path.GetFileName(file) + "\", made in the last 30 days, starts a program from Downloads, Desktop, Documents or Temp. Installed software doesn't run from there. Launching a cheat through a task is a way to keep it out of the user's own program history. Ask what it is."));
                    if (!found.Contains("Scheduled task")) found.Add("Scheduled task");
                }
            }
        }

        /// <summary>Files loaded into Roblox right now that aren't part of Roblox, Windows, an installed program or a known overlay: an injected cheat.</summary>
        void CheckRobloxModules(List<string> found)
        {
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    string pn;
                    try { pn = p.ProcessName; } catch { continue; }
                    if (!pn.Equals("RobloxPlayerBeta", StringComparison.OrdinalIgnoreCase) && !pn.Equals("Windows10Universal", StringComparison.OrdinalIgnoreCase)) continue;
                    string robloxDir;
                    try { robloxDir = Path.GetDirectoryName(p.MainModule.FileName); } catch { continue; }
                    if (pn.Equals("Windows10Universal", StringComparison.OrdinalIgnoreCase) && robloxDir.IndexOf("ROBLOX", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    int reported = 0;
                    try
                    {
                        foreach (ProcessModule m in p.Modules)
                        {
                            string path = m.FileName ?? "";
                            if (TraceParsers.IsTrustedModulePath(path, robloxDir, windowsDir) || TraceParsers.IsKnownOverlayModule(path)) continue;
                            if (Native.IsSigned(path) == true) continue;
                            if (reported++ >= 5) break;
                            var sig = matcher.MatchName(path);
                            var f = sig != null ? FromSignature(sig, Evidence.Running, path, DateTime.Now, "Loaded into Roblox")
                                : Simple("Unknown file injected into Roblox", "Injected cheat", Severity.High, Evidence.Running, Groups.Cheat, DateTime.Now, path, "Loaded into Roblox",
                                    "Roblox is running right now with this file loaded inside it. It isn't part of Roblox, Windows, an installed program or a known overlay, and it isn't signed. That's what an injected executor looks like.");
                            f.IsCheat = true;
                            Add(f);
                            if (!found.Contains("Injected into Roblox")) found.Add("Injected into Roblox");
                        }
                    }
                    catch (Exception ex) { notes.Add("Couldn't list Roblox's loaded files: " + ex.Message); }
                }
            }
        }
    }
}
