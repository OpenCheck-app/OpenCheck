using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PCCheck.Engine
{
    /// <summary>One program in the recent-activity list: what it is, when it last ran, and whether it's still there.</summary>
    public sealed class ActivityItem
    {
        public string Name;
        public string Path;
        public DateTime? LastRun;
        public int RunCount;
        public bool Deleted;
        public DateTime? DeletedAt;
        public bool Running;
        public bool OnCheatList;
        /// <summary>Windows, drivers, updaters and helper processes: hidden in the task viewer unless asked for.</summary>
        public bool Background;
        public readonly SortedSet<string> Sources = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Recent activity, like a task history: every program that ran in the last 7 days, including ones deleted since.
    /// It's shown on screen during the check only. It's never copied, saved or put in the report
    /// (ReportWriter doesn't read it, and the report code doesn't cover it).
    /// </summary>
    public sealed partial class Scanner
    {
        public const int ActivityDays = 7;
        const int ActivityMax = 500;
        readonly Dictionary<string, ActivityItem> activity = new Dictionary<string, ActivityItem>(StringComparer.OrdinalIgnoreCase);
        readonly DateTime activitySince = DateTime.Now.AddDays(-ActivityDays);

        /// <summary>Records a program run. Entries are merged by file name, keeping the fullest path and the latest time.</summary>
        void NoteActivity(string pathOrName, DateTime? time, string source, int runCount = 0, bool running = false)
        {
            if (string.IsNullOrWhiteSpace(pathOrName)) return;
            if (!running && (!time.HasValue || time.Value < activitySince)) return;
            string name;
            try { name = Path.GetFileName(pathOrName.TrimEnd('\\')); } catch { return; }
            if (string.IsNullOrEmpty(name) || !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;

            ActivityItem item;
            if (!activity.TryGetValue(name, out item))
            {
                if (activity.Count >= ActivityMax) return;
                item = new ActivityItem { Name = name };
                activity[name] = item;
            }
            if (pathOrName.IndexOf('\\') >= 0 && (item.Path == null || item.Path.Length < pathOrName.Length)) item.Path = pathOrName;
            if (time.HasValue && (!item.LastRun.HasValue || time.Value > item.LastRun.Value)) item.LastRun = time;
            item.RunCount = Math.Max(item.RunCount, runCount);
            item.Running |= running;
            item.Sources.Add(source);
        }

        /// <summary>A program file deleted in the last 7 days, from the drive's change log.</summary>
        void NoteDeletedProgram(string path, DateTime time)
        {
            if (time < activitySince) return;
            string name;
            try { name = Path.GetFileName(path); } catch { return; }
            if (string.IsNullOrEmpty(name) || !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return;
            ActivityItem item;
            if (!activity.TryGetValue(name, out item))
            {
                if (activity.Count >= ActivityMax) return;
                item = new ActivityItem { Name = name };
                activity[name] = item;
            }
            if (path.IndexOf('\\') >= 0 && item.Path == null) item.Path = path;
            item.Deleted = true;
            if (!item.DeletedAt.HasValue || time > item.DeletedAt.Value) item.DeletedAt = time;
            item.Sources.Add("Drive change log (USN)");
        }

        /// <summary>Program runs from BAM (full paths) within the window. Called after the program history area.</summary>
        void NoteBamActivity()
        {
            foreach (var run in bamRuns) NoteActivity(run.Item1, run.Item2, "BAM");
        }

        List<ActivityItem> FinishActivity()
        {
            foreach (var item in activity.Values)
            {
                if (item.Path != null && !item.Deleted && item.Path.Length > 3 && item.Path[1] == ':')
                {
                    try { if (!File.Exists(item.Path)) item.Deleted = true; } catch { }
                }
                try { var sig = matcher.MatchName(item.Name); item.OnCheatList = sig != null && sig.Severity >= Severity.Medium; } catch { }
                item.Background = !item.OnCheatList && TraceParsers.IsBackgroundProgram(item.Path ?? item.Name);
                if (item.Path != null) item.Path = Matcher.MaskUser(item.Path);
            }
            return activity.Values
                .OrderByDescending(a => a.Running)
                .ThenByDescending(a => Latest(a))
                .ToList();
        }

        static DateTime Latest(ActivityItem a)
        {
            var t = a.LastRun ?? DateTime.MinValue;
            if (a.DeletedAt.HasValue && a.DeletedAt.Value > t) t = a.DeletedAt.Value;
            return t;
        }
    }
}
