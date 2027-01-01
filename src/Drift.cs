// ADInternals HardenCheck - what changed on a server since an earlier evaluation
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace ADHardenCheck
{
    public enum DriftKind { NowFails, NowPasses, ValueChanged, Added, Gone }

    public sealed class DriftItem
    {
        public DriftKind Kind; public string Category = "", Name = "", Before = "", After = "";
        public string Text { get { switch (Kind) { case DriftKind.NowFails: return "Now fails"; case DriftKind.NowPasses: return "Now passes"; case DriftKind.ValueChanged: return "Value changed"; case DriftKind.Added: return "New check"; default: return "No longer checked"; } } }
    }

    public static class Drift
    {
        // Only checks that were read in both runs are compared: "not read" says nothing about the server.
        public static List<DriftItem> Compare(EvalRun before, EvalRun after)
        {
            Dictionary<string, CheckResult> old = new Dictionary<string, CheckResult>(StringComparer.OrdinalIgnoreCase); List<DriftItem> l = new List<DriftItem>();
            foreach (CheckResult k in before.AllChecks) old[Key(k)] = k;
            foreach (CheckResult k in after.AllChecks)
            {
                CheckResult o; if (!old.TryGetValue(Key(k), out o)) { if (Reached(before, k.Category) && k.State != CheckState.NotRead) l.Add(Item(DriftKind.Added, null, k)); continue; }
                old.Remove(Key(k)); if (!Known(o) || !Known(k)) continue;
                bool was = o.State == CheckState.Pass, now = k.State == CheckState.Pass;
                if (was && !now) l.Add(Item(DriftKind.NowFails, o, k)); else if (!was && now) l.Add(Item(DriftKind.NowPasses, o, k));
                else if (Plain(o) != Plain(k)) l.Add(Item(DriftKind.ValueChanged, o, k));
            }
            foreach (CheckResult o in old.Values) if (Reached(after, o.Category) && o.State != CheckState.NotRead) l.Add(Item(DriftKind.Gone, o, null));
            List<DriftItem> sorted = new List<DriftItem>(); foreach (DriftKind d in Enum.GetValues(typeof(DriftKind))) foreach (DriftItem i in l) if (i.Kind == d) sorted.Add(i);
            return sorted;
        }
        public static int Count(List<DriftItem> l, DriftKind k) { int n = 0; foreach (DriftItem i in l) if (i.Kind == k) n++; return n; }
        static bool Known(CheckResult k) { return k.State == CheckState.Pass || k.State == CheckState.Fail; }
        static string Key(CheckResult k) { return k.Category + "|" + k.Name; }
        // A run that stopped early says nothing about the categories it never reached.
        static bool Reached(EvalRun r, string category) { foreach (CategoryResult c in r.Categories) if (c.Reached && c.Checks.Count > 0 && string.Equals(c.Name, category, StringComparison.OrdinalIgnoreCase)) return true; return r.State == RunState.Complete; }
        // The accounts of a user right are a set: another order is no change.
        static string Plain(CheckResult k)
        {
            string v = (k.Current ?? "").Trim(); if (k.Category != "LSAPolicy") return v;
            string[] p = v.Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries); Array.Sort(p, StringComparer.OrdinalIgnoreCase); return string.Join(" ", p);
        }
        static DriftItem Item(DriftKind kind, CheckResult o, CheckResult k)
        {
            DriftItem i = new DriftItem(); CheckResult x = k ?? o; i.Kind = kind; i.Category = x.Category; i.Name = x.Name; i.Before = o == null ? "-" : o.Current; i.After = k == null ? "-" : k.Current; return i;
        }
        public static string Csv(List<DriftItem> l)
        {
            StringBuilder b = new StringBuilder("Change,Category,Check,Before,Now\r\n");
            foreach (DriftItem i in l) b.AppendLine(Q(i.Text) + "," + Q(i.Category) + "," + Q(i.Name) + "," + Q(i.Before) + "," + Q(i.After));
            return b.ToString();
        }
        // A value read from a server must not become a formula when the file is opened in a spreadsheet.
        static string Q(string s) { s = s ?? ""; if (s.Length > 0 && "=+-@".IndexOf(s[0]) >= 0 && s != "-") s = "'" + s; return "\"" + s.Replace("\"", "\"\"") + "\""; }
    }

    // The output of each complete evaluation, kept in Desktop\ADHardenCheck\Snapshots, newest 30 per server.
    public static class Snapshots
    {
        public const int Keep = 30; const string Stamp = "yyyyMMdd_HHmmss";
        public static string Folder = Path.Combine(Report.DefaultFolder(), "Snapshots");
        static string Safe(string server) { StringBuilder b = new StringBuilder(); foreach (char c in (server ?? "").ToUpperInvariant()) b.Append(char.IsLetterOrDigit(c) || c == '.' || c == '-' ? c : '_'); return b.ToString(); }

        public static void Save(EvalRun r)
        {
            if (r == null || r.State != RunState.Complete || r.RawOutput.Length == 0 || (r.Source != "Live run" && r.Source != "Remote run")) return;
            try
            {
                Directory.CreateDirectory(Folder); File.WriteAllText(Path.Combine(Folder, Safe(r.Server) + "_" + r.Collected.ToString(Stamp, CultureInfo.InvariantCulture) + ".txt"), r.RawOutput, new UTF8Encoding(true));
                List<DateTime> all = Times(r.Server); for (int i = Keep; i < all.Count; i++) File.Delete(PathOf(r.Server, all[i]));
            }
            catch (Exception ex) { AppLog.Warn("Snapshot", "Could not save: " + ex.Message); }
        }
        static string PathOf(string server, DateTime t) { return Path.Combine(Folder, Safe(server) + "_" + t.ToString(Stamp, CultureInfo.InvariantCulture) + ".txt"); }
        // Newest first.
        public static List<DateTime> Times(string server)
        {
            List<DateTime> l = new List<DateTime>(); string head = Safe(server) + "_";
            try
            {
                if (Directory.Exists(Folder)) foreach (string f in Directory.GetFiles(Folder, head + "*.txt"))
                {
                    string n = Path.GetFileNameWithoutExtension(f); DateTime t;
                    if (n.Length == head.Length + Stamp.Length && DateTime.TryParseExact(n.Substring(head.Length), Stamp, CultureInfo.InvariantCulture, DateTimeStyles.None, out t)) l.Add(t);
                }
            }
            catch (Exception ex) { AppLog.Warn("Snapshot", "Could not list: " + ex.Message); }
            l.Sort(delegate(DateTime a, DateTime b) { return b.CompareTo(a); }); return l;
        }
        public static List<DateTime> Before(EvalRun r) { return Times(r.Server).FindAll(delegate(DateTime t) { return t < r.Collected.AddSeconds(-1); }); }
        public static EvalRun Load(string server, DateTime t)
        {
            try { EvalRun r = Parser.Parse(File.ReadAllLines(PathOf(server, t)), server, "Saved output"); r.Collected = t; return r; }
            catch (Exception ex) { AppLog.Warn("Snapshot", "Could not read: " + ex.Message); return null; }
        }
        // Deletes only files that this class has written.
        public static void Clear()
        {
            try { if (Directory.Exists(Folder)) foreach (string f in Directory.GetFiles(Folder, "*.txt")) { string n = Path.GetFileNameWithoutExtension(f); DateTime t; if (n.Length > Stamp.Length && DateTime.TryParseExact(n.Substring(n.Length - Stamp.Length), Stamp, CultureInfo.InvariantCulture, DateTimeStyles.None, out t)) File.Delete(f); } }
            catch (Exception ex) { AppLog.Warn("Snapshot", "Could not delete: " + ex.Message); }
        }
    }
}
