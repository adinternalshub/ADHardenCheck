// ADInternals HardenCheck - before and after a rollout, and the way back. No network access in this file.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace ADHardenCheck
{
    // ---------------------------------------------------------------- the score of one moment
    public sealed class ScoreCat { public string Name = ""; public int Pass, Total; public readonly List<string> Failed = new List<string>(); }
    public sealed class ScoreShot
    {
        public DateTime Time; public bool Has, NoTool; public int Pass, Total; public string Why = ""; public readonly List<ScoreCat> Cats = new List<ScoreCat>();
        public string Text { get { return Has ? EvalRun.Truncated(Pass, Total) + " (" + Pass + " of " + Total + ")" : NoTool ? "no evaluation tool" : "no score"; } }

        // A stopped or unverified run has no score. It must never look like a low one.
        public static ScoreShot From(EvalRun r)
        {
            ScoreShot s = new ScoreShot(); s.Time = r.Collected; s.NoTool = r.State == RunState.NotSupported; s.Has = r.State == RunState.Complete && r.HasOverall && r.OverallTotal > 0;
            if (!s.Has) { s.Why = (r.StateText + ". " + r.Message).Trim(); return s; } s.Pass = r.OverallPass; s.Total = r.OverallTotal;
            foreach (CategoryResult c in r.Categories) { ScoreCat k = new ScoreCat(); k.Name = c.Name; k.Pass = c.Passed; k.Total = c.Total; foreach (CheckResult x in c.Checks) if (x.State != CheckState.Pass) k.Failed.Add(x.Name); s.Cats.Add(k); }
            return s;
        }
    }

    // ---------------------------------------------------------------- comparison
    public enum Trend { Same, Better, Unknown, Worse }
    public sealed class CompareRow { public Trend State; public string Area = "", Name = "", Before = "", After = ""; }

    public static class Validation
    {
        public const int BeforeDays = 1;       // events from before the rollout are saved for this period
        public static string TrendText(Trend t) { return t == Trend.Unknown ? "Not comparable" : t.ToString(); }
        static string T(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture); }
        static string Span(TimeSpan t) { return t.TotalHours < 1 ? Math.Max(1, (int)t.TotalMinutes) + " min" : t.TotalHours < 48 ? (int)t.TotalHours + " h" : (int)t.TotalDays + " days"; }

        // Distinct clients of each area since a moment. Zero without proof is not zero, so the reason is kept.
        public static List<AreaCount> Areas(List<GpoSetting> settings, DcNow n, DateTime from)
        {
            List<AreaCount> l = new List<AreaCount>(); List<string> keys = RolloutRules.AreaKeys(settings); if (keys.Count == 0) return l; List<AreaResult> res = n.Facts == null || n.Facts.Error.Length > 0 ? null : Impact.Evaluate(n.Facts);
            foreach (string k in keys)
            {
                AreaCount c = new AreaCount(); c.Key = k; l.Add(c); if (res == null) { c.Why = n.Facts == null ? "The client events were not read." : n.Facts.Error; continue; }
                foreach (AreaResult r in res) if (r.Key == k) foreach (Offender o in r.Offenders) if (o.Last >= from) { c.Clients++; c.Events += o.Count; if (!c.Last.HasValue || o.Last > c.Last.Value) c.Last = o.Last; }
                if (k == "ldap-sign") foreach (RawEvent e in n.Facts.Log("ds").Events) if (e.Id == 2888 && e.Time >= from) { c.Refused++; if (!c.Last.HasValue || e.Time > c.Last.Value) c.Last = e.Time; }
                if (c.Clients + c.Refused == 0) c.Why = Impact.Proof(n.Facts, k, from);
            }
            return l;
        }

        static void Add(List<CompareRow> l, Trend t, string area, string name, string before, string after) { CompareRow r = new CompareRow(); r.State = t; r.Area = area; r.Name = name; r.Before = before; r.After = after; l.Add(r); }

        public static List<CompareRow> Rows(RolloutRecord r, RolloutMember m)
        {
            List<CompareRow> l = new List<CompareRow>(); DcCheck c = m.Last; if (c == null) { Add(l, Trend.Unknown, "Check", "State after the rollout", "saved " + T(m.Since), "not checked yet"); return l; }
            Score(l, m.ScoreBefore, m.ScoreAfter);

            int was = 0, now = 0, all = 0, unread = 0; foreach (GpoSetting s in r.Settings()) { string b, a; all++; if (m.Before.TryGetValue(s.Id, out b) && RolloutRules.Reached(s, b)) was++; if (!c.Values.TryGetValue(s.Id, out a)) unread++; else if (RolloutRules.Reached(s, a)) now++; }
            Add(l, unread > 0 ? Trend.Unknown : now > was ? Trend.Better : now < was ? Trend.Worse : Trend.Same, "Values", "GPO values in effect", was + " of " + all, now + " of " + all + (unread > 0 ? ", " + unread + " not read" : ""));

            if (c.Health.Count == 0) Add(l, Trend.Unknown, "DC health", "All", m.Health.Count + " item(s) saved", "not in the last check");
            else foreach (HealthItem b in m.Health)
            {
                HealthItem a = c.Health.Find(delegate(HealthItem x) { return x.Name == b.Name; }); Add(l, a == null ? Trend.Worse : a.Good == b.Good ? Trend.Same : a.Good ? Trend.Better : Trend.Worse, "DC health", b.Name, (b.Good ? "" : "bad: ") + b.Value, a == null ? "not found" : (a.Good ? "" : "bad: ") + a.Value);
            }
            foreach (HealthItem a in c.Health) if (!m.Health.Exists(delegate(HealthItem x) { return x.Name == a.Name; })) Add(l, a.Good ? Trend.Same : Trend.Worse, "DC health", a.Name, "not saved", (a.Good ? "" : "bad: ") + a.Value);

            if (c.Health.Count > 0) Errors(l, m, c); Clients(l, m, c); return l;
        }

        static void Score(List<CompareRow> l, ScoreShot b, ScoreShot a)
        {
            if (b == null || a == null || !b.Has || !a.Has)
            {
                // Older Windows versions have no tool on either side. That is expected, and the values are compared anyway.
                bool none = b != null && a != null && b.NoTool && a.NoTool; Add(l, none ? Trend.Same : Trend.Unknown, "Score", "Hardening score", b == null ? "not saved" : b.Text, a == null ? "not read yet. Use \"Validate\"" : a.Text); return;
            }
            bool same = a.Total == b.Total; double was = b.Pass * 100.0 / b.Total, now = a.Pass * 100.0 / a.Total; Add(l, !same ? Trend.Unknown : now > was ? Trend.Better : now < was ? Trend.Worse : Trend.Same, "Score", "Hardening score", b.Text, a.Text + (same ? "" : ", other number of checks"));
            foreach (ScoreCat x in a.Cats)
            {
                ScoreCat o = b.Cats.Find(delegate(ScoreCat y) { return y.Name == x.Name; }); if (o == null) { Add(l, Trend.Unknown, "Score", x.Name, "not scored", x.Pass + " of " + x.Total); continue; } bool eq = o.Total == x.Total;
                if (o.Pass != x.Pass || !eq) Add(l, !eq ? Trend.Unknown : x.Pass > o.Pass ? Trend.Better : Trend.Worse, "Score", x.Name, o.Pass + " of " + o.Total, x.Pass + " of " + x.Total);
                if (eq) foreach (string f in x.Failed) if (!o.Failed.Contains(f)) Add(l, Trend.Worse, "Score", x.Name + ": " + f, "passed", "fails");
            }
            foreach (ScoreCat o in b.Cats) if (!a.Cats.Exists(delegate(ScoreCat y) { return y.Name == o.Name; })) Add(l, Trend.Unknown, "Score", o.Name, o.Pass + " of " + o.Total, "not scored");
        }

        // "None" after a short time is only better when about three events were to be expected by now, or after the whole period.
        static bool Enough(int before, TimeSpan watched) { return watched.TotalDays >= BeforeDays || before * watched.TotalDays / BeforeDays >= 3; }
        const string Early = ", too early to compare";

        static void Errors(List<CompareRow> l, RolloutMember m, DcCheck c)
        {
            string bt = " in " + BeforeDays * 24 + " h", at = " in " + Span(c.Time - m.Since); int n = l.Count;
            if (c.Lines.Exists(delegate(CheckLine x) { return x.Area == "Events" && x.State == Mark.Bad && x.Text.StartsWith("The event logs could not be read", StringComparison.Ordinal); })) { Add(l, Trend.Unknown, "Events", "Group Policy, security policy and service errors", m.Errors.Count + " kind(s)" + bt, "not read"); return; }
            foreach (ErrorEvent e in c.Errors)
            {
                if (e.Last < m.Since) continue; ErrorEvent b = m.Errors.Find(delegate(ErrorEvent x) { return x.Source == e.Source && x.Id == e.Id; }); bool open = e.Last >= c.From && !e.Solved;
                Add(l, b != null || !open ? Trend.Same : Trend.Worse, "Events", e.Source + " event " + e.Id, b == null ? "none" : b.Count + bt, e.Count + at + ", last " + T(e.Last) + (e.Solved ? ", solved by a later refresh" : b == null && !open ? ", none since the last problem was shown" : ""));
            }
            foreach (ErrorEvent b in m.Errors) if (!c.Errors.Exists(delegate(ErrorEvent x) { return x.Source == b.Source && x.Id == b.Id && x.Last >= m.Since; })) { bool ok = Enough(b.Count, c.Time - m.Since); Add(l, ok ? Trend.Better : Trend.Unknown, "Events", b.Source + " event " + b.Id, b.Count + bt, "none" + at + (ok ? "" : Early)); }
            if (l.Count == n) Add(l, Trend.Same, "Events", "Group Policy, security policy and service errors", "none" + bt, "none" + at);
        }

        static string Count(AreaCount a, string period) { return a.Clients + a.Refused == 0 ? (a.Why.Length > 0 ? "not known: " + a.Why : "none" + period) : a.Clients > 0 ? a.Clients + " client(s), " + a.Events + " event(s)" + period : "binds refused, clients not named" + period; }
        static void Clients(List<CompareRow> l, RolloutMember m, DcCheck c)
        {
            string bt = " in " + BeforeDays * 24 + " h", at = " in " + Span(c.Time - m.Since);
            foreach (AreaCount a in c.Areas)
            {
                AreaCount b = m.Areas.Find(delegate(AreaCount x) { return x.Key == a.Key; }); int na = a.Clients + a.Refused, nb = b == null ? 0 : b.Clients + b.Refused; bool open = a.Last.HasValue && a.Last.Value >= c.From; Area area = Impact.Find(a.Key);
                Trend t = na > 0 ? (open ? Trend.Worse : Trend.Same) : a.Why.Length > 0 ? Trend.Unknown : nb > 0 ? Trend.Better : Trend.Same; bool early = t == Trend.Better && !Enough(b.Events + b.Refused, c.Time - m.Since); if (early) t = Trend.Unknown;
                Add(l, t, "Clients", area == null ? a.Key : area.Title, b == null ? "not saved" : Count(b, bt), Count(a, at) + (na > 0 && !open ? ", none since the last problem was shown" : early ? Early : ""));
            }
        }

        // One sentence per DC. What could not be compared is said, and never counted as good.
        public static string Verdict(RolloutRecord r, RolloutMember m, out Mark mark)
        {
            if (m.Last == null) { mark = Mark.Wait; return "Not checked yet"; } int worse = 0, better = 0, open = 0; foreach (CompareRow x in Rows(r, m)) if (x.State == Trend.Worse) worse++; else if (x.State == Trend.Better) better++; else if (x.State == Trend.Unknown) open++;
            if (worse > 0) { mark = Mark.Bad; return "Worse in " + worse + " point(s)"; } if (m.Last.Result == Mark.Bad) { mark = Mark.Bad; return "The last check found a problem"; } if (m.Last.Result == Mark.Wait) { mark = Mark.Wait; return "Group Policy is not fully applied yet"; }
            mark = open > 0 ? Mark.Note : Mark.Ok; return "Nothing is worse" + (better > 0 ? ", better in " + better + " point(s)" : "") + (open > 0 ? ", " + open + " not comparable" : "");
        }
    }

    // ---------------------------------------------------------------- the way back
    public enum RestoreKind { Same, Write, Changed, Manual }
    public sealed class RestoreItem { public GpoSetting Setting; public string Before = "", Now = "", Why = "", Error = ""; public RegValue Raw; public RestoreKind Kind; public bool Done; }
    public sealed class RestoreDc { public RolloutMember Member; public string Problem = ""; public readonly List<RestoreItem> Items = new List<RestoreItem>(); public int Count(RestoreKind k) { int n = 0; foreach (RestoreItem i in Items) if (i.Kind == k) n++; return n; } }
    public sealed class RestorePrep { public RolloutRecord Record; public RolloutState State; public readonly List<string> Stops = new List<string>(); public readonly List<RestoreDc> Dcs = new List<RestoreDc>(); public int Count(RestoreKind k) { int n = 0; foreach (RestoreDc d in Dcs) if (d.Problem.Length == 0) n += d.Count(k); return n; } }

    public static class Rollback
    {
        // The saved value with its type. Records of version 2.3.0 hold no type, so only values where it is certain are usable.
        public static RegValue RawOf(RolloutMember m, string id, string before)
        {
            RegValue v; if (m.Raw.TryGetValue(id, out v)) return v; v = new RegValue(); if (before == DcNow.NotSet) return v;
            if (before.StartsWith("dword:", StringComparison.Ordinal)) { v.Exists = true; v.Type = "DWord"; v.Data = before.Substring(6); return v; } if (before.StartsWith("qword:", StringComparison.Ordinal)) { v.Exists = true; v.Type = "QWord"; v.Data = before.Substring(6); return v; } return null;
        }
        // "" = the app can write it back.
        static string CannotWrite(RegValue v)
        {
            if (v == null) return "Its type was not saved."; if (!v.Exists) return ""; if (v.Type == "ExpandString" && v.Expanded) return "It was a text with variables such as %SystemRoot%, and only the result is known.";
            if (v.Type == "MultiString" && v.Lines == null) return "Its single lines were not saved."; foreach (string t in new string[] { "DWord", "QWord", "String", "ExpandString", "MultiString", "Binary" }) if (v.Type == t) return ""; return "The type " + v.Type + " is not supported.";
        }
        static bool SameRaw(RegValue a, RegValue b)
        {
            if (a.Exists != b.Exists) return false; if (!a.Exists) return true; if (a.Type != b.Type) return false; if (a.Lines == null || b.Lines == null) return a.Data == b.Data || (a.Type == "DWord" && Reg.ParseDword(a.Data) == Reg.ParseDword(b.Data));
            if (a.Lines.Length != b.Lines.Length) return false; for (int i = 0; i < a.Lines.Length; i++) if (a.Lines[i] != b.Lines[i]) return false; return true;
        }
        public static bool Same(RestoreItem i, DcNow n)
        {
            string v; if (!n.Values.TryGetValue(i.Setting.Id, out v)) return false; RegValue now; if (i.Raw != null && n.Raw.TryGetValue(i.Setting.Id, out now)) return SameRaw(i.Raw, now); return v == i.Before;
        }

        // What has to be done on one DC that no longer applies the GPOs. Windows takes some values back on its own: those are Same here.
        public static List<RestoreItem> Plan(RolloutRecord r, RolloutMember m, DcNow n, DomainPicture others, bool domainValues)
        {
            List<RestoreItem> l = new List<RestoreItem>(); List<string> seen = new List<string>();
            foreach (GpoSetting s in r.Settings())
            {
                bool account = s.Id.StartsWith("account:", StringComparison.Ordinal), reg = s.Id.StartsWith("reg:", StringComparison.Ordinal); if (seen.Contains(s.Id) || (account && !domainValues)) continue; seen.Add(s.Id);
                RestoreItem i = new RestoreItem(); i.Setting = s; l.Add(i); i.Kind = RestoreKind.Manual; string b, now; if (!m.Before.TryGetValue(s.Id, out b)) { i.Why = "No old value was saved."; continue; } i.Before = b; if (reg) i.Raw = RawOf(m, s.Id, b);
                if (!n.Values.TryGetValue(s.Id, out now)) { string why; n.Unread.TryGetValue(s.Id, out why); i.Why = "The value of now could not be read: " + (why ?? "no answer") + "."; continue; } i.Now = now;
                string old = RolloutRules.Show(s.Id, b); if (Same(i, n)) { i.Kind = RestoreKind.Same; continue; }
                if (account) { i.Why = "It applies to the whole domain. It was " + old + ". Set it in the GPO that holds your password policy, normally Default Domain Policy."; continue; }
                string gpo = Winner(others, n, s.Id, b); if (gpo.Length > 0) { i.Why = "GPO " + gpo + " sets this value now, so a written value would not stay. It was " + old + "."; continue; }
                if (reg) { string no = CannotWrite(i.Raw); if (no.Length > 0) { i.Why = no + " It was " + old + "."; continue; } }
                if (s.Id.StartsWith("right:", StringComparison.Ordinal) && !GoodRight(s.Title, b)) { i.Why = "The saved members are not valid. It was " + old + "."; continue; }
                if (s.Id.StartsWith("audit:", StringComparison.Ordinal) && !Regex.IsMatch(s.Id + "=" + b, @"^audit:\{[0-9a-f-]{36}\}=[0-3]$")) { i.Why = "The saved audit setting is not valid."; continue; }
                // Neither the value of the GPO nor the old one: someone may have set it on purpose.
                if (!RolloutRules.Reached(s, now) && now != DcNow.NotSet) { i.Kind = RestoreKind.Changed; i.Why = "It is " + RolloutRules.Show(s.Id, now) + " now, which is not the value of the GPO. Someone or something changed it after the rollout. It was " + old + "."; continue; }
                i.Kind = RestoreKind.Write;
            }
            return l;
        }
        // Another GPO that this DC applies and that holds the value. If one of them has the old value, writing it does no harm.
        static string Winner(DomainPicture p, DcNow n, string id, string before)
        {
            string name = ""; if (p == null) return ""; foreach (ExistingGpo g in p.Gpos) { AppliedGpo a; if (!n.Applied.TryGetValue(g.Guid, out a) || !a.Used) continue; foreach (GpoSetting s in g.Settings) if (s.Id == id) { if (s.Canon == before) return ""; name = g.Name; } } return name;
        }
        static bool GoodRight(string right, string sids) { return Regex.IsMatch(right, "^Se[A-Za-z]+$") && Regex.IsMatch(sids, @"^(S-1-[0-9-]+(,S-1-[0-9-]+)*)?$"); }
        static string InfLine(string right, string sids) { if (!GoodRight(right, sids)) throw new InvalidDataException("Not a valid user right: " + right); return right + " = " + (sids.Length == 0 ? "" : "*" + sids.Replace(",", ",*")); }
        const string InfHead = "[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[Privilege Rights]\r\n";
        public static string RightsInf(List<RestoreItem> l) { StringBuilder b = new StringBuilder(InfHead); foreach (RestoreItem i in l) b.Append(InfLine(i.Setting.Title, i.Before)).Append("\r\n"); return b.ToString(); }
        public static string AuditCommand(List<RestoreItem> l)
        {
            List<string> c = new List<string>(); foreach (RestoreItem i in l) { if (!Regex.IsMatch(i.Setting.Id + "=" + i.Before, @"^audit:\{[0-9a-f-]{36}\}=[0-3]$")) throw new InvalidDataException("Not a valid audit setting."); int v = i.Before[0] - '0'; c.Add("auditpol.exe /set /subcategory:" + i.Setting.Id.Substring(6) + " /success:" + ((v & 1) != 0 ? "enable" : "disable") + " /failure:" + ((v & 2) != 0 ? "enable" : "disable")); } return string.Join(" & ", c.ToArray());
        }

        // A new rollout would take the hardened values as "before", so the real old ones would be out of reach.
        public static string Unrestored(RolloutRecord last, string host)
        {
            if (last == null || last.Status != RolloutRecord.Stopped) return ""; RolloutMember m = last.Member(host); return m == null || m.Restored ? "" : host + " can still have values of the last rollout. They would count as the old values from now on. Use \"Restore old values\" first if you want the older ones back.";
        }

        // ---- shown before the confirmation ----
        public static string Confirm(RestorePrep p, bool changedToo)
        {
            StringBuilder b = new StringBuilder("The values from before the rollout are written directly to these DCs. This makes them less strict again.\r\n");
            foreach (RestoreDc d in p.Dcs)
            {
                b.AppendLine().AppendLine(d.Member.Host); if (d.Problem.Length > 0) { b.AppendLine("   Left out: " + d.Problem); continue; }
                int n = 0; foreach (RestoreItem i in d.Items) if (i.Kind == RestoreKind.Write || (changedToo && i.Kind == RestoreKind.Changed)) { n++; b.AppendLine("   " + i.Setting.Title + ": " + RolloutRules.Show(i.Setting.Id, i.Now) + " -> " + RolloutRules.Show(i.Setting.Id, i.Before)); } if (n == 0) b.AppendLine("   Nothing to write.");
                foreach (RestoreItem i in d.Items) if (i.Kind == RestoreKind.Manual || (!changedToo && i.Kind == RestoreKind.Changed)) b.AppendLine("   Not written: " + i.Setting.Title + ". " + i.Why); int same = d.Count(RestoreKind.Same); if (same > 0) b.AppendLine("   " + same + " value(s) already have the old value.");
            }
            return b.AppendLine().AppendLine("Every value is read back afterwards. Some take effect only after a restart. The app restarts nothing.").ToString();
        }

        // ---- package: works without the app and without the network, on the DC itself ----
        // PowerShell also ends a text at the typographic quotes, so each of them is doubled.
        static string Q(string s) { StringBuilder b = new StringBuilder("'"); foreach (char c in s) { if (c == '\'' || (c >= '\u2018' && c <= '\u201B')) b.Append(c); b.Append(c); } return b.Append("'").ToString(); }
        static string B64(string s) { byte[] d = new byte[s.Length * 2]; Buffer.BlockCopy(s.ToCharArray(), 0, d, 0, d.Length); return "'" + Convert.ToBase64String(d) + "'"; }
        static string OneLine(string s) { return Regex.Replace(s ?? "", @"[\p{C}\p{Zl}\p{Zp}]+", " "); }

        public static string Script(RolloutRecord r, RolloutMember m)
        {
            StringBuilder reg = new StringBuilder(), right = new StringBuilder(), audit = new StringBuilder(), hand = new StringBuilder(); List<string> seen = new List<string>();
            foreach (GpoSetting s in r.Settings())
            {
                if (seen.Contains(s.Id)) continue; seen.Add(s.Id); string b; if (!m.Before.TryGetValue(s.Id, out b)) { hand.Append("    ").Append(Q(OneLine(s.Title + ": no old value was saved"))).Append("\r\n"); continue; } string shown = OneLine(s.Title + ": it was " + RolloutRules.Show(s.Id, b));
                if (s.Id.StartsWith("right:", StringComparison.Ordinal) && GoodRight(s.Title, b)) { right.Append("    ").Append(Q(InfLine(s.Title, b))).Append("\r\n"); continue; }
                if (s.Id.StartsWith("audit:", StringComparison.Ordinal) && Regex.IsMatch(b, "^[0-3]$")) { audit.Append("    @{ Id = ").Append(Q(s.Id.Substring(6))).Append("; Name = ").Append(Q(OneLine(s.Title))).Append("; Value = ").Append(b).Append(" }\r\n"); continue; }
                RegValue v = s.Id.StartsWith("reg:", StringComparison.Ordinal) ? RawOf(m, s.Id, b) : null; if (v == null || CannotWrite(v).Length > 0) { hand.Append("    ").Append(Q(shown)).Append("\r\n"); continue; }
                string key, name, data = "@()"; Reg.Split(s.Title, out key, out name); if (v.Exists) { if (v.Type == "MultiString") { List<string> p = new List<string>(); foreach (string x in v.Lines) p.Add(B64(x)); data = "@(" + string.Join(", ", p.ToArray()) + ")"; } else data = B64(v.Type == "DWord" ? Reg.ParseDword(v.Data).ToString(CultureInfo.InvariantCulture) : v.Data); }
                reg.Append("    @{ Key = ").Append(Q(key)).Append("; Name = ").Append(Q(name)).Append("; Type = ").Append(Q(v.Exists ? v.Type : "")).Append("; Data = ").Append(data).Append(" }\r\n");
            }
            StringBuilder ids = new StringBuilder(); foreach (RolloutGpo g in r.Gpos) ids.Append(ids.Length > 0 ? ", " : "").Append(Q(g.Id));
            return Template.Replace("\r\n", "\n").Replace("\n", "\r\n").Replace("<#DC#>", Q(m.Host.Split('.')[0])).Replace("<#SAVED#>", Q(T(m.Since))).Replace("<#GPOS#>", ids.ToString()).Replace("<#REG#>", reg.ToString()).Replace("<#RIGHT#>", right.ToString()).Replace("<#AUDIT#>", audit.ToString()).Replace("<#HAND#>", hand.ToString());
        }
        static string T(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture); }

        const string Template = @"#Requires -Version 5.1
#Requires -RunAsAdministrator
# ADInternals HardenCheck - puts the values from before a rollout back on one domain controller.
# Run it on the domain controller itself. Without -Apply it only shows what it would do.
# First remove the links of the GPOs, then run: gpupdate /target:computer
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
$Server = <#DC#>
$Saved = <#SAVED#>
$Gpos = @(<#GPOS#>)
$Registry = @(
<#REG#>)
$Rights = @(
<#RIGHT#>)
$Audit = @(
<#AUDIT#>)
$ByHand = @(
<#HAND#>)

function ConvertFrom-Saved([string]$Text) { [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Text)) }
function Get-Current($Item) {
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Item.Key)
    if (-not $k) { return 'not set' }
    try {
        $v = $k.GetValue($Item.Name, $null, 'DoNotExpandEnvironmentNames')
        if ($null -eq $v) { return 'not set' }
        $t = $k.GetValueKind($Item.Name).ToString()
        if ($t -eq 'DWord') { $v = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$v), 0) }
        if ($t -eq 'Binary') { $v = [BitConverter]::ToString($v) }
        return $t + ' ' + (@($v) -join '; ')
    } finally { $k.Close() }
}
function Get-Old($Item) {
    if (-not $Item.Type) { return 'not set' }
    return $Item.Type + ' ' + ((@($Item.Data) | ForEach-Object { ConvertFrom-Saved $_ }) -join '; ')
}
function Set-Old($Item) {
    if (-not $Item.Type) {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Item.Key, $true)
        if ($k) { try { $k.DeleteValue($Item.Name, $false) } finally { $k.Close() } }
        return
    }
    $text = @(@($Item.Data) | ForEach-Object { ConvertFrom-Saved $_ })
    switch ($Item.Type) {
        'DWord' { $v = [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$text[0]), 0) }
        'QWord' { $v = [long]$text[0] }
        'MultiString' { $v = [string[]]$text }
        'Binary' { $v = [byte[]]@($text[0] -split '-' | Where-Object { $_ } | ForEach-Object { [Convert]::ToByte($_, 16) }) }
        default { $v = [string]$text[0] }
    }
    $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($Item.Key)
    try { $k.SetValue($Item.Name, $v, [Microsoft.Win32.RegistryValueKind]$Item.Type) } finally { $k.Close() }
}

if ([Net.Dns]::GetHostName() -ne $Server) { throw ""This file belongs to $Server. This computer is $([Net.Dns]::GetHostName())."" }
$list = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\GPO-List'
$live = @(Get-ChildItem $list -ErrorAction SilentlyContinue | Get-ItemProperty | Where-Object { $Gpos -contains $_.GPOID -and $_.AccessDenied -eq 0 } | ForEach-Object { $_.DisplayName })
if ($live) {
    $text = 'This server still applies: ' + ($live -join ', ') + '. Remove the links of these GPOs, run gpupdate /target:computer, then start again.'
    if ($Apply) { throw $text }
    Write-Warning $text
}
""Saved values of $Server from $Saved""
$bad = 0
foreach ($i in $Registry) {
    $now = Get-Current $i; $old = Get-Old $i; $name = $i.Key + '\' + $i.Name
    if ($now -ceq $old) { ""same      $name = $now""; continue }
    if (-not $Apply) { ""differs   $name = $now, it was $old""; continue }
    try { Set-Old $i; $now = Get-Current $i } catch { $now = $_.Exception.Message }
    if ($now -ceq $old) { ""restored  $name = $now"" } else { $bad++; Write-Warning ""FAILED    $name is $now, it was $old"" }
}
if ($Rights.Count -gt 0) {
    $Rights | ForEach-Object { ""right     $_"" }
    if ($Apply) {
        $f = Join-Path $env:SystemRoot ('Temp\ADHardenCheck_' + [guid]::NewGuid().ToString('N'))
        try {
            (@('[Unicode]', 'Unicode=yes', '[Version]', 'signature=""$CHICAGO$""', 'Revision=1', '[Privilege Rights]') + $Rights) | Set-Content ""$f.inf"" -Encoding Unicode
            & secedit.exe /configure /db ""$f.sdb"" /cfg ""$f.inf"" /areas USER_RIGHTS /log ""$f.log"" /quiet
            if ($LASTEXITCODE -eq 0) { 'restored  user rights' } else { $bad++; Write-Warning ""FAILED    secedit ended with $LASTEXITCODE""; Get-Content ""$f.log"" -ErrorAction SilentlyContinue }
        } finally { Remove-Item ""$f.inf"", ""$f.sdb"", ""$f.log"", ""$f.jfm"" -ErrorAction SilentlyContinue }
    }
}
foreach ($i in $Audit) {
    $s = if ($i.Value -band 1) { 'enable' } else { 'disable' }; $x = if ($i.Value -band 2) { 'enable' } else { 'disable' }
    if (-not $Apply) { ""audit     $($i.Name): success $s, failure $x""; continue }
    & auditpol.exe /set ""/subcategory:$($i.Id)"" ""/success:$s"" ""/failure:$x"" | Out-Null
    if ($LASTEXITCODE -eq 0) { ""restored  audit $($i.Name)"" } else { $bad++; Write-Warning ""FAILED    audit $($i.Name), auditpol ended with $LASTEXITCODE"" }
}
$ByHand | ForEach-Object { ""by hand   $_"" }
if (-not $Apply) { 'Nothing was changed. Run it again with -Apply to write the old values.' }
elseif ($bad) { Write-Warning ""$bad problem(s). Look at the lines above."" }
else { 'Done. Some values take effect only after a restart.' }
";

        const string Readme = @"Rollback package of ADInternals HardenCheck

For each domain controller there is one script with the values from before the rollout.
Use it when the app cannot reach a domain controller any more.

1. In the Group Policy console, remove the links of the GPOs that are named in report.html.
2. On the domain controller, open PowerShell as administrator and run: gpupdate /target:computer
3. Run the script of this domain controller. It only shows the differences.
4. Run it again with -Apply. It writes the old values.

It changes only the domain controller it runs on. Password and lockout values are listed, not written:
they belong to the whole domain. Values that were changed after the rollout are overwritten too, so read step 3 first.
Keep this package where you can reach it without this domain controller. It contains security settings.
";
        public static void Package(RolloutRecord r, Stream to)
        {
            using (ZipArchive z = new ZipArchive(to, ZipArchiveMode.Create, true))
            {
                Entry(z, "README.txt", Readme); Entry(z, "report.html", RolloutReport.Html(r, RolloutRules.Gate(r, DateTime.Now)));
                foreach (RolloutMember m in r.Dcs) Entry(z, "Restore-" + Regex.Replace(m.Host, "[^A-Za-z0-9.-]", "_") + ".ps1", Script(r, m));
            }
        }
        static void Entry(ZipArchive z, string name, string text) { using (StreamWriter w = new StreamWriter(z.CreateEntry(name).Open(), new UTF8Encoding(true))) w.Write(text.Replace("\r\n", "\n").Replace("\n", "\r\n")); }
    }
}
