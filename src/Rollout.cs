// ADInternals HardenCheck - pilot rollout: rules, steps and the record. No network access in this file.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Text;
using System.Xml;

namespace ADHardenCheck
{
    // ---------------------------------------------------------------- what Active Directory says now
    public sealed class RolloutDc { public string Host = "", Dn = "", Sid = ""; public bool InOu, Rodc, Pdc; public string Role { get { return Pdc ? "PDC emulator" : Rodc ? "Read-only DC" : "DC"; } } }

    public sealed class GpoState
    {
        public string Id = "", Name = "", Error = ""; public bool Exists, Off, Wmi, Deny, AllRead; public int Version = -1, FileVersion = -1;
        public List<string> Apply = new List<string>();                          // SIDs that hold "Apply Group Policy"
        public readonly List<string> Links = new List<string>();                 // every place with a link, also a disabled one
        public readonly List<string> OffLinks = new List<string>();
        public readonly List<GpoSetting> Settings = new List<GpoSetting>();
        public bool LinkedAt(string dn) { foreach (string l in Links) if (string.Equals(l, dn, StringComparison.OrdinalIgnoreCase)) return true; return false; }
    }

    public sealed class RolloutState
    {
        public string Domain = "", Dn = "", Sid = "", Pdc = ""; public bool Blocked; public DateTime Read;
        public readonly List<RolloutDc> Dcs = new List<RolloutDc>(); public readonly Dictionary<string, GpoState> Gpos = new Dictionary<string, GpoState>(StringComparer.OrdinalIgnoreCase);
        public DomainPicture Picture;
        public string DcOu { get { return "OU=Domain Controllers," + Dn; } }
        public RolloutDc Dc(string host) { foreach (RolloutDc d in Dcs) if (string.Equals(d.Host, host, StringComparison.OrdinalIgnoreCase)) return d; return null; }
    }

    // Who may apply a GPO, from its security descriptor in AD and not from what a console shows.
    public static class GpoFilter
    {
        public const string Everyone = "S-1-5-11";       // Authenticated Users
        static readonly Guid ApplyRight = new Guid("edacfd8f-ffb3-11d1-b41d-00a0c968f939");
        const int ControlAccess = 0x100, ReadProperty = 0x10, GenericAll = 0x10000000, GenericRead = unchecked((int)0x80000000);

        public static void Read(RawSecurityDescriptor sd, GpoState g)
        {
            g.Apply = new List<string>(); g.Deny = g.AllRead = false; if (sd.DiscretionaryAcl == null) throw new InvalidDataException("The GPO has no access list.");
            foreach (GenericAce x in sd.DiscretionaryAcl)
            {
                QualifiedAce a = x as QualifiedAce; if (a == null || (a.AceFlags & AceFlags.InheritOnly) != 0) continue;
                ObjectAce o = a as ObjectAce; bool typed = o != null && (o.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0; string sid = a.SecurityIdentifier.Value;
                // Without a type the entry stands for every extended right, so for this one too.
                bool apply = (a.AccessMask & GenericAll) != 0 || ((a.AccessMask & ControlAccess) != 0 && (!typed || o.ObjectAceType == ApplyRight));
                if (a.AceQualifier == AceQualifier.AccessDenied && (apply || (!typed && (a.AccessMask & (ReadProperty | GenericRead)) != 0))) g.Deny = true;
                if (a.AceQualifier != AceQualifier.AccessAllowed) continue;
                if (apply && !g.Apply.Contains(sid)) g.Apply.Add(sid);
                if (sid == Everyone && !typed && (a.AccessMask & (ReadProperty | GenericRead | GenericAll)) != 0) g.AllRead = true;
            }
            g.Apply.Sort(StringComparer.Ordinal);
        }
        public static bool Same(List<string> a, List<string> b)
        {
            if (a.Count != b.Count) return false; foreach (string x in a) if (!b.Contains(x)) return false; return true;
        }
    }

    // ---------------------------------------------------------------- what one DC says now
    public sealed class HealthItem { public string Name = "", Value = ""; public bool Good; }
    public sealed class ErrorEvent { public string Source = "", Text = ""; public int Id, Count; public DateTime Last; public bool Solved; }
    // Clients of one area in a period. Why = a count of zero proves nothing.
    public sealed class AreaCount { public string Key = "", Why = ""; public int Clients, Events, Refused; public DateTime? Last; }
    public sealed class AppliedGpo { public string Id = ""; public bool Used; public int Ad, File; }

    public sealed class DcNow
    {
        public const string NotSet = "(not set)";
        public string Host = "", Error = ""; public DateTime Time;
        public readonly Dictionary<string, string> Values = new Dictionary<string, string>(), Unread = new Dictionary<string, string>();      // by setting id
        public readonly Dictionary<string, RegValue> Raw = new Dictionary<string, RegValue>();      // registry values with their type, to put them back
        public readonly List<HealthItem> Health = new List<HealthItem>(); public readonly List<ErrorEvent> Errors = new List<ErrorEvent>(); public string ErrorsWhy = "";
        public readonly Dictionary<string, AppliedGpo> Applied = new Dictionary<string, AppliedGpo>(StringComparer.OrdinalIgnoreCase); public string AppliedWhy = "";
        public DateTime? PolicyStart; public uint PolicyStatus; public DcFacts Facts;
    }

    // ---------------------------------------------------------------- the record
    public enum Mark { Ok, Note, Wait, Bad }
    public sealed class CheckLine { public Mark State; public string Area = "", Text = ""; }
    public sealed class DcCheck
    {
        public DateTime Time; public bool EventsRead; public readonly List<CheckLine> Lines = new List<CheckLine>(); public readonly Dictionary<string, string> Values = new Dictionary<string, string>(); public readonly List<Offender> Clients = new List<Offender>();
        public DateTime From; public readonly List<HealthItem> Health = new List<HealthItem>(); public readonly List<ErrorEvent> Errors = new List<ErrorEvent>(); public readonly List<AreaCount> Areas = new List<AreaCount>();      // for the comparison
        public Mark Result { get { Mark m = Mark.Ok; foreach (CheckLine l in Lines) if (l.State > m) m = l.State; return m; } }
        public bool Passed { get { return Result <= Mark.Note; } }
        public void Add(Mark m, string area, string text) { CheckLine l = new CheckLine(); l.State = m; l.Area = area; l.Text = text; Lines.Add(l); }
    }

    public sealed class RolloutGpo { public string Id = "", Name = "", Area = ""; public int Version; public bool Linked; public readonly List<GpoSetting> Settings = new List<GpoSetting>(); public bool DomainRoot { get { return Area == "Accounts"; } } }
    public sealed class RolloutMember
    {
        public string Host = "", Sid = ""; public bool Rodc; public int Step; public DateTime Since, EventsFrom; public DateTime? GoodSince; public DcCheck Last;
        public readonly Dictionary<string, RegValue> Raw = new Dictionary<string, RegValue>(); public readonly List<AreaCount> Areas = new List<AreaCount>(); public ScoreShot ScoreBefore, ScoreAfter;
        public DateTime? RestoreTime; public bool Restored; public readonly List<CheckLine> Restore = new List<CheckLine>();
        public readonly Dictionary<string, string> Before = new Dictionary<string, string>(); public readonly List<HealthItem> Health = new List<HealthItem>(); public readonly List<ErrorEvent> Errors = new List<ErrorEvent>();
    }

    public sealed class RolloutRecord
    {
        public const string Writing = "Interrupted", Running = "Running", Stopped = "Stopped", Broken = "Needs attention";
        public string Id = "", Domain = "", Dn = "", DomainSid = "", By = "", Status = Running; public DateTime Started; public int WatchHours = 24; public bool Everyone;
        public readonly List<RolloutGpo> Gpos = new List<RolloutGpo>(); public readonly List<RolloutMember> Dcs = new List<RolloutMember>(); public readonly List<CheckLine> Outside = new List<CheckLine>(); public DateTime? OutsideTime;
        public readonly List<string> Log = new List<string>();
        public bool Active { get { return Status != Stopped; } }
        public string Phase { get { return Status != Running ? Status : Everyone ? "All DCs" : Dcs.Count == 1 ? "Pilot" : Dcs.Count + " DCs"; } }
        public void Note(string s) { Log.Add(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "  " + s); }
        public RolloutMember Member(string host) { foreach (RolloutMember d in Dcs) if (string.Equals(d.Host, host, StringComparison.OrdinalIgnoreCase)) return d; return null; }
        public List<string> Filter() { List<string> l = new List<string>(); if (Everyone) l.Add(GpoFilter.Everyone); else foreach (RolloutMember d in Dcs) l.Add(d.Sid); return l; }
        public List<string> FilterOf(RolloutGpo g) { return g.DomainRoot ? new List<string> { DomainSid + "-516" } : Filter(); }
        public string PlaceOf(RolloutGpo g) { return g.DomainRoot ? Dn : "OU=Domain Controllers," + Dn; }
        public List<GpoSetting> Settings() { List<GpoSetting> l = new List<GpoSetting>(); foreach (RolloutGpo g in Gpos) l.AddRange(g.Settings); return l; }
    }

    // ---------------------------------------------------------------- rules
    public static class RolloutRules
    {
        public static readonly int[] Watch = { 24, 1, 72, 168, 0 };
        // A disabled button shows no tip, so the page says why it is grey and what comes first.
        public static string WhyGrey(RolloutRecord r, bool passwordGpo, int open)
        {
            if (r == null) return "\"Password GPO\" is the last step, when every DC has the other GPOs. \"Restore old values\" is for after \"Stop rollout\".";
            if (!r.Active) return open > 0 ? "The rollout is stopped. \"Restore old values\" puts the saved values of " + open + " DC(s) back." : "The rollout is stopped and there is nothing to restore.";
            string pwd = !r.Everyone ? "\"Password GPO\" is grey: password and lockout rules apply to the whole domain, so they come last, when every DC has the other GPOs. " :
                passwordGpo ? "" : r.Gpos.Exists(delegate(RolloutGpo g) { return g.DomainRoot; }) ? "" : "\"Password GPO\" is grey: no GPO for the area Accounts was created on the GPO creation page. ";
            return pwd + "\"Restore old values\" is grey while the GPOs are active, because they would set their values again. Use \"Stop rollout\" first.";
        }
        public static string WatchText(int h) { return h == 0 ? "No wait (lab only)" : h == 1 ? "1 hour" : h == 24 ? "1 day" : h / 24 + " days"; }
        public static string MarkText(Mark m) { return m == Mark.Ok ? "OK" : m == Mark.Note ? "OK, with notes" : m == Mark.Wait ? "Waiting" : "Problem"; }
        public static string Show(string id, string canon) { if (canon == null) return "not read"; if (canon == DcNow.NotSet) return "not set"; GpoSetting s = new GpoSetting(); s.Id = id; s.Canon = canon; return s.Shown; }
        public static bool Reached(GpoSetting target, string now) { return now == target.Canon || (target.Canon == "deleted" && now == DcNow.NotSet); }
        static string T(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture); }

        // The impact area that can see the clients of a value; "" when no event shows them.
        public static string AreaKey(GpoSetting s)
        {
            string p = s.Title.Trim('\\'); if (string.Equals(p, RegPath.Signing, StringComparison.OrdinalIgnoreCase)) return "ldap-sign"; if (string.Equals(p, RegPath.Cbt, StringComparison.OrdinalIgnoreCase)) return "ldap-cbt";
            return s.Id.StartsWith("reg:", StringComparison.Ordinal) ? Impact.AreaOf("", p) : "";
        }
        public static List<string> AreaKeys(List<GpoSetting> l) { List<string> k = new List<string>(); foreach (GpoSetting s in l) { string a = AreaKey(s); if (a.Length > 0 && !k.Contains(a)) k.Add(a); } return k; }
        internal static string LogOf(string area) { return area.StartsWith("ldap", StringComparison.Ordinal) ? "ds" : area.StartsWith("smb-in", StringComparison.Ordinal) ? "smbsrv" : area.StartsWith("smb-out", StringComparison.Ordinal) ? "smbcli" : area == "rc4" ? "krb" : "ntlm"; }

        // ---- may this GPO be rolled out at all ----
        public static List<string> GpoStops(GpoState g, string name)
        {
            List<string> l = new List<string>();
            if (g == null || !g.Exists) { l.Add(name + ": it was not found in the domain."); return l; }
            if (g.Error.Length > 0) { l.Add(name + ": " + g.Error); return l; }
            if (g.Settings.Count == 0) l.Add(name + ": it holds no values.");
            if (g.Version != g.FileVersion) l.Add(name + ": its version in AD (" + g.Version + ") and in SYSVOL (" + g.FileVersion + ") differ. Wait for replication, or open and save it in the Group Policy editor.");
            if (g.Off) l.Add(name + ": its computer settings are disabled."); if (g.Wmi) l.Add(name + ": it has a WMI filter. Remove the filter first.");
            if (g.Links.Count > 0) l.Add(name + ": it is already linked at " + string.Join("; ", g.Links.ToArray()) + ".");
            if (g.Deny || !GpoFilter.Same(g.Apply, new List<string> { GpoFilter.Everyone })) l.Add(name + ": its security filter was changed by hand. A rollout needs the standard filter, Authenticated Users.");
            return l;
        }
        public static List<string> DcStops(RolloutDc d)
        {
            List<string> l = new List<string>(); if (!d.InOu) l.Add(d.Host + " is not in the Domain Controllers OU, so the link does not reach it."); if (d.Sid.Length == 0) l.Add(d.Host + ": its SID was not found."); return l;
        }
        // Blocked stops the rollout. Everything that is not proven is a warning.
        public static void ImpactOf(string host, List<GpoSetting> settings, List<DcFacts> facts, List<string> stops, List<string> warnings)
        {
            List<string> keys = AreaKeys(settings); if (keys.Count == 0) return; DcFacts f = null; foreach (DcFacts x in facts) if (x.Is(host)) f = x;
            if (f == null) { warnings.Add(host + ": no impact check in this session. Only the newest client events were read before the start."); return; }
            foreach (AreaResult r in Impact.Evaluate(f))
            {
                if (!keys.Contains(r.Key)) continue; string t = host + ": " + Impact.Find(r.Key).Title + ". " + r.Reason;
                if (r.Verdict == Verdict.Blocked) stops.Add(t); else if (r.Verdict == Verdict.NoData) warnings.Add(t); else if (r.Verdict == Verdict.Enforced && r.Events > 0) warnings.Add(t);
            }
        }
        // The events that the start reads itself. They are newer than the impact check, so a client found here counts even when that check was clean.
        public static void FreshClients(string host, List<GpoSetting> settings, DcFacts f, List<string> stops, List<string> warnings)
        {
            List<string> keys = AreaKeys(settings); if (keys.Count == 0) return;
            if (f == null || f.Error.Length > 0) { warnings.Add(host + ": the newest client events could not be read: " + (f == null ? "no answer" : f.Error)); return; }
            foreach (AreaResult r in Impact.Evaluate(f))
            {
                if (!keys.Contains(r.Key)) continue; string head = host + ": " + Impact.Find(r.Key).Title + ". ";
                if (r.Verdict == Verdict.Blocked) stops.Add(head + r.Reason + Names(r) + " These clients can fail with the new value. Update them, then start again. Events of the last " + f.WindowDays + " day(s) count.");
                else if ((r.Verdict == Verdict.NoData || (r.Verdict == Verdict.Enforced && r.Events > 0)) && !warnings.Exists(delegate(string w) { return w.StartsWith(head, StringComparison.Ordinal); })) warnings.Add(head + r.Reason + Names(r));
            }
        }
        static string Names(AreaResult r)
        {
            if (r.Offenders.Count == 0) return ""; List<Offender> l = new List<Offender>(r.Offenders); l.Sort(delegate(Offender a, Offender b) { return b.Last.CompareTo(a.Last); });
            List<string> t = new List<string>(); for (int i = 0; i < l.Count && i < 5; i++) t.Add(l[i].Client + " (" + l[i].Account + ", last seen " + T(l[i].Last) + ")");
            return " Clients: " + string.Join("; ", t.ToArray()) + (l.Count > 5 ? "; and " + (l.Count - 5) + " more" : "") + ".";
        }
        public static List<Conflict> Clashes(List<RolloutGpo> ours, DomainPicture p)
        {
            GpoSet set = new GpoSet(); foreach (RolloutGpo g in ours) { GpoPlan x = new GpoPlan(); x.Area = g.Area; x.Name = g.Name; x.Settings.AddRange(g.Settings); set.Gpos.Add(x); }
            List<ExistingGpo> others = new List<ExistingGpo>(); if (p != null) foreach (ExistingGpo e in p.Gpos) if (!ours.Exists(delegate(RolloutGpo g) { return string.Equals(g.Id, e.Guid, StringComparison.OrdinalIgnoreCase); })) others.Add(e);
            return GpoConflicts.Find(set, others);
        }

        // ---- is AD still as this rollout left it ----
        public static List<string> Drift(RolloutRecord r, RolloutState s)
        {
            List<string> l = new List<string>();
            foreach (RolloutGpo g in r.Gpos)
            {
                GpoState n; if (!s.Gpos.TryGetValue(g.Id, out n) || !n.Exists) { l.Add(g.Name + ": it was not found in the domain."); continue; } if (n.Error.Length > 0) { l.Add(g.Name + ": " + n.Error); continue; }
                if (n.Version != g.Version || n.FileVersion != g.Version || !SameValues(g.Settings, n.Settings)) l.Add(g.Name + ": its content has changed since the rollout started. Stop this rollout and start again with a pilot.");
                if (n.Deny || !n.AllRead || !GpoFilter.Same(n.Apply, r.FilterOf(g))) l.Add(g.Name + ": its security filter is not the one that this rollout set.");
                if (n.Off) l.Add(g.Name + ": its computer settings are disabled."); if (n.Wmi) l.Add(g.Name + ": it has a WMI filter now.");
                if (!n.LinkedAt(r.PlaceOf(g))) l.Add(g.Name + ": its link is missing."); else if (n.OffLinks.Count > 0) l.Add(g.Name + ": its link is disabled.");
                if (n.Links.Count > 1) l.Add(g.Name + ": it is also linked at another place: " + string.Join("; ", n.Links.ToArray()) + ".");
            }
            foreach (RolloutMember m in r.Dcs) { RolloutDc d = s.Dc(m.Host); if (d == null) l.Add(m.Host + ": it is no longer a DC of this domain."); else if (d.Sid != m.Sid) l.Add(m.Host + ": it has another SID now, so the filter does not match it."); else if (!d.InOu) l.Add(m.Host + ": it has left the Domain Controllers OU."); }
            return l;
        }
        static bool SameValues(List<GpoSetting> a, List<GpoSetting> b)
        {
            if (a.Count != b.Count) return false; foreach (GpoSetting x in a) { bool ok = false; foreach (GpoSetting y in b) if (x.Id == y.Id && x.Canon == y.Canon) ok = true; if (!ok) return false; } return true;
        }

        // ---- may it go on to more DCs ----
        public static List<string> Gate(RolloutRecord r, DateTime now)
        {
            List<string> l = new List<string>(); if (r.Status != RolloutRecord.Running) { l.Add("The rollout is not running: " + r.Status + "."); return l; }
            foreach (RolloutMember d in r.Dcs)
            {
                if (d.Last == null) { l.Add(d.Host + ": not checked yet. Use \"Check now\"."); continue; }
                if (!d.Last.Passed) { l.Add(d.Host + ": the last check says " + MarkText(d.Last.Result).ToLowerInvariant() + ". Look at Check results."); continue; }
                if (now - d.Last.Time > TimeSpan.FromHours(24)) { l.Add(d.Host + ": the last check is older than a day. Check again."); continue; }
                DateTime good = d.GoodSince ?? d.Last.Time; if (d.Last.Time - good < TimeSpan.FromHours(r.WatchHours)) l.Add(d.Host + ": the watch time of " + WatchText(r.WatchHours) + " started " + T(good) + ". Check again after " + T(good.AddHours(r.WatchHours)) + ".");
            }
            if (r.Dcs.Count == 0) l.Add("No DC is part of this rollout."); if (!r.Everyone && r.OutsideTime == null) l.Add("The other DCs were not checked yet.");
            foreach (CheckLine x in r.Outside) if (x.State == Mark.Bad) l.Add(x.Text);
            return l;
        }

        // ---- one DC of the rollout ----
        public static DcCheck Judge(RolloutRecord r, RolloutMember d, DcNow n)
        {
            DcCheck c = new DcCheck(); c.Time = n.Time; c.From = d.EventsFrom; if (n.Error.Length > 0) { c.Add(Mark.Bad, "Access", "The DC could not be read: " + n.Error); return c; }
            bool fresh = n.Time - d.Since < TimeSpan.FromMinutes(60); Dictionary<string, bool> late = new Dictionary<string, bool>();
            if (n.AppliedWhy.Length > 0) c.Add(Mark.Bad, "Group Policy", "The list of applied GPOs could not be read: " + n.AppliedWhy);
            foreach (RolloutGpo g in r.Gpos)
            {
                if (n.AppliedWhy.Length > 0 || (g.DomainRoot && d.Rodc)) continue; AppliedGpo a; n.Applied.TryGetValue(g.Id, out a);
                if (a != null && a.Used && a.Ad == g.Version && a.File == g.Version) { c.Add(Mark.Ok, "Group Policy", g.Name + " is applied."); continue; }
                late[g.Id] = true; string why = a == null ? "the DC does not see it yet" : !a.Used ? "the DC sees it but its filter does not let it apply" : "the DC applied another version of it";
                c.Add(fresh ? Mark.Wait : Mark.Bad, "Group Policy", g.Name + " is not applied: " + why + "." + (n.PolicyStart.HasValue ? " Last policy refresh: " + T(n.PolicyStart.Value) + "." : ""));
            }
            if (n.PolicyStatus != 0) c.Add(fresh ? Mark.Wait : Mark.Bad, "Group Policy", "The last policy refresh ended with error " + n.PolicyStatus + ".");

            int good = 0, all = 0;
            foreach (RolloutGpo g in r.Gpos) foreach (GpoSetting s in g.Settings)
            {
                all++; string v; if (n.Values.TryGetValue(s.Id, out v)) c.Values[s.Id] = v;
                if (v == null) { string why; n.Unread.TryGetValue(s.Id, out why); c.Add(Mark.Bad, "Values", s.Title + " could not be read: " + (why ?? "no answer") + "."); continue; }
                if (Reached(s, v)) { good++; continue; }
                c.Add(late.ContainsKey(g.Id) && fresh ? Mark.Wait : Mark.Bad, "Values", s.Title + " is " + Show(s.Id, v) + ", not " + s.Shown + "." + (late.ContainsKey(g.Id) ? "" : " The GPO is applied, so another GPO or a program sets this value."));
            }
            if (good == all) c.Add(Mark.Ok, "Values", "All " + all + " values are in effect."); else c.Add(Mark.Note, "Values", good + " of " + all + " values are in effect.");

            c.Health.AddRange(n.Health); c.Errors.AddRange(n.Errors); c.Areas.AddRange(Validation.Areas(r.Settings(), n, d.Since));
            foreach (HealthItem h in n.Health)
            {
                HealthItem was = d.Health.Find(delegate(HealthItem x) { return x.Name == h.Name; }); if (h.Good) { c.Add(Mark.Ok, "DC health", h.Name + ": " + h.Value); continue; }
                bool old = was != null && !was.Good; c.Add(old ? Mark.Note : Mark.Bad, "DC health", h.Name + ": " + h.Value + (old ? " It was not good before the rollout either." : ""));
            }
            foreach (HealthItem h in d.Health) if (!n.Health.Exists(delegate(HealthItem x) { return x.Name == h.Name; })) c.Add(Mark.Bad, "DC health", h.Name + ": it was there before the rollout and was not found now.");

            if (n.ErrorsWhy.Length > 0) c.Add(Mark.Bad, "Events", "The event logs could not be read: " + n.ErrorsWhy);
            int bad = 0;
            foreach (ErrorEvent e in n.Errors)
            {
                if (e.Last < d.EventsFrom) continue; bad++; bool before = d.Errors.Exists(delegate(ErrorEvent x) { return x.Source == e.Source && x.Id == e.Id; }), solved = e.Source == "Group Policy" && n.PolicyStatus == 0 && n.PolicyStart.HasValue && n.PolicyStart.Value > e.Last; e.Solved = solved;
                c.Add(before || solved ? Mark.Note : Mark.Bad, "Events", e.Source + " event " + e.Id + ", " + e.Count + " time(s), last " + T(e.Last) + ": " + e.Text + (before ? " The same event was there before the rollout." : solved ? " A later policy refresh had no error." : ""));
            }
            if (n.ErrorsWhy.Length == 0 && bad == 0) c.Add(Mark.Ok, "Events", "No new Group Policy, security policy or service error since " + T(d.EventsFrom) + ".");

            c.EventsRead = n.ErrorsWhy.Length == 0 && Clients(r, d, n, c); return c;
        }

        static bool Clients(RolloutRecord r, RolloutMember d, DcNow n, DcCheck c)
        {
            List<string> keys = AreaKeys(r.Settings()); if (keys.Count == 0) { c.Add(Mark.Ok, "Clients", "These GPOs hold no value for which Windows records the affected clients."); return true; }
            if (n.Facts == null || n.Facts.Error.Length > 0) { c.Add(Mark.Bad, "Clients", "The client events could not be read: " + (n.Facts == null ? "no answer" : n.Facts.Error)); return false; }
            bool read = true;
            foreach (AreaResult a in Impact.Evaluate(n.Facts))
            {
                if (!keys.Contains(a.Key)) continue; string title = Impact.Find(a.Key).Title; EventBatch b = n.Facts.Log(LogOf(a.Key));
                if (b.Missing) { c.Add(Mark.Note, "Clients", title + ": this Windows version does not record the clients."); continue; }
                if (!b.Usable) { read = false; c.Add(Mark.Bad, "Clients", title + ": the log could not be read: " + b.Error); continue; }
                int now = 0, old = 0; if (b.Cut) c.Add(Mark.Note, "Clients", title + ": the log is very large, so not every event was read.");
                foreach (Offender o in a.Offenders) { if (o.Last < d.Since) continue; c.Clients.Add(o); if (o.Last >= d.EventsFrom) now++; else old++; }
                // Event 2888 is a summary: refused binds, without the names of the clients.
                if (a.Key == "ldap-sign") foreach (RawEvent e in b.Events) if (e.Id == 2888 && e.Time >= d.Since) { Offender o = new Offender(); o.Dc = d.Host; o.Client = "(not named by event 2888)"; o.Account = ""; o.Detail = "unsigned or clear-text binds refused in the last 24 hours"; o.Count = 1; o.First = o.Last = e.Time; c.Clients.Add(o); if (e.Time >= d.EventsFrom) now++; else old++; }
                if (now > 0) c.Add(Mark.Bad, "Clients", title + ": " + now + " client(s) or account(s) do not meet it since " + T(d.EventsFrom) + ". See Clients affected.");
                else if (old > 0) c.Add(Mark.Note, "Clients", title + ": none since " + T(d.EventsFrom) + ", " + old + " before that.");
                else { string why = Impact.Proof(n.Facts, a.Key, d.Since); c.Add(why.Length == 0 ? Mark.Ok : Mark.Note, "Clients", title + ": no affected client recorded since " + T(d.Since) + "." + (why.Length == 0 ? "" : " This is no proof. " + why)); }
            }
            return read;
        }

        // A problem restarts the watch time. Events that were read and shown are not counted again, so a repaired client does not block for ever.
        public static void Take(RolloutMember d, DcCheck c)
        {
            d.Last = c; if (c.Passed) { if (!d.GoodSince.HasValue) d.GoodSince = c.Time; return; }
            d.GoodSince = null; if (c.Result == Mark.Bad && c.EventsRead) d.EventsFrom = c.Time;
        }

        // A DC that is not part of the rollout must not have applied its GPOs.
        public static CheckLine Outsider(RolloutRecord r, DcNow n)
        {
            CheckLine l = new CheckLine(); l.Area = n.Host; if (n.Error.Length > 0 || n.AppliedWhy.Length > 0) { l.State = Mark.Note; l.Text = n.Host + ": not part of the rollout, and it could not be read: " + (n.Error.Length > 0 ? n.Error : n.AppliedWhy); return l; }
            List<string> got = new List<string>(); foreach (RolloutGpo g in r.Gpos) { AppliedGpo a; if (!g.DomainRoot && n.Applied.TryGetValue(g.Id, out a) && a.Used) got.Add(g.Name); }
            l.State = got.Count > 0 ? Mark.Bad : Mark.Ok; l.Text = n.Host + (got.Count > 0 ? ": it applied " + string.Join(", ", got.ToArray()) + " although it is not part of the rollout." : ": none of the GPOs is applied. Correct."); return l;
        }
    }

    // ---------------------------------------------------------------- steps
    public interface IRolloutHost
    {
        RolloutState Read(List<string> gpoIds); GpoState Gpo(string id);
        DcNow Look(string host, List<GpoSetting> settings, DateTime errorsFrom, DateTime? clientsFrom);      // only reads
        void SetFilter(string id, List<string> apply); void Link(string id, string place); void Unlink(string id, string place);
        string Behind(string host, RolloutRecord r);       // "" when the DC's own copies of the GPOs, the filter and the link are current
        void Refresh(string host); void Save(RolloutRecord r);
        ScoreShot Score(string host);                      // only reads
        string Gone(string host, RolloutRecord r);         // "" when the DC's own copy of AD no longer has the links
        void Restore(string host, List<RestoreItem> items);      // writes saved values; a failure goes into the item
    }

    // Everything that is known before the user confirms. Nothing has changed yet.
    public sealed class RolloutPrep
    {
        public RolloutRecord Record; public RolloutState State; public bool Everyone; public RolloutGpo Accounts; public readonly List<RolloutGpo> Gpos = new List<RolloutGpo>(); public readonly List<RolloutMember> Dcs = new List<RolloutMember>();
        public readonly List<string> Stops = new List<string>(), Warnings = new List<string>(); public readonly List<Conflict> Clashes = new List<Conflict>();
        public int Changes(RolloutMember d) { int n = 0; List<GpoSetting> l = new List<GpoSetting>(); foreach (RolloutGpo g in Gpos) l.AddRange(g.Settings); foreach (GpoSetting s in l) { string v; if (!d.Before.TryGetValue(s.Id, out v) || !RolloutRules.Reached(s, v)) n++; } return n; }
    }

    public static class Rollouts
    {
        static void Say(Action<string> log, string s) { if (log != null) log(s); }
        static List<string> Ids(List<RolloutGpo> l) { List<string> r = new List<string>(); foreach (RolloutGpo g in l) r.Add(g.Id); return r; }

        // ---- read-only part ----
        public static RolloutPrep PrepareStart(IRolloutHost h, string domain, List<CreatedGpo> gpos, string pilot, int watch, List<DcFacts> facts, Action<string> log)
        {
            RolloutPrep p = new RolloutPrep(); List<string> ids = new List<string>(); foreach (CreatedGpo c in gpos) ids.Add(c.Id); Say(log, "Reading " + domain); RolloutState s = p.State = h.Read(ids);
            RolloutRecord r = p.Record = new RolloutRecord(); r.Id = Guid.NewGuid().ToString("N"); r.Domain = s.Domain; r.Dn = s.Dn; r.DomainSid = s.Sid; r.WatchHours = watch; r.By = Environment.UserDomainName + "\\" + Environment.UserName;
            foreach (CreatedGpo c in gpos)
            {
                if (c.Area == "Accounts") { p.Stops.Add(c.Name + ": password and lockout values apply to the whole domain, so one DC cannot test them. Link this GPO after the last DC."); continue; }
                AddGpo(p, c);
            }
            if (p.Gpos.Count == 0 && p.Stops.Count == 0) p.Stops.Add("No GPO is ticked.");
            RolloutDc d = s.Dc(pilot); if (d == null) { p.Stops.Add(pilot + " was not found in " + s.Domain + "."); return p; }
            if (d.Pdc) p.Warnings.Add(d.Host + " is the PDC emulator: password changes, time and new GPOs depend on it. Choose another DC as the pilot if you can."); if (d.Rodc) p.Warnings.Add(d.Host + " is a read-only DC. It does not show how a normal DC behaves.");
            if (s.Dcs.Count == 1) p.Warnings.Add("This domain has only one DC. If a client fails, no other DC can answer it.");
            AddDcs(h, p, new List<RolloutDc> { d }, 1, facts, log); AddClashes(p); return p;
        }
        static void AddGpo(RolloutPrep p, CreatedGpo c)
        {
            GpoState g; p.State.Gpos.TryGetValue(c.Id, out g); List<string> stop = RolloutRules.GpoStops(g, c.Name); p.Stops.AddRange(stop); if (stop.Count > 0) return;
            RolloutGpo x = new RolloutGpo(); x.Id = c.Id; x.Name = g.Name.Length > 0 ? g.Name : c.Name; x.Area = c.Area; x.Version = g.Version; x.Settings.AddRange(g.Settings); p.Gpos.Add(x);
        }
        static void AddClashes(RolloutPrep p)
        {
            p.Clashes.AddRange(RolloutRules.Clashes(p.Gpos, p.State.Picture));
            foreach (Conflict c in p.Clashes) if (c.Kind == Clash.OldWins || c.Kind == Clash.Unclear) p.Warnings.Add(c.Ours.Title + " may not take effect. GPO " + c.Gpo.Name + ": " + c.Text);
            if (p.State.Picture != null) foreach (string x in p.State.Picture.Problems) p.Warnings.Add(x);
        }
        // The old values of every DC are saved before it gets the GPOs. Without them nothing starts, because removing a GPO does not bring them back.
        static void AddDcs(IRolloutHost h, RolloutPrep p, List<RolloutDc> dcs, int step, List<DcFacts> facts, Action<string> log)
        {
            List<GpoSetting> want = new List<GpoSetting>(); foreach (RolloutGpo g in p.Gpos) want.AddRange(g.Settings);
            foreach (RolloutDc d in dcs)
            {
                List<string> stop = RolloutRules.DcStops(d); p.Stops.AddRange(stop); if (stop.Count > 0) continue; RolloutRules.ImpactOf(d.Host, want, facts, p.Stops, p.Warnings); if (p.Stops.Count > 0) continue;
                Say(log, d.Host + ": saving the current values"); DateTime day = DateTime.Now.AddDays(-Validation.BeforeDays); DcNow n = h.Look(d.Host, want, day, RolloutRules.AreaKeys(want).Count > 0 ? day : (DateTime?)null);
                if (n.Error.Length > 0) { p.Stops.Add(d.Host + ": it could not be read: " + n.Error); continue; }
                foreach (GpoSetting s in want) if (!n.Values.ContainsKey(s.Id)) { string why; n.Unread.TryGetValue(s.Id, out why); p.Stops.Add(d.Host + ": the current value of " + s.Title + " could not be read: " + (why ?? "no answer") + "."); }
                if (n.AppliedWhy.Length > 0) p.Stops.Add(d.Host + ": the list of applied GPOs could not be read: " + n.AppliedWhy); if (n.ErrorsWhy.Length > 0) p.Stops.Add(d.Host + ": the event logs could not be read: " + n.ErrorsWhy);
                foreach (HealthItem x in n.Health) if (!x.Good) (x.Name == "Replication" ? p.Warnings : p.Stops).Add(d.Host + ": not healthy before the start. " + x.Name + ": " + x.Value);
                RolloutRules.FreshClients(d.Host, want, n.Facts, p.Stops, p.Warnings);
                RolloutMember m = new RolloutMember(); m.Host = d.Host; m.Sid = d.Sid; m.Rodc = d.Rodc; m.Step = step; foreach (KeyValuePair<string, string> v in n.Values) m.Before[v.Key] = v.Value; foreach (KeyValuePair<string, RegValue> v in n.Raw) m.Raw[v.Key] = v.Value; m.Health.AddRange(n.Health); m.Errors.AddRange(n.Errors); m.Areas.AddRange(Validation.Areas(want, n, day)); p.Dcs.Add(m);
                // The evaluation takes longest, so it runs only when nothing else speaks against this DC.
                if (p.Stops.Count > 0) continue; Say(log, d.Host + ": reading the score from before"); m.ScoreBefore = ReadScore(h, d.Host); if (!m.ScoreBefore.Has && !m.ScoreBefore.NoTool) p.Warnings.Add(d.Host + ": no score from before. " + m.ScoreBefore.Why + " The values, events and DC health are still compared.");
            }
        }
        static ScoreShot ReadScore(IRolloutHost h, string host) { try { return h.Score(host); } catch (Exception ex) { AppLog.Error("Rollout", host + ": score", ex); ScoreShot s = new ScoreShot(); s.Time = DateTime.Now; s.Why = ex.Message; return s; } }
        public static RolloutPrep PrepareMore(IRolloutHost h, RolloutRecord r, List<string> hosts, List<DcFacts> facts, Action<string> log)
        {
            RolloutPrep p = new RolloutPrep(); p.Record = r; p.Stops.AddRange(RolloutRules.Gate(r, DateTime.Now)); if (r.Everyone) p.Stops.Add("All DCs are already part of this rollout."); if (p.Stops.Count > 0) return p;
            Say(log, "Reading " + r.Domain); p.State = h.Read(Ids(r.Gpos)); p.Stops.AddRange(RolloutRules.Drift(r, p.State)); p.Gpos.AddRange(r.Gpos); List<RolloutDc> add = new List<RolloutDc>(); int step = 0; foreach (RolloutMember m in r.Dcs) step = Math.Max(step, m.Step);
            foreach (string x in hosts) { if (r.Member(x) != null) continue; RolloutDc d = p.State.Dc(x); if (d == null) p.Stops.Add(x + " was not found in " + r.Domain + "."); else add.Add(d); }
            if (add.Count == 0 && p.Stops.Count == 0) p.Stops.Add("Tick at least one DC that is not part of the rollout yet."); if (p.Stops.Count > 0) return p;
            p.Everyone = true; foreach (RolloutDc d in p.State.Dcs) if (d.InOu && r.Member(d.Host) == null && !add.Contains(d)) p.Everyone = false; else if (!d.InOu) p.Warnings.Add(d.Host + " is not in the Domain Controllers OU. These GPOs do not reach it.");
            AddDcs(h, p, add, step + 1, facts, log); AddClashes(p); return p;
        }
        public static RolloutPrep PrepareAccounts(IRolloutHost h, RolloutRecord r, CreatedGpo c, Action<string> log)
        {
            RolloutPrep p = new RolloutPrep(); p.Record = r; p.Stops.AddRange(RolloutRules.Gate(r, DateTime.Now)); if (!r.Everyone) p.Stops.Add("The password and lockout GPO comes last: first roll out to all DCs."); if (p.Stops.Count > 0) return p;
            List<string> ids = Ids(r.Gpos); ids.Add(c.Id); Say(log, "Reading " + r.Domain); p.State = h.Read(ids); p.Stops.AddRange(RolloutRules.Drift(r, p.State));
            if (p.State.Blocked) p.Stops.Add("The Domain Controllers OU blocks inheritance. Then a password policy at the domain root does not reach the DCs.");
            AddGpo(p, c); if (p.Stops.Count > 0) return p; p.Accounts = p.Gpos[0]; foreach (GpoSetting s in p.Accounts.Settings) if (!s.Id.StartsWith("account:", StringComparison.Ordinal)) p.Stops.Add(p.Accounts.Name + ": it holds " + s.Title + ", which is not a password or lockout value.");
            foreach (RolloutMember m in r.Dcs)
            {
                Say(log, m.Host + ": saving the current values"); DcNow n = h.Look(m.Host, p.Accounts.Settings, DateTime.Now, null); if (n.Error.Length > 0) { p.Stops.Add(m.Host + ": it could not be read: " + n.Error); continue; }
                RolloutMember b = new RolloutMember(); b.Host = m.Host; foreach (GpoSetting s in p.Accounts.Settings) { string v; if (n.Values.TryGetValue(s.Id, out v)) b.Before[s.Id] = v; else p.Stops.Add(m.Host + ": the current value of " + s.Title + " could not be read."); } p.Dcs.Add(b);
            }
            AddClashes(p); return p;
        }

        // ---- writing part ----
        static void Verify(IRolloutHost h, RolloutGpo g, List<string> filter, string place)
        {
            GpoState n = h.Gpo(g.Id); if (!n.Exists || n.Error.Length > 0) throw new InvalidOperationException(g.Name + " could not be read back. " + n.Error);
            if (n.Deny || !n.AllRead || !GpoFilter.Same(n.Apply, filter)) throw new InvalidOperationException(g.Name + ": the security filter in AD is not the one that was set.");
            if (place == null ? n.Links.Count > 0 : n.Links.Count != 1 || !n.LinkedAt(place) || n.OffLinks.Count > 0) throw new InvalidOperationException(g.Name + (place == null ? ": it is linked already." : ": the link in AD is not the one that was set."));
            if (n.Version != g.Version || n.FileVersion != g.Version) throw new InvalidOperationException(g.Name + ": its content changed in the meantime.");
        }
        static void Enter(RolloutRecord r, List<RolloutMember> l) { foreach (RolloutMember m in l) { m.Since = m.EventsFrom = DateTime.Now; r.Dcs.Add(m); } }

        // The filter always comes first: at no moment may a link exist with a filter that lets other DCs in.
        public static void Start(IRolloutHost h, RolloutPrep p, Action<string> log)
        {
            if (p.Stops.Count > 0) throw new InvalidOperationException(p.Stops[0]); RolloutRecord r = p.Record; r.Started = DateTime.Now; r.Gpos.Clear(); r.Dcs.Clear(); r.Gpos.AddRange(p.Gpos); Enter(r, p.Dcs);
            r.Status = RolloutRecord.Writing; r.Note("Start with pilot " + r.Dcs[0].Host + " by " + r.By); h.Save(r);      // on disk before the first change
            List<string> filter = r.Filter();
            try
            {
                foreach (RolloutGpo g in r.Gpos) Verify(h, g, new List<string> { GpoFilter.Everyone }, null);
                foreach (RolloutGpo g in r.Gpos) { Say(log, g.Name + ": only " + r.Dcs[0].Host + " may apply it"); h.SetFilter(g.Id, filter); Verify(h, g, filter, null); }
                foreach (RolloutGpo g in r.Gpos) { Say(log, g.Name + ": linking"); g.Linked = true; h.Save(r); h.Link(g.Id, r.PlaceOf(g)); Verify(h, g, filter, r.PlaceOf(g)); r.Note(g.Name + " linked to the Domain Controllers OU, for " + r.Dcs[0].Host + " only"); }
                foreach (RolloutMember m in r.Dcs) m.Since = m.EventsFrom = DateTime.Now; r.Status = RolloutRecord.Running; h.Save(r);
            }
            catch (Exception ex) { r.Note("Failed: " + ex.Message); List<string> left = Undo(h, r, log); throw Failed(ex, left, "The rollout was taken back. No GPO of it is linked."); }
        }
        static InvalidOperationException Failed(Exception ex, List<string> left, string clean) { AppLog.Error("Rollout", "Step failed", ex); return new InvalidOperationException(ex.Message + "\r\n\r\n" + (left.Count == 0 ? clean : "This could not be taken back. Do it in the Group Policy console:\r\n- " + string.Join("\r\n- ", left.ToArray())), ex); }

        // Links go first. The standard filter comes back only when no link is left, or the GPO would reach every DC.
        static List<string> Undo(IRolloutHost h, RolloutRecord r, Action<string> log)
        {
            List<string> left = new List<string>(); List<string> std = new List<string> { GpoFilter.Everyone };
            foreach (RolloutGpo g in r.Gpos)
            {
                try
                {
                    Say(log, g.Name + ": removing the link"); GpoState n = h.Gpo(g.Id); if (!n.Exists && n.Error.Length == 0) { g.Linked = false; r.Note(g.Name + " no longer exists"); continue; } if (n.Error.Length > 0) throw new InvalidOperationException(n.Error);
                    if (n.LinkedAt(r.PlaceOf(g))) { h.Unlink(g.Id, r.PlaceOf(g)); n = h.Gpo(g.Id); if (n.Error.Length > 0) throw new InvalidOperationException(n.Error); }
                    if (n.LinkedAt(r.PlaceOf(g))) throw new InvalidOperationException("the link is still there"); g.Linked = false; r.Note(g.Name + ": link removed");
                    if (n.Links.Count > 0) { left.Add(g.Name + ": someone also linked it at " + string.Join("; ", n.Links.ToArray()) + ". The security filter was not changed."); continue; }
                    if (!GpoFilter.Same(n.Apply, std)) { h.SetFilter(g.Id, std); n = h.Gpo(g.Id); if (!GpoFilter.Same(n.Apply, std)) throw new InvalidOperationException("the standard security filter is not back"); }
                }
                catch (Exception ex) { AppLog.Error("Rollout", "Undo " + g.Name, ex); left.Add(g.Name + " " + g.Id + ": " + ex.Message); }
            }
            r.Status = left.Count == 0 ? RolloutRecord.Stopped : RolloutRecord.Broken; foreach (string x in left) r.Note("Left: " + x);
            try { h.Save(r); } catch (Exception ex) { AppLog.Error("Rollout", "Record", ex); left.Add("The record could not be saved: " + ex.Message); } return left;
        }

        public static void More(IRolloutHost h, RolloutPrep p, Action<string> log)
        {
            if (p.Stops.Count > 0) throw new InvalidOperationException(p.Stops[0]); RolloutRecord r = p.Record; List<string> old = r.Filter(); List<RolloutGpo> done = new List<RolloutGpo>(); List<RolloutGpo> ours = r.Gpos.FindAll(delegate(RolloutGpo g) { return !g.DomainRoot; });
            List<string> names = new List<string>(); foreach (RolloutMember m in p.Dcs) names.Add(m.Host);
            foreach (RolloutGpo g in ours) Verify(h, g, old, r.PlaceOf(g));
            Enter(r, p.Dcs); r.Everyone = p.Everyone; List<string> filter = r.Filter(); r.Status = RolloutRecord.Writing; r.Note("Extend to " + string.Join(", ", names.ToArray()) + (p.Everyone ? " (all DCs, also future ones)" : ""));
            try
            {
                h.Save(r); foreach (RolloutGpo g in ours) { Say(log, g.Name + ": adding " + names.Count + " DC(s)"); done.Add(g); h.SetFilter(g.Id, filter); Verify(h, g, filter, r.PlaceOf(g)); }
                foreach (RolloutMember m in p.Dcs) m.Since = m.EventsFrom = DateTime.Now; r.Status = RolloutRecord.Running; r.Outside.Clear(); r.OutsideTime = null; h.Save(r);
            }
            catch (Exception ex)
            {
                r.Note("Failed: " + ex.Message); List<string> left = new List<string>();
                foreach (RolloutGpo g in done) try { h.SetFilter(g.Id, old); Verify(h, g, old, r.PlaceOf(g)); } catch (Exception u) { AppLog.Error("Rollout", "Undo " + g.Name, u); left.Add(g.Name + " " + g.Id + ": " + u.Message); }
                if (left.Count == 0) { foreach (RolloutMember m in p.Dcs) r.Dcs.Remove(m); r.Everyone = false; r.Status = RolloutRecord.Running; r.Note("The new DCs were taken out again"); } else { r.Status = RolloutRecord.Broken; foreach (string x in left) r.Note("Left: " + x); }
                try { h.Save(r); } catch (Exception s) { left.Add("The record could not be saved: " + s.Message); } throw Failed(ex, left, "The new DCs were taken out again. The DCs from before still have the GPOs.");
            }
        }

        public static void LinkAccounts(IRolloutHost h, RolloutPrep p, Action<string> log)
        {
            if (p.Stops.Count > 0) throw new InvalidOperationException(p.Stops[0]); RolloutRecord r = p.Record; RolloutGpo g = p.Accounts; List<string> filter = r.FilterOf(g);
            Verify(h, g, new List<string> { GpoFilter.Everyone }, null); r.Gpos.Add(g); g.Linked = true; r.Status = RolloutRecord.Writing; r.Note("Password and lockout GPO " + g.Name); bool saved = false;
            try
            {
                h.Save(r); saved = true; Say(log, g.Name + ": only domain controllers may apply it"); h.SetFilter(g.Id, filter); Verify(h, g, filter, null); Say(log, g.Name + ": linking to the domain root"); h.Link(g.Id, r.PlaceOf(g)); Verify(h, g, filter, r.PlaceOf(g));
                foreach (RolloutMember b in p.Dcs) { RolloutMember m = r.Member(b.Host); foreach (KeyValuePair<string, string> v in b.Before) m.Before[v.Key] = v.Value; m.Since = m.EventsFrom = DateTime.Now; m.GoodSince = null; m.Last = null; m.ScoreAfter = null; }
                r.Status = RolloutRecord.Running; r.Note(g.Name + " linked to the domain root"); h.Save(r);
            }
            catch (Exception ex)
            {
                r.Note("Failed: " + ex.Message); List<string> left = new List<string>(), std = new List<string> { GpoFilter.Everyone };
                if (saved) try { GpoState n = h.Gpo(g.Id); if (n.LinkedAt(r.PlaceOf(g))) h.Unlink(g.Id, r.PlaceOf(g)); Verify(h, g, n.Apply, null); h.SetFilter(g.Id, std); Verify(h, g, std, null); } catch (Exception u) { AppLog.Error("Rollout", "Undo " + g.Name, u); left.Add(g.Name + " " + g.Id + ": " + u.Message); }
                if (left.Count == 0) { r.Gpos.Remove(g); r.Status = RolloutRecord.Running; } else r.Status = RolloutRecord.Broken; try { h.Save(r); } catch (Exception s) { left.Add("The record could not be saved: " + s.Message); }
                throw Failed(ex, left, "The password and lockout GPO is not linked. The other GPOs did not change.");
            }
        }

        // Works from every state, also after an interrupted step.
        public static List<string> Stop(IRolloutHost h, RolloutRecord r, Action<string> log) { r.Status = RolloutRecord.Writing; r.Note("Stop by " + Environment.UserDomainName + "\\" + Environment.UserName); try { h.Save(r); } catch (Exception ex) { AppLog.Error("Rollout", "Record", ex); } return Undo(h, r, log); }

        // Ask the DCs to refresh now. They do it on their own every 5 minutes, so a failure here is only a note.
        public static List<string> Push(IRolloutHost h, RolloutRecord r, List<RolloutMember> dcs, int tries, Action pause, Action<string> log)
        {
            List<string> notes = new List<string>();
            foreach (RolloutMember m in dcs)
            {
                try
                {
                    string behind = ""; for (int i = 0; i < tries; i++) { Say(log, m.Host + ": waiting for its copy of the GPOs"); behind = h.Behind(m.Host, r); if (behind.Length == 0) break; if (i + 1 < tries) pause(); }
                    if (behind.Length > 0) { notes.Add(m.Host + ": " + behind + " It gets the GPOs after replication. Use \"Check now\" later."); continue; }
                    Say(log, m.Host + ": refreshing Group Policy"); h.Refresh(m.Host);
                }
                catch (Exception ex) { AppLog.Error("Rollout", m.Host + ": refresh", ex); notes.Add(m.Host + ": the refresh could not be started: " + ex.Message + " The DC refreshes on its own within 5 minutes."); }
            }
            return notes;
        }

        public static void Check(IRolloutHost h, RolloutRecord r, Action<string> log)
        {
            RolloutState s = h.Read(Ids(r.Gpos)); List<string> drift = RolloutRules.Drift(r, s); List<GpoSetting> want = r.Settings(); bool clients = RolloutRules.AreaKeys(want).Count > 0;
            foreach (RolloutMember m in r.Dcs)
            {
                Say(log, m.Host + ": checking"); DcCheck c; DateTime at = DateTime.Now; try { c = RolloutRules.Judge(r, m, h.Look(m.Host, want, m.Since, clients ? m.Since : (DateTime?)null)); } catch (Exception ex) { AppLog.Error("Rollout", "Check " + m.Host, ex); c = new DcCheck(); c.Time = at; c.Add(Mark.Bad, "Access", "The check failed: " + ex.Message); }
                foreach (string d in drift) c.Add(Mark.Bad, "Active Directory", d); RolloutRules.Take(m, c); r.Note(m.Host + ": checked, " + RolloutRules.MarkText(c.Result));
            }
            r.Outside.Clear(); List<GpoSetting> none = new List<GpoSetting>();
            foreach (RolloutDc d in s.Dcs)
            {
                if (r.Member(d.Host) != null) continue; if (r.Everyone) { CheckLine l = new CheckLine(); l.State = Mark.Note; l.Area = d.Host; l.Text = d.Host + (d.InOu ? ": new since the rollout. It gets the GPOs, but it is not checked here." : ": not in the Domain Controllers OU, so the GPOs do not reach it."); r.Outside.Add(l); continue; }
                Say(log, d.Host + ": not part of the rollout, checking that it did not change"); DcNow n; try { n = h.Look(d.Host, none, DateTime.Now, null); } catch (Exception ex) { n = new DcNow(); n.Error = ex.Message; } n.Host = d.Host; r.Outside.Add(RolloutRules.Outsider(r, n));
            }
            r.OutsideTime = DateTime.Now; h.Save(r);
        }

        // The check, and the score again. What changed is worked out from the saved record, not kept as a result.
        public static void Validate(IRolloutHost h, RolloutRecord r, Action<string> log)
        {
            Check(h, r, log); foreach (RolloutMember m in r.Dcs) { Say(log, m.Host + ": reading the score"); m.ScoreAfter = ReadScore(h, m.Host); Mark k; r.Note(m.Host + ": compared with before, " + Validation.Verdict(r, m, out k)); } h.Save(r);
        }

        // After a stop: the DCs take the GPOs out when they refresh. That must be done before old values are written.
        public static List<string> Release(IRolloutHost h, RolloutRecord r, int tries, Action pause, Action<string> log)
        {
            List<string> notes = new List<string>();
            foreach (RolloutMember m in r.Dcs)
            {
                try
                {
                    string has = ""; for (int i = 0; i < tries; i++) { Say(log, m.Host + ": waiting until the links are gone in its copy of AD"); has = h.Gone(m.Host, r); if (has.Length == 0) break; if (i + 1 < tries) pause(); }
                    if (has.Length > 0) { notes.Add(m.Host + ": " + has + " It takes the GPOs out after replication."); continue; } Say(log, m.Host + ": refreshing Group Policy"); h.Refresh(m.Host);
                }
                catch (Exception ex) { AppLog.Error("Rollout", m.Host + ": refresh", ex); notes.Add(m.Host + ": the refresh could not be started: " + ex.Message + " The DC refreshes on its own within 5 minutes."); }
            }
            return notes;
        }

        // ---- old values back: read-only part ----
        public static RestorePrep PrepareRestore(IRolloutHost h, RolloutRecord r, Action<string> log)
        {
            RestorePrep p = new RestorePrep(); p.Record = r; if (r.Active) { p.Stops.Add("The rollout is still active. Use \"Stop rollout\" first, or Group Policy would write its values again."); return p; }
            Say(log, "Reading " + r.Domain); RolloutState s = p.State = h.Read(Ids(r.Gpos)); if (!string.Equals(s.Sid, r.DomainSid, StringComparison.OrdinalIgnoreCase)) { p.Stops.Add("This is another domain with the same name."); return p; }
            foreach (RolloutGpo g in r.Gpos) { GpoState n; if (!s.Gpos.TryGetValue(g.Id, out n)) continue; if (n.Error.Length > 0) p.Stops.Add(g.Name + ": " + n.Error); if (n.Links.Count > 0) p.Stops.Add(g.Name + ": it is linked again at " + string.Join("; ", n.Links.ToArray()) + ". Remove that link first."); }
            if (p.Stops.Count > 0) return p; bool domain = true;
            foreach (RolloutMember m in r.Dcs)
            {
                RestoreDc x = new RestoreDc(); x.Member = m; p.Dcs.Add(x); RolloutDc d = s.Dc(m.Host); if (d == null) { x.Problem = "it is no longer a DC of this domain."; continue; } if (d.Sid != m.Sid) { x.Problem = "another server has this name now."; continue; }
                Say(log, m.Host + ": comparing with the saved values"); DcNow n; try { n = h.Look(m.Host, r.Settings(), DateTime.Now, null); } catch (Exception ex) { n = new DcNow(); n.Error = ex.Message; }
                if (n.Error.Length > 0 || n.AppliedWhy.Length > 0) { x.Problem = "it could not be read: " + (n.Error.Length > 0 ? n.Error : n.AppliedWhy); continue; }
                List<string> still = new List<string>(); foreach (RolloutGpo g in r.Gpos) { AppliedGpo a; if (n.Applied.TryGetValue(g.Id, out a) && a.Used) still.Add(g.Name); }
                if (still.Count > 0) { x.Problem = "it still applies " + string.Join(", ", still.ToArray()) + ". Wait for the next policy refresh (DCs: every 5 minutes), then try again."; continue; }
                x.Items.AddRange(Rollback.Plan(r, m, n, s.Picture, domain)); domain = false;
            }
            return p;
        }

        // ---- old values back: writing part. Running it again is safe: only what differs is written. ----
        public static List<string> Restore(IRolloutHost h, RestorePrep p, bool changedToo, Action<string> log)
        {
            if (p.Stops.Count > 0) throw new InvalidOperationException(p.Stops[0]); RolloutRecord r = p.Record; List<string> bad = new List<string>(); r.Note("Old values back, by " + Environment.UserDomainName + "\\" + Environment.UserName + (changedToo ? ", also values that were changed since" : "")); h.Save(r);
            foreach (RestoreDc x in p.Dcs)
            {
                RolloutMember m = x.Member; m.RestoreTime = DateTime.Now; m.Restored = false; m.Restore.Clear(); if (x.Problem.Length > 0) { Left(m, Mark.Bad, x.Problem); bad.Add(m.Host + ": " + x.Problem); h.Save(r); continue; }
                List<RestoreItem> todo = x.Items.FindAll(delegate(RestoreItem i) { return i.Kind == RestoreKind.Write || (changedToo && i.Kind == RestoreKind.Changed); }); DcNow n = null; string why = "";
                try { if (todo.Count > 0) { Say(log, m.Host + ": writing " + todo.Count + " value(s)"); h.Restore(m.Host, todo); } } catch (Exception ex) { AppLog.Error("Rollout", m.Host + ": restore", ex); why = ex.Message; }
                // What counts is what the DC says afterwards, not that the writing gave no error.
                try { Say(log, m.Host + ": reading the values back"); n = h.Look(m.Host, r.Settings(), DateTime.Now, null); if (n.Error.Length > 0) { why = n.Error; n = null; } } catch (Exception ex) { AppLog.Error("Rollout", m.Host + ": read back", ex); why = ex.Message; }
                int fail = 0;
                foreach (RestoreItem i in x.Items)
                {
                    string t = i.Setting.Title; if (i.Kind == RestoreKind.Same) continue; if (!todo.Contains(i)) { Left(m, Mark.Note, t + ": not written. " + i.Why); continue; }
                    string now = null; if (n != null) n.Values.TryGetValue(i.Setting.Id, out now); i.Done = n != null && Rollback.Same(i, n); if (i.Done) { Left(m, Mark.Ok, t + ": " + RolloutRules.Show(i.Setting.Id, i.Now) + " -> " + RolloutRules.Show(i.Setting.Id, i.Before)); continue; }
                    fail++; Left(m, Mark.Bad, t + ": not restored. It is " + RolloutRules.Show(i.Setting.Id, now) + ", it was " + RolloutRules.Show(i.Setting.Id, i.Before) + "." + (i.Error.Length > 0 ? " " + i.Error : why.Length > 0 ? " " + why : ""));
                }
                if (n != null) foreach (HealthItem i in n.Health) { HealthItem was = m.Health.Find(delegate(HealthItem y) { return y.Name == i.Name; }); if (!i.Good && (was == null || was.Good)) Left(m, Mark.Bad, "DC health, " + i.Name + ": " + i.Value); }
                else Left(m, Mark.Bad, "The DC could not be read back: " + why);
                m.Restored = n != null && fail == 0; if (m.Restored && m.Restore.Count == 0) Left(m, Mark.Ok, "Every saved value was already in effect."); int worst = m.Restore.FindAll(delegate(CheckLine l) { return l.State == Mark.Bad; }).Count;
                r.Note(m.Host + ": " + (todo.Count - fail) + " of " + todo.Count + " value(s) restored" + (worst > fail ? ", look at the DC health" : "")); if (worst > 0) bad.Add(m.Host + ": " + worst + " problem(s). See the Notes tab or the report."); h.Save(r);
            }
            return bad;
        }
        static void Left(RolloutMember m, Mark s, string text) { CheckLine l = new CheckLine(); l.State = s; l.Area = "Rollback"; l.Text = text; m.Restore.Add(l); }
    }

    // ---------------------------------------------------------------- file
    public static class RolloutStore
    {
        public static string FileName = ""; public static readonly List<RolloutRecord> All = new List<RolloutRecord>(); public static string Problem = ""; static bool loaded;
        static string File_ { get { return FileName.Length > 0 ? FileName : Path.Combine(Report.DefaultFolder(), "ADHardenCheck_rollouts.xml"); } }
        static string S(DateTime t) { return t.ToString("o", CultureInfo.InvariantCulture); }
        static DateTime D(string s) { return DateTime.ParseExact(s, "o", CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind); }
        static DateTime? N(string s) { return s.Length == 0 ? (DateTime?)null : D(s); }
        static string Clean(string s)
        {
            StringBuilder b = new StringBuilder(); s = s ?? "";
            for (int i = 0; i < s.Length; i++) { char c = s[i]; if (i + 1 < s.Length && char.IsSurrogatePair(c, s[i + 1])) { b.Append(c).Append(s[++i]); continue; } b.Append(c == '\t' || c == '\n' || c == '\r' || (c >= ' ' && c != '\uFFFE' && c != '\uFFFF' && !char.IsSurrogate(c)) ? c : '?'); }
            return b.ToString();
        }
        // A saved old value must come back exactly, also with characters that XML does not allow.
        static string Value(XmlElement e) { return A(e, "code") == "utf16" ? Raw(Convert.FromBase64String(e.InnerText)) : e.InnerText; }
        // Not Encoding.Unicode: it would replace half a character pair.
        static byte[] Raw(string v) { byte[] b = new byte[v.Length * 2]; Buffer.BlockCopy(v.ToCharArray(), 0, b, 0, b.Length); return b; }
        static string Raw(byte[] b) { char[] c = new char[b.Length / 2]; Buffer.BlockCopy(b, 0, c, 0, c.Length * 2); return new string(c); }
        static void Value(XmlWriter w, string name, string v, params string[] a) { bool plain = Clean(v) == v; Put(w, name, null, a); if (!plain) w.WriteAttributeString("code", "utf16"); w.WriteString(plain ? v : Convert.ToBase64String(Raw(v))); w.WriteEndElement(); }

        // The newest one of a domain that still has links, or the newest stopped one.
        public static RolloutRecord For(string domain) { RolloutRecord r = null; foreach (RolloutRecord x in All) if (string.Equals(x.Domain, domain, StringComparison.OrdinalIgnoreCase) && (r == null || x.Active || !r.Active)) r = x; return r; }
        public static void Put(RolloutRecord r) { if (Problem.Length > 0) throw new InvalidOperationException(Problem); bool isNew = !All.Contains(r); if (isNew) All.Add(r); try { Save(); } catch { if (isNew) All.Remove(r); throw; } }
        public static void Reload() { loaded = false; All.Clear(); Load(); }
        public static void Load()
        {
            if (loaded) return; loaded = true; Problem = ""; if (!File.Exists(File_)) return;
            try { XmlReaderSettings s = new XmlReaderSettings(); s.DtdProcessing = DtdProcessing.Prohibit; s.XmlResolver = null; XmlDocument d = new XmlDocument(); d.XmlResolver = null; using (XmlReader r = XmlReader.Create(File_, s)) d.Load(r); foreach (XmlElement e in d.DocumentElement.SelectNodes("rollout")) All.Add(Get(e)); }
            // A record that cannot be read may belong to live links. Writing over it would lose the saved values.
            catch (Exception ex) { All.Clear(); Problem = "The rollout record could not be read: " + File_ + ". " + ex.Message + " Move the file away or repair it before you start a rollout."; AppLog.Error("Rollout", "Record", ex); }
        }
        static string A(XmlElement e, string n) { return e.GetAttribute(n); }
        static RolloutRecord Get(XmlElement e)
        {
            RolloutRecord r = new RolloutRecord(); r.Id = A(e, "id"); r.Domain = A(e, "domain"); r.Dn = A(e, "dn"); r.DomainSid = A(e, "sid"); r.By = A(e, "by"); r.Status = A(e, "status"); r.Started = D(A(e, "started")); r.WatchHours = int.Parse(A(e, "watch"), CultureInfo.InvariantCulture); r.Everyone = A(e, "everyone") == "1"; r.OutsideTime = N(A(e, "outside"));
            foreach (XmlElement g in e.SelectNodes("gpo"))
            {
                RolloutGpo x = new RolloutGpo(); x.Id = A(g, "id"); x.Name = A(g, "name"); x.Area = A(g, "area"); x.Version = int.Parse(A(g, "version"), CultureInfo.InvariantCulture); x.Linked = A(g, "linked") == "1";
                foreach (XmlElement s in g.SelectNodes("set")) { GpoSetting y = new GpoSetting(); y.Id = A(s, "id"); y.Title = A(s, "title"); y.Canon = Value(s); y.Part = (GpoPart)Enum.Parse(typeof(GpoPart), A(s, "part")); x.Settings.Add(y); } r.Gpos.Add(x);
            }
            foreach (XmlElement m in e.SelectNodes("dc"))
            {
                RolloutMember x = new RolloutMember(); x.Host = A(m, "host"); x.Sid = A(m, "sid"); x.Rodc = A(m, "rodc") == "1"; x.Step = int.Parse(A(m, "step"), CultureInfo.InvariantCulture); x.Since = D(A(m, "since")); x.EventsFrom = D(A(m, "events")); x.GoodSince = N(A(m, "good"));
                foreach (XmlElement v in m.SelectNodes("before")) x.Before[A(v, "id")] = Value(v); foreach (XmlElement v in m.SelectNodes("raw")) x.Raw[A(v, "id")] = GetRaw(v); GetHealth(m, x.Health); GetAreas(m, x.Areas); x.ScoreBefore = GetScore(m, "before"); x.ScoreAfter = GetScore(m, "after");
                x.RestoreTime = N(A(m, "restoretime")); x.Restored = A(m, "restored") == "1"; foreach (XmlElement v in m.SelectNodes("restore")) x.Restore.Add(Line(v));
                GetErrors(m, x.Errors);
                XmlElement k = (XmlElement)m.SelectSingleNode("check");
                if (k != null)
                {
                    DcCheck c = new DcCheck(); c.Time = D(A(k, "time")); c.EventsRead = A(k, "events") == "1"; c.From = N(A(k, "from")) ?? c.Time; GetHealth(k, c.Health); GetErrors(k, c.Errors); GetAreas(k, c.Areas); foreach (XmlElement v in k.SelectNodes("line")) c.Lines.Add(Line(v)); foreach (XmlElement v in k.SelectNodes("now")) c.Values[A(v, "id")] = Value(v);
                    foreach (XmlElement v in k.SelectNodes("client")) { Offender o = new Offender(); o.Dc = x.Host; o.Client = A(v, "name"); o.Account = A(v, "account"); o.Count = int.Parse(A(v, "count"), CultureInfo.InvariantCulture); o.First = D(A(v, "first")); o.Last = D(A(v, "last")); o.Detail = v.InnerText; c.Clients.Add(o); } x.Last = c;
                }
                r.Dcs.Add(x);
            }
            foreach (XmlElement v in e.SelectNodes("other")) r.Outside.Add(Line(v)); foreach (XmlElement v in e.SelectNodes("log")) r.Log.Add(v.InnerText); return r;
        }
        static int N0(string s) { return s.Length == 0 ? 0 : int.Parse(s, CultureInfo.InvariantCulture); }
        static void GetHealth(XmlElement m, List<HealthItem> l) { foreach (XmlElement v in m.SelectNodes("health")) { HealthItem i = new HealthItem(); i.Name = A(v, "name"); i.Good = A(v, "good") == "1"; i.Value = v.InnerText; l.Add(i); } }
        static void PutHealth(XmlWriter w, List<HealthItem> l) { foreach (HealthItem v in l) { Put(w, "health", v.Value, "name", v.Name, "good", v.Good ? "1" : "0"); w.WriteEndElement(); } }
        static void GetErrors(XmlElement m, List<ErrorEvent> l) { foreach (XmlElement v in m.SelectNodes("error")) { ErrorEvent i = new ErrorEvent(); i.Source = A(v, "source"); i.Id = N0(A(v, "id")); i.Count = N0(A(v, "count")); i.Last = D(A(v, "last")); i.Solved = A(v, "solved") == "1"; i.Text = v.InnerText; l.Add(i); } }
        static void PutErrors(XmlWriter w, List<ErrorEvent> l) { foreach (ErrorEvent v in l) { Put(w, "error", v.Text, "source", v.Source, "id", I(v.Id), "count", I(v.Count), "last", S(v.Last), "solved", v.Solved ? "1" : "0"); w.WriteEndElement(); } }
        static void GetAreas(XmlElement m, List<AreaCount> l) { foreach (XmlElement v in m.SelectNodes("area")) { AreaCount i = new AreaCount(); i.Key = A(v, "key"); i.Clients = N0(A(v, "clients")); i.Events = N0(A(v, "events")); i.Refused = N0(A(v, "refused")); i.Last = N(A(v, "last")); i.Why = v.InnerText; l.Add(i); } }
        static void PutAreas(XmlWriter w, List<AreaCount> l) { foreach (AreaCount v in l) { Put(w, "area", v.Why, "key", v.Key, "clients", I(v.Clients), "events", I(v.Events), "refused", I(v.Refused), "last", v.Last.HasValue ? S(v.Last.Value) : ""); w.WriteEndElement(); } }
        static RegValue GetRaw(XmlElement e)
        {
            RegValue v = new RegValue(); v.Type = A(e, "type"); v.Exists = v.Type.Length > 0; v.Expanded = A(e, "expanded") == "1"; XmlElement d = (XmlElement)e.SelectSingleNode("data"); if (d != null) v.Data = Value(d); if (v.Type != "MultiString") return v;
            List<string> l = new List<string>(); foreach (XmlElement x in e.SelectNodes("line")) l.Add(Value(x)); v.Lines = l.ToArray(); return v;
        }
        static void PutRaw(XmlWriter w, string id, RegValue v) { Put(w, "raw", null, "id", id, "type", v.Exists ? v.Type : "", "expanded", v.Expanded ? "1" : "0"); if (v.Exists) Value(w, "data", v.Data); if (v.Lines != null) foreach (string x in v.Lines) Value(w, "line", x); w.WriteEndElement(); }
        static ScoreShot GetScore(XmlElement m, string when)
        {
            XmlElement e = (XmlElement)m.SelectSingleNode("score[@when='" + when + "']"); if (e == null) return null; ScoreShot s = new ScoreShot(); s.Time = D(A(e, "time")); s.Has = A(e, "has") == "1"; s.NoTool = A(e, "notool") == "1"; s.Pass = N0(A(e, "pass")); s.Total = N0(A(e, "total")); s.Why = A(e, "why");
            foreach (XmlElement c in e.SelectNodes("cat")) { ScoreCat k = new ScoreCat(); k.Name = A(c, "name"); k.Pass = N0(A(c, "pass")); k.Total = N0(A(c, "total")); foreach (XmlElement x in c.SelectNodes("fail")) k.Failed.Add(x.InnerText); s.Cats.Add(k); } return s;
        }
        static void PutScore(XmlWriter w, string when, ScoreShot s)
        {
            if (s == null) return; Put(w, "score", null, "when", when, "time", S(s.Time), "has", s.Has ? "1" : "0", "notool", s.NoTool ? "1" : "0", "pass", I(s.Pass), "total", I(s.Total), "why", s.Why);
            foreach (ScoreCat k in s.Cats) { Put(w, "cat", null, "name", k.Name, "pass", I(k.Pass), "total", I(k.Total)); foreach (string x in k.Failed) { Put(w, "fail", x); w.WriteEndElement(); } w.WriteEndElement(); } w.WriteEndElement();
        }
        static CheckLine Line(XmlElement v) { CheckLine l = new CheckLine(); l.State = (Mark)Enum.Parse(typeof(Mark), A(v, "state")); l.Area = A(v, "area"); l.Text = v.InnerText; return l; }
        static void Put(XmlWriter w, string name, string text, params string[] a) { w.WriteStartElement(name); for (int i = 0; i < a.Length; i += 2) w.WriteAttributeString(a[i], Clean(a[i + 1])); if (text != null) w.WriteString(Clean(text)); }
        static string I(int n) { return n.ToString(CultureInfo.InvariantCulture); }

        static void Save()
        {
            // First a new file, then the exchange: a crash while writing must not cost the saved values.
            string tmp = File_ + ".new"; XmlWriterSettings s = new XmlWriterSettings(); s.Indent = true; s.NewLineHandling = NewLineHandling.Entitize;
            using (XmlWriter w = XmlWriter.Create(tmp, s))
            {
                w.WriteStartElement("hcrollouts"); w.WriteAttributeString("version", "1");
                foreach (RolloutRecord r in All)
                {
                    Put(w, "rollout", null, "id", r.Id, "domain", r.Domain, "dn", r.Dn, "sid", r.DomainSid, "by", r.By, "status", r.Status, "started", S(r.Started), "watch", I(r.WatchHours), "everyone", r.Everyone ? "1" : "0", "outside", r.OutsideTime.HasValue ? S(r.OutsideTime.Value) : "");
                    foreach (RolloutGpo g in r.Gpos) { Put(w, "gpo", null, "id", g.Id, "name", g.Name, "area", g.Area, "version", I(g.Version), "linked", g.Linked ? "1" : "0"); foreach (GpoSetting x in g.Settings) Value(w, "set", x.Canon, "id", x.Id, "title", x.Title, "part", x.Part.ToString()); w.WriteEndElement(); }
                    foreach (RolloutMember m in r.Dcs)
                    {
                        Put(w, "dc", null, "host", m.Host, "sid", m.Sid, "rodc", m.Rodc ? "1" : "0", "step", I(m.Step), "since", S(m.Since), "events", S(m.EventsFrom), "good", m.GoodSince.HasValue ? S(m.GoodSince.Value) : "", "restoretime", m.RestoreTime.HasValue ? S(m.RestoreTime.Value) : "", "restored", m.Restored ? "1" : "0");
                        foreach (KeyValuePair<string, string> v in m.Before) Value(w, "before", v.Value, "id", v.Key); foreach (KeyValuePair<string, RegValue> v in m.Raw) PutRaw(w, v.Key, v.Value); PutHealth(w, m.Health); PutErrors(w, m.Errors); PutAreas(w, m.Areas); PutScore(w, "before", m.ScoreBefore); PutScore(w, "after", m.ScoreAfter); foreach (CheckLine v in m.Restore) Line(w, "restore", v);
                        if (m.Last != null)
                        {
                            Put(w, "check", null, "time", S(m.Last.Time), "events", m.Last.EventsRead ? "1" : "0", "from", S(m.Last.From)); PutHealth(w, m.Last.Health); PutErrors(w, m.Last.Errors); PutAreas(w, m.Last.Areas); foreach (CheckLine v in m.Last.Lines) Line(w, "line", v); foreach (KeyValuePair<string, string> v in m.Last.Values) Value(w, "now", v.Value, "id", v.Key);
                            for (int i = 0; i < m.Last.Clients.Count && i < 500; i++) { Offender o = m.Last.Clients[i]; Put(w, "client", o.Detail, "name", o.Client, "account", o.Account, "count", I(o.Count), "first", S(o.First), "last", S(o.Last)); w.WriteEndElement(); } w.WriteEndElement();
                        }
                        w.WriteEndElement();
                    }
                    foreach (CheckLine v in r.Outside) Line(w, "other", v); foreach (string v in r.Log) { Put(w, "log", v); w.WriteEndElement(); } w.WriteEndElement();
                }
                w.WriteEndElement();
            }
            if (File.Exists(File_)) File.Replace(tmp, File_, File_ + ".bak"); else File.Move(tmp, File_);
        }
        static void Line(XmlWriter w, string name, CheckLine v) { Put(w, name, v.Text, "state", v.State.ToString(), "area", v.Area); w.WriteEndElement(); }
    }
}
