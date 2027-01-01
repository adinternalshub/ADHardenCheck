// ADInternals HardenCheck - pilot rollout: Active Directory, Group Policy and the state of the domain controllers
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices;
using System.DirectoryServices.ActiveDirectory;
using System.Globalization;
using System.IO;
using System.Management;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace ADHardenCheck
{
    // Reads with LDAP, writes only through Microsoft's Group Policy library. All of it on the PDC emulator, with the current Windows logon.
    public sealed class AdRolloutHost : IRolloutHost
    {
        readonly string domain, pdc, dn, cfg, sid; readonly Action<string> log; object gpm, dom; static readonly Account Me = new Account();

        public AdRolloutHost(string domain, Action<string> log)
        {
            this.domain = domain; this.log = log; pdc = Discovery.LocatePdc(domain); if (string.IsNullOrEmpty(pdc)) throw new InvalidOperationException("The PDC emulator of " + domain + " was not found. Check DNS and the network.");
            using (DirectoryEntry r = Discovery.Bind(pdc, "rootDSE", Me)) { dn = One(r, "defaultNamingContext"); cfg = One(r, "configurationNamingContext"); }
            string name = Discovery.DnsFromDn(dn); if (!string.Equals(name, domain, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException(pdc + " belongs to " + name + ", not to " + domain + ".");
            using (DirectoryEntry d = Discovery.Bind(pdc, dn, Me)) sid = new SecurityIdentifier((byte[])d.Properties["objectSid"].Value, 0).Value;
        }
        static string One(DirectoryEntry e, string n) { object v = e.Properties[n].Value; return v == null ? "" : Convert.ToString(v, CultureInfo.InvariantCulture); }
        static object First(SearchResult r, string n) { return r.Properties.Contains(n) && r.Properties[n].Count > 0 ? r.Properties[n][0] : null; }
        static string Text(SearchResult r, string n) { return Convert.ToString(First(r, n), CultureInfo.InvariantCulture) ?? ""; }
        string DcOu { get { return "OU=Domain Controllers," + dn; } }

        public RolloutState Read(List<string> gpoIds)
        {
            RolloutState s = new RolloutState(); s.Domain = domain; s.Dn = dn; s.Sid = sid; s.Pdc = pdc; s.Read = DateTime.Now;
            using (DirectoryEntry d = Discovery.Bind(pdc, dn, Me))
                foreach (SearchResult r in GpoReader.Search(d, "(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(primaryGroupID=521)))", SearchScope.Subtree, "dNSHostName", "name", "distinguishedName", "objectSid", "primaryGroupID"))
                {
                    RolloutDc c = new RolloutDc(); c.Host = Text(r, "dNSHostName"); if (c.Host.Length == 0) c.Host = Text(r, "name"); c.Dn = Text(r, "distinguishedName"); byte[] b = First(r, "objectSid") as byte[]; if (b != null) c.Sid = new SecurityIdentifier(b, 0).Value;
                    c.InOu = c.Dn.EndsWith("," + DcOu, StringComparison.OrdinalIgnoreCase); c.Rodc = Text(r, "primaryGroupID") == "521"; c.Pdc = string.Equals(c.Host, pdc.TrimEnd('.'), StringComparison.OrdinalIgnoreCase); s.Dcs.Add(c);
                }
            s.Dcs.Sort(delegate(RolloutDc a, RolloutDc b) { return string.Compare(a.Host, b.Host, StringComparison.OrdinalIgnoreCase); });
            using (DirectoryEntry ou = Discovery.Bind(pdc, DcOu, Me)) s.Blocked = One(ou, "gPOptions") == "1";
            foreach (string id in gpoIds) s.Gpos[id] = Gpo(id);
            s.Picture = GpoReader.Read(domain, log); return s;
        }

        DirectoryEntry Entry(string server, string id) { if (!Regex.IsMatch(id, @"^\{[0-9A-Fa-f-]{36}\}$")) throw new ArgumentException("Not a GPO id: " + id); DirectoryEntry e = Discovery.Bind(server, "CN=" + id + ",CN=Policies,CN=System," + dn, Me); return e; }
        // false = the object does not exist on that server.
        static bool Open(DirectoryEntry e) { try { e.Options.SecurityMasks = SecurityMasks.Dacl; e.RefreshCache(); return true; } catch (COMException ex) { if (ex.ErrorCode == unchecked((int)0x80072030)) return false; throw; } }
        static void Filter(DirectoryEntry e, GpoState g) { GpoFilter.Read(new RawSecurityDescriptor(e.ObjectSecurity.GetSecurityDescriptorBinaryForm(), 0), g); }

        public GpoState Gpo(string id)
        {
            GpoState g = new GpoState(); g.Id = id;
            try
            {
                using (DirectoryEntry e = Entry(pdc, id))
                {
                    if (!Open(e)) return g;
                    g.Exists = true; g.Name = One(e, "displayName"); int n; int.TryParse(One(e, "versionNumber"), out n); g.Version = n & 0xFFFF; int.TryParse(One(e, "flags"), out n); g.Off = (n & 2) != 0; g.Wmi = One(e, "gPCWQLFilter").Trim().Length > 0; Filter(e, g);
                }
                foreach (string at in new string[] { dn, "CN=Sites," + cfg })
                    using (DirectoryEntry d = Discovery.Bind(pdc, at, Me)) foreach (SearchResult r in GpoReader.Search(d, "(gPLink=*" + id + "*)", SearchScope.Subtree, "distinguishedName", "gPLink"))
                    {
                        string where = Text(r, "distinguishedName"); g.Links.Add(where); foreach (KeyValuePair<string, int> l in GpoConflicts.ParseLinks(Text(r, "gPLink"))) if (l.Key.IndexOf(id, StringComparison.OrdinalIgnoreCase) >= 0 && (l.Value & 1) != 0) g.OffLinks.Add(where);
                    }
                string folder = GpoReader.PolicyFolder(pdc, domain, id); g.FileVersion = FileVersion(folder); ExistingGpo f = new ExistingGpo(); GpoReader.ReadFiles(folder, f); g.Error = f.Error; g.Settings.AddRange(f.Settings);
            }
            catch (Exception ex) { g.Error = ex.Message; AppLog.Error("Rollout", "GPO " + id, ex); }
            return g;
        }
        static int FileVersion(string folder) { Match m = Regex.Match(File.ReadAllText(Path.Combine(folder, "gpt.ini")), @"(?im)^\s*Version\s*=\s*(\d+)"); if (!m.Success) throw new InvalidDataException("gpt.ini holds no version."); return (int)(uint.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) & 0xFFFF); }

        // ---- writing ----
        object Dom()
        {
            if (dom != null) return dom; Type t = Type.GetTypeFromProgID("GPMgmt.GPM"); if (t == null) throw new InvalidOperationException(GpmcHost.Missing);
            gpm = Activator.CreateInstance(t); dom = GpmcHost.Call(gpm, "GetDomain", domain, pdc, 0); return dom;
        }
        const int PermApply = 0x10000, PermRead = 0x10100;      // GPMPermissionType: permGPOApply (read and apply), permGPORead
        public void SetFilter(string id, List<string> apply)
        {
            GpoState now = Gpo(id); if (!now.Exists || now.Error.Length > 0) throw new InvalidOperationException("The GPO could not be read. " + now.Error); object g = GpmcHost.Call(Dom(), "GetGPO", id), info = GpmcHost.Call(g, "GetSecurityInfo");
            foreach (string s in now.Apply) GpmcHost.Call(info, "RemoveTrustee", s); bool all = apply.Contains(GpoFilter.Everyone); if (all && now.AllRead && !now.Apply.Contains(GpoFilter.Everyone)) GpmcHost.Call(info, "RemoveTrustee", GpoFilter.Everyone);
            // Since MS16-072 a computer reads GPOs with its own account, so Authenticated Users must keep Read.
            if (!all && (!now.AllRead || now.Apply.Contains(GpoFilter.Everyone))) GpmcHost.Call(info, "Add", GpmcHost.Call(gpm, "CreatePermission", GpoFilter.Everyone, PermRead, false));
            foreach (string s in apply) GpmcHost.Call(info, "Add", GpmcHost.Call(gpm, "CreatePermission", s, PermApply, false));
            GpmcHost.Call(g, "SetSecurityInfo", info); AppLog.Warn("Rollout", id + ": security filter set to " + string.Join(", ", apply.ToArray()));
        }
        object Som(string place) { if (!string.Equals(place, DcOu, StringComparison.OrdinalIgnoreCase) && !string.Equals(place, dn, StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("Not a place for a rollout: " + place); return GpmcHost.Call(Dom(), "GetSOM", place); }
        static object Get(object o, string p) { return GpmcHost.Go(o, p, BindingFlags.GetProperty, null); }
        public void Link(string id, string place)
        {
            object som = Som(place); int n = Convert.ToInt32(Get(GpmcHost.Call(som, "GetGPOLinks"), "Count"), CultureInfo.InvariantCulture);
            // Position 1 is the strongest one. In an empty list only "at the end" is allowed.
            GpmcHost.Call(som, "CreateGPOLink", n == 0 ? -1 : 1, GpmcHost.Call(Dom(), "GetGPO", id)); AppLog.Warn("Rollout", id + ": linked at " + place);
        }
        public void Unlink(string id, string place)
        {
            List<object> ours = new List<object>(); foreach (object l in (IEnumerable)GpmcHost.Call(Som(place), "GetGPOLinks")) if (string.Equals(Convert.ToString(Get(l, "GPOID"), CultureInfo.InvariantCulture), id, StringComparison.OrdinalIgnoreCase) && string.Equals(Convert.ToString(Get(l, "GPODomain"), CultureInfo.InvariantCulture), domain, StringComparison.OrdinalIgnoreCase)) ours.Add(l);
            foreach (object l in ours) GpmcHost.Call(l, "Delete"); AppLog.Warn("Rollout", id + ": " + ours.Count + " link(s) removed at " + place);
        }
        public void Save(RolloutRecord r) { RolloutStore.Put(r); }

        public string Behind(string host, RolloutRecord r)
        {
            foreach (RolloutGpo g in r.Gpos)
            {
                string place = r.PlaceOf(g);
                try
                {
                    GpoState n = new GpoState(); int v;
                    using (DirectoryEntry e = Entry(host, g.Id)) { if (!Open(e)) return "its copy of AD does not hold " + g.Name + " yet."; Filter(e, n); int.TryParse(One(e, "versionNumber"), out v); }
                    if ((v & 0xFFFF) != g.Version || !GpoFilter.Same(n.Apply, r.FilterOf(g))) return "its copy of AD does not have the new filter of " + g.Name + " yet.";
                    using (DirectoryEntry e = Discovery.Bind(host, place, Me)) if (One(e, "gPLink").IndexOf(g.Id, StringComparison.OrdinalIgnoreCase) < 0) return "its copy of AD does not have the link of " + g.Name + " yet.";
                }
                catch (COMException ex) { return "its copy of AD could not be read: " + ex.Message; }
                try { if (FileVersion(GpoReader.PolicyFolder(host, domain, g.Id)) != g.Version) return "its SYSVOL holds another version of " + g.Name + "."; } catch (Exception ex) { return "its SYSVOL does not hold " + g.Name + " yet: " + ex.Message; }
            }
            return "";
        }
        public string Gone(string host, RolloutRecord r)
        {
            foreach (RolloutGpo g in r.Gpos) try { using (DirectoryEntry e = Discovery.Bind(host, r.PlaceOf(g), Me)) if (One(e, "gPLink").IndexOf(g.Id, StringComparison.OrdinalIgnoreCase) >= 0) return "its copy of AD still has the link of " + g.Name + "."; } catch (COMException ex) { return "its copy of AD could not be read: " + ex.Message; }
            return "";
        }
        // Microsoft's own evaluation, started with -v: it only reads.
        public ScoreShot Score(string host) { Target t = new Target(); t.Host = host; t.Domain = domain; t.IsDc = true; return ScoreShot.From(Collector.One(t, CollectMode.FullEvaluation, Me, log)); }
        public void Restore(string host, List<RestoreItem> items) { DcWriter.Restore(host, items); }
        // gpupdate can ask whether the computer may restart or log off. "n" answers that, so it can neither wait nor restart.
        public void Refresh(string host) { foreach (string s in DcReader.Command(host, "echo n| gpupdate.exe /target:computer /wait:120")) if (s.Trim().Length > 0) AppLog.Info("Rollout", host + ": gpupdate: " + s.Trim()); }
        public DcNow Look(string host, List<GpoSetting> settings, DateTime errorsFrom, DateTime? clientsFrom) { return DcReader.Look(host, domain, dn, settings, errorsFrom, clientsFrom, log); }
    }

    // What one DC says about itself. Only reads; the audit policy needs one temporary file on the DC, which is deleted again.
    public static class DcReader
    {
        const string PolicyKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine\"; static readonly Account Me = new Account();
        static string NullIfLocal(string host) { return Collector.IsLocal(host) ? null : host; }

        public static string[] Command(string host, string inner) { return Command(host, inner, Me, null); }
        static string[] Command(string host, string inner, Account a, Action<string> log) { return Collector.IsLocal(host) ? LocalRun.Capture("cmd.exe", "/c \"" + inner + "\"") : RemoteRun.Capture(host, a, inner, log); }

        public static DcNow Look(string host, string domain, string dn, List<GpoSetting> settings, DateTime errorsFrom, DateTime? clientsFrom, Action<string> log)
        {
            DcNow n = new DcNow(); n.Host = host; n.Time = DateTime.Now; string at = NullIfLocal(host);
            try { Applied(at, n); } catch (Exception ex) { n.AppliedWhy = ex.Message; AppLog.Error("Rollout", host + ": applied GPOs", ex); }
            if (settings.Count == 0) return n;
            Values(host, dn, settings, n); if (log != null) log(host + ": checking services, shares and replication"); Health(host, domain, n); try { Errors(at, errorsFrom, n); } catch (Exception ex) { n.ErrorsWhy = ex.Message; AppLog.Error("Rollout", host + ": events", ex); }
            if (clientsFrom.HasValue) { Target t = new Target(); t.Host = host; int days = (int)Math.Ceiling((n.Time - clientsFrom.Value).TotalDays); n.Facts = ImpactReader.Read(t, Me, Math.Min(30, Math.Max(1, days)), log); }
            return n;
        }

        // Windows writes here what the last policy refresh saw: every GPO with its version and whether the filter let it in.
        public static void Applied(string at, DcNow n)
        {
            List<Dictionary<string, RegValue>> l = Reg.ReadSubKeys(at, PolicyKey + "GPO-List", "GPOID", "Version", "AccessDenied", "WQLFilterPass", "GPO-Disabled"); if (l == null) throw new InvalidOperationException("Windows has no list of applied GPOs on this server.");
            foreach (Dictionary<string, RegValue> d in l)
            {
                if (!d["GPOID"].Exists) continue; AppliedGpo a = new AppliedGpo(); a.Id = d["GPOID"].Data.Trim(); uint v = Num(d["Version"]); a.Ad = (int)(v & 0xFFFF); a.File = (int)(v >> 16);
                a.Used = d["AccessDenied"].Exists && Num(d["AccessDenied"]) == 0 && (!d["WQLFilterPass"].Exists || Num(d["WQLFilterPass"]) != 0) && Num(d["GPO-Disabled"]) == 0; n.Applied[a.Id] = a;
            }
            string core = PolicyKey + @"Extension-List\{00000000-0000-0000-0000-000000000000}\"; Dictionary<string, RegValue> t = Reg.ReadMany(at, Me, new List<string> { core + "StartTimeLo", core + "StartTimeHi", core + "Status" });
            if (t[core + "StartTimeHi"].Exists) n.PolicyStart = DateTime.FromFileTimeUtc(((long)Num(t[core + "StartTimeHi"]) << 32) | Num(t[core + "StartTimeLo"])).ToLocalTime(); n.PolicyStatus = Num(t[core + "Status"]);
        }
        static uint Num(RegValue v) { return v.Exists ? Reg.ParseDword(v.Data) : 0; }

        public static string Canon(RegValue v)
        {
            if (!v.Exists) return DcNow.NotSet;
            switch (v.Type) { case "DWord": return "dword:" + Reg.ParseDword(v.Data).ToString(CultureInfo.InvariantCulture); case "QWord": return "qword:" + v.Data; case "String": case "ExpandString": return "sz:" + v.Data; case "MultiString": return "multi:" + (v.Lines != null ? string.Join("|", v.Lines) : v.Data.Replace("; ", "|")); default: return v.Type + ":" + v.Data; }
        }
        static void Values(string host, string dn, List<GpoSetting> settings, DcNow n)
        {
            string at = NullIfLocal(host); List<GpoSetting> reg = Of(settings, "reg:"), right = Of(settings, "right:"), audit = Of(settings, "audit:"), account = Of(settings, "account:");
            Try(reg, n, delegate { List<string> p = new List<string>(); foreach (GpoSetting s in reg) p.Add(s.Title); Dictionary<string, RegValue> v = Reg.ReadMany(at, Me, p); foreach (GpoSetting s in reg) { n.Values[s.Id] = Canon(v[s.Title]); n.Raw[s.Id] = v[s.Title]; } });
            Try(right, n, delegate { using (LsaPolicy l = new LsaPolicy(at)) foreach (GpoSetting s in right) n.Values[s.Id] = l.Holders(s.Title); });
            Try(audit, n, delegate { Dictionary<string, string> v = Audit(host, Me, null); foreach (GpoSetting s in audit) { string x; if (v.TryGetValue(s.Id, out x)) n.Values[s.Id] = x; else n.Unread[s.Id] = "the DC did not report this subcategory"; } });
            Try(account, n, delegate { Accounts(host, dn, account, n); });
            foreach (GpoSetting s in settings) if (!n.Values.ContainsKey(s.Id) && !n.Unread.ContainsKey(s.Id)) n.Unread[s.Id] = "this kind of value is not supported";
        }
        static List<GpoSetting> Of(List<GpoSetting> l, string kind) { return l.FindAll(delegate(GpoSetting s) { return s.Id.StartsWith(kind, StringComparison.Ordinal); }); }
        static void Try(List<GpoSetting> l, DcNow n, Action read) { if (l.Count == 0) return; try { read(); } catch (Exception ex) { AppLog.Error("Rollout", n.Host + ": current values", ex); foreach (GpoSetting s in l) if (!n.Values.ContainsKey(s.Id)) n.Unread[s.Id] = ex.Message.Trim(); } }

        // The backup holds numbers, so it can be read on a Windows of any language.
        public static Dictionary<string, string> Audit(string host, Account a, Action<string> log)
        {
            string f = "\"%SystemRoot%\\Temp\\ADHardenCheck_" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".csv\""; string[] o = Command(host, "(auditpol.exe /backup /file:" + f + " & type " + f + " & del /q " + f + ")", a, log); return ParseAudit(string.Join("\n", o));
        }
        public static Dictionary<string, string> ParseAudit(string text)
        {
            Dictionary<string, string> d = new Dictionary<string, string>(); foreach (GpoSetting s in GpoFiles.ReadCsv(text)) if (Regex.IsMatch(s.Canon, "^[0-3]$")) d[s.Id] = s.Canon;
            if (d.Count == 0) { text = Regex.Replace(text, @"\s+", " ").Trim(); throw new InvalidOperationException("The audit policy could not be read: " + (text.Length > 200 ? text.Substring(0, 200) : text)); } return d;
        }

        static void Accounts(string host, string dn, List<GpoSetting> l, DcNow n)
        {
            using (DirectoryEntry d = Discovery.Bind(host, dn, Me)) using (DirectorySearcher s = new DirectorySearcher(d, "(objectClass=domainDNS)", new string[] { "minPwdLength", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow", "pwdProperties" }, SearchScope.Base))
            {
                SearchResult r = s.FindOne(); if (r == null) throw new InvalidOperationException("the domain object was not found");
                foreach (GpoSetting x in l) { string v = Account_(x.Id, delegate(string a) { return r.Properties.Contains(a) && r.Properties[a].Count > 0 ? Convert.ToInt64(r.Properties[a][0], CultureInfo.InvariantCulture) : (long?)null; }); if (v == null) n.Unread[x.Id] = "the domain object does not hold it"; else n.Values[x.Id] = v; }
            }
        }
        // Times are stored as negative 100 ns steps; the smallest number means "until an administrator unlocks it", which the policy writes as -1.
        public static string Account_(string id, Func<string, long?> get)
        {
            long? v;
            switch (id)
            {
                case "account:minimumpasswordlength": v = get("minPwdLength"); break; case "account:passwordhistorysize": v = get("pwdHistoryLength"); break; case "account:lockoutbadcount": v = get("lockoutThreshold"); break;
                case "account:lockoutduration": v = get("lockoutDuration"); if (v.HasValue) v = v.Value == long.MinValue ? -1 : -v.Value / 600000000L; break; case "account:resetlockoutcount": v = get("lockOutObservationWindow"); if (v.HasValue) v = -v.Value / 600000000L; break;
                case "account:passwordcomplexity": v = get("pwdProperties"); if (v.HasValue) v = v.Value & 1; break; case "account:allowadministratorlockout": v = get("pwdProperties"); if (v.HasValue) v = (v.Value & 8) != 0 ? 1 : 0; break;
                default: return null;
            }
            return v.HasValue ? v.Value.ToString(CultureInfo.InvariantCulture) : null;
        }

        // ---- health ----
        static void Add(DcNow n, string name, Func<string> bad, string good) { HealthItem h = new HealthItem(); h.Name = name; try { string b = bad(); h.Good = b.Length == 0; h.Value = h.Good ? good : b; } catch (Exception ex) { h.Value = "could not be read: " + ex.Message.Trim(); AppLog.Error("Rollout", n.Host + ": " + name, ex); } n.Health.Add(h); }
        static void Health(string host, string domain, DcNow n)
        {
            string[] need = { "NTDS", "Netlogon", "Kdc", "LanmanServer", "W32Time" }, maybe = { "DNS", "DFSR", "ADWS" };
            try
            {
                Dictionary<string, string> state = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); string q = ""; foreach (string s in need) q += (q.Length > 0 ? " OR " : "") + "Name='" + s + "'"; foreach (string s in maybe) q += " OR Name='" + s + "'";
                using (ManagementObjectSearcher m = new ManagementObjectSearcher(RemoteRun.Scope(Collector.IsLocal(host) ? "." : host, @"root\cimv2", Me), new ObjectQuery("SELECT Name, State FROM Win32_Service WHERE " + q))) using (ManagementObjectCollection c = m.Get()) foreach (ManagementBaseObject o in c) state[Convert.ToString(o["Name"], CultureInfo.InvariantCulture)] = Convert.ToString(o["State"], CultureInfo.InvariantCulture);
                foreach (string s in need) { string x; bool has = state.TryGetValue(s, out x); HealthItem h = new HealthItem(); h.Name = "Service " + s; h.Value = has ? x : "not found"; h.Good = x == "Running"; n.Health.Add(h); }
                foreach (string s in maybe) { string x; if (!state.TryGetValue(s, out x)) continue; HealthItem h = new HealthItem(); h.Name = "Service " + s; h.Value = x; h.Good = x == "Running"; n.Health.Add(h); }
            }
            catch (Exception ex) { HealthItem h = new HealthItem(); h.Name = "Services"; h.Value = "could not be read: " + ex.Message.Trim(); n.Health.Add(h); AppLog.Error("Rollout", host + ": services", ex); }
            Add(n, "SYSVOL share", delegate { return Directory.GetFileSystemEntries(@"\\" + host + @"\SYSVOL\" + domain + @"\Policies").Length > 0 ? "" : "no policies in it"; }, "readable"); Add(n, "NETLOGON share", delegate { Directory.GetFileSystemEntries(@"\\" + host + @"\NETLOGON"); return ""; }, "readable");
            Add(n, "LDAP logon", delegate { using (DirectoryEntry r = Discovery.Bind(host, "rootDSE", Me)) return Convert.ToString(r.Properties["defaultNamingContext"].Value, CultureInfo.InvariantCulture).Length > 0 ? "" : "no answer"; }, "works");
            Add(n, "Replication", delegate
            {
                List<string> bad = new List<string>(); using (DomainController dc = DomainController.GetDomainController(new DirectoryContext(DirectoryContextType.DirectoryServer, host))) foreach (ReplicationNeighbor x in dc.GetAllReplicationNeighbors()) if (x.ConsecutiveFailureCount > 0) { string t = x.SourceServer + " (" + x.ConsecutiveFailureCount + " failure(s), " + (x.LastSyncMessage ?? "").Trim() + ")"; if (!bad.Contains(t)) bad.Add(t); }
                return bad.Count == 0 ? "" : "fails from " + string.Join("; ", bad.ToArray());
            }, "no failure");
        }

        // ---- errors ----
        static void Errors(string at, DateTime from, DcNow n)
        {
            string since = "TimeCreated[@SystemTime>='" + from.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z", CultureInfo.InvariantCulture) + "']";
            using (EventLogSession s = EventLogSource.Open(at, Me))
            {
                Collect(s, "System", "*[System[Provider[@Name='Microsoft-Windows-GroupPolicy'] and (Level=1 or Level=2) and " + since + "]]", "Group Policy", n); Collect(s, "Application", "*[System[Provider[@Name='SceCli'] and (Level=1 or Level=2 or Level=3) and " + since + "]]", "Security policy", n);
                Collect(s, "System", "*[System[Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034) and " + since + "]]", "Service", n);
            }
        }
        static void Collect(EventLogSession s, string log, string xpath, string source, DcNow n)
        {
            EventLogQuery q = new EventLogQuery(log, PathType.LogName, xpath); q.Session = s; q.ReverseDirection = true; int seen = 0;
            using (EventLogReader r = new EventLogReader(q))
            {
                EventRecord e; while (seen++ < 2000 && (e = r.ReadEvent(TimeSpan.FromSeconds(60))) != null) using (e)
                {
                    // A crash belongs to one service: an old crash of another service must not hide it.
                    string from = source; if (source == "Service" && e.Properties.Count > 0) from += " " + Convert.ToString(e.Properties[0].Value, CultureInfo.InvariantCulture); ErrorEvent x = n.Errors.Find(delegate(ErrorEvent y) { return y.Source == from && y.Id == e.Id; }); if (x != null) { x.Count++; continue; }
                    x = new ErrorEvent(); x.Source = from; x.Id = e.Id; x.Count = 1; x.Last = e.TimeCreated.HasValue ? e.TimeCreated.Value : DateTime.Now; string t = null; try { t = e.FormatDescription(); } catch (EventLogException) { }
                    if (string.IsNullOrEmpty(t)) { List<string> v = new List<string>(); foreach (EventProperty p in e.Properties) v.Add(Convert.ToString(p.Value, CultureInfo.InvariantCulture)); t = string.Join("; ", v.ToArray()); }
                    t = Regex.Replace(t, @"\s+", " ").Trim(); x.Text = t.Length > 300 ? t.Substring(0, 300) + "..." : t; n.Errors.Add(x);
                }
            }
        }
    }

    // Writes saved values back to one DC. Each part is tried on its own, and the caller reads everything back.
    public static class DcWriter
    {
        public static void Restore(string host, List<RestoreItem> items)
        {
            string at = Collector.IsLocal(host) ? null : host; List<RestoreItem> rights = new List<RestoreItem>(), audit = new List<RestoreItem>();
            foreach (RestoreItem i in items)
            {
                if (i.Setting.Id.StartsWith("right:", StringComparison.Ordinal)) { rights.Add(i); continue; } if (i.Setting.Id.StartsWith("audit:", StringComparison.Ordinal)) { audit.Add(i); continue; }
                try { Reg.Put(at, i.Setting.Title, i.Raw); AppLog.Warn("Rollback", host + ": " + i.Setting.Title + " -> " + i.Raw); } catch (Exception ex) { i.Error = ex.Message.Trim(); AppLog.Error("Rollback", host + ": " + i.Setting.Title, ex); }
            }
            Part(rights, delegate
            {
                string name = "ADHardenCheck_" + Guid.NewGuid().ToString("N").Substring(0, 12), inf = Rollback.RightsInf(rights), dir = at == null ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp") : @"\\" + host + @"\admin$\Temp", p = "%SystemRoot%\\Temp\\" + name;
                try { File.WriteAllText(Path.Combine(dir, name + ".inf"), inf, System.Text.Encoding.Unicode); AppLog.Warn("Rollback", host + ": secedit, " + rights.Count + " user right(s)"); string o = string.Join(" ", DcReader.Command(host, "secedit.exe /configure /db \"" + p + ".sdb\" /cfg \"" + p + ".inf\" /areas USER_RIGHTS /log \"" + p + ".log\" /quiet")).Trim(); if (o.Length > 0) AppLog.Info("Rollback", host + ": secedit: " + o); }
                finally { foreach (string e in new string[] { ".inf", ".sdb", ".log", ".jfm" }) try { File.Delete(Path.Combine(dir, name + e)); } catch (Exception ex) { AppLog.Warn("Rollback", "Could not delete " + name + e + " on " + host + ": " + ex.Message); } }
            });
            for (int k = 0; k < audit.Count; k += 20) { List<RestoreItem> part = audit.GetRange(k, Math.Min(20, audit.Count - k)); Part(part, delegate { string o = string.Join(" ", DcReader.Command(host, "(" + Rollback.AuditCommand(part) + ")")).Trim(); AppLog.Warn("Rollback", host + ": auditpol, " + part.Count + " subcategories: " + o); }); }
        }
        static void Part(List<RestoreItem> l, Action write) { if (l.Count == 0) return; try { write(); } catch (Exception ex) { AppLog.Error("Rollback", "Restore", ex); foreach (RestoreItem i in l) i.Error = ex.Message.Trim(); } }
    }

    // The members of a user right as the LSA of the server itself reports them.
    public sealed class LsaPolicy : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)] struct LsaString { public ushort Length, MaximumLength; public IntPtr Buffer; }
        [StructLayout(LayoutKind.Sequential)] struct ObjectAttributes { public int Length; public IntPtr Root, Name; public uint Attributes; public IntPtr Sd, Qos; }
        [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes a, uint access, out IntPtr h);
        [DllImport("advapi32.dll")] static extern uint LsaEnumerateAccountsWithUserRight(IntPtr h, ref LsaString right, out IntPtr buffer, out uint count);
        [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr p);
        [DllImport("advapi32.dll")] static extern uint LsaQueryInformationPolicy(IntPtr h, int what, out IntPtr buffer);
        [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr h);
        [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint s);
        const uint ViewLocal = 1, LookupNames = 0x800, NoMoreEntries = 0x8000001A; const int AccountDomainInformation = 5; IntPtr h;

        static LsaString Make(string s) { LsaString x = new LsaString(); x.Buffer = Marshal.StringToHGlobalUni(s); x.Length = (ushort)(s.Length * 2); x.MaximumLength = (ushort)(s.Length * 2 + 2); return x; }
        internal static void Check(uint rc, string what) { if (rc != 0) { System.ComponentModel.Win32Exception w = new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(rc)); throw new InvalidOperationException(what + ": " + w.Message, w); } }
        public LsaPolicy(string host)
        {
            WithName(host, delegate(IntPtr name) { ObjectAttributes a = new ObjectAttributes(); a.Length = Marshal.SizeOf(typeof(ObjectAttributes)); Check(LsaOpenPolicy(name, ref a, ViewLocal | LookupNames, out h), "The user rights could not be opened"); });
        }
        // The server name as the LSA and SAM functions want it; none = this server.
        internal static void WithName(string host, Action<IntPtr> use)
        {
            IntPtr name = IntPtr.Zero; LsaString s = new LsaString();
            try { if (!string.IsNullOrEmpty(host)) { s = Make(host); name = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(LsaString))); Marshal.StructureToPtr(s, name, false); } use(name); }
            finally { if (name != IntPtr.Zero) Marshal.FreeHGlobal(name); if (s.Buffer != IntPtr.Zero) Marshal.FreeHGlobal(s.Buffer); }
        }
        public SecurityIdentifier AccountDomain()
        {
            IntPtr b; Check(LsaQueryInformationPolicy(h, AccountDomainInformation, out b), "The account domain could not be read");
            try { return new SecurityIdentifier(Marshal.ReadIntPtr(b, 2 * IntPtr.Size)); } finally { LsaFreeMemory(b); }   // a string (two pointers long), then the SID
        }
        public string Holders(string right)
        {
            LsaString r = Make(right); IntPtr b = IntPtr.Zero; uint n; List<string> l = new List<string>();
            try { uint rc = LsaEnumerateAccountsWithUserRight(h, ref r, out b, out n); if (rc == NoMoreEntries) return ""; Check(rc, "The members of " + right + " could not be read"); for (uint i = 0; i < n; i++) l.Add(new SecurityIdentifier(Marshal.ReadIntPtr(b, (int)i * IntPtr.Size)).Value); }
            finally { Marshal.FreeHGlobal(r.Buffer); if (b != IntPtr.Zero) LsaFreeMemory(b); }
            l.Sort(StringComparer.Ordinal); return string.Join(",", l.ToArray());
        }
        public void Dispose() { if (h != IntPtr.Zero) { LsaClose(h); h = IntPtr.Zero; } }
    }
}
