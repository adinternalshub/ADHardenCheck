// ADInternals HardenCheck - reads the events and values the impact check needs from one DC, and switches auditing on or back.
// Reading changes nothing. Only AuditPlan.TurnOn and AuditPlan.TurnBack change a server.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Xml;
using Microsoft.Win32;

namespace ADHardenCheck
{
    public static class ImpactReader
    {
        public const int MaxEvents = 20000, BudgetSeconds = 120;
        const string Ver = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\", ProdType = @"SYSTEM\CurrentControlSet\Control\ProductOptions\ProductType";

        public static DcFacts Read(Target t, Account a, int days, Action<string> log)
        {
            DcFacts f = new DcFacts(); f.Host = t.Host; f.Source = t; f.Now = DateTime.Now; f.WindowDays = days;
            bool local = t.IsLocal || Collector.IsLocal(t.Host); string host = local ? null : t.Host;
            Action<string> say = delegate(string s) { if (log != null) log(t.Host + ": " + s); };
            try
            {
                say("reading settings");
                List<string> paths = new List<string>(RegPath.All); paths.Add(Ver + "CurrentBuild"); paths.Add(ProdType);
                foreach (KeyValuePair<string, RegValue> kv in Reg.ReadMany(host, a, paths)) if (kv.Value.Exists) f.Reg[kv.Key] = kv.Value.Data;
                string b; if (f.Reg.TryGetValue(Ver + "CurrentBuild", out b)) int.TryParse(b, NumberStyles.Integer, CultureInfo.InvariantCulture, out f.Build);
                string p; f.Reg.TryGetValue(ProdType, out p);
                if (!string.Equals(p, "LanmanNT", StringComparison.OrdinalIgnoreCase)) { f.Error = "This server is not a domain controller."; return f; }
                if (f.Build == 0) { f.Error = "The Windows build could not be read."; return f; }
            }
            catch (Exception ex) { f.Error = "Settings could not be read: " + ex.Message; AppLog.Error("Impact", t.Host, ex); return f; }
            foreach (AuditSwitch s in AuditPlan.Switches)
            {
                if (s.Kind == AuditKind.Subcategory) continue;
                DateTime? since = AuditStore.Observe(t.Host, s.Key, s.IsOn(f), f.Now, s.IsOn(f) && (local || a == null || a.UseCurrent) ? LastWrite(host, s.ActivePath(f)) : null);
                if (since.HasValue) f.AuditSince[s.Key] = since.Value;
            }
            ReadLogs(f, host, a, say);
            return f;
        }

        // Separate from Read so it can be tried on a machine that is not a DC.
        public static void ReadLogs(DcFacts f, string host, Account a, Action<string> say)
        {
            try
            {
                using (EventLogSession s = EventLogSource.Open(host, a))
                {
                    say("checking on which days the server was running");
                    Dictionary<string, DateTime> cleared = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
                    try { f.UpDays = Slots(s, "System", "", f); Cleared(s, f, cleared); } catch (Exception ex) { f.UpDays = -1; AppLog.Warn("Impact", f.Host + ": System log: " + ex.Message); }
                    say("reading LDAP events");
                    // The daily summaries are read on their own, so a flood of per-client events cannot push them out.
                    f.Logs["ds"] = Fetch(s, "Directory Service", f, "EventID=2886 or EventID=2887 or EventID=2888 or EventID=3040 or EventID=3041", "", false, cleared);
                    if (f.Logs["ds"].Usable) { EventBatch d = Fetch(s, "Directory Service", f, "EventID=2889 or EventID=3039 or EventID=3074 or EventID=3075", "", false, cleared); f.Logs["ds"].Events.AddRange(d.Events); f.Logs["ds"].Cut |= d.Cut; if (!d.Usable) f.Logs["ds"].Error = d.Error.Length > 0 ? d.Error : "the log does not exist"; }
                    say("reading SMB events");
                    f.Logs["smbsrv"] = Fetch(s, "Microsoft-Windows-SMBServer/Audit", f, "EventID=3021 or EventID=3022", "", true, cleared);
                    f.Logs["smbcli"] = Fetch(s, "Microsoft-Windows-SmbClient/Audit", f, "EventID=31998 or EventID=31999", "", true, cleared);
                    say("reading NTLM events");
                    f.Logs["ntlm"] = Fetch(s, "Microsoft-Windows-NTLM/Operational", f, "EventID=8001 or EventID=8002 or EventID=8003 or EventID=8004 or EventID=8005 or EventID=8006 or EventID=4020 or EventID=4021 or EventID=4022 or EventID=4023 or (EventID>=4030 and EventID<=4033)", "", true, cleared);
                    say("reading Kerberos tickets, this can take some minutes");
                    f.Logs["krb"] = Kerberos(s, f, cleared);
                }
            }
            catch (Exception ex) { f.Error = "The event logs could not be opened: " + ex.Message; AppLog.Error("Impact", f.Host, ex); }
        }

        const string Ticket = "EventID=4768 or EventID=4769";
        static string Enc(params string[] v) { string q = ""; foreach (string x in v) q += (q.Length > 0 ? " or " : "") + "Data[@Name='TicketEncryptionType']='" + x + "'"; return " and EventData[" + q + "]"; }
        static EventBatch Kerberos(EventLogSession s, DcFacts f, Dictionary<string, DateTime> cleared)
        {
            EventBatch b = Fetch(s, "Security", f, Ticket, Enc("0x17", "0x18", "0x1", "0x3"), false, cleared);
            if (!b.Usable || b.Cut) return b;
            try
            {
                b.Oldest = First(s, "Security", "*[System[" + Ticket + "]]", false);
                if (!b.Oldest.HasValue || b.Events.Count > 0) return b;
                // No weak ticket found. Prove that tickets were audited on every day, and that the filter itself finds tickets.
                foreach (int id in new int[] { 4768, 4769 })
                {
                    int n = Slots(s, "Security", "EventID=" + id, f);
                    int need = f.UpDays >= 0 ? Math.Min(f.UpDays, f.WindowDays) : f.WindowDays;   // days on which the DC was off have no tickets
                    if (n < need) { b.Gap = "Event " + id + " was written on only " + n + " of " + need + " days: its auditing is off or was off."; return b; }
                }
                if (!First(s, "Security", "*[System[(" + Ticket + ") and " + Since(f.From) + "]" + Enc("0x11", "0x12") + "]", true).HasValue) b.Gap = "Tickets were recorded, but none with a readable encryption type.";
            }
            catch (TimeoutException) { b.Cut = true; }
            catch (Exception ex) { b.Error = ex.Message; }
            return b;
        }

        static string Utc(DateTime t) { return t.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z", CultureInfo.InvariantCulture); }
        static string Since(DateTime t) { return "TimeCreated[@SystemTime>='" + Utc(t) + "']"; }

        static EventLogReader Open(EventLogSession s, string log, string xpath, bool newestFirst)
        {
            EventLogQuery q = new EventLogQuery(log, PathType.LogName, xpath); q.Session = s; q.ReverseDirection = newestFirst;
            return new EventLogReader(q);
        }
        static EventRecord Next(EventLogReader r, Stopwatch w)
        {
            TimeSpan left = TimeSpan.FromSeconds(BudgetSeconds) - w.Elapsed; if (left <= TimeSpan.Zero) throw new TimeoutException("the log took too long to read");
            try { return r.ReadEvent(left); } catch (EventLogException) { if (w.Elapsed.TotalSeconds >= BudgetSeconds - 1) throw new TimeoutException("the log took too long to read"); throw; }
        }
        static DateTime? First(EventLogSession s, string log, string xpath, bool newest)
        {
            using (EventLogReader r = Open(s, log, xpath, newest)) using (EventRecord e = Next(r, Stopwatch.StartNew())) return e == null ? null : e.TimeCreated;
        }

        // On how many 24-hour parts of the window is there at least one event?
        static int Slots(EventLogSession s, string log, string cond, DcFacts f)
        {
            int n = 0;
            for (int i = 0; i < f.WindowDays; i++)
            {
                string q = "*[System[" + (cond.Length > 0 ? "(" + cond + ") and " : "") + "TimeCreated[@SystemTime>='" + Utc(f.Now.AddDays(-i - 1)) + "' and @SystemTime<'" + Utc(f.Now.AddDays(-i)) + "']]]";
                if (First(s, log, q, true).HasValue) n++;
            }
            return n;
        }

        // Event 104 says that a log was cleared. The newest time per log counts.
        static void Cleared(EventLogSession s, DcFacts f, Dictionary<string, DateTime> cleared)
        {
            Stopwatch w = Stopwatch.StartNew();
            using (EventLogReader r = Open(s, "System", "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104) and " + Since(f.From) + "]]", true))
            {
                EventRecord e;
                while ((e = Next(r, w)) != null) using (e)
                {
                    XmlDocument d = new XmlDocument(); d.XmlResolver = null; d.LoadXml(e.ToXml()); XmlNodeList c = d.GetElementsByTagName("Channel");
                    for (int i = 1; i < c.Count; i++) if (e.TimeCreated.HasValue && !cleared.ContainsKey(c[i].InnerText)) cleared[c[i].InnerText] = e.TimeCreated.Value;
                }
            }
        }

        // quietIsNormal: these logs stay empty on a healthy server, so an empty log counts as complete unless it was cleared.
        static EventBatch Fetch(EventLogSession s, string log, DcFacts f, string ids, string data, bool quietIsNormal, Dictionary<string, DateTime> cleared)
        {
            EventBatch b = new EventBatch(); Stopwatch w = Stopwatch.StartNew();
            try
            {
                using (EventLogConfiguration c = new EventLogConfiguration(log, s)) if (!c.IsEnabled) { b.Error = "the log is switched off on this server."; return b; }
                using (EventLogReader r = Open(s, log, "*", false)) using (EventRecord e = Next(r, w))
                {
                    if (e != null) b.Oldest = quietIsNormal && e.RecordId == 1 ? DateTime.MinValue : e.TimeCreated;
                    else if (quietIsNormal && f.UpDays >= 0) { DateTime t; b.Oldest = cleared.TryGetValue(log, out t) ? t : DateTime.MinValue; }
                }
                using (EventLogReader r = Open(s, log, "*[System[(" + ids + ") and " + Since(f.From) + "]" + data + "]", true))
                {
                    EventRecord e;
                    while ((e = Next(r, w)) != null)
                    {
                        using (e) b.Events.Add(Parse(e.ToXml(), e.Id, e.TimeCreated));
                        if (b.Events.Count >= MaxEvents) { b.Cut = true; break; }
                    }
                }
            }
            catch (TimeoutException) { b.Cut = true; }
            catch (EventLogNotFoundException) { b.Missing = true; }
            catch (UnauthorizedAccessException) { b.Error = "access denied. Administrator rights on the DC are needed; " + LocalRun.NoUac; }
            catch (Exception ex) { b.Error = ex.Message; }
            AppLog.Debug("Impact", f.Host + ": " + log + ": " + b.Events.Count + " event(s)" + (b.Cut ? ", cut" : "") + (b.Missing ? ", no such log" : "") + (b.Error.Length > 0 ? ", " + b.Error : ""));
            return b;
        }

        public static RawEvent Parse(string xml, int id, DateTime? time)
        {
            RawEvent r = new RawEvent(); r.Id = id; r.Time = time ?? DateTime.MinValue;
            XmlDocument d = new XmlDocument(); d.XmlResolver = null; d.LoadXml(xml);
            foreach (XmlNode n in d.GetElementsByTagName("Data"))
            {
                XmlElement e = n as XmlElement; if (e == null) continue;
                r.Values.Add(e.InnerText); string name = e.GetAttribute("Name"); if (name.Length > 0) r.Named[name] = e.InnerText;
            }
            return r;
        }

        // ---- last write time of a registry key: the value cannot be older news than that ----
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        static extern int RegQueryInfoKey(Microsoft.Win32.SafeHandles.SafeRegistryHandle key, IntPtr cls, IntPtr clsLen, IntPtr res, IntPtr sub, IntPtr maxSub, IntPtr maxCls, IntPtr values, IntPtr maxName, IntPtr maxData, IntPtr sd, out long time);
        public static DateTime? LastWrite(string host, string path)
        {
            try
            {
                string key, value; Reg.Split(path, out key, out value);
                using (RegistryKey hive = string.IsNullOrEmpty(host) ? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64) : RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, host, RegistryView.Registry64))
                using (RegistryKey k = hive.OpenSubKey(key))
                {
                    long t; if (k == null || RegQueryInfoKey(k.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out t) != 0) return null;
                    return DateTime.FromFileTime(t);
                }
            }
            catch (Exception ex) { AppLog.Debug("Impact", "Key time of " + path + " not read: " + ex.Message); return null; }
        }

        public static void Start(List<Target> targets, Account a, int days, Action<string> log, Action<DcFacts> done, Action finished)
        {
            Queue<Target> queue = new Queue<Target>(targets); int alive = Math.Min(4, Math.Max(1, targets.Count)), workers = alive;
            for (int i = 0; i < workers; i++)
            {
                Thread th = new Thread(delegate()
                {
                    while (true)
                    {
                        Target t; lock (queue) { if (queue.Count == 0) break; t = queue.Dequeue(); }
                        DcFacts f; try { f = Read(t, a, days, log); } catch (Exception ex) { f = new DcFacts(); f.Host = t.Host; f.Source = t; f.Now = DateTime.Now; f.WindowDays = days; f.Error = ex.Message; AppLog.Error("Impact", t.Host, ex); }
                        done(f);
                    }
                    if (Interlocked.Decrement(ref alive) == 0) finished();
                });
                th.IsBackground = true; th.Start();
            }
        }
    }

    // ------------------------------------------------------------------ auditing on and back
    public enum AuditKind { Registry, SmbServer, SmbClient, Subcategory }

    public sealed class AuditSwitch
    {
        public string Key, Title, Path, Policy = "", Cost = ""; public AuditKind Kind; public int On = 1;
        public string ActivePath(DcFacts f) { return Policy.Length > 0 && f.Dword(Policy).HasValue ? Policy : Path; }
        public bool IsOn(DcFacts f)
        {
            int? v = f.Dword(ActivePath(f)); return v.HasValue && (Key == "ldap" ? v.Value >= On : v.Value == On);
        }
    }

    public static class AuditPlan
    {
        public static readonly AuditSwitch[] Switches = {
            S("ldap", "LDAP events per client (2889, 3039, 3074, 3075)", AuditKind.Registry, RegPath.LdapDiag, "", 2, "One event per unsigned bind: the Directory Service log can fill fast."),
            S("AuditClientDoesNotSupportSigning", "SMB clients that cannot sign (3021)", AuditKind.SmbServer, RegPath.Srv + "AuditClientDoesNotSupportSigning", RegPath.SrvPol + "AuditClientDoesNotSupportSigning", 1, ""),
            S("AuditClientDoesNotSupportEncryption", "SMB clients that cannot encrypt (3022)", AuditKind.SmbServer, RegPath.Srv + "AuditClientDoesNotSupportEncryption", RegPath.SrvPol + "AuditClientDoesNotSupportEncryption", 1, ""),
            S("AuditServerDoesNotSupportSigning", "SMB servers that cannot sign (31998)", AuditKind.SmbClient, RegPath.Wks + "AuditServerDoesNotSupportSigning", RegPath.WksPol + "AuditServerDoesNotSupportSigning", 1, ""),
            S("AuditServerDoesNotSupportEncryption", "SMB servers that cannot encrypt (31999)", AuditKind.SmbClient, RegPath.Wks + "AuditServerDoesNotSupportEncryption", RegPath.WksPol + "AuditServerDoesNotSupportEncryption", 1, ""),
            S("AuditNTLMInDomain", "NTLM in the domain (8004)", AuditKind.Registry, RegPath.Netlogon + "AuditNTLMInDomain", "", 7, "Event 8004 can be frequent."),
            S("Kerberos Authentication Service", "Kerberos logon tickets (4768)", AuditKind.Subcategory, "", "", 1, "Very frequent in the Security log: check its size first."),
            S("Kerberos Service Ticket Operations", "Kerberos service tickets (4769)", AuditKind.Subcategory, "", "", 1, "Very frequent in the Security log: check its size first.") };
        static AuditSwitch S(string key, string title, AuditKind kind, string path, string policy, int on, string cost) { AuditSwitch s = new AuditSwitch(); s.Key = key; s.Title = title; s.Kind = kind; s.Path = path; s.Policy = policy; s.On = on; s.Cost = cost; return s; }

        // What is missing on one DC. A switch that a GPO holds at "off" is not offered: the GPO would win.
        public static List<AuditSwitch> Missing(DcFacts f, List<string> blockedByGpo)
        {
            List<AuditSwitch> l = new List<AuditSwitch>(); if (f.Error.Length > 0) return l;
            foreach (AuditSwitch s in Switches)
            {
                if ((s.Kind == AuditKind.SmbServer || s.Kind == AuditKind.SmbClient) && f.Build < Impact.Build2025) continue;
                if (s.Kind == AuditKind.Subcategory)
                {
                    EventBatch b = f.Log("krb"); string id = s.Key.StartsWith("Kerberos A", StringComparison.Ordinal) ? "4768" : "4769";
                    if (b.Usable && !b.Cut && (!b.Oldest.HasValue || b.Gap.Contains(id))) l.Add(s);
                    continue;
                }
                if (s.IsOn(f)) continue;
                if (s.Policy.Length > 0 && f.Dword(s.Policy).HasValue) { if (blockedByGpo != null) blockedByGpo.Add(s.Title); continue; }
                l.Add(s);
            }
            return l;
        }

        public static EvalRun Server(string host) { EvalRun r = new EvalRun(); r.Host = host; r.Server = host; r.Local = Collector.IsLocal(host); return r; }

        public static Receipt TurnOn(string host, Account a, AuditSwitch s)
        {
            EvalRun r = Server(host); Receipt rc;
            if (s.Kind == AuditKind.Registry) rc = Changes.ApplyRegistry(r, a, s.Path, "DWORD", s.On.ToString(CultureInfo.InvariantCulture), "impact check auditing");
            else if (s.Kind == AuditKind.Subcategory) rc = Changes.AddSuccessAudit(r, a, s.Key);
            else rc = Changes.ApplySmbAudit(r, a, s.Kind == AuditKind.SmbServer, s.Path, true);
            if (rc != null) AuditStore.Add(host, rc);
            return rc;
        }

        public static void TurnBack(AuditStore.Entry e, Account a) { Changes.Revert(Server(e.Host), a, e.Receipt); AuditStore.Remove(e); }
    }

    // Remembers, across restarts, since when auditing was seen on and which switches this app turned on.
    public static class AuditStore
    {
        public sealed class Entry { public string Host = ""; public Receipt Receipt; }
        static readonly object Gate = new object();
        static readonly Dictionary<string, DateTime> since = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        static readonly List<Entry> entries = new List<Entry>();
        static bool loaded; public static string FileName = "";       // set by tests; empty = the report folder

        static string File_ { get { return FileName.Length > 0 ? FileName : Path.Combine(Report.DefaultFolder(), "ADHardenCheck_auditing.xml"); } }

        // Returns since when the switch is known to be on. keyTime is the last write to its registry key, null when unknown.
        public static DateTime? Observe(string host, string key, bool on, DateTime now, DateTime? keyTime)
        {
            lock (Gate)
            {
                Load(); string k = host + "|" + key; DateTime t; bool had = since.TryGetValue(k, out t);
                if (!on) { if (had) { since.Remove(k); Save(); } return null; }
                DateTime best = had ? t : now; if (keyTime.HasValue && keyTime.Value < best) best = keyTime.Value;
                if (!had || best != t) { since[k] = best; Save(); }
                return best;
            }
        }
        public static List<Entry> Entries() { lock (Gate) { Load(); return new List<Entry>(entries); } }
        public static void Add(string host, Receipt r) { lock (Gate) { Load(); Entry e = new Entry(); e.Host = host; e.Receipt = r; entries.Add(e); Save(); } }
        public static void Remove(Entry e) { lock (Gate) { entries.Remove(e); since.Remove(e.Host + "|" + (e.Receipt.Value.StartsWith("16 LDAP", StringComparison.Ordinal) ? "ldap" : e.Receipt.Value)); Save(); } }
        public static void Reload() { lock (Gate) { loaded = false; since.Clear(); entries.Clear(); } }

        static void Load()
        {
            if (loaded) return; loaded = true; if (!File.Exists(File_)) return;
            try
            {
                XmlReaderSettings s = new XmlReaderSettings(); s.DtdProcessing = DtdProcessing.Prohibit; s.XmlResolver = null; XmlDocument d = new XmlDocument(); d.XmlResolver = null;
                using (XmlReader r = XmlReader.Create(File_, s)) d.Load(r);
                foreach (XmlElement e in d.GetElementsByTagName("on")) since[e.GetAttribute("host") + "|" + e.GetAttribute("key")] = Time(e.GetAttribute("since"));
                foreach (XmlElement e in d.GetElementsByTagName("change"))
                {
                    Receipt c = new Receipt(); c.Time = Time(e.GetAttribute("time")); c.Server = e.GetAttribute("host"); c.Kind = e.GetAttribute("kind"); c.Key = e.GetAttribute("key"); c.Value = e.GetAttribute("value");
                    c.Existed = e.GetAttribute("existed") == "1"; c.Before = e.GetAttribute("before"); c.BeforeType = e.GetAttribute("type"); c.After = e.GetAttribute("after"); c.Note = "";
                    Entry x = new Entry(); x.Host = c.Server; x.Receipt = c; entries.Add(x);
                }
            }
            catch (Exception ex) { AppLog.Error("Impact", "The record of auditing could not be read: " + File_, ex); try { File.Copy(File_, File_ + ".damaged", true); } catch { } }
        }
        static DateTime Time(string s) { return DateTime.ParseExact(s, "s", CultureInfo.InvariantCulture); }

        static void Save()
        {
            XmlWriterSettings s = new XmlWriterSettings(); s.Indent = true; string tmp = File_ + ".new";
            using (XmlWriter w = XmlWriter.Create(tmp, s))
            {
                w.WriteStartElement("auditing");
                foreach (KeyValuePair<string, DateTime> k in since) { int i = k.Key.IndexOf('|'); w.WriteStartElement("on"); w.WriteAttributeString("host", k.Key.Substring(0, i)); w.WriteAttributeString("key", k.Key.Substring(i + 1)); w.WriteAttributeString("since", k.Value.ToString("s", CultureInfo.InvariantCulture)); w.WriteEndElement(); }
                foreach (Entry e in entries)
                {
                    Receipt c = e.Receipt; w.WriteStartElement("change"); w.WriteAttributeString("host", e.Host); w.WriteAttributeString("time", c.Time.ToString("s", CultureInfo.InvariantCulture)); w.WriteAttributeString("kind", c.Kind); w.WriteAttributeString("key", c.Key); w.WriteAttributeString("value", c.Value);
                    w.WriteAttributeString("existed", c.Existed ? "1" : "0"); w.WriteAttributeString("before", c.Before); w.WriteAttributeString("type", c.BeforeType); w.WriteAttributeString("after", c.After); w.WriteEndElement();
                }
                w.WriteEndElement();
            }
            if (File.Exists(File_)) File.Replace(tmp, File_, null); else File.Move(tmp, File_);
        }
    }
}
