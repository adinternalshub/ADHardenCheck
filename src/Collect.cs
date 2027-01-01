// ADInternals HardenCheck - collection: local run, remote run, event log, domain controller discovery
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.DirectoryServices;
using System.Globalization;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace ADHardenCheck
{
    public enum ScopeKind { ThisServer, OneDc, Domain, Forest }
    public enum CollectMode { ScoreOnly, FullEvaluation }

    public sealed class Account
    {
        public bool UseCurrent = true;
        public string User = "";      // DOMAIN\name or name@domain
        public string Password = "";

        public string DomainPart
        {
            get { int i = User.IndexOf('\\'); if (i > 0) return User.Substring(0, i); i = User.IndexOf('@'); return i > 0 ? User.Substring(i + 1) : ""; }
        }
        public string NamePart
        {
            get { int i = User.IndexOf('\\'); if (i > 0) return User.Substring(i + 1); i = User.IndexOf('@'); return i > 0 ? User.Substring(0, i) : User; }
        }
        public SecureString Secure()
        {
            SecureString s = new SecureString();
            foreach (char c in Password) s.AppendChar(c);
            s.MakeReadOnly();
            return s;
        }
    }

    public sealed class Target
    {
        public string Host = "";
        public string Domain = "";
        public string Os = "";
        public string Build = "";
        public bool Selected = true;
        public bool IsLocal;
        public string Tool = "";     // Expected, HardenCheck rules, Not present (older OS), Unknown
        public string Status = "";
        public bool IsDc;
        public string Dns = "";      // the full name as AD knows it, when the DC was asked
        public string Full { get { return Dns.Length > 0 ? Dns : Host.IndexOf('.') < 0 && Domain.Length > 0 && IsDc ? Host + "." + Domain : Host; } }
        public bool Supported { get { return Tool != "Not present (older OS)"; } }
    }

    public static class Const
    {
        public const string Channel = "Microsoft-Windows-MSHardenedPolicyEval/Operational";
        public const string ToolName = "MSHardenedPolicyEval.exe";
        public const int FirstBuildWithTool = 29683;   // first preview build that announced the tool
        public const int TimeoutSeconds = 180;
    }

    public static class Discovery
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct DOMAIN_CONTROLLER_INFO
        {
            public string DomainControllerName; public string DomainControllerAddress; public int DomainControllerAddressType;
            public Guid DomainGuid; public string DomainName; public string DnsForestName; public int Flags; public string DcSiteName; public string ClientSiteName;
        }
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern int DsGetDcName(string computer, string domain, IntPtr guid, string site, int flags, out IntPtr info);
        [DllImport("netapi32.dll")]
        static extern int NetApiBufferFree(IntPtr buffer);

        // Returns the DNS name of one DC of the typed domain, so that LDAP binds to a host name and Kerberos is used.
        public static string LocateDc(string domain) { string d; return Locate(domain, 0, out d); }
        // The PDC emulator: the DC on which Windows itself edits GPOs.
        public static string LocatePdc(string domain) { string d; return Locate(domain, 0x80, out d); }
        // The DNS name of the domain that this computer belongs to, or "".
        public static string MyDomain() { string d; Locate(null, 0, out d); return d; }

        // Asks one server whether it is a DC, and of which domain. null = it is not one, or it did not answer.
        public static Target Describe(string host, Account a)
        {
            try
            {
                using (DirectoryEntry root = Bind(host, "rootDSE", a))
                {
                    string nc = Convert.ToString(root.Properties["defaultNamingContext"].Value, CultureInfo.InvariantCulture); if (nc.Length == 0) return null;
                    Target t = new Target(); t.Host = host; t.IsDc = true; t.Domain = DnsFromDn(nc); t.Dns = Convert.ToString(root.Properties["dnsHostName"].Value, CultureInfo.InvariantCulture); return t;
                }
            }
            catch (Exception ex) { AppLog.Debug("LDAP", host + " did not answer as a domain controller: " + ex.Message); return null; }
        }

        // The domains that the GPO and rollout pages offer: those of the listed DCs first, then the domain of this computer.
        public static List<string> DomainsOf(List<Target> targets, string mine)
        {
            List<string> l = new List<string>(); foreach (Target t in targets) if (t.IsDc) AddDomain(l, t.Domain); AddDomain(l, mine); return l;
        }
        public static void AddDomain(List<string> l, string d) { if (!string.IsNullOrEmpty(d) && d.IndexOf('.') > 0 && !l.Exists(delegate(string x) { return string.Equals(x, d, StringComparison.OrdinalIgnoreCase); })) l.Add(d); }

        static string Locate(string domain, int extra, out string dns)
        {
            dns = ""; IntPtr p = IntPtr.Zero;
            try
            {
                const int DS_DIRECTORY_SERVICE_REQUIRED = 0x10, DS_RETURN_DNS_NAME = 0x40000000;
                int rc = DsGetDcName(null, domain, IntPtr.Zero, null, DS_DIRECTORY_SERVICE_REQUIRED | DS_RETURN_DNS_NAME | extra, out p);
                if (rc != 0 || p == IntPtr.Zero) { AppLog.Debug("Locator", "DsGetDcName(" + (domain ?? "own domain") + ") returned " + rc); return null; }
                DOMAIN_CONTROLLER_INFO i = (DOMAIN_CONTROLLER_INFO)Marshal.PtrToStructure(p, typeof(DOMAIN_CONTROLLER_INFO));
                dns = (i.DomainName ?? "").TrimEnd('.'); AppLog.Debug("Locator", "DsGetDcName(" + (domain ?? "own domain") + ") -> " + i.DomainControllerName + ", site " + i.DcSiteName + ", client site " + i.ClientSiteName + ", forest " + i.DnsForestName);
                return i.DomainControllerName == null ? null : i.DomainControllerName.TrimStart('\\');
            }
            catch { return null; }
            finally { if (p != IntPtr.Zero) NetApiBufferFree(p); }
        }

        internal static DirectoryEntry Bind(string server, string dn, Account a)
        {
            string path = "LDAP://" + server + (string.IsNullOrEmpty(dn) ? "" : "/" + dn);
            AuthenticationTypes t = AuthenticationTypes.Secure | AuthenticationTypes.Sealing | AuthenticationTypes.Signing;
            AppLog.Debug("LDAP", "Bind " + path + " as " + (a == null || a.UseCurrent ? "current logon" : a.User) + ", Secure+Sealing+Signing");
            if (a == null || a.UseCurrent) return new DirectoryEntry(path, null, null, t);
            return new DirectoryEntry(path, a.User, a.Password, t);
        }

        static string Prop(SearchResult r, string name)
        {
            return r.Properties.Contains(name) && r.Properties[name].Count > 0 ? Convert.ToString(r.Properties[name][0], CultureInfo.InvariantCulture) : "";
        }

        public static string BuildOf(string osVersion)
        {
            Match m = Regex.Match(osVersion ?? "", @"\((\d+)\)");
            return m.Success ? m.Groups[1].Value : "";
        }

        public static string ToolGuess(string os, string build)
        {
            int b;
            if (int.TryParse(build, NumberStyles.Integer, CultureInfo.InvariantCulture, out b)) return b >= Const.FirstBuildWithTool ? "Expected" : b == Rules2025.Build ? "HardenCheck rules" : "Not present (older OS)";
            if ((os ?? "").IndexOf("2028", StringComparison.Ordinal) >= 0) return "Expected";
            return "Unknown";
        }

        // All domain controllers of one domain. Only the typed domain is contacted; trusts are never enumerated.
        public static List<Target> DomainDcs(string domain, string bindDc, Account a, Action<string> log)
        {
            string server = !string.IsNullOrEmpty(bindDc) ? bindDc : (LocateDc(domain) ?? domain);
            if (log != null) log("LDAP bind to " + server + " for domain " + domain);
            List<Target> list = new List<Target>();
            using (DirectoryEntry root = Bind(server, "rootDSE", a))
            {
                string nc = Convert.ToString(root.Properties["defaultNamingContext"].Value, CultureInfo.InvariantCulture);
                AppLog.Debug("LDAP", server + ": defaultNamingContext=" + nc + ", dnsHostName=" + Convert.ToString(root.Properties["dnsHostName"].Value, CultureInfo.InvariantCulture));
                using (DirectoryEntry dom = Bind(server, nc, a))
                using (DirectorySearcher s = new DirectorySearcher(dom, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
                    new string[] { "dNSHostName", "name", "operatingSystem", "operatingSystemVersion" }, SearchScope.Subtree))
                {
                    s.PageSize = 500;
                    using (SearchResultCollection rc = s.FindAll())
                    {
                        foreach (SearchResult r in rc)
                        {
                            Target t = new Target();
                            t.Host = Prop(r, "dNSHostName"); if (t.Host.Length == 0) t.Host = Prop(r, "name");
                            t.Domain = DnsFromDn(nc);
                            t.Os = Prop(r, "operatingSystem");
                            t.Build = BuildOf(Prop(r, "operatingSystemVersion"));
                            t.Tool = ToolGuess(t.Os, t.Build); t.IsDc = true;
                            t.Selected = t.Supported;
                            t.Status = t.Supported ? "" : "Skipped";
                            AppLog.Debug("LDAP", "DC " + t.Host + " | " + t.Os + " | " + Prop(r, "operatingSystemVersion") + " | tool: " + t.Tool);
                            list.Add(t);
                        }
                    }
                }
            }
            list.Sort(delegate(Target x, Target y) { return string.Compare(x.Host, y.Host, StringComparison.OrdinalIgnoreCase); });
            return list;
        }

        // All domain controllers of every domain of one forest: the domains come from the Partitions container.
        public static List<Target> ForestDcs(string forest, string bindDc, Account a, Action<string> log)
        {
            string server = !string.IsNullOrEmpty(bindDc) ? bindDc : (LocateDc(forest) ?? forest);
            List<string> domains = new List<string>();
            using (DirectoryEntry root = Bind(server, "rootDSE", a))
            {
                string cfg = Convert.ToString(root.Properties["configurationNamingContext"].Value, CultureInfo.InvariantCulture);
                using (DirectoryEntry parts = Bind(server, "CN=Partitions," + cfg, a))
                using (DirectorySearcher s = new DirectorySearcher(parts, "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=2))", new string[] { "dnsRoot" }, SearchScope.OneLevel))
                using (SearchResultCollection rc = s.FindAll())
                {
                    foreach (SearchResult r in rc) { string d = Prop(r, "dnsRoot"); if (d.Length > 0) domains.Add(d); }
                }
            }
            if (log != null) log("Forest " + forest + ": " + domains.Count + " domain(s)");
            AppLog.Debug("LDAP", "Domains of " + forest + ": " + string.Join(", ", domains.ToArray()));
            List<Target> all = new List<Target>();
            foreach (string d in domains)
            {
                try { all.AddRange(DomainDcs(d, null, a, log)); }
                catch (Exception ex) { if (log != null) log("Domain " + d + " could not be read: " + ex.Message); AppLog.Error("LDAP", "Domain " + d, ex); }
            }
            return all;
        }

        internal static string DnsFromDn(string dn)
        {
            StringBuilder sb = new StringBuilder();
            foreach (string part in (dn ?? "").Split(','))
            {
                string p = part.Trim();
                if (p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)) { if (sb.Length > 0) sb.Append('.'); sb.Append(p.Substring(3)); }
            }
            return sb.ToString();
        }
    }

    public sealed class EventRow
    {
        public DateTime Time; public int Id; public string Text = "";
    }

    public static class EventLogSource
    {
        internal static EventLogSession Open(string host, Account a)
        {
            if (string.IsNullOrEmpty(host)) return new EventLogSession();
            if (a == null || a.UseCurrent) return new EventLogSession(host);
            return new EventLogSession(host, a.DomainPart, a.NamePart, a.Secure(), SessionAuthentication.Default);
        }

        public static List<EventRow> Read(string host, Account a, int max)
        {
            List<EventRow> rows = new List<EventRow>();
            AppLog.Debug("EventLog", "Query " + (string.IsNullOrEmpty(host) ? "(this server)" : host) + " " + Const.Channel + " for 1000/1001, newest first, max " + max);
            using (EventLogSession session = Open(host, a))
            {
                EventLogQuery q = new EventLogQuery(Const.Channel, PathType.LogName, "*[System[(EventID=1000 or EventID=1001)]]");
                q.Session = session; q.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(q))
                {
                    EventRecord rec;
                    while (rows.Count < max && (rec = reader.ReadEvent()) != null)
                    {
                        using (rec)
                        {
                            EventRow r = new EventRow();
                            r.Id = rec.Id; r.Time = rec.TimeCreated.HasValue ? rec.TimeCreated.Value : DateTime.MinValue;
                            string text = null;
                            try { text = rec.FormatDescription(); } catch { }
                            if (string.IsNullOrEmpty(text))
                            {
                                // The message template may not be available remotely: rebuild it from the event data.
                                List<string> v = new List<string>();
                                foreach (EventProperty p in rec.Properties) v.Add(Convert.ToString(p.Value, CultureInfo.InvariantCulture));
                                if (r.Id == 1000 && v.Count >= 3) text = "Hardened policy evaluation completed. Passing policies: " + v[0] + "; policy count: " + v[1] + "; percentage times 100: " + v[2];
                                else if (r.Id == 1001 && v.Count >= 1) text = "Hardened policy evaluation failed with status " + Hex(v[0]);
                                else text = string.Join("; ", v.ToArray());
                            }
                            r.Text = text;
                            if (rows.Count < 3) AppLog.Debug("EventLog", "Event " + r.Id + " " + r.Time.ToString("s", CultureInfo.InvariantCulture) + ": " + text);
                            rows.Add(r);
                        }
                    }
                }
            }
            return rows;
        }

        static string Hex(string v)
        {
            long n;
            if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return v;
            return long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out n) ? "0x" + n.ToString("X", CultureInfo.InvariantCulture) : v;
        }

        // Score only: the newest event 1000 or 1001 of the server. Nothing runs on the server.
        public static EvalRun Latest(string host, Account a)
        {
            EvalRun run = new EvalRun();
            run.Server = string.IsNullOrEmpty(host) ? Environment.MachineName : host;
            run.Source = "Event log";
            try
            {
                List<EventRow> rows = Read(host, a, 1);
                if (rows.Count == 0)
                {
                    run.State = RunState.Failed;
                    run.Message = "The log holds no event 1000 or 1001 yet. Run a full evaluation once on this server.";
                    return run;
                }
                EventRow e = rows[0];
                run.EventId = e.Id; run.EventText = e.Text; run.EventTime = e.Time; run.Collected = e.Time;
                if (e.Id == 1000)
                {
                    Match m = Regex.Match(e.Text, @"Passing policies:\s*(\d+).*?policy count:\s*(\d+)", RegexOptions.IgnoreCase | RegexOptions.Singleline);
                    if (m.Success)
                    {
                        run.HasOverall = true;
                        run.OverallPass = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                        run.OverallTotal = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                        run.State = RunState.ScoreOnly;
                        run.SelfCheck = "Not applicable: the event carries the totals only";
                    }
                    else { run.State = RunState.Unverified; run.Message = "Event 1000 was found but its text could not be read: " + e.Text; }
                }
                else
                {
                    Match m = Regex.Match(e.Text, @"status\s*(0x[0-9a-fA-F]+)", RegexOptions.IgnoreCase);
                    run.Aborted = true; run.AbortStatus = m.Success ? "0x" + m.Groups[1].Value.Substring(2).ToUpperInvariant() : "";
                    run.State = RunState.Stopped;
                    run.Message = "The last evaluation on this server failed (event 1001). Run a full evaluation to see the check that stopped it.";
                }
            }
            catch (EventLogNotFoundException)
            {
                AppLog.Warn("EventLog", run.Server + ": the channel does not exist.");
                run.State = RunState.NotSupported; run.Message = "The log " + Const.Channel + " does not exist on this server.";
            }
            catch (Exception ex)
            {
                run.State = RunState.Failed; run.Message = "Event log: " + ex.Message; AppLog.Error("EventLog", run.Server, ex);
            }
            return run;
        }
    }

    public static class LocalRun
    {
        public static string ToolPath
        {
            get
            {
                string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                // A 32-bit process on 64-bit Windows must use Sysnative to reach the real System32.
                string sys = (Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess) ? "Sysnative" : "System32";
                return Path.Combine(Path.Combine(win, sys), Const.ToolName);
            }
        }

        public static void Facts(EvalRun run)
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (k == null) return;
                    run.Product = Convert.ToString(k.GetValue("ProductName", ""), CultureInfo.InvariantCulture);
                    run.InstallType = Convert.ToString(k.GetValue("InstallationType", ""), CultureInfo.InvariantCulture);
                    string b = Convert.ToString(k.GetValue("CurrentBuild", ""), CultureInfo.InvariantCulture);
                    object ubr = k.GetValue("UBR");
                    run.Build = ubr == null ? b : b + "." + Convert.ToString(ubr, CultureInfo.InvariantCulture);
                }
            }
            catch { }
        }

        public static bool IsDomainController()
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions"))
                    return k != null && string.Equals(Convert.ToString(k.GetValue("ProductType", ""), CultureInfo.InvariantCulture), "LanmanNT", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        // Windows gives a program no administrator rights on its own server until it is elevated. On every other server the normal logon is enough.
        public const string NoUac = "On the server where the app runs, Windows allows this only in an elevated session. Without elevation: start the app on another server or an admin workstation and choose One domain controller, Domain or Forest.";

        // cmd keeps the window open when runas fails, so that its message can be read.
        public static System.Diagnostics.ProcessStartInfo SmartCardStart(string exe)
        {
            string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
            System.Diagnostics.ProcessStartInfo s = new System.Diagnostics.ProcessStartInfo(Path.Combine(sys, "cmd.exe"), "/d /s /c \"\"" + Path.Combine(sys, "runas.exe") + "\" /smartcard \"\\\"" + exe + "\\\"\" || pause\"");
            if (exe.IndexOfAny("&^%!".ToCharArray()) >= 0) s = new System.Diagnostics.ProcessStartInfo(Path.Combine(sys, "runas.exe"), "/smartcard \"\\\"" + exe + "\\\"\"");   // cmd would read these characters as its own
            s.UseShellExecute = false; s.WorkingDirectory = sys; return s;
        }
        public static bool IsElevated()
        {
            try { using (WindowsIdentity id = WindowsIdentity.GetCurrent()) return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }

        // Starts a program on this machine and returns everything it printed.
        public static string[] Capture(string file, string args)
        {
            ProcessStartInfo psi = new ProcessStartInfo(file, args);
            AppLog.Debug("Process", "Start: " + file + " " + args);
            DateTime started = DateTime.Now; int exit = 0;
            psi.UseShellExecute = false; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true; psi.CreateNoWindow = true;
            StringBuilder sb = new StringBuilder();
            using (Process p = new Process())
            {
                p.StartInfo = psi;
                p.OutputDataReceived += delegate(object o, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.ErrorDataReceived += delegate(object o, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.Start(); p.BeginOutputReadLine(); p.BeginErrorReadLine();
                if (!p.WaitForExit(Const.TimeoutSeconds * 1000)) { try { p.Kill(); } catch { } throw new TimeoutException("The command did not finish within " + Const.TimeoutSeconds + " seconds."); }
                p.WaitForExit(); exit = p.ExitCode;
            }
            string[] result = sb.ToString().Replace("\r\n", "\n").TrimEnd('\n').Split('\n');
            AppLog.Debug("Process", "Exit code " + exit + " (0x" + exit.ToString("X", CultureInfo.InvariantCulture) + "), " + result.Length + " line(s), " + (DateTime.Now - started).TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s");
            return result;
        }

        public const string NoRules = "The tool is only in the Windows Server 2028 preview, and the app has its own rules only for Windows Server 2025.";

        // Evaluation only: here the tool is started with -v and nothing else. Windows Server 2025 is scored with the app's own rules.
        public static EvalRun Run()
        {
            EvalRun run = new EvalRun(); run.Server = Environment.MachineName; run.Source = "Live run"; Facts(run);
            if (Evaluator.Supports(run.Product, run.Build)) return Evaluator.Run(run, null, null, null);
            string path = ToolPath;
            if (!File.Exists(path))
            {
                run = new EvalRun(); run.Server = Environment.MachineName; run.Source = "Live run";
                run.State = RunState.NotSupported; run.Message = "Not found: " + path + ". " + NoRules;
                Facts(run); return run;
            }
            try
            {
                string[] lines;
                try { lines = Capture(path, "-v"); }
                catch (TimeoutException ex)
                {
                    run = new EvalRun(); run.State = RunState.Failed; run.Message = ex.Message;
                    run.Server = Environment.MachineName; run.Source = "Live run"; Facts(run); return run;
                }
                run = Parser.Parse(lines, Environment.MachineName, "Live run");
                if (run.Categories.Count == 0 && run.RawOutput.Trim().Length < 400)
                {
                    run.State = RunState.Failed;
                    run.Message = "The tool returned no checks. " + NoUac + " Or use Score only. Output: " + run.RawOutput.Trim();
                }
            }
            catch (Win32Exception ex)
            {
                AppLog.Error("Process", "The tool could not be started", ex);
                run = new EvalRun(); run.Server = Environment.MachineName; run.Source = "Live run"; run.State = RunState.Failed;
                run.Message = "The tool could not be started: " + ex.Message + " " + NoUac + " Or use Score only.";
            }
            Facts(run);
            return run;
        }
    }

    // Full evaluation on a remote server. WMI (DCOM) starts the built-in tool there with -v, its output goes to a
    // file in the Temp folder of that server, the file is read over the admin share and then deleted.
    // This needs administrator rights on the target and the WMI and file-sharing firewall rules.
    public static class RemoteRun
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct NETRESOURCE
        {
            public int dwScope, dwType, dwDisplayType, dwUsage;
            public string lpLocalName, lpRemoteName, lpComment, lpProvider;
        }
        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        static extern int WNetAddConnection2(ref NETRESOURCE res, string password, string user, int flags);
        [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
        static extern int WNetCancelConnection2(string name, int flags, bool force);

        internal static ManagementScope Scope(string host, string ns, Account a)
        {
            ConnectionOptions o = new ConnectionOptions();
            o.Impersonation = ImpersonationLevel.Impersonate; o.Authentication = AuthenticationLevel.PacketPrivacy; o.EnablePrivileges = true;
            o.Timeout = TimeSpan.FromSeconds(60);
            if (a != null && !a.UseCurrent) { o.Username = a.User; o.Password = a.Password; }
            ManagementScope s = new ManagementScope(@"\\" + host + @"\" + ns, o);
            AppLog.Debug("WMI", "Connect \\\\" + host + "\\" + ns + " as " + (a == null || a.UseCurrent ? "current logon" : a.User) + ", PacketPrivacy");
            s.Connect();
            return s;
        }

        static string RegString(ManagementScope reg, string value)
        {
            try
            {
                using (ManagementClass c = new ManagementClass(reg, new ManagementPath("StdRegProv"), null))
                using (ManagementBaseObject i = c.GetMethodParameters("GetStringValue"))
                {
                    i["hDefKey"] = 0x80000002u; i["sSubKeyName"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"; i["sValueName"] = value;
                    using (ManagementBaseObject o = c.InvokeMethod("GetStringValue", i, null)) return Convert.ToString(o["sValue"], CultureInfo.InvariantCulture);
                }
            }
            catch { return ""; }
        }
        static string RegDword(ManagementScope reg, string value)
        {
            try
            {
                using (ManagementClass c = new ManagementClass(reg, new ManagementPath("StdRegProv"), null))
                using (ManagementBaseObject i = c.GetMethodParameters("GetDWORDValue"))
                {
                    i["hDefKey"] = 0x80000002u; i["sSubKeyName"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"; i["sValueName"] = value;
                    using (ManagementBaseObject o = c.InvokeMethod("GetDWORDValue", i, null)) return o["uValue"] == null ? "" : Convert.ToString(o["uValue"], CultureInfo.InvariantCulture);
                }
            }
            catch { return ""; }
        }

        public static EvalRun Run(string host, Account a, Action<string> log)
        {
            EvalRun run = new EvalRun(); run.Server = host; run.Source = "Remote run";
            try
            {
                ManagementScope cim = Scope(host, @"root\cimv2", a);
                string winDir = "";
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(cim, new ObjectQuery("SELECT WindowsDirectory, Caption, BuildNumber FROM Win32_OperatingSystem")))
                using (ManagementObjectCollection col = s.Get())
                    foreach (ManagementObject o in col)
                    {
                        winDir = Convert.ToString(o["WindowsDirectory"], CultureInfo.InvariantCulture);
                        run.Product = Convert.ToString(o["Caption"], CultureInfo.InvariantCulture);
                        run.Build = Convert.ToString(o["BuildNumber"], CultureInfo.InvariantCulture);
                    }
                AppLog.Debug("WMI", host + ": " + run.Product + ", build " + run.Build + ", Windows folder " + winDir);
                if (winDir.Length == 0) throw new InvalidOperationException("The Windows folder of the server could not be read over WMI.");
                try
                {
                    ManagementScope reg = Scope(host, @"root\default", a);
                    string it = RegString(reg, "InstallationType"); if (it.Length > 0) run.InstallType = it;
                    string ubr = RegDword(reg, "UBR"); if (ubr.Length > 0) run.Build = run.Build + "." + ubr;
                }
                catch { }

                if (Evaluator.Supports(run.Product, run.Build)) return Evaluator.Run(run, host, a, log);
                string tool = winDir + @"\System32\" + Const.ToolName;
                bool present = false;
                using (ManagementObjectSearcher s = new ManagementObjectSearcher(cim, new ObjectQuery("SELECT Name FROM CIM_DataFile WHERE Name='" + tool.Replace(@"\", @"\\") + "'")))
                using (ManagementObjectCollection col = s.Get()) present = col.Count > 0;
                AppLog.Debug("WMI", host + ": " + tool + (present ? " is present" : " was not found") + ", InstallationType=" + run.InstallType);
                if (!present)
                {
                    run.State = RunState.NotSupported; run.Message = "Not found on the server: " + tool + ". " + LocalRun.NoRules;
                    return run;
                }

                string[] lines = Capture(host, a, "\"" + tool + "\" -v", log);
                EvalRun parsed = Parser.Parse(lines, host, "Remote run");
                parsed.Product = run.Product; parsed.Build = run.Build; parsed.InstallType = run.InstallType;
                run = parsed;
            }
            catch (Exception ex)
            {
                run.State = RunState.Failed; run.Message = ex.Message; AppLog.Error("WMI", host + ": remote evaluation failed", ex);
            }
            return run;
        }

        static string Unc(string host, string relative) { return @"\\" + host + @"\admin$\" + relative; }
        // User rights and the account database are read over named pipes, which use the logon of an open session to the server.
        internal static bool OpenSession(string host, Account a)
        {
            if (a == null || a.UseCurrent) return false;
            NETRESOURCE nr = new NETRESOURCE(); nr.lpRemoteName = @"\\" + host + @"\IPC$"; int rc = WNetAddConnection2(ref nr, a.Password, a.User, 0);
            AppLog.Debug("SMB", "WNetAddConnection2 " + nr.lpRemoteName + " as " + a.User + " returned " + rc);
            if (rc == 1219) throw new InvalidOperationException("Windows is already connected to " + host + " with another account. Close that connection (net use) or use the current logon.");
            if (rc != 0) throw new Win32Exception(rc); return true;
        }
        internal static void CloseSession(string host) { try { WNetCancelConnection2(@"\\" + host + @"\IPC$", 0, true); } catch { } }
        internal static bool FileExists(string host, Account a, string path)
        {
            using (ManagementObjectSearcher s = new ManagementObjectSearcher(Scope(host, @"root\cimv2", a), new ObjectQuery("SELECT Name FROM CIM_DataFile WHERE Name='" + path.Replace(@"\", @"\\").Replace("'", @"\'") + "'")))
            using (ManagementObjectCollection col = s.Get()) return col.Count > 0;
        }
        static bool Map(string host, Account a)
        {
            if (a == null || a.UseCurrent) return false;
            NETRESOURCE nr = new NETRESOURCE(); nr.dwType = 1; nr.lpRemoteName = @"\\" + host + @"\admin$";
            int rc = WNetAddConnection2(ref nr, a.Password, a.User, 0);
            if (rc != 0 && rc != 1219) throw new Win32Exception(rc);
            return rc == 0;
        }
        static void Unmap(string host, bool mapped) { if (mapped) { try { WNetCancelConnection2(@"\\" + host + @"\admin$", 0, true); } catch { } } }

        public static void WriteFile(string host, Account a, string relative, string content, Encoding enc)
        {
            bool m = Map(host, a);
            try { File.WriteAllText(Unc(host, relative), content, enc); AppLog.Debug("SMB", "Wrote " + Unc(host, relative)); } finally { Unmap(host, m); }
        }
        public static void DeleteFile(string host, Account a, string relative)
        {
            bool m = Map(host, a);
            try { File.Delete(Unc(host, relative)); } finally { Unmap(host, m); }
        }

        // Starts one command on a remote server through WMI and returns what it printed. The output goes to a
        // temporary file in the Temp folder of that server, is read over the admin share and deleted again.
        public static string[] Capture(string host, Account a, string inner, Action<string> log)
        {
            string unc = null; bool mapped = false;
            try
            {
                ManagementScope cim = Scope(host, @"root\cimv2", a);
                string file = "ADHardenCheck_" + Guid.NewGuid().ToString("N").Substring(0, 12) + ".txt";
                string cmd = "cmd.exe /c \"" + inner + " > \"%SystemRoot%\\Temp\\" + file + "\" 2>&1\"";
                uint pid = 0;
                using (ManagementClass pc = new ManagementClass(cim, new ManagementPath("Win32_Process"), null))
                using (ManagementBaseObject inp = pc.GetMethodParameters("Create"))
                {
                    inp["CommandLine"] = cmd;
                    AppLog.Debug("WMI", host + ": Win32_Process.Create " + cmd);
                    using (ManagementBaseObject outp = pc.InvokeMethod("Create", inp, null))
                    {
                        uint rc = Convert.ToUInt32(outp["ReturnValue"], CultureInfo.InvariantCulture);
                        if (rc != 0) throw new InvalidOperationException("Win32_Process.Create returned " + rc + (rc == 2 ? " (access denied)" : "") + ".");
                        pid = Convert.ToUInt32(outp["ProcessId"], CultureInfo.InvariantCulture);
                        AppLog.Debug("WMI", host + ": started, process id " + pid);
                    }
                }
                DateTime begun = DateTime.Now;
                DateTime end = DateTime.Now.AddSeconds(Const.TimeoutSeconds);
                bool running = true;
                while (running && DateTime.Now < end)
                {
                    Thread.Sleep(1500);
                    using (ManagementObjectSearcher s = new ManagementObjectSearcher(cim, new ObjectQuery("SELECT ProcessId FROM Win32_Process WHERE ProcessId=" + pid)))
                    using (ManagementObjectCollection col = s.Get()) running = col.Count > 0;
                }
                if (running) throw new TimeoutException("The command did not finish within " + Const.TimeoutSeconds + " seconds.");
                AppLog.Debug("WMI", host + ": process " + pid + " ended after " + (DateTime.Now - begun).TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s");

                string share = @"\\" + host + @"\admin$";
                unc = share + @"\Temp\" + file;
                if (a != null && !a.UseCurrent)
                {
                    NETRESOURCE nr = new NETRESOURCE(); nr.dwType = 1; nr.lpRemoteName = share;
                    int rc = WNetAddConnection2(ref nr, a.Password, a.User, 0);
                    AppLog.Debug("SMB", "WNetAddConnection2 " + share + " as " + a.User + " returned " + rc);
                    if (rc != 0 && rc != 1219) throw new Win32Exception(rc);
                    mapped = rc == 0;
                }
                string[] got = File.ReadAllLines(unc);
                AppLog.Debug("SMB", "Read " + got.Length + " line(s) from " + unc);
                return got;
            }
            finally
            {
                if (unc != null) { try { File.Delete(unc); AppLog.Debug("SMB", "Deleted " + unc); } catch (Exception ex) { if (log != null) log(host + ": the output file could not be deleted: " + unc); AppLog.Warn("SMB", "Could not delete " + unc + ": " + ex.Message); } }
                if (mapped) { try { WNetCancelConnection2(@"\\" + host + @"\admin$", 0, true); } catch { } }
            }
        }
    }

    // Applying and removing the hardened values. This is the only code that changes a server.
    public static class Harden
    {
        public const string NotFor2025 = "This page uses Microsoft's 2028 tool, so it does not change a 2025 server. Use Explore and customise: tick a category or single checks there.";

        // The selector after -ap / -rp. Microsoft's examples use Audit, LSA, registry, sam and category names such as Printing.
        public static string DefaultSelector(string category)
        {
            if (category == "AuditPolicy") return "Audit";
            if (category == "LSAPolicy") return "LSA";
            if (category == "SAMPolicy") return "SAM";
            return category;
        }
        public static bool ValidSelector(string s) { return !string.IsNullOrEmpty(s) && Regex.IsMatch(s, "^[A-Za-z0-9_]+$"); }
        public static string ApplyArgs(List<string> sel) { return "-ap " + string.Join(",", sel.ToArray()); }
        public static string RestoreArgs(List<string> sel) { return "-rp " + string.Join(",", sel.ToArray()); }
        public static string WhatIfCommand(List<string> sel)
        {
            List<string> q = new List<string>(); foreach (string x in sel) q.Add("'" + x + "'");
            return "Set-MSHardenedPolicy -Category " + string.Join(",", q.ToArray()) + " -WhatIf";
        }
        public const string ListCommand = "Get-MSHardenedPolicyCategories";

        public static string[] Tool(EvalRun r, Account a, string args, Action<string> log)
        {
            if (r.Rules.Length > 0) throw new InvalidOperationException(NotFor2025);
            AppLog.Warn("Harden", r.Server + ": running " + Const.ToolName + " " + args + " (this changes the server)");
            if (r.Local) return LocalRun.Capture(LocalRun.ToolPath, args);
            return RemoteRun.Capture(r.Host, a, "\"%SystemRoot%\\System32\\" + Const.ToolName + "\" " + args, log);
        }
        public static string[] PowerShell(EvalRun r, Account a, string command, Action<string> log)
        {
            string args = "-NoProfile -NonInteractive -Command \"& { " + command + " } *>&1\"";
            AppLog.Info("Harden", r.Server + ": PowerShell " + command);
            if (r.Local) return LocalRun.Capture("powershell.exe", args);
            return RemoteRun.Capture(r.Host, a, "powershell.exe " + args, log);
        }

        public static string Note(CategoryResult c, bool isDc)
        {
            if (!c.Scored) return "Not scored in the last evaluation";
            if (c.Name == "NTLMLess") return "Microsoft has not hardened NTLM blocking yet: applying may change nothing";
            if (isDc && (c.Name == "SAMPolicy" || c.Name == "AuditPolicy" || c.Name == "LSAPolicy")) return "On a DC this comes from domain GPOs: change it there";
            if (c.Passed == c.Total) return "Already at 100%";
            return "";
        }

        // Every apply and restore is written to a log on the Desktop, with the command and the result.
        public static void LogAction(string text)
        {
            AppLog.Warn("Action", text);
            try { File.AppendAllText(Path.Combine(Report.DefaultFolder(), "ADHardenCheck_actions.log"), DateTime.Now.ToString("s", CultureInfo.InvariantCulture) + "  " + text + "\r\n"); }
            catch { }
        }
    }

    public static class Collector
    {
        public static bool IsLocal(string host)
        {
            if (string.IsNullOrEmpty(host) || host == "." || string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
            string me = Environment.MachineName;
            if (string.Equals(host, me, StringComparison.OrdinalIgnoreCase)) return true;
            return host.StartsWith(me + ".", StringComparison.OrdinalIgnoreCase);
        }

        public static EvalRun One(Target t, CollectMode mode, Account a, Action<string> log)
        {
            EvalRun run;
            bool local = t.IsLocal || IsLocal(t.Host);
            DateTime t0 = DateTime.Now;
            AppLog.Info("Collect", t.Host + ": " + (mode == CollectMode.ScoreOnly ? "score only (event log)" : "full evaluation") + (local ? ", on this server" : ", remote"));
            if (mode == CollectMode.ScoreOnly)
            {
                run = EventLogSource.Latest(local ? null : t.Host, a);
                if (local) LocalRun.Facts(run);
                if (run.State == RunState.NotSupported && Evaluator.Supports(run.Product.Length > 0 ? run.Product : t.Os, run.Build.Length > 0 ? run.Build : t.Build)) run.Message = "Score only does not work on Windows Server 2025, because no tool writes a score there. Choose Full evaluation.";
            }
            else
            {
                run = local ? LocalRun.Run() : RemoteRun.Run(t.Host, a, log);
                if (run.State != RunState.Failed && run.State != RunState.NotSupported && run.Rules.Length == 0)
                {
                    // Attach the event the run wrote, when it can be read. This is extra information, never a reason to fail.
                    try
                    {
                        List<EventRow> ev = EventLogSource.Read(local ? null : t.Host, a, 1);
                        if (ev.Count > 0) { run.EventId = ev[0].Id; run.EventText = ev[0].Text; run.EventTime = ev[0].Time; }
                    }
                    catch { }
                }
            }
            run.Host = t.Host; run.Local = local; run.IsDc = local ? LocalRun.IsDomainController() : t.IsDc;
            if (run.Server.Length == 0) run.Server = t.Host;
            if (t.Host.Length > 0 && !local) run.Server = t.Host;
            run.Domain = t.Domain;
            if (run.Build.Length == 0) run.Build = t.Build;
            if (run.Product.Length == 0) run.Product = t.Os;
            AppLog.Write(run.State == RunState.Failed || run.State == RunState.Unverified ? LogLevel.Error : (run.State == RunState.Stopped || run.State == RunState.Partial || run.State == RunState.NotSupported ? LogLevel.Warn : LogLevel.Info), "Collect",
                run.Server + ": " + run.StateText + ", " + run.PercentText + ", categories " + run.ScoredText + ", " + (DateTime.Now - t0).TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture) + " s" + (run.Message.Length > 0 ? " - " + run.Message : ""));
            return run;
        }

        // Runs the selected targets on a few worker threads and reports each result as it arrives.
        public static void Start(List<Target> targets, CollectMode mode, Account a, Action<string> log, Action<Target, EvalRun> done, Action finished)
        {
            Queue<Target> queue = new Queue<Target>(targets);
            int workers = Math.Min(4, Math.Max(1, targets.Count));
            int alive = workers;
            for (int i = 0; i < workers; i++)
            {
                Thread th = new Thread(delegate()
                {
                    while (true)
                    {
                        Target t;
                        lock (queue) { if (queue.Count == 0) break; t = queue.Dequeue(); }
                        EvalRun r;
                        try { if (log != null) log(t.Host + ": collecting"); r = One(t, mode, a, log); }
                        catch (Exception ex) { r = new EvalRun(); r.Server = t.Host; r.State = RunState.Failed; r.Message = ex.Message; AppLog.Error("Collect", t.Host, ex); }
                        done(t, r);
                    }
                    if (Interlocked.Decrement(ref alive) == 0) finished();
                });
                th.IsBackground = true; th.Start();
            }
        }
    }
}
