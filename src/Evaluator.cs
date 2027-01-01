// ADInternals HardenCheck - scores a server that does not have Microsoft's tool, with the app's own rules. Only reads.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace ADHardenCheck
{
    // Everything the rules need from one server.
    public sealed class Readings
    {
        public Dictionary<string, RegValue> Reg = new Dictionary<string, RegValue>(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Rights = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);   // right -> SIDs, comma separated
        public Dictionary<string, string> Audit = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);    // {guid} -> 0 to 3
        public Dictionary<string, long> Accounts = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);     // check name -> value
        public Func<string, bool> FileExists = delegate { return false; };
        public readonly List<string> Problems = new List<string>();
        public readonly Dictionary<string, string> Unread = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);   // rule -> why there is no value
        public bool Denied;      // at least one value needs more rights
        public static string Key(Rule r) { return r.Category + "|" + r.Name; }
        public bool Has(Rule r)
        {
            if (Unread.ContainsKey(Key(r))) return false;
            return r.Category == "AuditPolicy" ? Audit.ContainsKey(r.Guid) : r.Category == "SAMPolicy" ? Accounts.ContainsKey(r.Name) : r.Category == "LSAPolicy" ? Rights.ContainsKey(r.Name) : Reg.ContainsKey(r.Name);
        }
        public string Why(Rule r) { string s; return Unread.TryGetValue(Key(r), out s) ? s : "no value was returned"; }
    }

    public static class Evaluator
    {
        public static bool Supports(string product, string build)
        {
            return (build ?? "").Split('.')[0] == Rules2025.Build.ToString(CultureInfo.InvariantCulture) && (product ?? "").IndexOf("Server", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        // ---- rules ----
        public static bool Pass(Rule r, Readings x, List<string> paths)
        {
            if (r.Category == "AuditPolicy") return Number(r, long.Parse(x.Audit[r.Guid], CultureInfo.InvariantCulture));
            if (r.Category == "SAMPolicy") return Number(r, x.Accounts[r.Name]);
            if (r.Category == "LSAPolicy")
            {
                List<string> have = Sids(x.Rights[r.Name]); if (have.Count != r.Values.Length) return false;
                foreach (string s in r.Values) if (!have.Contains(s)) return false; return true;
            }
            RegValue v = x.Reg[r.Name];
            if (r.Type == "DWORD") return v.Exists && v.Type == "DWord" && Number(r, Reg.ParseDword(v.Data));
            if (v.Exists && v.Type != "String" && v.Type != "ExpandString") return false;
            string t = v.Exists ? Text(v) : null;
            switch (r.Op)
            {
                case "text": return t != null && t.Trim().Length > 0;
                case "logfile":
                    if (string.IsNullOrEmpty(t) || !x.FileExists(t) || paths.Exists(delegate(string p) { return string.Equals(p, t, StringComparison.OrdinalIgnoreCase); })) return false;
                    paths.Add(t); return true;
                case "=": case "in":
                    foreach (string e in r.Values) if (e == Rules2025.None ? t == null : string.Equals(e, t, StringComparison.OrdinalIgnoreCase)) return true;
                    return false;
            }
            throw new InvalidOperationException("Unknown comparison '" + r.Op + "' for " + r.Name);
        }
        static bool Number(Rule r, long v)
        {
            long[] e = Array.ConvertAll<string, long>(r.Values, delegate(string s) { return long.Parse(s, CultureInfo.InvariantCulture); });
            switch (r.Op)
            {
                case "=": case "in": return Array.IndexOf(e, v) >= 0;
                case "min": return v >= e[0];
                case "range": return v >= e[0] && v <= e[1];
            }
            throw new InvalidOperationException("Unknown comparison '" + r.Op + "' for " + r.Name);
        }
        // A text ends at the first null character. Windows stores an empty logon banner as one null character.
        static string Text(RegValue v) { int p = v.Data.IndexOf('\0'); return p < 0 ? v.Data : v.Data.Substring(0, p); }
        static List<string> Sids(string s) { return new List<string>(s.Split(new char[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries)); }

        static string Shown(Rule r, Readings x)
        {
            if (r.Category == "AuditPolicy") return "[AuditingInformation: 0x" + x.Audit[r.Guid] + "]";
            if (r.Category == "SAMPolicy") { long v = x.Accounts[r.Name]; return "[value: " + (r.Name.StartsWith("Allow", StringComparison.Ordinal) || r.Name.StartsWith("Password must", StringComparison.Ordinal) ? (v != 0 ? "TRUE" : "FALSE") : v < 0 ? "until an administrator unlocks it" : v.ToString(CultureInfo.InvariantCulture)) + "]"; }
            if (r.Category == "LSAPolicy") { List<string> s = Sids(x.Rights[r.Name]); return s.Count == 0 ? "[Count: 0] [SID: NONE]" : "[Count: " + s.Count + "] [SId: " + string.Join(", ", s.ToArray()) + "]"; }
            RegValue g = x.Reg[r.Name]; if (!g.Exists) return "[Value: <UNDEFINED>]";
            switch (g.Type)
            {
                case "DWord": return "[Type: REG_DWORD][Value: " + Reg.ParseDword(g.Data).ToString(CultureInfo.InvariantCulture) + "]";
                case "String": case "ExpandString": return "[Type: REG_SZ][Value: " + Text(g) + "]";
                default: return "[Type: " + (g.Type == "MultiString" ? "REG_MULTI_SZ" : g.Type == "QWord" ? "REG_QWORD" : "REG_BINARY") + "][Value: " + g.Data + "]";
            }
        }

        // The result is written in the layout of Microsoft's tool, so that the same parser reads it, checks the totals and can open it again.
        public static string[] Write(Readings x)
        {
            List<string> o = new List<string>(), sum = new List<string>(), paths = new List<string>();
            o.Add(Rules2025.Title + " - evaluated by the app, not by " + Const.ToolName); foreach (string s in Rules2025.LeftOut) o.Add("Left out, not in Windows Server 2025: " + s); o.Add("");
            List<Rule> all = Rules2025.All; int pass = 0, got = 0, i = 0;
            while (i < all.Count)
            {
                string cat = all[i].Category; int p = 0, n = 0, no = 0; ulong mask = 0; o.Add("\t\t\t" + cat);
                for (; i < all.Count && all[i].Category == cat; i++, n++)
                {
                    if (!x.Has(all[i])) { no++; o.Add("\t\t\t\t" + all[i].Name); o.Add("\t\t\t\t\tNOT READ: " + x.Why(all[i])); continue; }
                    if (Pass(all[i], x, paths)) { mask |= 1UL << n; p++; }
                    o.Add("\t\t\t\t" + all[i].Name); o.Add("\t\t\t\t\t" + Shown(all[i], x) + "[BitMask: 0x" + mask.ToString("x", CultureInfo.InvariantCulture) + "]");
                }
                string score = no > 0 ? cat + " not scored: " + (n - no) + " of " + n + " checks could be read" : cat + " Score: " + EvalRun.Truncated(p, n) + "\t[ " + p + " / " + n + " ]"; got += n - no; o.Add("\t\t\t" + score); o.Add(""); sum.Add("\t" + score); pass += p;
            }
            o.Add("Summary"); o.Add(""); o.AddRange(sum); o.Add(""); o.Add(got < all.Count ? "\tNo overall score: " + got + " of " + all.Count + " checks could be read, " + pass + " of them pass" : "\tOverall Score: " + EvalRun.Truncated(pass, all.Count) + "\t[ " + pass + " / " + all.Count + " ]");
            return string.Join("\n", o.ToArray()).Replace("\r\n", "\n").Split('\n');
        }

        // ---- reading ----
        public static EvalRun Run(EvalRun facts, string host, Account a, Action<string> log)
        {
            if (log != null) log(facts.Server + ": Windows Server 2025, reading the values for " + Rules2025.Title);
            return Result(facts, Read(host, a, log), string.IsNullOrEmpty(host));
        }
        public static EvalRun Result(EvalRun facts, Readings x, bool here)
        {
            EvalRun run; int got = 0; foreach (Rule r in Rules2025.All) if (x.Has(r)) got++;
            if (got == 0 || (x.Problems.Count > 0 && got == Rules2025.All.Count))
            {
                run = new EvalRun(); run.Server = facts.Server; run.Source = facts.Source; run.State = RunState.Failed; run.Rules = Rules2025.Title;
                run.Message = "No score, because the values could not be read. " + string.Join(" ", x.Problems.ToArray()) + (here ? " " + LocalRun.NoUac : " This needs administrator rights on the server.");
            }
            else
            {
                // Values that are missing are marked. They never count as passed or failed, and there is no score.
                run = Parser.Parse(Write(x), facts.Server, facts.Source);
                if (run.State == RunState.Partial) run.Message += (x.Denied ? " They need administrator rights" + (here ? ". " + LocalRun.NoUac : " on the server.") : "") + (x.Problems.Count > 0 ? " " + string.Join(" ", x.Problems.ToArray()) : "");
            }
            run.Product = facts.Product; run.Build = facts.Build; run.InstallType = facts.InstallType; return run;
        }

        // host null or empty = this server
        public static Readings Read(string host, Account a, Action<string> log)
        {
            Readings x = new Readings(); bool here = string.IsNullOrEmpty(host), session = false; List<Rule> all = Rules2025.All;
            try
            {
                Part(x, here, "Connection", null, delegate { session = !here && RemoteRun.OpenSession(host, a); }); if (x.Problems.Count > 0) return x;
                Part(x, here, "Registry", delegate(Rule r) { return r.Type.Length > 0; }, delegate
                {
                    List<string> p = new List<string>(); foreach (Rule r in all) if (r.Type.Length > 0) p.Add(r.Name); x.Reg = Reg.ReadMany(host, a, p, delegate(string n, Exception ex)
                    {
                        AppLog.Warn("Rules", n + ": " + ex.Message); foreach (Rule r in all) if (r.Type.Length > 0 && string.Equals(r.Name, n, StringComparison.OrdinalIgnoreCase)) Mark(x, here, r, ex);
                    });
                    if (here) foreach (RegValue v in x.Reg.Values) if (v.Type == "ExpandString") v.Data = Environment.ExpandEnvironmentVariables(v.Data);
                    Dictionary<string, bool> files = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                    foreach (Rule r in all)
                    {
                        RegValue g; if (r.Op != "logfile" || !x.Reg.TryGetValue(r.Name, out g) || g.Data.Length == 0) continue;
                        try { if (!files.ContainsKey(g.Data)) files[g.Data] = here ? Exists(g.Data) : RemoteRun.FileExists(host, a, g.Data); } catch (UnauthorizedAccessException ex) { Mark(x, here, r, ex); }
                    }
                    x.FileExists = delegate(string f) { bool b; return files.TryGetValue(f, out b) && b; };
                });
                Part(x, here, "User rights", delegate(Rule r) { return r.Category == "LSAPolicy"; }, delegate { using (LsaPolicy l = new LsaPolicy(host)) foreach (Rule r in all) if (r.Category == "LSAPolicy") x.Rights[r.Name] = l.Holders(r.Name); });
                Part(x, here, "Password and lockout policy", delegate(Rule r) { return r.Category == "SAMPolicy"; }, delegate { x.Accounts = SamPolicy.Read(host); });
                Part(x, here, "Audit policy", delegate(Rule r) { return r.Category == "AuditPolicy"; }, delegate
                {
                    Dictionary<string, string> v = DcReader.Audit(here ? "" : host, a, log); string s;
                    foreach (Rule r in all) if (r.Category == "AuditPolicy") { if (!v.TryGetValue("audit:" + r.Guid, out s)) throw new InvalidOperationException("the server did not report " + r.Name); x.Audit[r.Guid] = s; }
                });
            }
            finally { if (session) RemoteRun.CloseSession(host); }
            return x;
        }
        // of = the rules that this part reads. When it fails, those without a value are marked, and the other parts go on.
        static void Part(Readings x, bool here, string name, Predicate<Rule> of, Action read)
        {
            try { read(); }
            catch (Exception ex)
            {
                if (Denied(ex)) AppLog.Warn("Rules", name + ": " + ex.Message); else AppLog.Error("Rules", name, ex);
                if (of == null || !Denied(ex)) x.Problems.Add(name + ": " + ex.Message.Trim().TrimEnd('.') + ".");
                if (of != null) foreach (Rule r in Rules2025.All) if (of(r) && !x.Has(r) && !x.Unread.ContainsKey(Readings.Key(r))) Mark(x, here, r, ex);
            }
        }
        static void Mark(Readings x, bool here, Rule r, Exception ex)
        {
            bool no = Denied(ex); x.Denied |= no; x.Unread[Readings.Key(r)] = no ? (here ? "needs elevation" : "access denied") : Regex.Replace(ex.Message, @"\s+", " ").Trim();
        }
        // Windows refused it, in contrast to a value that is missing or a connection that failed. Error numbers, because the text depends on the language.
        public static bool Denied(Exception ex)
        {
            for (Exception e = ex; e != null; e = e.InnerException)
            {
                System.ComponentModel.Win32Exception w = e as System.ComponentModel.Win32Exception;
                if (e is UnauthorizedAccessException || e is System.Security.SecurityException || (w != null && (w.NativeErrorCode == 5 || w.NativeErrorCode == 1314))) return true;
                if (e.Message.Contains("(access denied)") || e.Message.Contains("0x00000522") || e.Message.Contains("0x00000005")) return true;
            }
            return false;
        }
        // File.Exists says "no" also when Windows refuses the answer. That would count as a failed check.
        static bool Exists(string f)
        {
            try { return (File.GetAttributes(f) & FileAttributes.Directory) == 0; } catch (UnauthorizedAccessException) { throw; } catch { return false; }
        }
    }

    // Password and lockout values of the server's account domain: on a DC the domain policy, otherwise the local one.
    public static class SamPolicy
    {
        [DllImport("samlib.dll")] static extern uint SamConnect(IntPtr server, out IntPtr h, uint access, IntPtr attributes);
        [DllImport("samlib.dll")] static extern uint SamOpenDomain(IntPtr server, uint access, byte[] sid, out IntPtr h);
        [DllImport("samlib.dll")] static extern uint SamQueryInformationDomain(IntPtr domain, int what, out IntPtr buffer);
        [DllImport("samlib.dll")] static extern uint SamFreeMemory(IntPtr p);
        [DllImport("samlib.dll")] static extern uint SamCloseHandle(IntPtr h);
        const uint ConnectAndLookup = 0x21, ReadPasswordParameters = 1; const int Password = 1, Lockout = 12;

        public static Dictionary<string, long> Read(string host)
        {
            SecurityIdentifier sid; using (LsaPolicy l = new LsaPolicy(host)) sid = l.AccountDomain(); byte[] raw = new byte[sid.BinaryLength]; sid.GetBinaryForm(raw, 0);
            IntPtr server = IntPtr.Zero, domain = IntPtr.Zero, pw = IntPtr.Zero, lo = IntPtr.Zero;
            try
            {
                LsaPolicy.WithName(host, delegate(IntPtr name) { LsaPolicy.Check(SamConnect(name, out server, ConnectAndLookup, IntPtr.Zero), "The account database could not be opened"); });
                LsaPolicy.Check(SamOpenDomain(server, ReadPasswordParameters, raw, out domain), "The account domain could not be opened");
                LsaPolicy.Check(SamQueryInformationDomain(domain, Password, out pw), "The password policy could not be read"); LsaPolicy.Check(SamQueryInformationDomain(domain, Lockout, out lo), "The lockout policy could not be read");
                int flags = Marshal.ReadInt32(pw, 4); Dictionary<string, long> d = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
                d["Minimum password length"] = (ushort)Marshal.ReadInt16(pw, 0); d["Enforce password history"] = (ushort)Marshal.ReadInt16(pw, 2);
                d["Password must meet complexity requirements"] = flags & 1; d["Allow Administrator lockout"] = (flags & 8) != 0 ? 1 : 0;
                d["Account lockout duration"] = Minutes(Marshal.ReadInt64(lo, 0)); d["Account lockout reset"] = Minutes(Marshal.ReadInt64(lo, 8)); d["Account lockout threshold"] = (ushort)Marshal.ReadInt16(lo, 16);
                return d;
            }
            finally { if (pw != IntPtr.Zero) SamFreeMemory(pw); if (lo != IntPtr.Zero) SamFreeMemory(lo); if (domain != IntPtr.Zero) SamCloseHandle(domain); if (server != IntPtr.Zero) SamCloseHandle(server); }
        }
        // Negative 100 ns steps; the smallest number means "until an administrator unlocks it".
        public static long Minutes(long v) { return v == long.MinValue ? -1 : -v / 600000000L; }
    }
}
