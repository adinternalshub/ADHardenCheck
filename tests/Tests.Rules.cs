// The app's own 2025 rules against two real runs of Microsoft's tool: sample-2025.txt (Windows Server 2025, 23/237) and sample-complete.txt (2028, 35/237).
using System;
using System.Collections.Generic;
using System.IO;
using ADHardenCheck;

static partial class Tests
{
    // What a server must hold to give this output. Only the existence of a firewall log file is not printed by the tool.
    static Readings From(EvalRun r, bool logFile)
    {
        Readings x = new Readings(); x.FileExists = delegate { return logFile; };
        foreach (Rule u in Rules2025.All)
        {
            CheckResult k = new List<CheckResult>(r.AllChecks).Find(delegate(CheckResult c) { return c.Category == u.Category && string.Equals(c.Name, u.Name, StringComparison.OrdinalIgnoreCase); });
            if (k == null) { x.Problems.Add(u.Name); continue; }
            string v = k.Current;
            if (u.Category == "AuditPolicy") x.Audit[u.Guid] = v.Substring(v.Length - 1);
            else if (u.Category == "LSAPolicy") { int p = v.IndexOf("S-1-"); x.Rights[u.Name] = p < 0 ? "" : v.Substring(p); }
            else if (u.Category == "SAMPolicy") { v = v.Replace("value: ", ""); x.Accounts[u.Name] = v == "TRUE" ? 1 : v == "FALSE" ? 0 : long.Parse(v); }
            else { RegValue g = new RegValue(); g.Exists = k.IsSet; g.Type = k.Type == "REG_DWORD" ? "DWord" : "String"; g.Data = k.IsSet ? (k.Exact ?? k.Current) : ""; x.Reg[u.Name] = g; }
        }
        return x;
    }
    static int Different(EvalRun tool, EvalRun own, string but)
    {
        int n = 0;
        foreach (CheckResult k in own.AllChecks)
        {
            CheckResult t = new List<CheckResult>(tool.AllChecks).Find(delegate(CheckResult c) { return c.Category == k.Category && c.Name == k.Name; });
            if (t != null && t.State == k.State && t.Current == k.Current) continue; if (but != null && k.Name.EndsWith(but)) continue; n++; Console.WriteLine("      " + k.Name + ": tool " + (t == null ? "none" : t.State + " " + t.Current) + ", app " + k.State + " " + k.Current);
        }
        return n;
    }
    static EvalRun Own(Readings x) { return Parser.Parse(Evaluator.Write(x), "TEST", "Live run"); }
    static Rule Make(string type, string op, params string[] v) { Rule r = new Rule(); r.Category = "X"; r.Name = "N"; r.Type = type; r.Op = op; r.Values = v; return r; }
    static bool Ok(Rule r, string type, string data) { Readings x = new Readings(); RegValue g = new RegValue(); g.Exists = type != null; g.Type = type ?? ""; g.Data = data ?? ""; x.Reg["N"] = g; return Evaluator.Pass(r, x, new List<string>()); }

    // Without elevation on the server itself Windows refuses some values. The others are shown, and there is no score.
    static void PartialTests(EvalRun tool)
    {
        EvalRun facts = new EvalRun(); facts.Server = "DC25"; facts.Source = "Live run"; facts.Product = "Windows Server 2025 Datacenter"; facts.Build = "26100.1"; EvalRun full = Evaluator.Result(facts, From(tool, false), true);
        Readings x = From(tool, false); x.Denied = true; string reg = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast"; x.Reg.Remove(reg); x.Unread["Networking|" + reg] = "needs elevation";
        foreach (Rule u in Rules2025.All) if (u.Category == "AuditPolicy" || u.Category == "LSAPolicy") x.Unread[Readings.Key(u)] = "needs elevation"; x.Audit.Clear(); x.Rights.Clear();
        EvalRun p = Evaluator.Result(facts, x, true); int pass = 0; foreach (CheckResult k in full.AllChecks) if (k.State == CheckState.Pass && k.Category != "AuditPolicy" && k.Category != "LSAPolicy" && k.Name != reg) pass++;
        Check(p.State == RunState.Partial && !p.HasOverall && p.PercentText == "No score" && p.ReadChecks == 231 - 31 && p.ReadPass == pass, "partial: 200 of 231 read, no score: " + p.Message);
        Check(p.Message.Contains("not a score") && p.Message.Contains("One domain controller") && p.StateText == "Partial, not a score", "partial says what to do");
        CategoryResult au = p.Categories.Find(delegate(CategoryResult c) { return c.Name == "AuditPolicy"; }), ne = p.Categories.Find(delegate(CategoryResult c) { return c.Name == "Networking"; }), un = p.Categories.Find(delegate(CategoryResult c) { return c.Name == "UserAccountControl"; });
        Check(!au.Scored && au.NoScoreText == "Not read" && !ne.Scored && ne.NoScoreText == (ne.Total - 1) + " of " + ne.Total + " read" && un.Scored, "only complete categories have a score: " + ne.NoScoreText);
        // Every check that was read has the same result as in the full evaluation
        int other = 0, marked = 0; foreach (CheckResult k in p.AllChecks) { if (k.State == CheckState.NotRead) { marked++; if (k.Current != "needs elevation" || k.IsSet) other++; continue; } CheckResult f = new List<CheckResult>(full.AllChecks).Find(delegate(CheckResult c) { return c.Category == k.Category && c.Name == k.Name; }); if (f.State != k.State || f.Current != k.Current) other++; }
        Check(other == 0 && marked == 31, "31 marked, the others as in the full evaluation: " + other + "/" + marked);
        EvalRun again = Parse(p.RawOutput); Check(again.State == RunState.Partial && again.ReadChecks == 200 && again.ReadPass == pass, "a saved partial result opens as partial");
        Check(Parse(p.RawOutput.Replace("200 of 231 checks could be read", "201 of 231 checks could be read")).State == RunState.Unverified, "wrong totals in a partial result are found");
        Check(Parse(p.RawOutput.Replace("NOT READ: needs elevation", "[AuditingInformation: 0x0][BitMask: 0x0]")).State == RunState.Unverified, "a read check in a category without a score is found");
        bool no = false; try { Baseline.Capture(p); } catch (InvalidOperationException) { no = true; } Check(no, "no baseline from a partial result"); Check(!ScoreShot.From(p).Has, "a partial result is no score in the validation");
        int points = History.Points.Count; History.Add(p); Check(History.Points.Count == points, "a partial result is not in the trend");
        string html = Report.Html(new List<EvalRun> { p }), csv = Report.Csv(new List<EvalRun> { p }); Check(html.Contains(">Not read<") && html.Contains("or could not be read") && !html.Contains(">NotRead<") && csv.Contains("\"Not read\""), "reports say Not read");
        // Another reason than missing rights, and nothing read at all
        x = From(tool, false); x.Accounts.Clear(); x.Problems.Add("Password and lockout policy: time-out."); p = Evaluator.Result(facts, x, false); Check(p.State == RunState.Partial && p.Message.Contains("time-out") && !p.Message.Contains("administrator rights"), "another reason is named: " + p.Message);
        x = new Readings(); x.Problems.Add("Connection: refused."); p = Evaluator.Result(facts, x, false); Check(p.State == RunState.Failed && p.Message.Contains("refused"), "nothing read: not collected");
        // Refused is not the same as missing
        Check(Evaluator.Denied(new System.Security.SecurityException()) && Evaluator.Denied(new UnauthorizedAccessException()) && Evaluator.Denied(new InvalidOperationException("x", new System.ComponentModel.Win32Exception(5))) && Evaluator.Denied(new InvalidOperationException("Error 0x00000522 occurred:")) && Evaluator.Denied(new InvalidOperationException("Reading HKLM\\X returned 5 (access denied).")), "refused by Windows");
        Check(!Evaluator.Denied(new InvalidOperationException("x", new System.ComponentModel.Win32Exception(1722))) && !Evaluator.Denied(new TimeoutException()), "not refused by Windows");
    }

    // Enabling settings on Windows Server 2025, and a baseline and GPOs from the result
    static void HardenTests(EvalRun tool, EvalRun t28, string folder)
    {
        EvalRun facts = new EvalRun(); facts.Server = "DC25"; facts.Source = "Live run"; facts.Product = "Windows Server 2025 Datacenter"; facts.Build = "26100.1"; EvalRun own = Evaluator.Result(facts, From(tool, false), true);
        // Write every value the app would write into the readings of the real server. Each of these checks must pass then.
        Readings x = From(tool, false); int written = 0; List<string> not = new List<string>();
        foreach (Rule u in Rules2025.All)
        {
            CheckResult k = new List<CheckResult>(own.AllChecks).Find(delegate(CheckResult c) { return c.Category == u.Category && c.Name == u.Name; }); CheckInfo i = Rules2025.Info(own, k);
            Check(i.Kind == (u.Category == "AuditPolicy" ? CheckKind.Audit : u.Category == "LSAPolicy" ? CheckKind.UserRight : u.Category == "SAMPolicy" ? CheckKind.Sam : CheckKind.Registry), "kind of " + u.Name);
            Check((i.Target.Length == 0) == (u.Reason.Length > 0), "a value to write, or a reason: " + u.Name); if (i.Target.Length == 0) { not.Add(u.Name); continue; } written++;
            if (i.Kind == CheckKind.Audit) x.Audit[u.Guid] = i.Target == "Success and Failure" ? "3" : i.Target == "Failure" ? "2" : "1";
            else if (i.Kind == CheckKind.UserRight) { string inf = Changes.UserRightInf(u.Name, i.Target); x.Rights[u.Name] = inf.Substring(inf.IndexOf(u.Name + " = ") + u.Name.Length + 3).Trim().Replace("*", ""); }
            else { RegValue g = new RegValue(); g.Exists = true; g.Type = i.ValueType == "SZ" ? "String" : "DWord"; g.Data = i.Target; x.Reg[u.Name] = g; }
        }
        Check(written == 188 && not.Count == 43, "188 values can be written, 43 not (30 firewall, 7 accounts, 4 retention, 2 banner): " + written + "/" + not.Count);
        EvalRun after = Evaluator.Result(facts, x, true); int missed = 0; foreach (CheckResult k in after.AllChecks) if (k.State != CheckState.Pass && !not.Contains(k.Name)) { missed++; Console.WriteLine("      " + k.Name + " " + k.Current); }
        Check(missed == 0 && after.OverallPass == 188 + 4 + 3 + 2, "every written value passes afterwards: " + after.OverallPass);

        // An audit setting keeps what is audited now
        Rule a = Rules2025.Find("AuditPolicy", "Account Lockout"); Check(a.Target("AuditingInformation: 0x1") == "Success and Failure" && a.Target("AuditingInformation: 0x0") == "Failure" && a.Target("AuditingInformation: 0x3") == "Success and Failure", "audit target keeps Success");
        // The same values that Microsoft's tool wrote on the real server
        EvalRun hard = Parse(File.ReadAllText(Path.Combine(folder, "sample-2025-hardened.txt"))); Check(hard.Rules.Length > 0 && hard.State == RunState.Complete && hard.OverallPass == 60 && hard.OverallTotal == 231, "hardened 2025 sample: 60 of 231  " + hard.Message);
        int other = 0; foreach (CheckResult k in after.AllChecks) if (k.Category == "AuditPolicy") { CheckResult h = new List<CheckResult>(hard.AllChecks).Find(delegate(CheckResult c) { return c.Category == k.Category && c.Name == k.Name; }); if (h.Current != k.Current) other++; } Check(other == 0, "audit values are the ones Microsoft's tool wrote");
        Check(Different(hard, Evaluator.Result(facts, From(hard, false), true), null) == 0, "hardened 2025 sample: read back without a difference");

        // Undo of a user right writes accounts, not the text of the evaluation
        Check(Changes.Members("Count: 2; SId: S-1-5-19, S-1-5-20") == "S-1-5-19, S-1-5-20" && Changes.Members("Count: 0; SID: NONE") == "(no one)", "members before the change");
        Check(Changes.UserRightInf("SeX", Changes.Members("Count: 2; SId: S-1-5-19, S-1-5-20")).Contains("SeX = *S-1-5-19,*S-1-5-20\r\n") && Changes.UserRightInf("SeX", Changes.Members("Count: 0; SID: NONE")).Contains("SeX = \r\n"), "undo of a user right");
        // A registry name that ends like an audit setting
        foreach (CheckResult k in t28.AllChecks) if (k.Name.IndexOf('\\') > 0) Check(Catalog.Find(k.Category, k.Name).Kind == CheckKind.Registry, "a registry path is a registry check: " + k.Name);
        Check(Catalog.Find("InteractiveLogonAndLockScreen", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA").Target == "1" && Catalog.Find("AuditPolicy", "Logon").Kind == CheckKind.Audit, "known names are still found");

        // Baseline
        Baseline b = Baseline.Capture(hard); Check(b.Items.Count == 60, "baseline of the hardened 2025 server: " + b.Items.Count);
        hard.Build = "26100.1"; b = Baseline.Capture(hard); Check(b.Is2025 && b.Items.FindAll(delegate(BaselineItem i) { return i.Kind == CheckKind.Audit && i.Include; }).Count == 17 && b.Items.FindAll(delegate(BaselineItem i) { return i.Kind == CheckKind.UserRight && i.Include; }).Count == 13, "17 audit settings and 13 user rights are ticked");
        after.Build = "26100.1"; b = Baseline.Capture(after); List<BaselineItem> un = b.Items.FindAll(delegate(BaselineItem i) { Rule u = Rules2025.Find(i.Category, i.Name); return u.Unconfirmed; });
        Check(un.Count == 8 && un.TrueForAll(delegate(BaselineItem i) { return !i.Include && i.Note.StartsWith("No proof"); }), "the 8 unconfirmed settings are not ticked");
        foreach (string s in Rules2025.LeftOut) Check(b.Items.Find(delegate(BaselineItem i) { return i.Name == s; }) == null, "never in a 2025 baseline: " + s);
        string file = Path.GetTempFileName(); try { un[0].Include = true; b.Save(file); Baseline c = Baseline.Load(file); BaselineItem n = c.Items.Find(delegate(BaselineItem i) { return i.Name == un[0].Name; }); Check(c.Included == b.Included && n.Include && n.Note.StartsWith("No proof"), "a saved 2025 baseline keeps the ticks and the note"); } finally { File.Delete(file); } un[0].Include = false;
        // GPOs: no proof yet for the risky areas, so these stay out
        List<string> dcs = new List<string> { "dc1" }; GpoSet set = GpoPlanner.Build("x.test", "", Baseline.Capture(hard), dcs, new List<DcFacts>(), false); GpoPlan au = set.Gpos.Find(delegate(GpoPlan p) { return p.Area == "Audit"; }), ur = set.Gpos.Find(delegate(GpoPlan p) { return p.Area == "UserRights"; });
        Check(au.Settings.Count == 17 && ur.Settings.Count == 13, "GPO plan from the 2025 baseline: " + au.Settings.Count + " audit, " + ur.Settings.Count + " rights");
        Dictionary<string, string> v = new Dictionary<string, string>(); v["dc1"] = "26100.1"; v["dc2"] = ""; Check(GpoPlanner.VersionWarning(b, v) == "" && GpoPlanner.VersionWarning(null, v) == "", "one version: no warning"); v["dc3"] = "29716"; Check(GpoPlanner.VersionWarning(b, v).Contains("dc3 (29716)") && !GpoPlanner.VersionWarning(b, v).Contains("dc1"), "mixed versions: warning");
        // Start with another smart card
        string cmd = LocalRun.SmartCardStart(@"C:\My Tools\ADHardenCheck.exe").Arguments; Check(cmd.Contains("/smartcard \"\\\"C:\\My Tools\\ADHardenCheck.exe\\\"\""), "smart card start: " + cmd); Check(LocalRun.SmartCardStart(@"C:\A&B\x.exe").FileName.EndsWith("runas.exe"), "a path with & does not go through cmd");
    }

    static void RulesTests(string raw, string folder)
    {
        // The table
        Check(Rules2025.All.Count == 231 && Rules2025.LeftOut.Length == 6 && Rules2025.UnconfirmedCount == 8, "231 rules, 6 left out, 8 not confirmed");
        Dictionary<string, bool> names = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase); foreach (Rule u in Rules2025.All) names[u.Category + "|" + u.Name] = true;
        Check(names.Count == 231, "every rule exists once"); foreach (string s in Rules2025.LeftOut) Check(Rules2025.All.Find(delegate(Rule u) { return u.Name == s; }) == null, "left out: " + s);

        // Same result as Microsoft's tool on the same server
        EvalRun tool = Parse(File.ReadAllText(Path.Combine(folder, "sample-2025.txt")));
        Check(tool.State == RunState.Complete && tool.PercentText == "9.70%" && tool.OverallPass == 23 && tool.OverallTotal == 237 && tool.Rules == "", "2025 sample: 23/237 by Microsoft's tool  " + tool.Message);
        Readings x = From(tool, false); Check(x.Problems.Count == 0, "every rule is in the 2025 sample  " + string.Join(", ", x.Problems.ToArray()));
        EvalRun own = Own(x);
        Check(Different(tool, own, null) == 0, "2025: no check differs from Microsoft's tool");
        Check(own.State == RunState.Complete && own.OverallPass == 23 && own.OverallTotal == 231 && own.PercentText == "9.95%" && own.Categories.Count == tool.Categories.Count, "2025: 23 of 231 = 9.95%  " + own.OverallPass + "/" + own.OverallTotal + " " + own.PercentText + " " + own.Message);
        foreach (string s in Rules2025.LeftOut) { CheckResult k = new List<CheckResult>(tool.AllChecks).Find(delegate(CheckResult c) { return c.Name == s; }); Check(k != null && k.State == CheckState.Fail, "left out, and not passed in the sample: " + s); }
        for (int i = 0; i < own.Categories.Count; i++) Check(own.Categories[i].Name == tool.Categories[i].Name, "same order of categories: " + own.Categories[i].Name);
        EvalRun t28 = Parse(raw); Check(Different(t28, Own(From(t28, false)), null) == 0, "2028 sample: no check differs from Microsoft's tool");

        // The result is marked, explains itself and can be opened again
        Check(own.Rules == Rules2025.Title && own.RulesNote.Contains("do not compare") && own.SelfCheck.Contains("add up"), "own result names its rules");
        EvalRun again = Parser.Parse(Lines(own.RawOutput), "TEST", "Saved output"); Check(again.Rules == own.Rules && again.PercentText == own.PercentText && again.State == RunState.Complete, "own result can be saved and opened");
        bool no = false;

        // One changed value changes one check
        x = From(tool, false); x.Audit[Rules2025.Find("AuditPolicy", "Credential Validation").Guid] = "3"; x.Accounts["Minimum password length"] = 14; own = Own(x);
        Check(Find(own, "Credential Validation").State == CheckState.Pass && Find(own, "Minimum password length").State == CheckState.Pass, "a corrected value passes");

        // Comparisons
        Rule d = Make("DWORD", "=", "1"); Check(Ok(d, "DWord", "1") && !Ok(d, "DWord", "2") && !Ok(d, "String", "1") && !Ok(d, null, null), "number: value, type and missing");
        Check(Ok(Make("DWORD", "=", "4294967295"), "DWord", "-1") == (Reg.ParseDword("-1") == 4294967295), "number above 2 billion");
        d = Make("DWORD", "min", "5"); Check(Ok(d, "DWord", "5") && Ok(d, "DWord", "6") && !Ok(d, "DWord", "4"), "at least"); d = Make("DWORD", "range", "1", "900"); Check(Ok(d, "DWord", "1") && Ok(d, "DWord", "900") && !Ok(d, "DWord", "0") && !Ok(d, "DWord", "901"), "range");
        d = Make("DWORD", "in", "2", "3"); Check(Ok(d, "DWord", "3") && !Ok(d, "DWord", "1"), "one of");
        Rule s1 = Make("SZ", "=", "Block"); Check(Ok(s1, "String", "block") && !Ok(s1, "String", "Warn") && !Ok(s1, null, null) && !Ok(s1, "DWord", "1"), "text"); s1 = Make("SZ", "=", Rules2025.None); Check(Ok(s1, null, null) && !Ok(s1, "String", "0"), "text that must be missing");
        s1 = Make("SZ", "text"); Check(Ok(s1, "String", "x") && !Ok(s1, "String", "  ") && !Ok(s1, "String", "") && !Ok(s1, null, null), "any text"); Check(!Ok(s1, "String", "\0") && !Ok(s1, "String", "\0x"), "Windows stores an empty banner as one null character: not a text");
        List<string> used = new List<string>(); Readings f = new Readings(); f.FileExists = delegate { return true; }; RegValue p1 = new RegValue(); p1.Exists = true; p1.Type = "ExpandString"; p1.Data = @"C:\a.log"; f.Reg["N"] = p1; Rule lf = Make("EXPAND_SZ", "logfile");
        Check(Evaluator.Pass(lf, f, used) && !Evaluator.Pass(lf, f, used), "a firewall log file counts for one profile only"); f.FileExists = delegate { return false; }; Check(!Evaluator.Pass(lf, f, new List<string>()), "a firewall log file must exist");

        // Accounts: the same set, in any order
        Rule ac = new Rule(); ac.Category = "LSAPolicy"; ac.Name = "SeTest"; ac.Op = "accounts"; ac.Values = new string[] { "S-1-5-19", "S-1-5-20" }; Readings y = new Readings();
        y.Rights["SeTest"] = "S-1-5-20,S-1-5-19"; Check(Evaluator.Pass(ac, y, null), "accounts in any order"); y.Rights["SeTest"] = "S-1-5-19"; Check(!Evaluator.Pass(ac, y, null), "an account is missing"); y.Rights["SeTest"] = "S-1-5-19,S-1-5-20,S-1-5-32-544"; Check(!Evaluator.Pass(ac, y, null), "one account too many");
        ac.Values = new string[0]; y.Rights["SeTest"] = ""; Check(Evaluator.Pass(ac, y, null) && ac.Expected.Length > 8, "no account at all");

        // A banner with line breaks must not break the result
        x = From(tool, false); RegValue b = new RegValue(); b.Exists = true; b.Type = "String"; b.Data = "WARNING\r\n\r\nAuthorised users only."; foreach (Rule u in Rules2025.All) if (u.Name.EndsWith("LegalNoticeText")) x.Reg[u.Name] = b;
        own = Own(x); Check(own.State == RunState.Complete && Find(own, "LegalNoticeText").State == CheckState.Pass, "banner with line breaks: " + own.Message);

        // Lockout times
        Check(SamPolicy.Minutes(-18000000000) == 30 && SamPolicy.Minutes(0) == 0 && SamPolicy.Minutes(long.MinValue) == -1, "minutes");

        // Which servers
        Check(Evaluator.Supports("Windows Server 2025 Datacenter", "26100.4061") && Evaluator.Supports("Windows Server 2025 Datacenter", "26100"), "2025 is scored");
        Check(!Evaluator.Supports("Windows 11 Pro", "26100.1") && !Evaluator.Supports("Windows Server 2022 Datacenter", "20348.1") && !Evaluator.Supports("Windows Server 2028 Datacenter", "29716.1001") && !Evaluator.Supports("", "") && !Evaluator.Supports(null, null), "others are not");
        Check(Discovery.ToolGuess("Windows Server 2025 Datacenter", "26100") == "HardenCheck rules" && Discovery.ToolGuess("", "20348") == "Not present (older OS)" && Discovery.ToolGuess("", "29716") == "Expected", "Targets page: which engine");

        // Not everything read: no score
        EvalRun facts = new EvalRun(); facts.Server = "TEST"; facts.Source = "Live run"; facts.Product = "Windows Server 2025 Datacenter"; facts.Build = "26100.1"; Readings bad = From(tool, false); bad.Problems.Add("Audit policy: access denied.");
        own = Evaluator.Result(facts, bad, true); Check(own.State == RunState.Failed && !own.HasOverall && own.Message.Contains("Audit policy") && own.Message.Contains("elevated") && own.Build == "26100.1", "no score when something could not be read: " + own.Message);
        own = Evaluator.Result(facts, From(tool, false), true); Check(own.State == RunState.Complete && own.Product == facts.Product && own.OverallTotal == 231, "score when everything was read");
        no = false; try { Harden.Tool(own, null, "-ap X", null); } catch (InvalidOperationException) { no = true; } Check(no, "the 2028 tool is never started to change a 2025 server");
        HardenTests(tool, t28, folder);
        PartialTests(tool);
    }
}
