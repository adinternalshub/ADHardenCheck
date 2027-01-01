using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using ADHardenCheck;

static partial class Tests
{
    const string Sid = "S-1-5-21-1-2-3";
    static BaselineItem BI(CheckKind k, string name, string type, string value) { BaselineItem i = new BaselineItem(); i.Kind = k; i.Name = name; i.Type = type; i.Value = value; i.Carrier = Baseline.CarrierOf(k, name); i.Include = true; i.Category = k == CheckKind.Registry ? "MiscHardening" : k.ToString(); return i; }
    static GpoSetting Mk(CheckKind k, string name, string type, string value) { return GpoPlanner.Make(BI(k, name, type, value), Sid, ""); }
    static string Refused(CheckKind k, string name, string type, string value) { try { Mk(k, name, type, value); return ""; } catch (FormatException ex) { return ex.Message; } }
    static GpoPlan Area(GpoSet s, string a) { foreach (GpoPlan p in s.Gpos) if (p.Area == a) return p; return null; }
    static string LeftWhy(GpoSet s, string end) { foreach (LeftOut l in s.Left) if (l.Name.EndsWith(end, StringComparison.OrdinalIgnoreCase)) return l.Reason; return ""; }
    static bool Has(GpoPlan p, string end) { foreach (GpoSetting s in p.Settings) if (s.Title.EndsWith(end, StringComparison.OrdinalIgnoreCase)) return true; return false; }

    static void GpoTests(string raw)
    {
        // ---- names
        DateTime day = new DateTime(2027, 1, 2); List<string> none = new List<string>();
        Check(GpoNames.Fill(GpoNames.DefaultTemplate, "SEC", "LDAP", "v1.0", "lab.test", day) == "SEC-DC-LDAP-v1.0", "default naming template");
        Check(GpoNames.Fill("{domain}_{AREA}_{Date}", "", "SMB", "", "lab.test", day) == "lab.test_SMB_2027-01-02", "placeholders work in any case");
        Check(GpoNames.Fill(GpoNames.DefaultTemplate, "", "SMB", "", "d", day) == "DC-SMB", "empty parts leave no loose dashes");
        Check(GpoNames.Fill("{Prefix} $1 \\", "A$0", "x", "", "", day) == "A$0 $1 \\", "signs in a name are taken literally");
        Check(GpoNames.Problem("{Team}-LDAP", none, none).Contains("{Team}"), "an unknown placeholder is refused");
        Check(GpoNames.Problem("a", new List<string> { "A" }, none).Length > 0 && GpoNames.Problem("x", none, new List<string> { "X " }).StartsWith("Exists"), "a double or existing name is refused, in any case");
        Check(GpoNames.Problem("  ", none, none).Length > 0 && GpoNames.Problem(new string('a', 256), none, none).Length > 0 && GpoNames.Problem("a\tb", none, none).Length > 0 && GpoNames.Problem("Tier 0 | DC (Härtung)", none, none) == "", "name rules");

        // ---- one value
        GpoSetting s = Mk(CheckKind.Registry, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature", "REG_DWORD", "1");
        Check(s.Part == GpoPart.Security && s.Inf.EndsWith("RequireSecuritySignature=4,1") && s.Inf.StartsWith(@"MACHINE\SYSTEM"), "a security option goes into the security template: " + s.Inf);
        s = Mk(CheckKind.Registry, @"SOFTWARE\Policies\X\Big", "REG_DWORD", "4294967295"); Check(s.Part == GpoPart.Registry && s.Canon == "dword:4294967295", "largest DWORD");
        s = Mk(CheckKind.Registry, @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinServerSec", "REG_DWORD", "0x20080000"); Check(s.Inf.EndsWith("=4,537395200"), "hex value is written as a decimal number");
        string text = "WARNING\r\n\r\n\"Only\", authorised; [use]"; s = Mk(CheckKind.Registry, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText", "REG_SZ", text);
        Check(s.Part == GpoPart.Registry && s.Canon == "sz:" + text, "text keeps its line breaks and signs");
        s = Mk(CheckKind.UserRight, "SeDenyBatchLogonRight", "", ""); Check(s.Inf == "SeDenyBatchLogonRight = " && s.Shown == "nobody", "an empty user right is defined as empty");
        s = Mk(CheckKind.UserRight, "SeBackupPrivilege", "", "S-1-5-32-551, S-1-5-32-544"); Check(s.Inf == "SeBackupPrivilege = *S-1-5-32-544,*S-1-5-32-551", "user right members: " + s.Inf);
        Check(Mk(CheckKind.UserRight, "SeBackupPrivilege", "", Sid + "-1105").Canon == Sid + "-1105" && Refused(CheckKind.UserRight, "SeBackupPrivilege", "", "S-1-5-21-9-9-9-1105").Contains("another domain") && Refused(CheckKind.UserRight, "SeBackupPrivilege", "", Sid + "4-1105").Contains("another domain"), "an account of another domain never goes into a GPO");
        Check(Refused(CheckKind.UserRight, "SeX = *S-1-1-0\r\nSeTcb", "", "").Length > 0 && Refused(CheckKind.UserRight, "SeBackupPrivilege", "", "Administrators").Length > 0, "a damaged user right is refused");
        s = Mk(CheckKind.Audit, "Credential Validation", "", "Success and Failure"); Check(s.Id == "audit:{0cce923f-69ae-11d9-bed3-505054503030}" && s.Canon == "3", "audit subcategory by GUID");
        Check(Refused(CheckKind.Audit, "Something new", "", "Success").Length > 0 && Refused(CheckKind.Audit, "Logon", "", "3").Length > 0, "unknown audit subcategory or value is refused");
        Check(Mk(CheckKind.Sam, "Password must meet complexity requirements", "", "TRUE").Inf == "PasswordComplexity = 1" && Refused(CheckKind.Sam, "Minimum password length", "", "20").Contains("Relax") && Refused(CheckKind.Sam, "Account lockout duration", "", "30").Contains("threshold"), "account policy rules");
        Check(Refused(CheckKind.Registry, @"SOFTWARE\Policies\X\Bin", "REG_BINARY", "01-02").Length > 0, "a type that cannot be carried safely is refused");
        int known = 0; foreach (string line in raw.Split('\n')) { string n = line.Trim(); if (GpoText.AuditGuid.ContainsKey(n)) known++; } Check(known >= 17, "all 17 audit checks of the tool have a GUID: " + known);

        // ---- plan from the real sample, without an impact check
        Baseline b = Baseline.Capture(Parse(raw)); List<string> dcs = new List<string> { "dc1", "dc2" }; List<DcFacts> facts = new List<DcFacts>();
        GpoSet set = GpoPlanner.Build("lab.test", Sid, b, dcs, facts, false); int carried = 0; foreach (GpoPlan p in set.Gpos) carried += p.Settings.Count;
        int ticked = 0, lost = 0; foreach (BaselineItem i in b.Items) { if (!i.Include) continue; ticked++; bool found = LeftWhy(set, i.Name).Length > 0; foreach (GpoPlan p in set.Gpos) if (Has(p, i.Name)) found = true; if (!found) lost++; }
        Check(ticked == 28 && lost == 0, "every ticked value is in a GPO or listed as left out with a reason: " + ticked + ", lost " + lost);
        Check(!Has(Area(set, "SMB"), "RequireSecuritySignature") && LeftWhy(set, @"LanmanServer\Parameters\RequireSecuritySignature").StartsWith("No impact data"), "without an impact check SMB signing stays out");
        Check(!Area(set, "LDAP").Use && LeftWhy(set, "LDAPServerIntegrity").StartsWith("No impact data"), "LDAP signing stays out without proof");
        Check(Area(set, "Accounts").DomainRoot && Has(Area(set, "Accounts"), "Enforce password history"), "password policy has its own GPO for the domain root");
        set = GpoPlanner.Build("lab.test", Sid, b, dcs, facts, true); Check(Has(Area(set, "LDAP"), "LDAPServerIntegrity") && Area(set, "LDAP").Settings[0].Proof == "No proof", "values without proof go in only on request, and say so");

        // ---- impact decides
        DcFacts f1 = Dc(20348), f2 = Dc(20348); f1.Host = "dc1"; f2.Host = "dc2"; f1.Reg[RegPath.Signing] = f2.Reg[RegPath.Signing] = "2"; facts.Add(f1);
        set = GpoPlanner.Build("lab.test", Sid, b, dcs, facts, false); Check(LeftWhy(set, "LDAPServerIntegrity").Contains("dc2"), "one unchecked DC of the domain keeps the value out: " + LeftWhy(set, "LDAPServerIntegrity"));
        facts.Add(f2); set = GpoPlanner.Build("lab.test", Sid, b, dcs, facts, false); Check(Has(Area(set, "LDAP"), "LDAPServerIntegrity"), "enforced on all DCs: goes in");
        f2.Reg[RegPath.Signing] = "1"; Ev(f2, "ds", 2889, "10.0.0.1:5", "LAB\\x", "0");
        set = GpoPlanner.Build("lab.test", Sid, b, dcs, facts, true); Check(!Has(Area(set, "LDAP"), "LDAPServerIntegrity") && LeftWhy(set, "LDAPServerIntegrity").StartsWith("Blocked"), "a blocked value never goes in, not even on request");

        // ---- files
        set = GpoPlanner.Build("lab.test", Sid, b, dcs, new List<DcFacts>(), true); int files = 0;
        Area(set, "Baseline").Settings.Add(Mk(CheckKind.Registry, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText", "REG_SZ", text)); Area(set, "Audit").Settings.Add(Mk(CheckKind.Audit, "Logon", "", "Success"));
        foreach (GpoPlan p in set.Gpos) { Dictionary<string, byte[]> f = GpoFiles.Build(p); files += f.Count; Check(GpoFiles.Differs(p, f) == "", "files of " + p.Area + " read back the same"); }
        Check(files >= 5, "files were written: " + files);
        GpoPlan all = new GpoPlan(); all.Area = "x"; foreach (GpoPlan p in set.Gpos) all.Settings.AddRange(p.Settings);
        Check(GpoFiles.Extensions(all) == "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]", "extension list, sorted");
        Dictionary<string, byte[]> damaged = GpoFiles.Build(all); damaged[GpoFiles.Inf] = Encoding.Unicode.GetBytes("\uFEFF" + Encoding.Unicode.GetString(damaged[GpoFiles.Inf], 2, damaged[GpoFiles.Inf].Length - 2).Replace("PasswordComplexity = 1", "PasswordComplexity = 0"));
        Check(GpoFiles.Differs(all, damaged).StartsWith("Password must"), "a changed value is found when the files are read back");
        Check(GpoFiles.GptIni("[General]\r\nVersion=0\r\ndisplayName=New Group Policy Object\r\n", 1) == "[General]\r\nVersion=1\r\ndisplayName=New Group Policy Object\r\n" && GpoFiles.GptIni("", 1) == "[General]\r\nVersion=1\r\n", "gpt.ini version");
        string real = Environment.ExpandEnvironmentVariables(@"%WINDIR%\System32\GroupPolicy\Machine\Registry.pol");
        if (File.Exists(real))
        {
            string d = BitConverter.ToString(File.ReadAllBytes(real)); List<GpoSetting> r = GpoFiles.ReadPol(File.ReadAllBytes(real)); int same = 0, plain = 0;
            foreach (GpoSetting x in r) { if (x.Data == null) continue; plain++; GpoPlan p = new GpoPlan(); p.Settings.Add(x); if (d.Contains(BitConverter.ToString(GpoFiles.Build(p)[GpoFiles.Pol], 8))) same++; }
            Check(same == plain, "every entry is written with the same bytes as Windows wrote it: " + same + " of " + plain);
        }
        bool bad = false; try { GpoFiles.ReadPol(new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0, 0x5B, 0, 0x41, 0 }); } catch (InvalidDataException) { bad = true; } Check(bad, "a cut policy file is an error, not an empty GPO");

        // ---- conflicts
        set = GpoPlanner.Build("lab.test", Sid, b, dcs, new List<DcFacts>(), true); string srv = @"SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature";
        string inf = "[Registry Values]\r\nMACHINE\\" + srv + "=4,{0}\r\n[System Access]\r\nPasswordHistorySize = 5\r\n";
        Func<string, LinkKind, bool, bool, Clash?> judge = delegate(string v, LinkKind k, bool forced, bool off) { foreach (Conflict c in Clashes(set, inf.Replace("{0}", v), k, forced, off)) if (c.Ours.Id == "reg:" + srv.ToLowerInvariant()) return c.Kind; return null; };
        Check(judge("1", LinkKind.DcOu, false, false) == Clash.Same, "same value is no conflict"); Check(judge("0", LinkKind.DcOu, false, false) == Clash.LinkOrder, "same OU: link order decides");
        Check(judge("0", LinkKind.Domain, false, false) == Clash.NewWins, "domain link: the DC OU wins"); Check(judge("0", LinkKind.Domain, true, false) == Clash.OldWins, "an enforced link beats the new GPO");
        Check(judge("0", LinkKind.ChildOu, false, false) == Clash.OldWins, "child OU wins"); Check(judge("0", LinkKind.DcOu, false, true) == null, "a disabled link is no conflict");
        int dom = 0, ou = 0; foreach (Conflict c in Clashes(set, inf.Replace("{0}", "0"), LinkKind.Domain, false, false)) if (c.Plan.DomainRoot) dom++; foreach (Conflict c in Clashes(set, inf.Replace("{0}", "0"), LinkKind.DcOu, false, false)) if (c.Plan.DomainRoot) ou++;
        Check(dom == 1 && ou == 0, "password policy is compared only with GPOs at the domain root");
        ExistingGpo g = new ExistingGpo(); GpoLink lk = new GpoLink(); lk.Kind = LinkKind.DcOu; g.Links.Add(lk); GpoPlan w = new GpoPlan(); w.Settings.Add(Mk(CheckKind.Registry, srv, "REG_DWORD", "0")); w.Settings[0].Part = GpoPart.Registry; g.Settings.AddRange(GpoFiles.ReadPol(GpoFiles.Build(w)[GpoFiles.Pol]));
        bool unclear = false; foreach (Conflict c in GpoConflicts.Find(set, new List<ExistingGpo> { g })) if (c.Kind == Clash.Unclear) unclear = true; Check(unclear, "the same value from another part of Group Policy is flagged: link order does not decide");
        List<GpoSetting> pref = GpoFiles.Parse(GpoFiles.Pref, Encoding.UTF8.GetBytes("<RegistrySettings><Registry><Properties action=\"U\" hive=\"HKEY_LOCAL_MACHINE\" key=\"SOFTWARE\\A\" name=\"B\" type=\"REG_DWORD\" value=\"0000000A\"/></Registry><Registry disabled=\"1\"><Properties action=\"U\" hive=\"HKEY_LOCAL_MACHINE\" key=\"SOFTWARE\\A\" name=\"C\" type=\"REG_DWORD\" value=\"1\"/></Registry></RegistrySettings>"));
        Check(pref.Count == 1 && pref[0].Canon == "dword:10", "registry preferences are read, disabled ones are not");
        List<KeyValuePair<string, int>> links = GpoConflicts.ParseLinks("[LDAP://cn={A},cn=policies,cn=system,DC=x;0][LDAP://CN={B},CN=Policies,CN=System,DC=x;2]"); Check(links.Count == 2 && links[0].Key.StartsWith("CN={B}") && links[0].Value == 2, "the last entry of gPLink has link order 1");

        Check(GpoReader.Parent("CN=A\\,B,OU=X,DC=y") == "OU=X,DC=y", "a comma inside a name does not split it");
        string dir = Path.Combine(Path.GetTempPath(), "hc_gpo_read_" + Guid.NewGuid().ToString("N")); ExistingGpo rd = new ExistingGpo(); GpoReader.ReadFiles(dir, rd); Check(rd.Error.Length > 0, "a missing GPO folder is an error");
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "Machine")); rd = new ExistingGpo(); GpoReader.ReadFiles(dir, rd); Check(rd.Error == "" && rd.Settings.Count == 0, "a GPO without files has no settings");
            File.WriteAllText(Path.Combine(dir, GpoFiles.Pol), "broken file"); rd = new ExistingGpo(); GpoReader.ReadFiles(dir, rd); Check(rd.Error.Length > 0, "a damaged file is an error, not an empty GPO");
            DomainPicture pic = new DomainPicture(); pic.Domain = "lab.test"; pic.Problems.Add("Not compared: GPO <X>"); string html = GpoReport.Html(set, null, new List<Conflict>(), "x"); Check(html.Contains("Not checked") && !html.Contains("No existing GPO sets"), "a report without a check never says that there is no conflict");
            html = GpoReport.Html(set, pic, new List<Conflict>(), "x"); Check(html.Contains("GPO &lt;X&gt;") && !html.Contains("No existing GPO sets"), "an unreadable GPO is named in the report");
            GpoStore.FileName = Path.Combine(dir, "store.xml"); CreatedGpo cg = new CreatedGpo(); cg.Id = "{1}"; cg.Name = "A & \"B\""; cg.Domain = "lab.test"; cg.Time = day; GpoStore.Created.Add(cg); GpoStore.Prefix = "T0"; GpoStore.Save(); GpoStore.Prefix = ""; GpoStore.Reload();
            Check(GpoStore.Created.Count == 1 && GpoStore.Created[0].Name == cg.Name && GpoStore.Prefix == "T0", "created GPOs and the naming template are remembered"); GpoStore.Created.Clear();
        }
        finally { Directory.Delete(dir, true); }

        // ---- creation: all or nothing
        foreach (GpoPlan p in set.Gpos) p.Name = "T-" + p.Area; FakeHost h = new FakeHost();
        try
        {
            List<CreatedGpo> made = GpoCreator.Run(h, set, "test", null); int use = set.Chosen.Count;
            Check(made.Count == use && h.Alive.Count == use && use >= 4, "one GPO per chosen area: " + made.Count); bool pub = true; foreach (string id in h.Alive) if (!h.Ext.ContainsKey(id) || !File.ReadAllText(Path.Combine(h.Folder(id), "gpt.ini")).Contains("Version=1")) pub = false; Check(pub, "every GPO has files, version and extensions");
            foreach (string mode in new string[] { "create", "publish", "verify", "link" })
            {
                h.Reset(); h.Fail = mode; string msg = ""; try { GpoCreator.Run(h, set, "test", null); } catch (InvalidOperationException ex) { msg = ex.Message; }
                Check(msg.Length > 0 && h.Alive.Count == 0, "a failure at '" + mode + "' leaves no GPO behind: " + msg);
            }
            h.Reset(); h.Fail = "publish"; h.NoDelete = true; string left = ""; try { GpoCreator.Run(h, set, "test", null); } catch (InvalidOperationException ex) { left = ex.Message; } Check(left.Contains("{00000001}"), "a GPO that could not be removed is named: " + left);
        }
        finally { h.Reset(); }
    }
    static List<Conflict> Clashes(GpoSet set, string inf, LinkKind k, bool forced, bool off) { ExistingGpo g = new ExistingGpo(); GpoLink l = new GpoLink(); l.Kind = k; l.Enforced = forced; l.Off = off; g.Links.Add(l); g.Settings.AddRange(GpoFiles.ReadInf(inf)); return GpoConflicts.Find(set, new List<ExistingGpo> { g }); }

    sealed class FakeHost : IGpoHost
    {
        public string Root = Path.Combine(Path.GetTempPath(), "hc_gpo_test_" + Guid.NewGuid().ToString("N")), Fail = ""; public bool NoDelete; int n;
        public readonly List<string> Alive = new List<string>(); public readonly Dictionary<string, string> Ext = new Dictionary<string, string>();
        public string Create(string name) { if (Fail == "create" && n == 2) throw new InvalidOperationException("no right to create"); string id = "{" + (++n).ToString("D8") + "}"; Alive.Add(id); Directory.CreateDirectory(Folder(id)); File.WriteAllText(Path.Combine(Folder(id), "gpt.ini"), "[General]\r\nVersion=0\r\n"); return id; }
        public string Folder(string id) { return Path.Combine(Root, id); }
        public void Publish(string id, string ext, int version) { if (Fail == "publish" && n == 1) throw new IOException("no right to write"); Ext[id] = ext; }
        public string Check(string id, string ext, int version) { if (Fail == "verify" && n == 2) throw new InvalidDataException("not equal"); if (Fail == "link" && n == 3) throw new InvalidDataException("is linked"); return ""; }
        public void Delete(string id) { if (NoDelete) throw new IOException("denied"); Alive.Remove(id); Directory.Delete(Folder(id), true); }
        public void Reset() { if (Directory.Exists(Root)) Directory.Delete(Root, true); Alive.Clear(); Ext.Clear(); n = 0; Fail = ""; NoDelete = false; }
    }
}
