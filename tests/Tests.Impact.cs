using System;
using System.Collections.Generic;
using ADHardenCheck;

static partial class Tests
{
    static readonly DateTime Now = new DateTime(2027, 1, 10, 12, 0, 0);

    // A DC that is running, whose logs reach back 30 days and hold nothing unusual.
    static DcFacts Dc(int build)
    {
        DcFacts f = new DcFacts(); f.Host = "DC1"; f.Build = build; f.Now = Now; f.WindowDays = 7; f.UpDays = 7;
        foreach (string k in new string[] { "ds", "smbsrv", "smbcli", "krb", "ntlm" }) { EventBatch b = new EventBatch(); b.Oldest = Now.AddDays(-30); f.Logs[k] = b; }
        return f;
    }
    static void Ev(DcFacts f, string log, int id, params string[] v)
    {
        RawEvent e = new RawEvent(); e.Id = id; e.Time = Now.AddHours(-5);
        foreach (string s in v) { int i = s.IndexOf('='); if (i > 0) { e.Named[s.Substring(0, i)] = s.Substring(i + 1); e.Values.Add(s.Substring(i + 1)); } else e.Values.Add(s); }
        f.Logs[log].Events.Add(e);
    }
    static AreaResult Area(DcFacts f, string key) { foreach (AreaResult r in Impact.Evaluate(f)) if (r.Key == key) return r; return null; }
    static void Want(DcFacts f, string key, Verdict v, string what) { AreaResult r = Area(f, key); Check(r.Verdict == v, what + ": wanted " + v + ", got " + r.Verdict + " - " + r.Reason); }

    static void ImpactTests()
    {
        // ---- LDAP signing ----
        DcFacts f = Dc(20348); Want(f, "ldap-sign", Verdict.Ready, "2022, quiet 7 days, no auditing needed for 2887");
        f = Dc(20348); Ev(f, "ds", 2887, "3", "9"); AreaResult r = Area(f, "ldap-sign"); Check(r.Verdict == Verdict.Blocked && r.Events == 12 && r.Reason.Contains("turn on auditing"), "2887 alone blocks and says who is unknown");
        f = Dc(20348); Ev(f, "ds", 2887, "0", "0"); Want(f, "ldap-sign", Verdict.Ready, "2887 with zero binds does not block");
        f = Dc(20348); Ev(f, "ds", 2889, "10.0.0.5:49213", "LAB\\svc", "1"); Ev(f, "ds", 2889, "10.0.0.5:50000", "lab\\SVC", "1"); r = Area(f, "ldap-sign");
        Check(r.Verdict == Verdict.Blocked && r.Offenders.Count == 1 && r.Offenders[0].Count == 2 && r.Offenders[0].Client == "10.0.0.5" && r.Offenders[0].Detail.Contains("clear-text"), "2889 from two ports is one client");
        f = Dc(20348); f.Reg[RegPath.Signing] = "2"; Ev(f, "ds", 2888, "4", "1"); r = Area(f, "ldap-sign"); Check(r.Verdict == Verdict.Enforced && r.Events == 5 && r.Reason.Contains("failing now"), "2888 appears after enforcement and reports refused clients");
        f = Dc(26100); Want(f, "ldap-sign", Verdict.Enforced, "2025 default");
        f = Dc(26100); Ev(f, "ds", 2886); Want(f, "ldap-sign", Verdict.Ready, "upgraded 2025 DC that does not require signing, seen by 2886");
        f = Dc(26100); f.Reg[RegPath.SigningEnforce] = "0"; f.Reg[RegPath.Signing] = "1"; Ev(f, "ds", 2887, "1", "0"); Want(f, "ldap-sign", Verdict.Blocked, "2025 with enforcement switched off");
        f = Dc(26100); f.Logs["ds"].Error = "access denied"; Want(f, "ldap-sign", Verdict.NoData, "a default is not trusted when the log cannot be read");

        // ---- no false Ready ----
        f = Dc(20348); f.Logs["ds"].Oldest = Now.AddHours(-20); r = Area(f, "ldap-sign"); Check(r.Verdict == Verdict.NoData && r.Reason.Contains("20 hour"), "log rolled over: " + r.Reason);
        f = Dc(20348); f.UpDays = 2; Want(f, "ldap-sign", Verdict.NoData, "DC was off most of the window");
        f = Dc(20348); f.UpDays = -1; Want(f, "ldap-sign", Verdict.NoData, "uptime unknown");
        f = Dc(20348); f.Logs["ds"].Cut = true; Want(f, "ldap-sign", Verdict.NoData, "query did not finish");
        f = Dc(20348); f.Logs["ds"].Oldest = null; Want(f, "ldap-sign", Verdict.NoData, "empty log");
        f = Dc(20348); f.Logs.Remove("ds"); Want(f, "ldap-sign", Verdict.NoData, "log not read");
        f = Dc(20348); f.Error = "RPC server unavailable"; foreach (AreaResult x in Impact.Evaluate(f)) Check(x.Verdict == Verdict.NoData, "unreachable DC has no verdict: " + x.Key);

        // ---- channel binding ----
        f = Dc(20348); Want(f, "ldap-cbt", Verdict.NoData, "Never without 3041: the DC may not check at all");
        f = Dc(20348); Ev(f, "ds", 3041); Want(f, "ldap-cbt", Verdict.Ready, "Never with 3041 and no 3040");
        f = Dc(20348); Ev(f, "ds", 3041); Ev(f, "ds", 3040, "7"); Want(f, "ldap-cbt", Verdict.Blocked, "3040 counts binds");
        f = Dc(26100); Want(f, "ldap-cbt", Verdict.NoData, "When supported, auditing off");
        f = Dc(26100); f.Reg[RegPath.LdapDiag] = "2"; Want(f, "ldap-cbt", Verdict.NoData, "auditing on, but not known since when");
        f.AuditSince["ldap"] = Now.AddDays(-3); Want(f, "ldap-cbt", Verdict.NoData, "auditing on for 3 of 7 days");
        f.AuditSince["ldap"] = Now.AddDays(-8); Want(f, "ldap-cbt", Verdict.Ready, "auditing on for the whole window");
        Ev(f, "ds", 3075, "[fe80::1%4]:636", "LAB\\app"); r = Area(f, "ldap-cbt"); Check(r.Verdict == Verdict.Blocked && r.Offenders[0].Client == "fe80::1%4", "3075 names the client");
        f = Dc(26100); f.Reg[RegPath.Cbt] = "2"; Want(f, "ldap-cbt", Verdict.Enforced, "Always");

        // ---- SMB: signing and encryption must not be mixed up ----
        f = Dc(26100); f.Reg[RegPath.SrvPol + "AuditClientDoesNotSupportSigning"] = "1"; f.AuditSince["AuditClientDoesNotSupportSigning"] = Now.AddDays(-9);
        Want(f, "smb-in-sign", Verdict.Ready, "SMB signing audited"); Want(f, "smb-in-enc", Verdict.NoData, "SMB encryption not audited");
        Ev(f, "smbsrv", 3022, "ClientName=\\\\10.0.0.9"); Want(f, "smb-in-sign", Verdict.Ready, "3022 is not a signing event"); Want(f, "smb-in-enc", Verdict.Blocked, "3022 is encryption");
        f = Dc(26100); Ev(f, "smbcli", 31998, "ServerName=NAS1"); Want(f, "smb-out-sign", Verdict.Blocked, "31998 is signing, outgoing"); Want(f, "smb-out-enc", Verdict.NoData, "31998 is not encryption");
        f = Dc(20348); r = Area(f, "smb-in-sign"); Check(r.Verdict == Verdict.NoData && r.Reason.Contains("2025"), "older DC cannot record SMB support");
        f = Dc(26100); f.Reg[RegPath.SrvPol + "AuditClientDoesNotSupportSigning"] = "0"; f.Reg[RegPath.Srv + "AuditClientDoesNotSupportSigning"] = "1"; f.AuditSince["AuditClientDoesNotSupportSigning"] = Now.AddDays(-9); Want(f, "smb-in-sign", Verdict.NoData, "policy off wins over local on");

        // ---- RC4 ----
        f = Dc(20348); Want(f, "rc4", Verdict.Ready, "tickets audited for 30 days, none RC4");
        f = Dc(20348); f.Logs["krb"].Oldest = null; r = Area(f, "rc4"); Check(r.Verdict == Verdict.NoData && r.Reason.Contains("auditing is off"), "no ticket event at all");
        f = Dc(20348); Ev(f, "krb", 4769, "TicketEncryptionType=0x17", "ServiceName=svc-sql", "TargetUserName=anna@LAB", "IpAddress=::ffff:10.0.0.7"); r = Area(f, "rc4");
        Check(r.Verdict == Verdict.Blocked && r.Offenders[0].Account == "svc-sql" && r.Offenders[0].Client == "10.0.0.7" && r.Offenders[0].Detail.Contains("anna@LAB"), "4769 names the service account that needs AES");
        f = Dc(20348); Ev(f, "krb", 4769, "TicketEncryptionType=0x12", "ServiceName=x"); Want(f, "rc4", Verdict.Ready, "AES ticket does not block");
        f = Dc(20348); f.Reg[RegPath.KrbPol + "SupportedEncryptionTypes"] = "2147483640"; Want(f, "rc4", Verdict.Enforced, "AES only");
        f = Dc(20348); f.Reg[RegPath.KrbPol + "SupportedEncryptionTypes"] = "28"; Want(f, "rc4", Verdict.Ready, "0x1C still allows RC4, so it is not enforced");

        f = Dc(20348); f.Logs["krb"].Gap = "Event 4769 was written on only 3 of 7 days: its auditing is off or was off."; r = Area(f, "rc4"); Check(r.Verdict == Verdict.NoData && r.Reason.Contains("3 of 7"), "ticket auditing stopped inside the window");

        // ---- which auditing is missing ----
        List<string> gpo = new List<string>(); f = Dc(26100); f.Reg[RegPath.SrvPol + "AuditClientDoesNotSupportSigning"] = "0"; f.Logs["krb"].Gap = "Event 4769 was written on only 3 of 7 days";
        List<string> miss = new List<string>(); foreach (AuditSwitch x in AuditPlan.Missing(f, gpo)) miss.Add(x.Key);
        Check(gpo.Count == 1 && !miss.Contains("AuditClientDoesNotSupportSigning") && miss.Contains("AuditClientDoesNotSupportEncryption"), "a switch that a GPO holds off is reported, not offered");
        Check(miss.Contains("Kerberos Service Ticket Operations") && !miss.Contains("Kerberos Authentication Service"), "only the missing Kerberos subcategory is offered");
        miss.Clear(); foreach (AuditSwitch x in AuditPlan.Missing(Dc(20348), gpo)) miss.Add(x.Key); Check(miss.Count == 2, "no SMB auditing is offered to an older DC: " + string.Join(", ", miss.ToArray()));
        f = Dc(20348); f.Reg[RegPath.LdapDiag] = "5"; Check(!AuditPlan.Missing(f, null).Exists(delegate(AuditSwitch x) { return x.Key == "ldap"; }), "a higher LDAP level is not lowered to 2");
        f = Dc(20348); f.Error = "x"; Check(AuditPlan.Missing(f, null).Count == 0, "nothing is offered for a DC that was not read");

        // ---- record across restarts ----
        AuditStore.FileName = System.IO.Path.GetTempFileName(); System.IO.File.Delete(AuditStore.FileName);
        try
        {
            Check(AuditStore.Observe("dc1", "ldap", false, Now, null) == null, "off is off");
            Check(AuditStore.Observe("dc1", "ldap", true, Now, null) == Now, "first seen on"); AuditStore.Reload();
            Check(AuditStore.Observe("DC1", "ldap", true, Now.AddDays(8), Now.AddDays(5)) == Now, "remembered after a restart, even when the key was written later");
            Check(AuditStore.Observe("dc2", "ldap", true, Now, Now.AddDays(-20)) == Now.AddDays(-20), "the key time proves an older switch");
            AuditStore.Observe("dc1", "ldap", false, Now.AddDays(9), null); Check(AuditStore.Observe("dc1", "ldap", true, Now.AddDays(10), null) == Now.AddDays(10), "off in between starts again");
            Receipt c = new Receipt(); c.Time = Now; c.Server = "dc1"; c.Kind = "Registry"; c.Key = "K"; c.Value = "16 LDAP Interface Events"; c.Existed = true; c.Before = "0"; c.BeforeType = "DWord"; c.After = "DWord 2"; c.Note = "";
            AuditStore.Add("dc1", c); AuditStore.Reload(); List<AuditStore.Entry> en = AuditStore.Entries();
            Check(en.Count == 1 && en[0].Receipt.Existed && en[0].Receipt.Before == "0" && en[0].Receipt.BeforeType == "DWord" && en[0].Host == "dc1", "a change can be taken back after a restart");
            AuditStore.Remove(en[0]); AuditStore.Reload(); Check(AuditStore.Entries().Count == 0, "taken back once");
        }
        finally { System.IO.File.Delete(AuditStore.FileName); AuditStore.FileName = ""; AuditStore.Reload(); }

        // ---- event text, as Windows gives it ----
        RawEvent raw = ImpactReader.Parse("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>2889</EventID></System><EventData><Data>10.0.0.5:49213</Data><Data>LAB\\svc</Data><Data>1</Data></EventData></Event>", 2889, Now);
        Check(raw.At(0) == "10.0.0.5:49213" && raw.At(1) == "LAB\\svc" && raw.At(2) == "1" && raw.At(3) == "", "classic event without names");
        raw = ImpactReader.Parse("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='ClientName'>\\\\PC</Data></EventData></Event>", 3021, Now); Check(raw.Get("clientname") == "\\\\PC", "event with names");

        // ---- NTLM, old and new events ----
        f = Dc(26100); Want(f, "ntlm", Verdict.NoData, "NTLM auditing off");
        f = Dc(20348); Ev(f, "ntlm", 8004, "SChannelName=FS1", "UserName=bob", "DomainName=LAB", "WorkstationName=PC7"); r = Area(f, "ntlm"); Check(r.Verdict == Verdict.Blocked && r.Offenders[0].Client == "PC7" && r.Offenders[0].Account == "LAB\\bob", "8004");
        f = Dc(26100); Ev(f, "ntlm", 4032, "AccountName=bob", "AccountDomain=LAB", "AccountMachine=PC7", "ServerName=FS1"); r = Area(f, "ntlm"); Check(r.Verdict == Verdict.Blocked && r.Offenders[0].Detail.Contains("FS1"), "4032 of newer Windows counts too");

        f = Dc(26100); Ev(f, "ntlm", 4020, "Username=bob", "DomainName=Null", "TargetMachine=Null", "TargetNetworkName=Null", "TargetIP=10.0.0.8"); r = Area(f, "ntlm"); Check(r.Offenders[0].Account == "bob" && r.Offenders[0].Detail == "connects to 10.0.0.8", "the word Null in an event is no value");

        // ---- several DCs ----
        DcFacts a = Dc(20348), b = Dc(20348); b.Host = "DC2"; AreaSummary s = Impact.Summarise(new List<DcFacts> { a, b })[0]; Check(s.Verdict == Verdict.Ready, "two clean DCs are Ready");
        b.Error = "unreachable"; s = Impact.Summarise(new List<DcFacts> { a, b })[0]; Check(s.Verdict == Verdict.NoData && s.Reason.StartsWith("1 of 2 DCs: DC2"), "one unreachable DC prevents Ready: " + s.Reason);
        Ev(a, "ds", 2887, "1", "0"); s = Impact.Summarise(new List<DcFacts> { a, b })[0]; Check(s.Verdict == Verdict.Blocked, "one blocked DC blocks the domain");
        Check(Impact.Summarise(new List<DcFacts>())[0].Verdict == Verdict.NoData, "no DC is not Ready");

        // ---- which checks are measurable ----
        Check(Impact.AreaOf("SMBAndFileSharing", @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature") == "smb-out-sign" && Impact.AreaOf("RemoteDesktop", @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\fDisableCdm") == "", "checks map to areas");
        Check(Impact.Address("10.1.1.1:636") == "10.1.1.1" && Impact.Address("fe80::1") == "fe80::1" && Impact.Address("") == "", "addresses");
    }
}
