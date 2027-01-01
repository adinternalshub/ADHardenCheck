// ADInternals HardenCheck - impact rules: what would break if a setting were enforced.
// This file holds the rules only. It reads nothing, so every verdict can be tested. Collection is in ImpactCollect.cs.
// Rule that matters most: "Ready" is a claim and needs proof for the whole window. Without proof the answer is No data.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;

namespace ADHardenCheck
{
    public enum Verdict { Ready, Enforced, NoData, Blocked }

    public sealed class RawEvent
    {
        public int Id; public DateTime Time;                 // local time
        public readonly List<string> Values = new List<string>();
        public readonly Dictionary<string, string> Named = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string Get(string name) { string v; return Named.TryGetValue(name, out v) ? v : ""; }
        public string At(int i) { return i < Values.Count ? Values[i] : ""; }
    }

    // The answer of one log query. Events are limited to the window; Oldest is the oldest record the log still holds.
    public sealed class EventBatch
    {
        public readonly List<RawEvent> Events = new List<RawEvent>();
        public DateTime? Oldest; public bool Cut; public bool Missing; public string Error = "";
        public string Gap = "";                               // why the events do not prove the whole window; empty = they do
        public bool Usable { get { return !Missing && Error.Length == 0; } }
    }

    public sealed class Offender
    {
        public string Dc = "", Client = "", Account = "", Detail = ""; public int Count; public DateTime First, Last;
    }

    // Everything read from one DC.
    public sealed class DcFacts
    {
        public string Host = ""; public int Build; public string Error = "";
        public Target Source;      // the full name can become known after the check has started
        // The Targets page may list a DC by its short name. AD always gives the full one.
        public bool Is(string dc) { return string.Equals(Host, dc, StringComparison.OrdinalIgnoreCase) || (Source != null && string.Equals(Source.Full, dc, StringComparison.OrdinalIgnoreCase)); }
        public DateTime Now; public int WindowDays = 7;
        public int UpDays = -1;                               // days in the window on which the DC was running, -1 = not known
        public readonly Dictionary<string, string> Reg = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);   // only values that exist
        public readonly Dictionary<string, EventBatch> Logs = new Dictionary<string, EventBatch>();
        public readonly Dictionary<string, DateTime> AuditSince = new Dictionary<string, DateTime>();                       // audit switch -> first seen on
        public DateTime From { get { return Now.AddDays(-WindowDays); } }

        public int? Dword(string path)
        {
            string v; if (!Reg.TryGetValue(path, out v)) return null;
            try { return unchecked((int)ADHardenCheck.Reg.ParseDword(v)); } catch { return null; }
        }
        public EventBatch Log(string key) { EventBatch b; if (Logs.TryGetValue(key, out b)) return b; b = new EventBatch(); b.Error = "not read"; return b; }
    }

    public sealed class AreaResult
    {
        public string Key = "", Dc = "", State = "", Reason = ""; public Verdict Verdict = Verdict.NoData;
        public int Events; public readonly List<Offender> Offenders = new List<Offender>();
    }

    public sealed class AreaSummary
    {
        public Area Area; public Verdict Verdict; public string Reason = ""; public int Events; public int Clients;
        public readonly List<AreaResult> Dcs = new List<AreaResult>();
    }

    public sealed class Area { public string Key, Title, Affected, Fix; }

    public static class RegPath
    {
        public const string NtdsP = @"SYSTEM\CurrentControlSet\Services\NTDS\Parameters\", NtdsD = @"SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics\";
        public const string Srv = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\", Wks = @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\";
        public const string SrvPol = @"SOFTWARE\Policies\Microsoft\Windows\LanmanServer\", WksPol = @"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\";
        public const string Netlogon = @"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\", Msv = @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\";
        public const string KrbPol = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\", NtlmPol = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NTLM\Parameters\";

        public const string Signing = NtdsP + "LDAPServerIntegrity", SigningEnforce = NtdsP + "LdapServerEnforceIntegrity", Cbt = NtdsP + "LdapEnforceChannelBinding", LdapDiag = NtdsD + "16 LDAP Interface Events";
        public static readonly string[] All = {
            Signing, SigningEnforce, Cbt, LdapDiag,
            Srv + "RequireSecuritySignature", Srv + "EncryptData", Wks + "RequireSecuritySignature", WksPol + "RequireEncryption",
            Srv + "AuditClientDoesNotSupportSigning", Srv + "AuditClientDoesNotSupportEncryption", Wks + "AuditServerDoesNotSupportSigning", Wks + "AuditServerDoesNotSupportEncryption",
            SrvPol + "AuditClientDoesNotSupportSigning", SrvPol + "AuditClientDoesNotSupportEncryption", WksPol + "AuditServerDoesNotSupportSigning", WksPol + "AuditServerDoesNotSupportEncryption",
            KrbPol + "SupportedEncryptionTypes", Netlogon + "AuditNTLMInDomain", Netlogon + "RestrictNTLMInDomain", Msv + "AuditReceivingNTLMTraffic", NtlmPol + "BlockAll" };
    }

    public static class Impact
    {
        public const int Build2025 = 26100;
        public static readonly Area[] Areas = {
            A("ldap-sign", "LDAP signing", "Applications and devices that bind to port 389 without signing, or send a clear-text password.", "Move the client to LDAPS or to signed Kerberos binds, then check again."),
            A("ldap-cbt", "LDAP channel binding", "Clients that bind over LDAPS with Kerberos or NTLM and send no channel binding token.", "Update the client or its LDAP library. Simple binds over LDAPS are not affected."),
            A("smb-in-sign", "SMB signing, incoming", "Devices that open SYSVOL, NETLOGON or other shares on the DC and cannot sign.", "Update the firmware or client, or stop its access to the DC."),
            A("smb-in-enc", "SMB encryption, incoming", "Clients older than SMB 3, and devices without SMB encryption.", "Update the client. SMB encryption on a DC also hits SYSVOL access."),
            A("smb-out-sign", "SMB signing, outgoing", "File servers and NAS devices the DC connects to, for example for backup.", "Update the file server or NAS."),
            A("smb-out-enc", "SMB encryption, outgoing", "File servers and NAS devices the DC connects to, for example for backup.", "Update the file server or NAS."),
            A("rc4", "Kerberos RC4 and DES", "Accounts, often service accounts, that still get RC4 or DES tickets.", "Reset the password of the account so that AES keys exist, and set its encryption types to AES."),
            A("ntlm", "NTLM", "Everything that still authenticates with NTLM through this DC.", "Move the application to Kerberos (SPN, name instead of IP address). Expect a long list.") };
        static Area A(string k, string t, string a, string f) { Area x = new Area(); x.Key = k; x.Title = t; x.Affected = a; x.Fix = f; return x; }
        public static Area Find(string key) { foreach (Area a in Areas) if (a.Key == key) return a; return null; }

        public static string VerdictText(Verdict v) { return v == Verdict.NoData ? "No data" : v == Verdict.Enforced ? "Already enforced" : v.ToString(); }

        // Which area answers for a check of the evaluation; "" when no event shows who would break.
        public static string AreaOf(string category, string name)
        {
            string n = name ?? "";
            if (n.EndsWith(@"NTLM\Parameters\BlockAll", StringComparison.OrdinalIgnoreCase) || n.EndsWith(@"NTLM\Parameters\BlockDomainAccountSSO", StringComparison.OrdinalIgnoreCase) || n.EndsWith(@"NTLM\Parameters\BlockDomainControllerAuth", StringComparison.OrdinalIgnoreCase)) return "ntlm";
            if (n.EndsWith(@"LanmanServer\Parameters\RequireSecuritySignature", StringComparison.OrdinalIgnoreCase)) return "smb-in-sign";
            if (n.EndsWith(@"LanmanServer\Parameters\EncryptData", StringComparison.OrdinalIgnoreCase)) return "smb-in-enc";
            if (n.EndsWith(@"LanmanWorkstation\Parameters\RequireSecuritySignature", StringComparison.OrdinalIgnoreCase)) return "smb-out-sign";
            if (n.EndsWith(@"LanmanWorkstation\RequireEncryption", StringComparison.OrdinalIgnoreCase)) return "smb-out-enc";
            if (n.EndsWith(@"Kerberos\Parameters\SupportedEncryptionTypes", StringComparison.OrdinalIgnoreCase)) return "rc4";
            return "";
        }

        // ---------------------------------------------------------------- one DC
        public static List<AreaResult> Evaluate(DcFacts f)
        {
            List<AreaResult> l = new List<AreaResult>();
            foreach (Area a in Areas)
            {
                AreaResult r = new AreaResult(); r.Key = a.Key; r.Dc = f.Host;
                if (f.Error.Length > 0) { r.State = "not read"; r.Reason = f.Error; l.Add(r); continue; }
                switch (a.Key)
                {
                    case "ldap-sign": LdapSigning(f, r); break;
                    case "ldap-cbt": LdapCbt(f, r); break;
                    case "smb-in-sign": Smb(f, r, "smbsrv", 3021, RegPath.Srv + "RequireSecuritySignature", RegPath.SrvPol, RegPath.Srv, "AuditClientDoesNotSupportSigning", "ClientName"); break;
                    case "smb-in-enc": Smb(f, r, "smbsrv", 3022, RegPath.Srv + "EncryptData", RegPath.SrvPol, RegPath.Srv, "AuditClientDoesNotSupportEncryption", "ClientName"); break;
                    case "smb-out-sign": Smb(f, r, "smbcli", 31998, RegPath.Wks + "RequireSecuritySignature", RegPath.WksPol, RegPath.Wks, "AuditServerDoesNotSupportSigning", "ServerName"); break;
                    case "smb-out-enc": Smb(f, r, "smbcli", 31999, RegPath.WksPol + "RequireEncryption", RegPath.WksPol, RegPath.Wks, "AuditServerDoesNotSupportEncryption", "ServerName"); break;
                    case "rc4": Rc4(f, r); break;
                    default: Ntlm(f, r); break;
                }
                l.Add(r);
            }
            return l;
        }

        static void LdapSigning(DcFacts f, AreaResult r)
        {
            EventBatch b = f.Log("ds"); int summary = 0, rejected = 0; bool warned = false;
            foreach (RawEvent e in b.Events)
            {
                if (e.Id == 2886) warned = true;
                else if (e.Id == 2887) summary += Number(e.At(0)) + Number(e.At(1));
                else if (e.Id == 2888) rejected += Number(e.At(0)) + Number(e.At(1));
                else if (e.Id == 2889) Add(r, e, Address(e.At(0)), e.At(1), e.At(2) == "1" ? "clear-text simple bind" : e.At(2) == "0" ? "unsigned bind" : "unsigned or clear-text bind");
            }
            int? level = f.Dword(RegPath.Signing), enforce = f.Dword(RegPath.SigningEnforce);
            bool on = f.Build >= Build2025 && enforce.HasValue ? enforce.Value != 0 || level == 2 : level == 2;
            // From 2025 on signing is required by default, but an upgraded DC can keep the old behaviour: 2886 or 2887 prove that.
            bool byDefault = !on && f.Build >= Build2025 && !enforce.HasValue && !level.HasValue && !warned && summary == 0;
            r.State = on ? "Required" : byDefault ? "Required by default (no value set)" : "Not required";
            if (on || byDefault) { Enforced(r, rejected > 0 ? rejected : r.Events, b); if (byDefault && !b.Usable) NoData(r, "The value is not set and the Directory Service log could not be read: " + Why(b)); return; }
            if (summary > 0 || r.Events > 0)
            {
                r.Verdict = Verdict.Blocked; r.Reason = Math.Max(summary, r.Events) + " unsigned or clear-text bind(s) in the window." + (r.Offenders.Count == 0 ? " Event 2887 gives the number only: turn on auditing to see the clients." : ""); r.Events = Math.Max(summary, r.Events); return;
            }
            // 2887 is written without any auditing, so its absence is proof as long as the log and the DC cover the window.
            ReadyIf(f, r, b, b.Oldest, "No event 2887 in the window.");
        }

        static void LdapCbt(DcFacts f, AreaResult r)
        {
            EventBatch b = f.Log("ds"); int summary = 0; bool reminder = false;
            foreach (RawEvent e in b.Events)
            {
                if (e.Id == 3040) summary += Number(e.At(0));
                else if (e.Id == 3041) reminder = true;
                else if (e.Id == 3039 || e.Id == 3074 || e.Id == 3075) Add(r, e, Address(e.At(0)), e.At(1), e.Id == 3039 ? "token missing or wrong, refused" : e.Id == 3074 ? "wrong token" : "no token");
            }
            int? v = f.Dword(RegPath.Cbt); int mode = v.HasValue ? v.Value : f.Build >= Build2025 ? 1 : 0;
            r.State = (mode == 2 ? "Always" : mode == 1 ? "When supported" : "Never") + (v.HasValue ? "" : " (default)");
            if (mode == 2) { Enforced(r, r.Events, b); return; }
            if (r.Events > 0) { r.Verdict = Verdict.Blocked; r.Reason = r.Events + " bind(s) over TLS without a valid channel binding token."; return; }
            if (mode == 1) { ReadyIf(f, r, b, Later(b.Oldest, AuditFrom(f, "ldap", (f.Dword(RegPath.LdapDiag) ?? 0) >= 2)), "No event 3039, 3074 or 3075 in the window."); return; }
            if (summary > 0) { r.Events = summary; r.Verdict = Verdict.Blocked; r.Reason = summary + " unprotected bind(s) over TLS (event 3040). Set the policy to When supported and turn on auditing to see the clients."; return; }
            if (b.Usable && !reminder) { NoData(r, "Event 3041 is missing, so this DC may not check channel binding at all."); return; }
            ReadyIf(f, r, b, b.Oldest, "No event 3040 in the window.");
        }

        static void Smb(DcFacts f, AreaResult r, string log, int id, string required, string policy, string local, string audit, string who)
        {
            EventBatch b = f.Log(log);
            foreach (RawEvent e in b.Events) if (e.Id == id) Add(r, e, e.Get(who).TrimStart('\\'), e.Get("UserName"), id == 3021 || id == 31998 ? "cannot sign" : "cannot encrypt");
            int? v = f.Dword(required); r.State = v == 1 ? "Required" : v.HasValue ? "Not required" : "No value set";
            if (v == 1) { Enforced(r, r.Events, b); return; }
            if (r.Events > 0) { r.Verdict = Verdict.Blocked; r.Reason = r.Offenders.Count + " device(s) that " + (id == 3021 || id == 31998 ? "cannot sign." : "cannot encrypt."); return; }
            if (f.Build < Build2025) { NoData(r, "This Windows version cannot record it. Auditing exists from Windows Server 2025 on."); return; }
            int? a = f.Dword(policy + audit) ?? f.Dword(local + audit);
            ReadyIf(f, r, b, Later(b.Oldest, AuditFrom(f, audit, a == 1)), "No event " + id + " in the window.");
        }

        static void Rc4(DcFacts f, AreaResult r)
        {
            EventBatch b = f.Log("krb");
            foreach (RawEvent e in b.Events)
            {
                int t = Hex(e.Get("TicketEncryptionType")); if (t != 0x17 && t != 0x18 && t != 1 && t != 3) continue;
                string svc = e.Get("ServiceName"), user = e.Get("TargetUserName");
                Add(r, e, Address(e.Get("IpAddress")), e.Id == 4769 ? svc : user, (t == 1 || t == 3 ? "DES" : "RC4") + (e.Id == 4769 ? " service ticket, asked for by " + user : " logon ticket"));
            }
            int? v = f.Dword(RegPath.KrbPol + "SupportedEncryptionTypes"); bool off = v.HasValue && v.Value != 0 && (v.Value & 7) == 0;
            r.State = !v.HasValue || v.Value == 0 ? "No value set" : off ? "AES only" : "RC4 or DES allowed";
            if (off) { Enforced(r, r.Events, b); return; }
            if (r.Events > 0) { r.Verdict = Verdict.Blocked; r.Reason = (b.Cut ? "At least " : "") + r.Events + " RC4 or DES ticket(s)."; return; }
            // Oldest is here the oldest ticket event of any type: it proves that tickets were audited from then on.
            if (b.Usable && !b.Oldest.HasValue) { NoData(r, "No ticket event at all: Kerberos auditing is off, or the log was cleared."); return; }
            ReadyIf(f, r, b, b.Oldest, "Tickets were recorded and none used RC4 or DES.");
        }

        static void Ntlm(DcFacts f, AreaResult r)
        {
            EventBatch b = f.Log("ntlm");
            foreach (RawEvent e in b.Events)
            {
                string client, account, detail;
                switch (e.Id)
                {
                    case 8004: case 8005: case 8006: client = e.Get("WorkstationName"); account = Join(e.Get("DomainName"), e.Get("UserName")); detail = "validated by this DC for " + e.Get("SChannelName"); break;
                    case 4030: case 4031: case 4032: case 4033: client = e.Get("AccountMachine"); account = Join(e.Get("AccountDomain"), e.Get("AccountName")); detail = "validated by this DC for " + e.Get("ServerName"); break;
                    case 8003: client = e.Get("Workstation"); account = Join(e.Get("DomainName"), e.Get("UserName")); detail = "logon to this DC"; break;
                    case 8002: client = "(this DC)"; account = Join(e.Get("ClientDomainName"), e.Get("ClientUserName")); detail = "logon to " + e.Get("ProcessName"); break;
                    case 4022: case 4023: client = Blank(e.Get("ClientIP")) ? e.Get("RemoteClientMachine") : Address(e.Get("ClientIP")); account = Join(e.Get("DomainName"), e.Get("Username")); detail = "logon to this DC"; break;
                    case 8001: client = "(this DC)"; account = Join(e.Get("DomainName"), e.Get("UserName")); detail = "connects to " + e.Get("TargetName"); break;
                    case 4020: case 4021: client = "(this DC)"; account = Join(e.Get("DomainName"), e.Get("Username")); detail = "connects to " + (!Blank(e.Get("TargetMachine")) ? e.Get("TargetMachine") : !Blank(e.Get("TargetNetworkName")) ? e.Get("TargetNetworkName") : Blank(e.Get("TargetIP")) ? "a server that was not recorded" : e.Get("TargetIP")); break;
                    default: continue;
                }
                Add(r, e, client, account, detail);
            }
            int? deny = f.Dword(RegPath.Netlogon + "RestrictNTLMInDomain"), block = f.Dword(RegPath.NtlmPol + "BlockAll");
            bool on = deny == 7; r.State = on ? "Denied in the domain" : deny.HasValue && deny.Value != 0 ? "Partly denied (" + deny + ")" : block == 1 ? "BlockAll set" : "Allowed";
            if (on) { Enforced(r, r.Events, b); return; }
            if (r.Events > 0) { r.Verdict = Verdict.Blocked; r.Reason = (b.Cut ? "At least " : "") + r.Events + " NTLM authentication(s)."; return; }
            ReadyIf(f, r, b, Later(b.Oldest, AuditFrom(f, "AuditNTLMInDomain", f.Dword(RegPath.Netlogon + "AuditNTLMInDomain") == 7)), "No NTLM event in the window.");
        }

        // "" when this DC would record a client that does not meet the area. Otherwise the reason why zero events prove nothing.
        public static string Proof(DcFacts f, string key, DateTime from)
        {
            EventBatch b = f.Log(key.StartsWith("ldap", StringComparison.Ordinal) ? "ds" : key.StartsWith("smb-in", StringComparison.Ordinal) ? "smbsrv" : key.StartsWith("smb-out", StringComparison.Ordinal) ? "smbcli" : key == "rc4" ? "krb" : "ntlm");
            if (!b.Usable) return "The log could not be read: " + Why(b); // Event 2888 needs no auditing, but it is a summary that comes once in 24 hours.
            if (key == "ldap-sign") return (f.Dword(RegPath.LdapDiag) ?? 0) >= 2 || f.Now - from >= TimeSpan.FromHours(25) ? "" : "Auditing is off, and the summary of refused binds (event 2888) comes only once in 24 hours.";
            if (key == "rc4") return b.Oldest.HasValue ? "" : "No ticket event at all: Kerberos auditing is off, or the log was cleared.";
            if (key.StartsWith("smb", StringComparison.Ordinal) && f.Build < Build2025) return "This Windows version cannot record it.";
            bool on; bool server = key.StartsWith("smb-in", StringComparison.Ordinal);
            if (key == "ldap-cbt") on = (f.Dword(RegPath.LdapDiag) ?? 0) >= 2; else if (key == "ntlm") on = f.Dword(RegPath.Netlogon + "AuditNTLMInDomain") == 7;
            else { string a = "Audit" + (server ? "Client" : "Server") + "DoesNotSupport" + (key.EndsWith("sign", StringComparison.Ordinal) ? "Signing" : "Encryption"); on = (f.Dword((server ? RegPath.SrvPol : RegPath.WksPol) + a) ?? f.Dword((server ? RegPath.Srv : RegPath.Wks) + a)) == 1; }
            return on ? "" : "Auditing is off, so such a client is not recorded.";
        }

        // ---------------------------------------------------------------- shared rules
        static void Enforced(AreaResult r, int refused, EventBatch b)
        {
            r.Verdict = Verdict.Enforced; r.Events = refused;
            r.Reason = refused > 0 ? refused + " event(s) from clients that do not meet it: these clients may be failing now." : b.Usable ? "No event from a client that fails." : "Events could not be read: " + Why(b);
        }
        static void NoData(AreaResult r, string why) { r.Verdict = Verdict.NoData; r.Reason = why; }
        static string Why(EventBatch b) { return b.Missing ? "the log does not exist on this server." : b.Error; }

        // null = auditing is off. Otherwise the moment from which it is known to be on.
        static DateTime? AuditFrom(DcFacts f, string key, bool on) { if (!on) return null; DateTime t; return f.AuditSince.TryGetValue(key, out t) ? t : f.Now; }
        static DateTime? Later(DateTime? a, DateTime? b) { if (!b.HasValue) return DateTime.MaxValue; if (!a.HasValue) return null; return a.Value > b.Value ? a : b; }

        static void ReadyIf(DcFacts f, AreaResult r, EventBatch b, DateTime? since, string good)
        {
            if (!b.Usable) { NoData(r, "The log could not be read: " + Why(b)); return; }
            if (b.Cut) { NoData(r, "The log is too large to read completely in the time allowed. Use a shorter window."); return; }
            if (b.Gap.Length > 0) { NoData(r, b.Gap); return; }
            if (since == DateTime.MaxValue) { NoData(r, "Auditing is off, so no event could be written."); return; }
            if (!since.HasValue) { NoData(r, "The log is empty, so it proves nothing."); return; }
            if (since.Value > f.From.AddHours(1))
            {
                double h = Math.Max(0, (f.Now - since.Value).TotalHours);
                NoData(r, "Proof covers only the last " + (h < 48 ? h.ToString("0", CultureInfo.InvariantCulture) + " hour(s)" : (h / 24).ToString("0.0", CultureInfo.InvariantCulture) + " days") + " of " + f.WindowDays + " day(s): the log or the auditing does not go back further."); return;
            }
            if (f.UpDays < 0) { NoData(r, "It is not known whether the DC was running during the window."); return; }
            if (f.UpDays < Math.Max(1, f.WindowDays - 1)) { NoData(r, "The DC was running on only " + f.UpDays + " of " + f.WindowDays + " days."); return; }
            r.Verdict = Verdict.Ready; r.Reason = good;
        }

        static void Add(AreaResult r, RawEvent e, string client, string account, string detail)
        {
            r.Events++; client = Blank(client) ? "(not recorded)" : client.Trim(); account = Blank(account) ? "(not recorded)" : account.Trim();
            foreach (Offender o in r.Offenders)
                if (string.Equals(o.Client, client, StringComparison.OrdinalIgnoreCase) && string.Equals(o.Account, account, StringComparison.OrdinalIgnoreCase) && o.Detail == detail)
                { o.Count++; if (e.Time < o.First) o.First = e.Time; if (e.Time > o.Last) o.Last = e.Time; return; }
            Offender n = new Offender(); n.Dc = r.Dc; n.Client = client; n.Account = account; n.Detail = detail; n.Count = 1; n.First = n.Last = e.Time; r.Offenders.Add(n);
        }

        static bool Blank(string s) { s = (s ?? "").Trim(); return s.Length == 0 || s == "-" || string.Equals(s, "Null", StringComparison.OrdinalIgnoreCase) || string.Equals(s, "(Null)", StringComparison.OrdinalIgnoreCase); }
        static string Join(string d, string u) { return Blank(u) ? "" : Blank(d) ? u : d + "\\" + u; }
        static int Number(string s) { int n; return int.TryParse((s ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out n) && n > 0 ? n : 0; }
        static int Hex(string s)
        {
            s = (s ?? "").Trim(); int n;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return int.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out n) ? n : -1;
            return int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out n) ? n : -1;
        }
        // "10.0.0.5:49213" -> "10.0.0.5"; "[fe80::1%4]:389" -> "fe80::1%4"; "::ffff:10.0.0.5" -> "10.0.0.5"
        public static string Address(string s)
        {
            s = (s ?? "").Trim();
            if (s.StartsWith("[", StringComparison.Ordinal)) { int e = s.IndexOf(']'); if (e > 0) s = s.Substring(1, e - 1); }
            else if (s.IndexOf(':') >= 0 && s.IndexOf(':') == s.LastIndexOf(':')) s = s.Substring(0, s.IndexOf(':'));
            if (s.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) && s.IndexOf('.') > 0) s = s.Substring(7);
            return s;
        }

        // ---------------------------------------------------------------- all DCs
        public static List<AreaSummary> Summarise(List<DcFacts> dcs)
        {
            List<AreaSummary> all = new List<AreaSummary>();
            foreach (Area a in Areas) { AreaSummary s = new AreaSummary(); s.Area = a; all.Add(s); }
            foreach (DcFacts f in dcs) { List<AreaResult> l = Evaluate(f); for (int i = 0; i < l.Count; i++) all[i].Dcs.Add(l[i]); }
            foreach (AreaSummary s in all)
            {
                int[] n = new int[4]; Dictionary<string, bool> who = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase); AreaResult show = null;
                foreach (AreaResult r in s.Dcs) { n[(int)r.Verdict]++; s.Events += r.Events; foreach (Offender o in r.Offenders) who[o.Client + "|" + o.Account] = true; }
                s.Clients = who.Count;
                s.Verdict = n[(int)Verdict.Blocked] > 0 ? Verdict.Blocked : n[(int)Verdict.NoData] > 0 || s.Dcs.Count == 0 ? Verdict.NoData : n[(int)Verdict.Ready] > 0 ? Verdict.Ready : Verdict.Enforced;
                foreach (AreaResult r in s.Dcs) if (r.Verdict == s.Verdict) { show = r; break; }
                if (show != null) s.Reason = s.Dcs.Count == 1 ? show.Reason : n[(int)s.Verdict] + " of " + s.Dcs.Count + " DCs: " + show.Dc + " - " + show.Reason;
            }
            return all;
        }
    }
}
