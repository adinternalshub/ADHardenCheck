// ADInternals HardenCheck - GPO plan: areas, names, policy files and conflicts. No network access in this file.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace ADHardenCheck
{
    // Which Windows component applies a value. Two different ones for the same value do not follow the link order.
    public enum GpoPart { Registry, Security, Audit, Preference }

    public sealed class GpoSetting
    {
        public string Id = "";        // reg:path | right:name | account:name | audit:{guid}, lower case
        public string Title = "";     // as shown
        public string Canon = "";     // comparable value: dword:1, sz:text, sids, number
        public GpoPart Part;
        public string Key = "", Value = "", Inf = "";
        public uint Type; public byte[] Data;
        public string Category = "", Proof = "";
        public string Shown { get { return GpoText.Show(this); } }
    }

    public sealed class LeftOut { public string Name = "", Value = "", Area = "", Reason = ""; }

    public sealed class GpoPlan
    {
        public string Area = "", Title = "", Name = ""; public bool Use = true;
        public bool DomainRoot { get { return Area == "Accounts"; } }
        public string LinkTo { get { return DomainRoot ? "domain root" : "Domain Controllers OU"; } }
        public readonly List<GpoSetting> Settings = new List<GpoSetting>();
    }

    public sealed class GpoSet
    {
        public string Domain = ""; public readonly List<GpoPlan> Gpos = new List<GpoPlan>(); public readonly List<LeftOut> Left = new List<LeftOut>();
        public List<GpoPlan> Chosen { get { List<GpoPlan> l = new List<GpoPlan>(); foreach (GpoPlan p in Gpos) if (p.Use) l.Add(p); return l; } }
    }

    // ---------------------------------------------------------------- names
    public static class GpoNames
    {
        public const string DefaultTemplate = "{Prefix}-DC-{Area}-{Version}";
        public static string Fill(string template, string prefix, string area, string version, string domain, DateTime date)
        {
            string s = Regex.Replace(template ?? "", @"\{([^{}]*)\}", delegate(Match m)
            {
                switch (m.Groups[1].Value.Trim().ToLowerInvariant())
                {
                    case "prefix": return (prefix ?? "").Trim(); case "area": return area; case "version": return (version ?? "").Trim();
                    case "domain": return domain; case "date": return date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                    default: return m.Value;
                }
            });
            return s.Trim(' ', '-', '_');
        }
        // Empty text = the name can be used. Names are not unique in AD, so a name that exists is refused here.
        public static string Problem(string name, List<string> others, ICollection<string> existing)
        {
            string n = (name ?? "").Trim();
            if (n.Length == 0) return "Type a name.";
            if (n.Length > 255) return "Longer than 255 characters.";
            foreach (char c in n) if (char.IsControl(c)) return "Contains a control character.";
            Match m = Regex.Match(n, @"\{[^{}]*\}"); if (m.Success) return "Unknown placeholder " + m.Value + ".";
            foreach (string o in others) if (string.Equals((o ?? "").Trim(), n, StringComparison.OrdinalIgnoreCase)) return "Used twice in this set.";
            if (existing != null) foreach (string e in existing) if (string.Equals(e.Trim(), n, StringComparison.OrdinalIgnoreCase)) return "Exists in this domain. Choose another name or version.";
            return "";
        }
    }

    // ---------------------------------------------------------------- plan
    public static class GpoPlanner
    {
        static readonly string[][] AreaList = {
            new string[] { "LDAP", "LDAP signing and channel binding" }, new string[] { "SMB", "SMB signing and encryption" }, new string[] { "Kerberos", "Kerberos encryption types" }, new string[] { "NTLM", "NTLM restrictions" },
            new string[] { "UserRights", "User rights" }, new string[] { "Audit", "Advanced audit policy" }, new string[] { "Accounts", "Password and lockout policy" }, new string[] { "Baseline", "All other registry values" } };

        static string AreaFor(BaselineItem i, string impact)
        {
            if (impact.StartsWith("ldap", StringComparison.Ordinal)) return "LDAP"; if (impact.StartsWith("smb", StringComparison.Ordinal)) return "SMB"; if (impact == "rc4") return "Kerberos"; if (impact == "ntlm" || i.Category == "NTLMLess") return "NTLM";
            switch (i.Kind) { case CheckKind.UserRight: return "UserRights"; case CheckKind.Audit: return "Audit"; case CheckKind.Sam: return "Accounts"; default: return "Baseline"; }
        }

        // domainDcs: every DC of the domain. facts: the DCs that the impact check has read. domainSid may be empty when it is not known yet.
        public static GpoSet Build(string domain, string domainSid, Baseline b, List<string> domainDcs, List<DcFacts> facts, bool withoutProof)
        {
            GpoSet set = new GpoSet(); set.Domain = domain; Dictionary<string, GpoPlan> plans = new Dictionary<string, GpoPlan>();
            foreach (string[] a in AreaList) { GpoPlan p = new GpoPlan(); p.Area = a[0]; p.Title = a[1]; plans[a[0]] = p; set.Gpos.Add(p); }
            List<DcFacts> mine = new List<DcFacts>(); List<string> missing = new List<string>();
            foreach (string h in domainDcs) { DcFacts f = null; foreach (DcFacts x in facts) if (x.Is(h)) f = x; if (f == null) missing.Add(h); else mine.Add(f); }
            List<AreaSummary> areas = mine.Count > 0 ? Impact.Summarise(mine) : null;

            List<BaselineItem> items = new List<BaselineItem>(); if (b != null) items.AddRange(b.Items);
            // None of Microsoft's checks covers LDAP, so these two come from the impact check and not from the baseline.
            items.Add(Ldap(RegPath.Signing)); items.Add(Ldap(RegPath.Cbt));
            string threshold = ""; foreach (BaselineItem i in items) if (i.Include && i.Kind == CheckKind.Sam && i.Name == "Account lockout threshold") threshold = i.Value;

            foreach (BaselineItem i in items)
            {
                string impact = i.Name == RegPath.Signing ? "ldap-sign" : i.Name == RegPath.Cbt ? "ldap-cbt" : Impact.AreaOf(i.Category, i.Name); string area = AreaFor(i, impact);
                if (!i.Include) { if (i.Carrier != Carrier.Nothing) Out(set, i, area, i.Carrier == Carrier.NeedsTest ? i.Note : "Not ticked in the baseline."); continue; }
                string why, proof; GpoSetting s = null;
                if (!Proven(impact, areas, missing, withoutProof, out proof, out why)) { Out(set, i, area, why); continue; }
                try { s = Make(i, domainSid, threshold); } catch (FormatException ex) { Out(set, i, area, ex.Message); continue; }
                s.Category = i.Category; s.Proof = proof; plans[area].Settings.Add(s);
            }
            foreach (GpoPlan p in set.Gpos) p.Use = p.Settings.Count > 0;
            return set;
        }

        // A GPO on the Domain Controllers OU reaches every DC of the domain, also those with another Windows version than the tested one.
        public static string VersionWarning(Baseline b, Dictionary<string, string> builds)
        {
            string tested = b == null ? "" : b.Build.Split('.')[0]; if (tested.Length == 0) return ""; List<string> l = new List<string>();
            foreach (KeyValuePair<string, string> d in builds) { string x = (d.Value ?? "").Split('.')[0]; if (x.Length > 0 && x != "0" && x != tested) l.Add(d.Key + " (" + x + ")"); }
            return l.Count == 0 ? "" : "These DCs run another Windows version than the tested server (" + tested + "), and the GPOs reach them too: " + string.Join(", ", l.ToArray()) + ". Test one DC of each version first.";
        }

        static BaselineItem Ldap(string path) { BaselineItem i = new BaselineItem(); i.Category = "LDAP"; i.Name = path; i.Type = "REG_DWORD"; i.Value = "2"; i.Kind = CheckKind.Registry; i.Carrier = Carrier.RegistryTattoo; i.Include = true; return i; }
        static void Out(GpoSet s, BaselineItem i, string area, string why) { LeftOut l = new LeftOut(); l.Name = i.Name; l.Value = i.Shown; l.Area = area; l.Reason = why; s.Left.Add(l); }

        // Blocked never goes into a GPO. Without proof it goes in only when the user has asked for it.
        static bool Proven(string impact, List<AreaSummary> areas, List<string> missing, bool withoutProof, out string proof, out string why)
        {
            why = ""; if (impact.Length == 0) { proof = "Not measurable"; return true; }
            AreaSummary a = null; if (areas != null) foreach (AreaSummary x in areas) if (x.Area.Key == impact) a = x;
            if (a != null && a.Verdict == Verdict.Blocked) { proof = ""; why = "Blocked by clients. " + a.Reason; return false; }
            string gap = a == null ? "The impact check has not been run for this domain." : a.Verdict == Verdict.NoData ? a.Reason : missing.Count > 0 ? missing.Count + " DC(s) of the domain were not checked: " + string.Join(", ", missing.ToArray()) : "";
            if (gap.Length == 0) { proof = Impact.VerdictText(a.Verdict); return true; }
            proof = "No proof"; if (withoutProof) return true;
            why = "No impact data. " + gap; return false;
        }

        // FormatException = this value cannot be carried safely; its message is the reason that the user sees.
        public static GpoSetting Make(BaselineItem i, string domainSid, string threshold)
        {
            GpoSetting s = new GpoSetting(); s.Title = i.Name;
            if (i.Kind == CheckKind.Audit)
            {
                string g; if (!GpoText.AuditGuid.TryGetValue(i.Name, out g)) throw new FormatException("This audit subcategory is not known.");
                int v = Array.IndexOf(GpoText.AuditValues, i.Value); if (v < 0) throw new FormatException("The audit value could not be read.");
                s.Id = "audit:" + g; s.Part = GpoPart.Audit; s.Canon = v.ToString(CultureInfo.InvariantCulture); s.Value = g; return s;
            }
            if (i.Kind == CheckKind.UserRight)
            {
                if (!Regex.IsMatch(i.Name, "^Se[A-Za-z]+$")) throw new FormatException("This user right is not known.");
                List<string> sids = new List<string>();
                foreach (string raw in i.Value.Split(',')) { string x = raw.Trim(); if (x.Length == 0) continue; if (!Regex.IsMatch(x, @"^S-1(-\d+)+$")) throw new FormatException("The member list could not be read."); if (x.StartsWith("S-1-5-21-", StringComparison.Ordinal) && (domainSid.Length == 0 || !x.StartsWith(domainSid + "-", StringComparison.Ordinal))) throw new FormatException("Holds an account of another domain: " + x); sids.Add(x); }
                sids.Sort(StringComparer.Ordinal); s.Id = "right:" + i.Name.ToLowerInvariant(); s.Part = GpoPart.Security; s.Canon = string.Join(",", sids.ToArray());
                s.Inf = i.Name + " = " + (sids.Count == 0 ? "" : "*" + string.Join(",*", sids.ToArray())); return s;
            }
            if (i.Kind == CheckKind.Sam)
            {
                string k; if (!GpoText.AccountKey.TryGetValue(i.Name, out k)) throw new FormatException("This account policy is not known.");
                string v = i.Value.Equals("TRUE", StringComparison.OrdinalIgnoreCase) ? "1" : i.Value.Equals("FALSE", StringComparison.OrdinalIgnoreCase) ? "0" : i.Value; int n;
                if (!int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out n)) throw new FormatException("The value is not a number.");
                if ((k == "LockoutDuration" || k == "ResetLockoutCount") && (threshold.Length == 0 || threshold == "0")) throw new FormatException("Windows accepts it only together with a lockout threshold above 0.");
                if (k == "MinimumPasswordLength" && n > 14) throw new FormatException("More than 14 characters needs the setting \"Relax minimum password length limits\" first.");
                s.Id = "account:" + k.ToLowerInvariant(); s.Part = GpoPart.Security; s.Canon = n.ToString(CultureInfo.InvariantCulture); s.Inf = k + " = " + s.Canon; return s;
            }
            int cut = i.Name.LastIndexOf('\\'); if (i.Kind != CheckKind.Registry || cut <= 0) throw new FormatException("Not recognised.");
            s.Key = i.Name.Substring(0, cut); s.Value = i.Name.Substring(cut + 1); s.Id = "reg:" + i.Name.ToLowerInvariant(); s.Part = GpoPart.Registry;
            switch (i.Type)
            {
                case "REG_DWORD": s.Type = 4; uint d; try { d = Reg.ParseDword(i.Value); } catch (Exception) { throw new FormatException("The value is not a number."); } s.Data = BitConverter.GetBytes(d); break;
                case "REG_QWORD": s.Type = 11; ulong q; if (!ulong.TryParse(i.Value, NumberStyles.None, CultureInfo.InvariantCulture, out q)) throw new FormatException("The value is not a number."); s.Data = BitConverter.GetBytes(q); break;
                case "REG_SZ": case "REG_EXPAND_SZ": s.Type = i.Type == "REG_SZ" ? 1u : 2u; s.Data = Encoding.Unicode.GetBytes(i.Value + "\0"); break;
                default: throw new FormatException("A value of type " + (i.Type.Length == 0 ? "unknown" : i.Type) + " is not put into a GPO. Set it by hand.");
            }
            s.Canon = GpoText.Canon(s.Type, s.Data);
            // Windows shows these under Security Options. Text stays in the registry part: its quoting in the template is not documented.
            string t; if (s.Type == 4 && GpoText.SecurityOptions.TryGetValue(i.Name, out t) && t == "4") { s.Part = GpoPart.Security; s.Inf = "MACHINE\\" + i.Name + "=4," + BitConverter.ToUInt32(s.Data, 0).ToString(CultureInfo.InvariantCulture); }
            return s;
        }
    }

    // ---------------------------------------------------------------- files inside a GPO
    public static class GpoFiles
    {
        public const string Pol = @"Machine\Registry.pol", Inf = @"Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf", Csv = @"Machine\Microsoft\Windows NT\Audit\audit.csv", Pref = @"Machine\Preferences\Registry\Registry.xml";

        public static Dictionary<string, byte[]> Build(GpoPlan p)
        {
            Dictionary<string, byte[]> f = new Dictionary<string, byte[]>(); List<GpoSetting> reg = Of(p, GpoPart.Registry), sec = Of(p, GpoPart.Security), aud = Of(p, GpoPart.Audit);
            if (reg.Count > 0) f[Pol] = WritePol(reg); if (sec.Count > 0) f[Inf] = WriteInf(sec); if (aud.Count > 0) f[Csv] = WriteCsv(aud);
            // Read the files back before anything is created: a GPO must say exactly what the plan says.
            string bad = Differs(p, f); if (bad.Length > 0) throw new InvalidDataException("The policy files of " + p.Name + " are not correct: " + bad);
            return f;
        }
        public static string Differs(GpoPlan p, Dictionary<string, byte[]> files)
        {
            List<GpoSetting> got = new List<GpoSetting>(); foreach (KeyValuePair<string, byte[]> k in files) got.AddRange(Parse(k.Key, k.Value));
            if (got.Count != p.Settings.Count) return got.Count + " values instead of " + p.Settings.Count;
            foreach (GpoSetting s in p.Settings) { bool ok = false; foreach (GpoSetting g in got) if (g.Id == s.Id && g.Canon == s.Canon && g.Part == s.Part) ok = true; if (!ok) return s.Title; }
            return "";
        }
        static List<GpoSetting> Of(GpoPlan p, GpoPart part) { List<GpoSetting> l = new List<GpoSetting>(); foreach (GpoSetting s in p.Settings) if (s.Part == part) l.Add(s); return l; }

        // Client-side extension and its editor, sorted by GUID, as the Group Policy editor writes them.
        public static string Extensions(GpoPlan p)
        {
            string e = ""; if (Of(p, GpoPart.Registry).Count > 0) e += "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]";
            if (Of(p, GpoPart.Security).Count > 0) e += "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]";
            if (Of(p, GpoPart.Audit).Count > 0) e += "[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]";
            return e;
        }
        public static string GptIni(string old, int version)
        {
            string line = "Version=" + version.ToString(CultureInfo.InvariantCulture); if (Regex.IsMatch(old ?? "", @"(?im)^\s*Version\s*=\s*\d+")) return Regex.Replace(old, @"(?im)^\s*Version\s*=\s*\d+", line);
            return "[General]\r\n" + line + "\r\n" + Regex.Replace(old ?? "", @"(?i)^\s*\[General\]\s*", "");
        }

        static byte[] WritePol(List<GpoSetting> l)
        {
            using (MemoryStream m = new MemoryStream())
            {
                Put(m, new byte[] { 0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0 });
                foreach (GpoSetting s in l)
                {
                    Put(m, Encoding.Unicode.GetBytes("[" + s.Key + "\0;" + s.Value + "\0;")); Put(m, BitConverter.GetBytes(s.Type)); Put(m, Encoding.Unicode.GetBytes(";"));
                    Put(m, BitConverter.GetBytes((uint)s.Data.Length)); Put(m, Encoding.Unicode.GetBytes(";")); Put(m, s.Data); Put(m, Encoding.Unicode.GetBytes("]"));
                }
                return m.ToArray();
            }
        }
        static void Put(MemoryStream m, byte[] b) { m.Write(b, 0, b.Length); }

        static byte[] WriteInf(List<GpoSetting> l)
        {
            StringBuilder b = new StringBuilder("[Unicode]\r\nUnicode=yes\r\n"); string[] id = { "account:", "reg:", "right:" }, head = { "System Access", "Registry Values", "Privilege Rights" };
            for (int i = 0; i < 3; i++) { bool first = true; foreach (GpoSetting s in l) { if (!s.Id.StartsWith(id[i], StringComparison.Ordinal)) continue; if (first) b.Append("[").Append(head[i]).Append("]\r\n"); first = false; b.Append(s.Inf).Append("\r\n"); } }
            b.Append("[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n");
            byte[] x = Encoding.Unicode.GetBytes(b.ToString()), r = new byte[x.Length + 2]; r[0] = 0xFF; r[1] = 0xFE; Buffer.BlockCopy(x, 0, r, 2, x.Length); return r;
        }
        static byte[] WriteCsv(List<GpoSetting> l)
        {
            StringBuilder b = new StringBuilder("Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n");
            foreach (GpoSetting s in l) b.Append(",System,Audit ").Append(s.Title).Append(",").Append(s.Value).Append(",").Append(GpoText.AuditValues[int.Parse(s.Canon, CultureInfo.InvariantCulture)]).Append(",,").Append(s.Canon).Append("\r\n");
            return Encoding.ASCII.GetBytes(b.ToString());
        }

        // ---- reading, also for GPOs that others have made ----
        public static List<GpoSetting> Parse(string file, byte[] d)
        {
            if (file.EndsWith("Registry.pol", StringComparison.OrdinalIgnoreCase)) return ReadPol(d); if (file.EndsWith("GptTmpl.inf", StringComparison.OrdinalIgnoreCase)) return ReadInf(Text(d));
            if (file.EndsWith("audit.csv", StringComparison.OrdinalIgnoreCase)) return ReadCsv(Text(d)); return ReadPref(d);
        }
        static string Text(byte[] d) { using (StreamReader r = new StreamReader(new MemoryStream(d), Encoding.Default, true)) return r.ReadToEnd(); }
        static GpoSetting New(string id, string title, string canon, GpoPart part) { GpoSetting s = new GpoSetting(); s.Id = id.ToLowerInvariant(); s.Title = title; s.Canon = canon; s.Part = part; return s; }

        public static List<GpoSetting> ReadPol(byte[] d)
        {
            List<GpoSetting> l = new List<GpoSetting>(); if (d.Length == 0) return l;
            if (d.Length < 8 || d[0] != 0x50 || d[1] != 0x52 || d[2] != 0x65 || d[3] != 0x67) throw new InvalidDataException("Registry.pol has no valid header.");
            int p = 8;
            while (p < d.Length)
            {
                Expect(d, ref p, '['); string key = Str(d, ref p); Expect(d, ref p, ';'); string val = Str(d, ref p); Expect(d, ref p, ';');
                uint type = U32(d, ref p); Expect(d, ref p, ';'); uint size = U32(d, ref p); Expect(d, ref p, ';');
                if (size > d.Length - p) throw new InvalidDataException("Registry.pol ends inside a value."); byte[] x = new byte[size]; Buffer.BlockCopy(d, p, x, 0, (int)size); p += (int)size; Expect(d, ref p, ']');
                if (val.Length == 0) continue;
                GpoSetting s;
                if (val.StartsWith("**del.", StringComparison.OrdinalIgnoreCase)) s = New("reg:" + key + "\\" + val.Substring(6), key + "\\" + val.Substring(6), "deleted", GpoPart.Registry);
                else if (val.StartsWith("**", StringComparison.Ordinal)) s = New("regkey:" + key, key, val, GpoPart.Registry);
                else { s = New("reg:" + key + "\\" + val, key + "\\" + val, GpoText.Canon(type, x), GpoPart.Registry); s.Type = type; s.Data = x; }
                s.Key = key; s.Value = val; l.Add(s);
            }
            return l;
        }
        static void Expect(byte[] d, ref int p, char c) { if (p + 2 > d.Length || d[p] != (byte)c || d[p + 1] != 0) throw new InvalidDataException("Registry.pol is damaged at byte " + p + "."); p += 2; }
        static uint U32(byte[] d, ref int p) { if (p + 4 > d.Length) throw new InvalidDataException("Registry.pol ends too early."); uint v = BitConverter.ToUInt32(d, p); p += 4; return v; }
        static string Str(byte[] d, ref int p) { int s = p; while (p + 2 <= d.Length) { if (d[p] == 0 && d[p + 1] == 0) { string r = Encoding.Unicode.GetString(d, s, p - s); p += 2; return r; } p += 2; } throw new InvalidDataException("Registry.pol ends inside a name."); }

        public static List<GpoSetting> ReadInf(string text)
        {
            List<GpoSetting> l = new List<GpoSetting>(); string sec = "";
            foreach (string raw in text.Split('\n'))
            {
                string t = raw.Trim(); if (t.Length == 0 || t[0] == ';') continue; if (t[0] == '[') { sec = t.Trim('[', ']').Trim().ToLowerInvariant(); continue; }
                if (sec == "service general setting") { string[] f = t.Split(','); if (f.Length > 1 && Regex.IsMatch(f[1].Trim(), @"^\d+$")) { string n = f[0].Trim().Trim('"'); string path = @"SYSTEM\CurrentControlSet\Services\" + n + @"\Start"; l.Add(New("reg:" + path, path, "dword:" + f[1].Trim(), GpoPart.Security)); } continue; }
                int eq = t.IndexOf('='); if (eq <= 0) continue; string k = t.Substring(0, eq).Trim(), v = t.Substring(eq + 1).Trim();
                if (sec == "system access") l.Add(New("account:" + k, k, v.Trim('"'), GpoPart.Security));
                else if (sec == "event audit") l.Add(New("legacyaudit:" + k, k, v, GpoPart.Security));
                else if (sec == "privilege rights")
                {
                    List<string> m = new List<string>(); foreach (string x in v.Split(',')) { string y = x.Trim().TrimStart('*'); if (y.Length > 0) m.Add(y); }
                    m.Sort(StringComparer.Ordinal); l.Add(New("right:" + k, k, string.Join(",", m.ToArray()), GpoPart.Security));
                }
                else if (sec == "registry values" && k.StartsWith("MACHINE\\", StringComparison.OrdinalIgnoreCase))
                {
                    string path = k.Substring(8); int c = v.IndexOf(','); if (c < 0) continue; string type = v.Substring(0, c).Trim(), val = v.Substring(c + 1); string canon;
                    if (type == "4") canon = "dword:" + val.Trim(); else if (type == "1" || type == "2") canon = "sz:" + val.Trim().Trim('"');
                    else if (type == "7") { string[] parts = val.Replace("\",\"", "\u0001").Split(','); for (int i = 0; i < parts.Length; i++) parts[i] = parts[i].Replace('\u0001', ',').Trim('"'); canon = path.EndsWith("LegalNoticeText", StringComparison.OrdinalIgnoreCase) ? "sz:" + string.Join("\r\n", parts) : "multi:" + string.Join("|", parts); }
                    else canon = "type " + type + ":" + val.Trim();
                    l.Add(New("reg:" + path, path, canon, GpoPart.Security));
                }
            }
            return l;
        }
        public static List<GpoSetting> ReadCsv(string text)
        {
            List<GpoSetting> l = new List<GpoSetting>();
            foreach (string raw in text.Split('\n'))
            {
                string[] f = raw.Trim().Split(','); if (f.Length < 7) continue; string g = f[3].Trim().ToLowerInvariant(); if (!Regex.IsMatch(g, @"^\{[0-9a-f-]{36}\}$")) continue;
                l.Add(New("audit:" + g, Regex.Replace(f[2].Trim(), "^Audit ", ""), f[6].Trim(), GpoPart.Audit));
            }
            return l;
        }
        static List<GpoSetting> ReadPref(byte[] d)
        {
            List<GpoSetting> l = new List<GpoSetting>(); XmlReaderSettings s = new XmlReaderSettings(); s.DtdProcessing = DtdProcessing.Prohibit; s.XmlResolver = null; XmlDocument x = new XmlDocument(); x.XmlResolver = null;
            using (XmlReader r = XmlReader.Create(new MemoryStream(d), s)) x.Load(r);
            foreach (XmlElement e in x.GetElementsByTagName("Properties"))
            {
                XmlElement up = e.ParentNode as XmlElement; if (up == null || up.Name != "Registry" || up.GetAttribute("disabled") == "1") continue;
                if (!e.GetAttribute("hive").Equals("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase) || e.GetAttribute("name").Length == 0) continue;
                string path = e.GetAttribute("key").Trim('\\') + "\\" + e.GetAttribute("name"), v = e.GetAttribute("value"), t = e.GetAttribute("type"); uint n;
                string canon = e.GetAttribute("action") == "D" ? "deleted" : t == "REG_DWORD" ? (uint.TryParse(v, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out n) ? "dword:" + n.ToString(CultureInfo.InvariantCulture) : "dword:" + v) : t == "REG_SZ" || t == "REG_EXPAND_SZ" ? "sz:" + v : t + ":" + v;
                l.Add(New("reg:" + path, path, canon, GpoPart.Preference));
            }
            return l;
        }
    }

    // ---------------------------------------------------------------- conflicts
    public enum LinkKind { Site, Domain, DcOu, ChildOu }
    public sealed class GpoLink { public LinkKind Kind; public string Where = ""; public int Order; public bool Enforced, Off; public string OffWhy = ""; }
    public sealed class ExistingGpo
    {
        public string Guid = "", Name = "", Error = ""; public bool Wmi;
        public readonly List<GpoLink> Links = new List<GpoLink>(); public readonly List<GpoSetting> Settings = new List<GpoSetting>();
    }
    public enum Clash { Same, NewWins, LinkOrder, OldWins, Unclear }
    public sealed class Conflict { public GpoPlan Plan; public GpoSetting Ours, Theirs; public ExistingGpo Gpo; public GpoLink Link; public Clash Kind; public string Text = ""; }

    public static class GpoConflicts
    {
        public static List<Conflict> Find(GpoSet set, List<ExistingGpo> gpos)
        {
            List<Conflict> l = new List<Conflict>();
            foreach (GpoPlan p in set.Chosen) foreach (GpoSetting s in p.Settings) foreach (ExistingGpo g in gpos) foreach (GpoSetting t in g.Settings)
            {
                bool wipe = t.Id.StartsWith("regkey:", StringComparison.Ordinal) && s.Id.StartsWith("reg:", StringComparison.Ordinal) && t.Id.Substring(7) == s.Key.ToLowerInvariant(), legacy = t.Id.StartsWith("legacyaudit:", StringComparison.Ordinal) && s.Part == GpoPart.Audit;
                if (t.Id != s.Id && !wipe && !legacy) continue;
                foreach (GpoLink k in g.Links)
                {
                    // Windows takes password and lockout values for the domain only from GPOs linked to the domain root.
                    if (k.Off || (p.DomainRoot && k.Kind != LinkKind.Domain)) continue;
                    Conflict c = new Conflict(); c.Plan = p; c.Ours = s; c.Theirs = t; c.Gpo = g; c.Link = k; Judge(c, wipe, legacy); l.Add(c);
                }
            }
            l.Sort(delegate(Conflict a, Conflict b) { int x = b.Kind.CompareTo(a.Kind); return x != 0 ? x : string.Compare(a.Ours.Title, b.Ours.Title, StringComparison.OrdinalIgnoreCase); });
            return l;
        }
        static void Judge(Conflict c, bool wipe, bool legacy)
        {
            GpoLink k = c.Link; string note = c.Gpo.Wmi ? " It has a WMI filter, so it may not apply to every DC." : "";
            if (legacy) { c.Kind = Clash.Unclear; c.Text = "This GPO sets the older audit categories. Turn on \"Force audit policy subcategory settings\", or remove them." + note; return; }
            if (!wipe && c.Ours.Canon == c.Theirs.Canon) { c.Kind = Clash.Same; c.Text = "Same value. No conflict." + note; return; }
            if (wipe || c.Ours.Part != c.Theirs.Part) { c.Kind = Clash.Unclear; c.Text = (wipe ? "This GPO deletes values in the same key." : "Another part of Group Policy sets this value, so the link order does not decide.") + " Remove it there first." + note; return; }
            if (k.Enforced) { c.Kind = Clash.OldWins; c.Text = "The existing GPO wins: its link is enforced." + note; return; }
            if (k.Kind == LinkKind.ChildOu) { c.Kind = Clash.OldWins; c.Text = "The existing GPO wins on the DCs in that OU." + note; return; }
            if (k.Kind == LinkKind.DcOu || (c.Plan.DomainRoot && k.Kind == LinkKind.Domain)) { c.Kind = Clash.LinkOrder; c.Text = "The new GPO wins only if it is linked above this one." + note; return; }
            c.Kind = Clash.NewWins; c.Text = "The new GPO wins: the Domain Controllers OU is closer to the DC." + note;
        }
        public static string KindText(Clash k) { switch (k) { case Clash.Same: return "Same value"; case Clash.NewWins: return "New one wins"; case Clash.LinkOrder: return "Link order decides"; case Clash.OldWins: return "Existing one wins"; default: return "Fix first"; } }

        // [LDAP://cn={guid},cn=policies,...;options] - the last entry has link order 1, the strongest.
        public static List<KeyValuePair<string, int>> ParseLinks(string gpLink)
        {
            List<KeyValuePair<string, int>> l = new List<KeyValuePair<string, int>>();
            foreach (Match m in Regex.Matches(gpLink ?? "", @"\[LDAP://([^\];]+);(\d+)\]", RegexOptions.IgnoreCase)) l.Add(new KeyValuePair<string, int>(m.Groups[1].Value, int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture)));
            l.Reverse(); return l;
        }
    }

    // ---------------------------------------------------------------- texts and tables
    public static class GpoText
    {
        public static readonly string[] AuditValues = { "No Auditing", "Success", "Failure", "Success and Failure" };
        public static readonly Dictionary<string, string> AccountKey = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
            { "Account lockout duration", "LockoutDuration" }, { "Account lockout threshold", "LockoutBadCount" }, { "Account lockout reset", "ResetLockoutCount" }, { "Allow Administrator lockout", "AllowAdministratorLockout" },
            { "Enforce password history", "PasswordHistorySize" }, { "Minimum password length", "MinimumPasswordLength" }, { "Password must meet complexity requirements", "PasswordComplexity" } };
        public static readonly Dictionary<string, string> AuditGuid = Table(AuditRaw, "{0cce", "-69ae-11d9-bed3-505054503030}");
        public static readonly Dictionary<string, string> SecurityOptions = Table(OptionRaw, "", "");

        static Dictionary<string, string> Table(string raw, string before, string after)
        {
            Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string x in raw.Split('|')) { int c = x.LastIndexOf(','); d[x.Substring(0, c)] = before + x.Substring(c + 1).ToLowerInvariant() + after; }
            return d;
        }
        public static string Canon(uint type, byte[] d)
        {
            if (type == 4 && d.Length == 4) return "dword:" + BitConverter.ToUInt32(d, 0).ToString(CultureInfo.InvariantCulture);
            if (type == 11 && d.Length == 8) return "qword:" + BitConverter.ToUInt64(d, 0).ToString(CultureInfo.InvariantCulture);
            if (type == 1 || type == 2) return "sz:" + Encoding.Unicode.GetString(d).TrimEnd('\0');
            if (type == 7) return "multi:" + Encoding.Unicode.GetString(d).TrimEnd('\0').Replace('\0', '|');
            return "type " + type + ":" + BitConverter.ToString(d);
        }
        public static string Show(GpoSetting s)
        {
            if (s.Id.StartsWith("regkey:", StringComparison.Ordinal)) return "deletes values (" + s.Canon + ")";
            if (s.Id.StartsWith("audit:", StringComparison.Ordinal)) { int n; return int.TryParse(s.Canon, out n) && n >= 0 && n < 4 ? AuditValues[n] : s.Canon; }
            if (s.Id.StartsWith("right:", StringComparison.Ordinal)) { if (s.Canon.Length == 0) return "nobody"; string[] a = s.Canon.Split(','); for (int i = 0; i < a.Length; i++) a[i] = Who(a[i]); return string.Join(", ", a); }
            int c = s.Id.StartsWith("reg:", StringComparison.Ordinal) ? s.Canon.IndexOf(':') : -1; return Regex.Replace(c < 0 ? s.Canon : s.Canon.Substring(c + 1), @"\s*[\r\n]+\s*", " ");
        }
        // Only well-known SIDs: Windows knows their names without asking a DC.
        static string Who(string sid)
        {
            if (!Regex.IsMatch(sid, @"^S-1-(1-0|5-\d{1,2}|5-32-\d+)$")) return sid;
            try { string n = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; int i = n.LastIndexOf('\\'); return i < 0 ? n : n.Substring(i + 1); } catch { return sid; }
        }
        const string AuditRaw = "Security State Change,9210|Security System Extension,9211|System Integrity,9212|IPsec Driver,9213|Other System Events,9214|Logon,9215|Logoff,9216|Account Lockout,9217|IPsec Main Mode,9218|IPsec Quick Mode,9219|IPsec Exte" +
            "nded Mode,921A|Special Logon,921B|Other Logon/Logoff Events,921C|Network Policy Server,9243|User / Device Claims,9247|Group Membership,9249|Access Rights,924B|File System,921D|Registry,921E|Kernel Object,921F|SAM,9220|Ce" +
            "rtification Services,9221|Application Generated,9222|Handle Manipulation,9223|File Share,9224|Filtering Platform Packet Drop,9225|Filtering Platform Connection,9226|Other Object Access Events,9227|Detailed File Share,924" +
            "4|Removable Storage,9245|Central Policy Staging,9246|Sensitive Privilege Use,9228|Non Sensitive Privilege Use,9229|Other Privilege Use Events,922A|Process Creation,922B|Process Termination,922C|DPAPI Activity,922D|RPC Ev" +
            "ents,922E|Plug and Play Events,9248|Token Right Adjusted Events,924A|Audit Policy Change,922F|Authentication Policy Change,9230|Authorization Policy Change,9231|MPSSVC Rule-Level Policy Change,9232|Filtering Platform Pol" +
            "icy Change,9233|Other Policy Change Events,9234|User Account Management,9235|Computer Account Management,9236|Security Group Management,9237|Distribution Group Management,9238|Application Group Management,9239|Other Acco" +
            "unt Management Events,923A|Directory Service Access,923B|Directory Service Changes,923C|Directory Service Replication,923D|Detailed Directory Service Replication,923E|Credential Validation,923F|Kerberos Service Ticket Op" +
            "erations,9240|Other Account Logon Events,9241|Kerberos Authentication Service,9242";
        // Security Options that Windows knows (registry key SeCEdit\Reg Values of build 26340, plus LdapEnforceChannelBinding of a DC) with their type number.
        const string OptionRaw = @"Software\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SecurityLevel,4|Software\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SetCommand,4|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\All" +
            @"ocateCDRoms,1|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\AllocateDASD,1|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\AllocateFloppies,1|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogo" +
            @"nsCount,1|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\ForceUnlockLogon,4|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\PasswordExpiryWarning,4|Software\Microsoft\Windows NT\CurrentVersion\Winlogon\ScRem" +
            @"oveOption,1|Software\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorEnhancedAdmin,4|Software\Microsoft\Windows" +
            @"\CurrentVersion\Policies\System\ConsentPromptBehaviorUser,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\DisableCAD,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayLastUserName,4|Softw" +
            @"are\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayLockedUserId,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\DontDisplayUserName,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\Ena" +
            @"bleFullTokenForRemoteAuth,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA,4|Software\Microsoft\Windows\CurrentVer" +
            @"sion\Policies\System\EnableSecureUIAPaths,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization,4|Software\Mic" +
            @"rosoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\InactivityTimeoutSecs,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerbero" +
            @"s\Parameters\SupportedEncryptionTypes,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeCaption,1|Software\Microsoft\Windows\CurrentVersion\Policies\System\LegalNoticeText,7|Software\Microsoft\Window" +
            @"s\CurrentVersion\Policies\System\MaxDevicePasswordFailedAttempts,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\NoConnectedUser,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDeskt" +
            @"op,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\RemoteAdminAllowList,7|Software\Microsoft\Windows\CurrentVersion\Policies\System\ScForceOption,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\Sh" +
            @"utdownWithoutLogon,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\TypeOfAdminApprovalMode,4|Software\Microsoft\Windows\CurrentVersion\Policies\System\UndockWithoutLogon,4|Software\Microsoft\Windows\CurrentVe" +
            @"rsion\Policies\System\ValidateAdminCodeSignatures,4|Software\Policies\Microsoft\Cryptography\ForceKeyProtection,4|Software\Policies\Microsoft\Windows NT\DCOM\MachineAccessRestriction,1|Software\Policies\Microsoft\Windows" +
            @" NT\DCOM\MachineLaunchRestriction,1|Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers\AuthenticodeEnabled,4|System\CurrentControlSet\Control\Lsa\AuditBaseObjects,4|System\CurrentControlSet\Control\Lsa\CrashOnAudi" +
            @"tFail,4|System\CurrentControlSet\Control\Lsa\DisableDomainCreds,4|System\CurrentControlSet\Control\Lsa\EveryoneIncludesAnonymous,4|System\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy\Enabled,4|System\CurrentControlS" +
            @"et\Control\Lsa\ForceGuest,4|System\CurrentControlSet\Control\Lsa\FullPrivilegeAuditing,3|System\CurrentControlSet\Control\Lsa\LimitBlankPasswordUse,4|System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel,4|System\Cur" +
            @"rentControlSet\Control\Lsa\MSV1_0\AuditReceivingNTLMTraffic,4|System\CurrentControlSet\Control\Lsa\MSV1_0\ClientAllowedNTLMServers,7|System\CurrentControlSet\Control\Lsa\MSV1_0\NTLMMinClientSec,4|System\CurrentControlSet" +
            @"\Control\Lsa\MSV1_0\NTLMMinServerSec,4|System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictReceivingNTLMTraffic,4|System\CurrentControlSet\Control\Lsa\MSV1_0\RestrictSendingNTLMTraffic,4|System\CurrentControlSet\Control\" +
            @"Lsa\MSV1_0\allownullsessionfallback,4|System\CurrentControlSet\Control\Lsa\NoLMHash,4|System\CurrentControlSet\Control\Lsa\RestrictAnonymous,4|System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM,4|System\CurrentCon" +
            @"trolSet\Control\Lsa\RestrictRemoteSAM,1|System\CurrentControlSet\Control\Lsa\SCENoApplyLegacyAuditPolicy,4|System\CurrentControlSet\Control\Lsa\SubmitControl,4|System\CurrentControlSet\Control\Lsa\UseMachineId,4|System\C" +
            @"urrentControlSet\Control\Lsa\pku2u\AllowOnlineID,4|System\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers\AddPrinterDrivers,4|System\CurrentControlSet\Control\SAM\ComputerAccountReuseAllowList,4|S" +
            @"ystem\CurrentControlSet\Control\SAM\MinimumPasswordLengthAudit,4|System\CurrentControlSet\Control\SAM\RefuseDefaultMachinePwd,4|System\CurrentControlSet\Control\SAM\RelaxMinimumPasswordLengthLimits,4|System\CurrentContro" +
            @"lSet\Control\SecurePipeServers\Winreg\AllowedExactPaths\Machine,7|System\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths\Machine,7|System\CurrentControlSet\Control\Session Manager\Kernel\ObCaseInsensitive" +
            @",4|System\CurrentControlSet\Control\Session Manager\Memory Management\ClearPageFileAtShutdown,4|System\CurrentControlSet\Control\Session Manager\ProtectionMode,4|System\CurrentControlSet\Control\Session Manager\SubSystem" +
            @"s\optional,7|System\CurrentControlSet\Services\LDAP\LDAPClientConfidentiality,4|System\CurrentControlSet\Services\LDAP\LDAPClientIntegrity,4|System\CurrentControlSet\Services\LanManServer\Parameters\AutoDisconnect,4|Syst" +
            @"em\CurrentControlSet\Services\LanManServer\Parameters\EnableForcedLogOff,4|System\CurrentControlSet\Services\LanManServer\Parameters\EnableS4U2SelfForClaims,4|System\CurrentControlSet\Services\LanManServer\Parameters\Ena" +
            @"bleSecuritySignature,4|System\CurrentControlSet\Services\LanManServer\Parameters\NullSessionPipes,7|System\CurrentControlSet\Services\LanManServer\Parameters\NullSessionShares,7|System\CurrentControlSet\Services\LanManSe" +
            @"rver\Parameters\RequireSecuritySignature,4|System\CurrentControlSet\Services\LanManServer\Parameters\RestrictNullSessAccess,4|System\CurrentControlSet\Services\LanManServer\Parameters\SmbServerNameHardeningLevel,4|System" +
            @"\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnablePlainTextPassword,4|System\CurrentControlSet\Services\LanmanWorkstation\Parameters\EnableSecuritySignature,4|System\CurrentControlSet\Services\LanmanWorkstat" +
            @"ion\Parameters\RequireSecuritySignature,4|System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerEnforceIntegrity,4|System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity,4|System\CurrentControlSet\Se" +
            @"rvices\NTDS\Parameters\LdapEnforceChannelBinding,4|System\CurrentControlSet\Services\Netlogon\Parameters\AuditNTLMInDomain,4|System\CurrentControlSet\Services\Netlogon\Parameters\DCAllowedNTLMServers,7|System\CurrentCont" +
            @"rolSet\Services\Netlogon\Parameters\DisablePasswordChange,4|System\CurrentControlSet\Services\Netlogon\Parameters\MaximumPasswordAge,4|System\CurrentControlSet\Services\Netlogon\Parameters\RefusePasswordChange,4|System\C" +
            @"urrentControlSet\Services\Netlogon\Parameters\RequireSignOrSeal,4|System\CurrentControlSet\Services\Netlogon\Parameters\RequireStrongKey,4|System\CurrentControlSet\Services\Netlogon\Parameters\RestrictNTLMInDomain,4|Syst" +
            @"em\CurrentControlSet\Services\Netlogon\Parameters\SealSecureChannel,4|System\CurrentControlSet\Services\Netlogon\Parameters\SignSecureChannel,4|System\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllow" +
            @"List,4";
    }
}
