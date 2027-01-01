// ADInternals HardenCheck - changes to a server: repair of the blocking value, per-check apply and revert,
// receipts of every change, and the score history.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Management;
using System.Text;
using Microsoft.Win32;

namespace ADHardenCheck
{
    // One value read from or written to a server, local or remote.
    public sealed class RegValue
    {
        public bool Exists; public string Type = ""; public string Data = "";
        public string[] Lines;          // a multi-line value, line by line; Data is its one-line form
        public bool Expanded;           // an expandable text that came back with its variables filled in, so the original is not known
        public override string ToString() { return Exists ? Type + " " + Data : "not set"; }
    }

    public static class Reg
    {
        public static void Split(string checkName, out string key, out string value)
        {
            string n = (checkName ?? "").Trim().TrimStart('\\');
            foreach (string h in new string[] { "HKLM\\", "HKEY_LOCAL_MACHINE\\" }) if (n.StartsWith(h, StringComparison.OrdinalIgnoreCase)) n = n.Substring(h.Length);
            int i = n.LastIndexOf('\\');
            key = i > 0 ? n.Substring(0, i) : ""; value = i > 0 ? n.Substring(i + 1) : n;
        }

        // ---- local ----
        public static RegValue ReadLocal(string key, string value)
        {
            RegValue r = new RegValue();
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(key))
            {
                if (k == null) return r;
                object o = k.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (o == null) return r;
                r.Exists = true; r.Type = k.GetValueKind(value).ToString(); r.Data = Format(o); r.Lines = o as string[];
            }
            return r;
        }
        public static void WriteLocal(string key, string value, string type, string data)
        {
            using (RegistryKey k = Registry.LocalMachine.CreateSubKey(key))
            {
                if (type == "MULTI") k.SetValue(value, data.Length == 0 ? new string[0] : data.Split(new string[] { "; " }, StringSplitOptions.None), RegistryValueKind.MultiString);
                else if (type == "SZ") k.SetValue(value, data, RegistryValueKind.String);
                else k.SetValue(value, (int)ParseDword(data), RegistryValueKind.DWord);
            }
        }
        public static void DeleteLocal(string key, string value)
        {
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(key, true)) if (k != null) k.DeleteValue(value, false);
        }
        static string Format(object o)
        {
            string[] m = o as string[]; if (m != null) return string.Join("; ", m);
            byte[] b = o as byte[]; if (b != null) return BitConverter.ToString(b);
            return Convert.ToString(o, CultureInfo.InvariantCulture);
        }
        public static uint ParseDword(string s)
        {
            s = (s ?? "").Trim(); uint v;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && uint.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out v)) return v;
            if (uint.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out v)) return v;
            long l; if (long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out l)) return unchecked((uint)l);
            throw new FormatException("'" + s + "' is not a number.");
        }

        // ---- remote, through StdRegProv over WMI ----
        static ManagementClass Prov(string host, Account a)
        {
            ConnectionOptions o = new ConnectionOptions();
            o.Impersonation = ImpersonationLevel.Impersonate; o.Authentication = AuthenticationLevel.PacketPrivacy; o.EnablePrivileges = true; o.Timeout = TimeSpan.FromSeconds(60);
            if (a != null && !a.UseCurrent) { o.Username = a.User; o.Password = a.Password; }
            ManagementScope s = new ManagementScope(@"\\" + host + @"\root\default", o); s.Connect();
            AppLog.Debug("Registry", "StdRegProv on " + host + " as " + (a == null || a.UseCurrent ? "current logon" : a.User));
            return new ManagementClass(s, new ManagementPath("StdRegProv"), null);
        }
        const uint HKLM = 0x80000002u;
        static uint Call(ManagementClass c, string method, string key, string value, string dataName, object data, out object result)
        {
            using (ManagementBaseObject i = c.GetMethodParameters(method))
            {
                i["hDefKey"] = HKLM; i["sSubKeyName"] = key;
                if (value != null) i["sValueName"] = value;
                if (dataName != null) i[dataName] = data;
                using (ManagementBaseObject o = c.InvokeMethod(method, i, null))
                {
                    result = null;
                    foreach (PropertyData p in o.Properties) if (p.Name != "ReturnValue") { result = o[p.Name]; }
                    return Convert.ToUInt32(o["ReturnValue"], CultureInfo.InvariantCulture);
                }
            }
        }
        public static RegValue ReadRemote(string host, Account a, string key, string value) { using (ManagementClass c = Prov(host, a)) return ReadFrom(c, key, value); }

        // Many values over one connection; host null or empty = this server. The result holds every path that was asked for.
        public static Dictionary<string, RegValue> ReadMany(string host, Account a, List<string> paths) { return ReadMany(host, a, paths, null); }
        // denied = called for a value that Windows does not let the app read; the others are still read. null = the first one ends the reading.
        public static Dictionary<string, RegValue> ReadMany(string host, Account a, List<string> paths, Action<string, Exception> denied)
        {
            Dictionary<string, RegValue> all = new Dictionary<string, RegValue>(StringComparer.OrdinalIgnoreCase); string key, value;
            if (string.IsNullOrEmpty(host)) { foreach (string p in paths) { Split(p, out key, out value); try { all[p] = ReadLocal(key, value); } catch (Exception ex) { if (denied == null || !Evaluator.Denied(ex)) throw; denied(p, ex); } } return all; }
            using (ManagementClass c = Prov(host, a)) foreach (string p in paths) { Split(p, out key, out value); try { all[p] = ReadFrom(c, key, value); } catch (Exception ex) { if (denied == null || !Evaluator.Denied(ex)) throw; denied(p, ex); } }
            return all;
        }

        // The same values of every subkey, for example one per applied GPO. null = the key itself does not exist.
        public static List<Dictionary<string, RegValue>> ReadSubKeys(string host, string key, params string[] values)
        {
            List<Dictionary<string, RegValue>> l = new List<Dictionary<string, RegValue>>(); Dictionary<string, RegValue> d;
            if (string.IsNullOrEmpty(host))
            {
                string[] subs; using (RegistryKey k = Registry.LocalMachine.OpenSubKey(key)) { if (k == null) return null; subs = k.GetSubKeyNames(); }
                foreach (string s in subs) { d = new Dictionary<string, RegValue>(); foreach (string v in values) d[v] = ReadLocal(key + "\\" + s, v); l.Add(d); } return l;
            }
            using (ManagementClass c = Prov(host, null))
            {
                string[] subs;
                using (ManagementBaseObject i = c.GetMethodParameters("EnumKey"))
                {
                    i["hDefKey"] = HKLM; i["sSubKeyName"] = key;
                    using (ManagementBaseObject o = c.InvokeMethod("EnumKey", i, null)) { uint rc = Convert.ToUInt32(o["ReturnValue"], CultureInfo.InvariantCulture); if (rc == 2) return null; if (rc != 0) throw new InvalidOperationException("Reading HKLM\\" + key + " returned " + rc + (rc == 5 ? " (access denied)" : "") + "."); subs = o["sNames"] as string[]; }
                }
                if (subs != null) foreach (string s in subs) { d = new Dictionary<string, RegValue>(); foreach (string v in values) d[v] = ReadFrom(c, key + "\\" + s, v); l.Add(d); }
            }
            return l;
        }

        static RegValue ReadFrom(ManagementClass c, string key, string value)
        {
            RegValue r = new RegValue(); object res;
            {
                // Find the type first: EnumValues returns names and types of the key.
                using (ManagementBaseObject i = c.GetMethodParameters("EnumValues"))
                {
                    i["hDefKey"] = HKLM; i["sSubKeyName"] = key;
                    using (ManagementBaseObject o = c.InvokeMethod("EnumValues", i, null))
                    {
                        uint rc = Convert.ToUInt32(o["ReturnValue"], CultureInfo.InvariantCulture);
                        if (rc == 2) return r;      // the key does not exist
                        if (rc != 0) throw new InvalidOperationException("Reading HKLM\\" + key + " returned " + rc + (rc == 5 ? " (access denied)" : "") + ".");
                        string[] names = o["sNames"] as string[]; int[] types = o["Types"] as int[];
                        if (names == null) return r;
                        int type = -1;
                        for (int k = 0; k < names.Length; k++) if (string.Equals(names[k], value, StringComparison.OrdinalIgnoreCase)) type = types[k];
                        if (type < 0) return r;
                        r.Exists = true;
                        switch (type)
                        {
                            case 1: r.Type = "String"; Call(c, "GetStringValue", key, value, null, null, out res); r.Data = Convert.ToString(res, CultureInfo.InvariantCulture); break;
                            case 2: r.Type = "ExpandString"; r.Expanded = true; Call(c, "GetExpandedStringValue", key, value, null, null, out res); r.Data = Convert.ToString(res, CultureInfo.InvariantCulture); break;
                            case 7: r.Type = "MultiString"; Call(c, "GetMultiStringValue", key, value, null, null, out res); r.Lines = res as string[] ?? new string[0]; r.Data = string.Join("; ", r.Lines); break;
                            case 11: r.Type = "QWord"; Call(c, "GetQWORDValue", key, value, null, null, out res); r.Data = Convert.ToString(res, CultureInfo.InvariantCulture); break;
                            case 3: r.Type = "Binary"; Call(c, "GetBinaryValue", key, value, null, null, out res); r.Data = res is byte[] ? BitConverter.ToString((byte[])res) : ""; break;
                            default: r.Type = "DWord"; Call(c, "GetDWORDValue", key, value, null, null, out res); r.Data = Convert.ToString(res, CultureInfo.InvariantCulture); break;
                        }
                    }
                }
            }
            return r;
        }
        public static void WriteRemote(string host, Account a, string key, string value, string type, string data)
        {
            object res;
            using (ManagementClass c = Prov(host, a))
            {
                uint rc = Call(c, "CreateKey", key, null, null, null, out res);
                if (rc != 0) throw new InvalidOperationException("CreateKey " + key + " returned " + rc + ".");
                if (type == "MULTI") rc = Call(c, "SetMultiStringValue", key, value, "sValue", data.Length == 0 ? new string[0] : data.Split(new string[] { "; " }, StringSplitOptions.None), out res);
                else if (type == "SZ") rc = Call(c, "SetStringValue", key, value, "sValue", data, out res);
                else rc = Call(c, "SetDWORDValue", key, value, "uValue", ParseDword(data), out res);
                if (rc != 0) throw new InvalidOperationException("Set value " + value + " returned " + rc + (rc == 5 ? " (access denied)" : "") + ".");
            }
        }
        // Puts a saved value back exactly as it was: same type, or no value at all.
        public static void Put(string host, string path, RegValue v)
        {
            string key, value; Split(path, out key, out value); if (key.Length == 0 || value.Length == 0) throw new InvalidOperationException("'" + path + "' is not a registry path.");
            if (!v.Exists) { if (string.IsNullOrEmpty(host)) DeleteLocal(key, value); else DeleteRemote(host, null, key, value); return; }
            object data; string method, name = "sValue"; RegistryValueKind kind;
            switch (v.Type)
            {
                case "DWord": kind = RegistryValueKind.DWord; method = "SetDWORDValue"; name = "uValue"; data = ParseDword(v.Data); break;
                case "QWord": kind = RegistryValueKind.QWord; method = "SetQWORDValue"; name = "uValue"; long q; data = long.TryParse(v.Data, NumberStyles.Integer, CultureInfo.InvariantCulture, out q) ? unchecked((ulong)q) : ulong.Parse(v.Data, CultureInfo.InvariantCulture); break;
                case "String": kind = RegistryValueKind.String; method = "SetStringValue"; data = v.Data; break;
                case "ExpandString": if (v.Expanded) throw new InvalidOperationException("The original text with its variables is not known."); kind = RegistryValueKind.ExpandString; method = "SetExpandedStringValue"; data = v.Data; break;
                case "MultiString": kind = RegistryValueKind.MultiString; method = "SetMultiStringValue"; if (v.Lines == null) throw new InvalidOperationException("The single lines are not known."); data = v.Lines; break;
                case "Binary": kind = RegistryValueKind.Binary; method = "SetBinaryValue"; name = "uValue"; data = Bytes(v.Data); break;
                default: throw new InvalidOperationException("The type " + v.Type + " is not supported.");
            }
            if (string.IsNullOrEmpty(host)) { using (RegistryKey k = Registry.LocalMachine.CreateSubKey(key)) k.SetValue(value, data is uint ? unchecked((int)(uint)data) : data is ulong ? unchecked((long)(ulong)data) : data, kind); return; }
            object res; using (ManagementClass c = Prov(host, null))
            {
                uint rc = Call(c, "CreateKey", key, null, null, null, out res); if (rc != 0) throw new InvalidOperationException("CreateKey returned " + rc + (rc == 5 ? " (access denied)" : "") + ".");
                rc = Call(c, method, key, value, name, data, out res); if (rc != 0) throw new InvalidOperationException(method + " returned " + rc + (rc == 5 ? " (access denied)" : "") + ".");
            }
        }
        public static byte[] Bytes(string hex) { if (hex.Length == 0) return new byte[0]; string[] p = hex.Split('-'); byte[] b = new byte[p.Length]; for (int i = 0; i < p.Length; i++) b[i] = byte.Parse(p[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture); return b; }
        public static void DeleteRemote(string host, Account a, string key, string value)
        {
            object res;
            using (ManagementClass c = Prov(host, a)) { uint rc = Call(c, "DeleteValue", key, value, null, null, out res); if (rc != 0 && rc != 2) throw new InvalidOperationException("DeleteValue returned " + rc + "."); }
        }

        public static RegValue Read(EvalRun r, Account a, string key, string value) { return r.Local ? ReadLocal(key, value) : ReadRemote(r.Host, a, key, value); }
        public static void Write(EvalRun r, Account a, string key, string value, string type, string data) { if (r.Local) WriteLocal(key, value, type, data); else WriteRemote(r.Host, a, key, value, type, data); }
        public static void Delete(EvalRun r, Account a, string key, string value) { if (r.Local) DeleteLocal(key, value); else DeleteRemote(r.Host, a, key, value); }
    }

    // A change the app made, with what was there before, so it can be taken back.
    public sealed class Receipt
    {
        public DateTime Time; public string Server; public string Kind; public string Key; public string Value; public string Before; public string BeforeType; public bool Existed; public string After; public string Note;
        public bool Reverted;
        public override string ToString()
        {
            return Time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "  " + Server + "  " + Kind + "  " + (Key.Length > 0 ? Key + "\\" : "") + Value + "  before=" + (Existed ? BeforeType + " " + Before : "not set") + "  after=" + After + (Note.Length > 0 ? "  " + Note : "") + (Reverted ? "  REVERTED" : "");
        }
    }

    public static class Changes
    {
        public static readonly List<Receipt> Receipts = new List<Receipt>();
        static string File_ { get { return Path.Combine(Report.DefaultFolder(), "ADHardenCheck_changes.log"); } }

        static void Record(Receipt rc)
        {
            Receipts.Add(rc); Harden.LogAction(rc.ToString());
            try { File.AppendAllText(File_, rc.ToString() + "\r\n"); } catch { }
        }

        // The stop described in the article: "ERROR: required value is undefined" on a registry check. The repair creates the value.
        public static CheckResult BlockingCheck(EvalRun r)
        {
            if (r == null || r.State != RunState.Stopped) return null;
            CheckResult e = r.FirstError;
            if (e == null || e.Name.IndexOf('\\') < 0) return null;
            return e.Current.IndexOf("undefined", StringComparison.OrdinalIgnoreCase) >= 0 ? e : null;
        }
        public static bool KnownRepair(CheckResult e) { return e != null && e.Name.EndsWith(@"RecoveryConsole\SetCommand", StringComparison.OrdinalIgnoreCase); }

        public static Receipt ApplyRegistry(EvalRun r, Account a, string checkName, string type, string data, string note)
        {
            string key, value; Reg.Split(checkName, out key, out value);
            if (key.Length == 0) throw new InvalidOperationException("'" + checkName + "' is not a registry path.");
            RegValue before = Reg.Read(r, a, key, value);
            AppLog.Warn("Change", r.Server + ": HKLM\\" + key + "\\" + value + " " + before + " -> " + type + " " + data + (note.Length > 0 ? " (" + note + ")" : ""));
            Reg.Write(r, a, key, value, type, data);
            RegValue after = Reg.Read(r, a, key, value);
            Receipt rc = new Receipt(); rc.Time = DateTime.Now; rc.Server = r.Server; rc.Kind = "Registry"; rc.Key = key; rc.Value = value; rc.Existed = before.Exists; rc.Before = before.Data; rc.BeforeType = before.Type; rc.After = after.ToString(); rc.Note = note;
            Record(rc);
            return rc;
        }

        public static Receipt ApplyAudit(EvalRun r, Account a, string subcategory, string target)
        {
            string before = string.Join(" ", RunTool(r, a, "auditpol.exe", "/get /subcategory:\"" + subcategory + "\" /r"));
            bool s = target.IndexOf("Success", StringComparison.OrdinalIgnoreCase) >= 0, f = target.IndexOf("Failure", StringComparison.OrdinalIgnoreCase) >= 0;
            string args = "/set /subcategory:\"" + subcategory + "\" /success:" + (s ? "enable" : "disable") + " /failure:" + (f ? "enable" : "disable");
            AppLog.Warn("Change", r.Server + ": auditpol " + args);
            string[] outp = RunTool(r, a, "auditpol.exe", args);
            Receipt rc = new Receipt(); rc.Time = DateTime.Now; rc.Server = r.Server; rc.Kind = "Audit"; rc.Key = ""; rc.Value = subcategory; rc.Existed = true; rc.Before = Setting(before); rc.BeforeType = "auditpol"; rc.After = target; rc.Note = string.Join(" ", outp).Trim();
            Record(rc);
            return rc;
        }
        // Adds Success to a subcategory and keeps Failure when it is on. Null when Success is on already.
        public static Receipt AddSuccessAudit(EvalRun r, Account a, string subcategory)
        {
            string now = Setting(string.Join(" ", RunTool(r, a, "auditpol.exe", "/get /subcategory:\"" + subcategory + "\" /r")));
            if (now == "unknown") throw new InvalidOperationException("The audit setting '" + subcategory + "' could not be read, so it was not changed.");
            if (now.StartsWith("Success", StringComparison.Ordinal)) return null;
            return ApplyAudit(r, a, subcategory, now == "Failure" ? "Success and Failure" : "Success");
        }

        // SMB auditing goes through Microsoft's cmdlet, because the SMB service does not watch a value that is only written to the registry.
        public static Receipt ApplySmbAudit(EvalRun r, Account a, bool server, string path, bool on)
        {
            string key, value; Reg.Split(path, out key, out value); RegValue before = Reg.Read(r, a, key, value);
            string[] outp = Harden.PowerShell(r, a, "Set-Smb" + (server ? "Server" : "Client") + "Configuration -" + value + " $" + (on ? "true" : "false") + " -Force", null);
            RegValue after = Reg.Read(r, a, key, value); bool isOn = after.Exists && after.Data == "1";
            if (isOn != on) throw new InvalidOperationException(value + " could not be confirmed. " + string.Join(" ", outp).Trim());
            Receipt rc = new Receipt(); rc.Time = DateTime.Now; rc.Server = r.Server; rc.Kind = server ? "SmbServer" : "SmbClient"; rc.Key = key; rc.Value = value; rc.Existed = before.Exists; rc.Before = before.Data; rc.BeforeType = before.Type; rc.After = after.ToString(); rc.Note = "impact check auditing";
            Record(rc); return rc;
        }

        // The CSV line of "auditpol /get /r" ends with the inclusion setting, such as "Success and Failure".
        static string Setting(string csv)
        {
            foreach (string part in new string[] { "Success and Failure", "No Auditing", "Success", "Failure" }) if (csv.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0) return part;
            return "unknown";
        }

        // User rights are applied with secedit and an INF that names the members by SID.
        public static string UserRightInf(string right, string members)
        {
            Dictionary<string, string> sids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            sids["Administrators"] = "*S-1-5-32-544"; sids["Guests"] = "*S-1-5-32-546"; sids["Users"] = "*S-1-5-32-545"; sids["Backup Operators"] = "*S-1-5-32-551"; sids["Server Operators"] = "*S-1-5-32-549";
            sids["LOCAL SERVICE"] = "*S-1-5-19"; sids["NETWORK SERVICE"] = "*S-1-5-20"; sids["SERVICE"] = "*S-1-5-6"; sids["SYSTEM"] = "*S-1-5-18"; sids["Authenticated Users"] = "*S-1-5-11"; sids["Everyone"] = "*S-1-1-0"; sids["Local account"] = "*S-1-5-113"; sids["Local account and member of Administrators group"] = "*S-1-5-114";
            List<string> list = new List<string>();
            foreach (string m in (members ?? "").Split(','))
            {
                string t = m.Trim(); if (t.Length == 0 || t == "(no one)") continue;
                string sid; list.Add(sids.TryGetValue(t, out sid) ? sid : (t.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) ? "*" + t : t));
            }
            return "[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n[Privilege Rights]\r\n" + right + " = " + string.Join(",", list.ToArray()) + "\r\n";
        }
        // The members as the evaluation shows them, "Count: 2; SId: S-1-5-19, S-1-5-20", in the form that can be written back.
        public static string Members(string current) { string m = Baseline.Plain(CheckKind.UserRight, current ?? ""); return m.Length == 0 ? "(no one)" : m; }
        // What can still be taken back on this server, newest first.
        public static List<Receipt> Open(string server) { List<Receipt> l = new List<Receipt>(); for (int i = Receipts.Count - 1; i >= 0; i--) if (!Receipts[i].Reverted && string.Equals(Receipts[i].Server, server, StringComparison.OrdinalIgnoreCase)) l.Add(Receipts[i]); return l; }
        public static Receipt ApplyUserRight(EvalRun r, Account a, string right, string members, string before)
        {
            string inf = UserRightInf(right, members);
            string name = "ADHardenCheck_" + Guid.NewGuid().ToString("N").Substring(0, 8);
            string[] outp;
            if (r.Local)
            {
                string dir = Path.GetTempPath(); string infPath = Path.Combine(dir, name + ".inf"), db = Path.Combine(dir, name + ".sdb");
                File.WriteAllText(infPath, inf, Encoding.Unicode);
                try { outp = LocalRun.Capture("secedit.exe", "/configure /db \"" + db + "\" /cfg \"" + infPath + "\" /areas USER_RIGHTS /quiet"); }
                finally { try { File.Delete(infPath); File.Delete(db); } catch { } }
            }
            else
            {
                RemoteRun.WriteFile(r.Host, a, "Temp\\" + name + ".inf", inf, Encoding.Unicode);
                try { outp = RemoteRun.Capture(r.Host, a, "secedit.exe /configure /db \"%SystemRoot%\\Temp\\" + name + ".sdb\" /cfg \"%SystemRoot%\\Temp\\" + name + ".inf\" /areas USER_RIGHTS /quiet", null); }
                finally { try { RemoteRun.DeleteFile(r.Host, a, "Temp\\" + name + ".inf"); RemoteRun.DeleteFile(r.Host, a, "Temp\\" + name + ".sdb"); } catch { } }
            }
            AppLog.Warn("Change", r.Server + ": secedit " + right + " = " + members);
            Receipt rc = new Receipt(); rc.Time = DateTime.Now; rc.Server = r.Server; rc.Kind = "UserRight"; rc.Key = ""; rc.Value = right; rc.Existed = true; rc.Before = before; rc.BeforeType = "secedit"; rc.After = members; rc.Note = string.Join(" ", outp).Trim();
            Record(rc);
            return rc;
        }

        static string[] RunTool(EvalRun r, Account a, string exe, string args)
        {
            if (r.Local) return LocalRun.Capture(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), exe), args);
            return RemoteRun.Capture(r.Host, a, exe + " " + args, null);
        }

        public static void Revert(EvalRun r, Account a, Receipt rc)
        {
            if (rc.Reverted) return;
            AppLog.Warn("Change", r.Server + ": reverting " + rc.Kind + " " + rc.Key + "\\" + rc.Value);
            if (rc.Kind == "Registry")
            {
                if (!rc.Existed) Reg.Delete(r, a, rc.Key, rc.Value);
                else
                {
                    string t = rc.BeforeType == "MultiString" ? "MULTI" : (rc.BeforeType == "String" || rc.BeforeType == "ExpandString" ? "SZ" : "DWORD");
                    Reg.Write(r, a, rc.Key, rc.Value, t, rc.Before);
                }
            }
            else if (rc.Kind == "Audit") { if (rc.Before == "unknown") throw new InvalidOperationException("The audit setting before the change is not known."); ApplyAudit(r, a, rc.Value, rc.Before).Reverted = true; }
            else if (rc.Kind == "SmbServer" || rc.Kind == "SmbClient") ApplySmbAudit(r, a, rc.Kind == "SmbServer", rc.Key + "\\" + rc.Value, rc.Existed && rc.Before == "1").Reverted = true;
            else if (rc.Kind == "UserRight") { ApplyUserRight(r, a, rc.Value, rc.Before, rc.After).Reverted = true; }
            rc.Reverted = true; Harden.LogAction(r.Server + "  REVERTED  " + rc.Kind + " " + rc.Key + "\\" + rc.Value);
            try { File.AppendAllText(File_, "REVERTED  " + rc.ToString() + "\r\n"); } catch { }
        }
    }

    // Score history per server, kept in Desktop\ADHardenCheck\ADHardenCheck_history.csv so trends survive a restart.
    public sealed class HistoryPoint { public DateTime Time; public string Server; public string Build; public string State; public int Pass; public int Total; }

    public static class History
    {
        public static readonly List<HistoryPoint> Points = new List<HistoryPoint>();
        static string File_ { get { return Path.Combine(Report.DefaultFolder(), "ADHardenCheck_history.csv"); } }

        public static void Load()
        {
            Points.Clear();
            try
            {
                if (!File.Exists(File_)) return;
                foreach (string line in File.ReadAllLines(File_))
                {
                    string[] p = line.Split(',');
                    if (p.Length < 6 || p[0] == "Time") continue;
                    HistoryPoint h = new HistoryPoint(); DateTime t; int a, b;
                    if (!DateTime.TryParseExact(p[0], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out t)) continue;
                    h.Time = t; h.Server = p[1]; h.Build = p[2]; h.State = p[3]; int.TryParse(p[4], out a); int.TryParse(p[5], out b); h.Pass = a; h.Total = b;
                    Points.Add(h);
                }
                AppLog.Debug("History", Points.Count + " point(s) loaded from " + File_);
            }
            catch (Exception ex) { AppLog.Warn("History", "Could not load: " + ex.Message); }
        }
        public static void Add(EvalRun r)
        {
            if (r == null || r.Source == "Saved output" || r.State == RunState.Partial) return;   // a partial result is no point of the trend
            HistoryPoint h = new HistoryPoint(); h.Time = r.Collected; h.Server = r.Server; h.Build = r.Build; h.State = r.StateText; h.Pass = r.HasOverall ? r.OverallPass : -1; h.Total = r.HasOverall ? r.OverallTotal : 0;
            Points.Add(h);
            try
            {
                bool fresh = !File.Exists(File_);
                File.AppendAllText(File_, (fresh ? "Time,Server,Build,State,Pass,Total\r\n" : "") + h.Time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "," + h.Server + "," + h.Build + "," + h.State.Replace(',', ' ') + "," + h.Pass + "," + h.Total + "\r\n");
            }
            catch (Exception ex) { AppLog.Warn("History", "Could not save: " + ex.Message); }
        }
        public static List<HistoryPoint> For(string server)
        {
            List<HistoryPoint> l = new List<HistoryPoint>();
            foreach (HistoryPoint h in Points) if (string.Equals(h.Server, server, StringComparison.OrdinalIgnoreCase)) l.Add(h);
            l.Sort(delegate(HistoryPoint x, HistoryPoint y) { return x.Time.CompareTo(y.Time); });
            return l;
        }
        public static void Clear()
        {
            Points.Clear();
            try { if (File.Exists(File_)) File.Delete(File_); } catch { }
            AppLog.Info("History", "History cleared.");
        }
    }
}
