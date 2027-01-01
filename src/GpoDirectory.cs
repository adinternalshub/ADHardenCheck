// ADInternals HardenCheck - reads the GPOs that reach the domain controllers, and creates new, unlinked GPOs.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.DirectoryServices;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace ADHardenCheck
{
    public sealed class DomainPicture
    {
        public string Domain = "", Dn = "", Sid = "", Pdc = ""; public DateTime Read;
        public readonly List<string> Dcs = new List<string>(), Names = new List<string>(), Problems = new List<string>();
        public readonly List<ExistingGpo> Gpos = new List<ExistingGpo>();
    }

    public static class GpoReader
    {
        static string One(SearchResult r, string n) { return r.Properties.Contains(n) && r.Properties[n].Count > 0 ? Convert.ToString(r.Properties[n][0], CultureInfo.InvariantCulture) : ""; }
        static string One(DirectoryEntry e, string n) { object v = e.Properties[n].Value; return v == null ? "" : Convert.ToString(v, CultureInfo.InvariantCulture); }
        public static string PolicyFolder(string pdc, string domain, string guid) { return @"\\" + pdc + @"\SYSVOL\" + domain + @"\Policies\" + guid; }

        // Only reads. Everything comes from the PDC emulator, the DC on which the new GPOs are created.
        public static DomainPicture Read(string domain, Action<string> log)
        {
            Account me = new Account(); DomainPicture p = new DomainPicture(); p.Domain = domain; p.Read = DateTime.Now;
            p.Pdc = Discovery.LocatePdc(domain); if (string.IsNullOrEmpty(p.Pdc)) throw new InvalidOperationException("The PDC emulator of " + domain + " was not found. Check DNS and the network.");
            log("Reading " + domain + " from " + p.Pdc); string cfg;
            using (DirectoryEntry root = Discovery.Bind(p.Pdc, "rootDSE", me)) { p.Dn = One(root, "defaultNamingContext"); cfg = One(root, "configurationNamingContext"); }
            string name = Discovery.DnsFromDn(p.Dn); if (!string.Equals(name, domain, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException(p.Pdc + " belongs to " + name + ", not to " + domain + ".");
            string dcOu = "OU=Domain Controllers," + p.Dn; Dictionary<string, LinkKind> places = new Dictionary<string, LinkKind>(StringComparer.OrdinalIgnoreCase); places[p.Dn] = LinkKind.Domain; places[dcOu] = LinkKind.DcOu;
            Dictionary<string, ExistingGpo> all = new Dictionary<string, ExistingGpo>(StringComparer.OrdinalIgnoreCase); Dictionary<string, bool> off = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

            using (DirectoryEntry dom = Discovery.Bind(p.Pdc, p.Dn, me))
            {
                p.Sid = new SecurityIdentifier((byte[])dom.Properties["objectSid"].Value, 0).Value;
                // Writable DCs, and read-only DCs (primary group 521): they sit in the same OU and get the same GPOs.
                foreach (SearchResult r in Search(dom, "(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(primaryGroupID=521)))", SearchScope.Subtree, "dNSHostName", "name", "distinguishedName", "serverReferenceBL"))
                {
                    string host = One(r, "dNSHostName"); if (host.Length == 0) host = One(r, "name"); p.Dcs.Add(host); string dn = One(r, "distinguishedName");
                    if (!dn.EndsWith("," + dcOu, StringComparison.OrdinalIgnoreCase)) p.Problems.Add(host + " is not in the Domain Controllers OU: a GPO linked there does not reach it.");
                    for (string up = Parent(dn); up.Length > p.Dn.Length; up = Parent(up)) if (!places.ContainsKey(up)) places[up] = LinkKind.ChildOu;
                    string srv = One(r, "serverReferenceBL"); if (srv.Length > 0) places[Parent(Parent(srv))] = LinkKind.Site; else p.Problems.Add("The site of " + host + " was not found: GPOs linked to its site are not compared.");
                }
            }
            p.Dcs.Sort(StringComparer.OrdinalIgnoreCase);
            using (DirectoryEntry pol = Discovery.Bind(p.Pdc, "CN=Policies,CN=System," + p.Dn, me))
                foreach (SearchResult r in Search(pol, "(objectClass=groupPolicyContainer)", SearchScope.OneLevel, "name", "displayName", "flags", "gPCWQLFilter"))
                {
                    ExistingGpo g = new ExistingGpo(); g.Guid = One(r, "name"); g.Name = One(r, "displayName"); if (g.Name.Length == 0) g.Name = g.Guid; g.Wmi = One(r, "gPCWQLFilter").Trim().Length > 0;
                    int fl; int.TryParse(One(r, "flags"), out fl); off[g.Guid] = (fl & 2) != 0; all[g.Guid] = g; p.Names.Add(g.Name);
                }

            bool blocked; using (DirectoryEntry ou = Discovery.Bind(p.Pdc, dcOu, me)) blocked = One(ou, "gPOptions") == "1";
            foreach (KeyValuePair<string, LinkKind> place in places)
            {
                string raw; try { using (DirectoryEntry e = Discovery.Bind(p.Pdc, place.Key, me)) raw = One(e, "gPLink"); } catch (Exception ex) { p.Problems.Add("The links of " + place.Key + " could not be read: " + ex.Message); continue; }
                int order = 0;
                foreach (KeyValuePair<string, int> l in GpoConflicts.ParseLinks(raw))
                {
                    order++; Match m = Regex.Match(l.Key, @"\{[0-9a-fA-F-]{36}\}"); string id = m.Success ? m.Value : l.Key; ExistingGpo g;
                    bool foreign = !l.Key.EndsWith("," + p.Dn, StringComparison.OrdinalIgnoreCase) || l.Key.IndexOf("CN=System," + p.Dn, StringComparison.OrdinalIgnoreCase) < 0;
                    if (foreign || !all.TryGetValue(id, out g)) { string key = l.Key; if (!all.TryGetValue(key, out g)) { g = new ExistingGpo(); g.Guid = id; g.Name = id; g.Error = foreign ? "It belongs to another domain." : "It was not found or may not be read."; all[key] = g; } }
                    GpoLink k = new GpoLink(); k.Kind = place.Value; k.Where = place.Value == LinkKind.Domain ? "Domain " + domain : place.Value == LinkKind.Site ? "Site " + First(place.Key) : "OU " + First(place.Key); k.Order = order; k.Enforced = (l.Value & 2) != 0;
                    bool dis; off.TryGetValue(g.Guid, out dis);
                    if ((l.Value & 1) != 0) { k.Off = true; k.OffWhy = "link disabled"; } else if (dis && !foreign) { k.Off = true; k.OffWhy = "computer settings disabled"; }
                    // Blocked inheritance stops domain and site links for the OU, but not for password policy, which is read at the domain root.
                    else if (blocked && !k.Enforced && place.Value == LinkKind.Site) { k.Off = true; k.OffWhy = "inheritance blocked"; }
                    g.Links.Add(k); if (!p.Gpos.Contains(g)) p.Gpos.Add(g);
                }
            }
            if (blocked) p.Problems.Add("The Domain Controllers OU blocks inheritance: domain links that are not enforced do not reach the DCs. They are still listed.");

            foreach (ExistingGpo g in p.Gpos)
            {
                if (g.Error.Length == 0) { log("Reading GPO " + g.Name); ReadFiles(PolicyFolder(p.Pdc, domain, g.Guid), g); }
                if (g.Error.Length > 0) p.Problems.Add("Not compared: GPO " + g.Name + ". " + g.Error);
            }
            return p;
        }

        // An unreadable file is an error, never an empty GPO: otherwise the report would claim that there is no conflict.
        public static void ReadFiles(string folder, ExistingGpo g)
        {
            try
            {
                if (!Directory.Exists(folder)) { g.Error = "Its folder in SYSVOL was not found or may not be read."; return; }
                foreach (string f in new string[] { GpoFiles.Pol, GpoFiles.Inf, GpoFiles.Csv, GpoFiles.Pref })
                {
                    byte[] d; try { d = File.ReadAllBytes(Path.Combine(folder, f)); } catch (FileNotFoundException) { continue; } catch (DirectoryNotFoundException) { continue; }
                    g.Settings.AddRange(GpoFiles.Parse(f, d));
                }
            }
            catch (Exception ex) { g.Settings.Clear(); g.Error = ex.Message; }
        }

        internal static List<SearchResult> Search(DirectoryEntry at, string filter, SearchScope scope, params string[] attrs)
        {
            List<SearchResult> l = new List<SearchResult>();
            using (DirectorySearcher s = new DirectorySearcher(at, filter, attrs, scope)) { s.PageSize = 500; using (SearchResultCollection c = s.FindAll()) foreach (SearchResult r in c) l.Add(r); }
            return l;
        }
        public static string Parent(string dn) { for (int i = 0; i < dn.Length; i++) { if (dn[i] == '\\') { i++; continue; } if (dn[i] == ',') return dn.Substring(i + 1); } return ""; }
        static string First(string dn) { string r = dn.Substring(0, dn.Length - Parent(dn).Length).TrimEnd(','); int i = r.IndexOf('='); return r.Substring(i + 1).Replace("\\", ""); }
    }

    // ---------------------------------------------------------------- creation
    public sealed class CreatedGpo { public string Id = "", Name = "", Area = "", Domain = "", Source = "", Note = ""; public DateTime Time; }

    public interface IGpoHost
    {
        string Create(string name); string Folder(string id); void Publish(string id, string extensions, int version);
        string Check(string id, string extensions, int version);     // throws when something is wrong; returns a warning or ""
        void Delete(string id);
    }

    public static class GpoCreator
    {
        // All or nothing. A failure removes the GPOs of this run again; they are new and not linked, so nothing else can depend on them.
        public static List<CreatedGpo> Run(IGpoHost h, GpoSet set, string source, Action<string> log)
        {
            List<GpoPlan> plans = set.Chosen; if (plans.Count == 0) throw new InvalidOperationException("No GPO is ticked.");
            List<Dictionary<string, byte[]>> files = new List<Dictionary<string, byte[]>>(); foreach (GpoPlan p in plans) { if (p.Settings.Count == 0) throw new InvalidOperationException(p.Name + " has no values."); files.Add(GpoFiles.Build(p)); }
            List<CreatedGpo> made = new List<CreatedGpo>(); string now = "";
            try
            {
                for (int i = 0; i < plans.Count; i++)
                {
                    GpoPlan p = plans[i]; now = p.Name; if (log != null) log("Creating GPO " + p.Name);
                    CreatedGpo c = new CreatedGpo(); c.Name = p.Name; c.Area = p.Area; c.Domain = set.Domain; c.Source = source; c.Time = DateTime.Now; c.Id = h.Create(p.Name); made.Add(c);
                    string dir = h.Folder(c.Id);
                    foreach (KeyValuePair<string, byte[]> f in files[i]) { string path = Path.Combine(dir, f.Key); Directory.CreateDirectory(Path.GetDirectoryName(path)); File.WriteAllBytes(path, f.Value); }
                    string ini = Path.Combine(dir, "gpt.ini"); File.WriteAllText(ini, GpoFiles.GptIni(File.Exists(ini) ? File.ReadAllText(ini) : "", 1), Encoding.ASCII);
                    h.Publish(c.Id, GpoFiles.Extensions(p), 1);

                    Dictionary<string, byte[]> back = new Dictionary<string, byte[]>(); foreach (string f in files[i].Keys) back[f] = File.ReadAllBytes(Path.Combine(dir, f));
                    string bad = GpoFiles.Differs(p, back); if (bad.Length > 0) throw new InvalidDataException("The files in SYSVOL are not what was written: " + bad);
                    c.Note = h.Check(c.Id, GpoFiles.Extensions(p), 1);
                }
                return made;
            }
            catch (Exception ex)
            {
                AppLog.Error("GPO", "Creation stopped at " + now, ex); List<string> left = new List<string>();
                for (int i = made.Count - 1; i >= 0; i--) { try { h.Delete(made[i].Id); } catch (Exception d) { AppLog.Error("GPO", "Could not remove " + made[i].Id, d); left.Add(made[i].Name + " " + made[i].Id); } }
                throw new InvalidOperationException(now + ": " + ex.Message + "\r\n\r\n" + (left.Count == 0 ? "No GPO of this run is left in the domain." : "These GPOs could not be removed. Delete them in the Group Policy console: " + string.Join("; ", left.ToArray())), ex);
            }
        }
    }

    // Microsoft's own Group Policy library creates the GPO, so the rights in AD and SYSVOL are the normal ones. Needs an STA thread.
    public sealed class GpmcHost : IGpoHost
    {
        readonly DomainPicture pic; readonly object dom;
        public static bool Installed { get { return Type.GetTypeFromProgID("GPMgmt.GPM") != null; } }
        public const string Missing = "The Group Policy Management feature is not installed on this computer. Start HardenCheck on a domain controller, or add the feature here:\r\n\r\nInstall-WindowsFeature GPMC";

        public GpmcHost(DomainPicture p)
        {
            Type t = Type.GetTypeFromProgID("GPMgmt.GPM"); if (t == null) throw new InvalidOperationException(Missing);
            pic = p; dom = Call(Activator.CreateInstance(t), "GetDomain", p.Domain, p.Pdc, 0);
        }
        internal static object Go(object o, string m, BindingFlags f, object[] a) { try { return o.GetType().InvokeMember(m, f, null, o, a, CultureInfo.InvariantCulture); } catch (TargetInvocationException ex) { throw new InvalidOperationException((ex.InnerException ?? ex).Message, ex); } }
        internal static object Call(object o, string m, params object[] a) { return Go(o, m, BindingFlags.InvokeMethod, a); }

        public string Create(string name)
        {
            object g = Call(dom, "CreateGPO");
            try { Go(g, "DisplayName", BindingFlags.SetProperty, new object[] { name }); return Convert.ToString(Go(g, "ID", BindingFlags.GetProperty, null), CultureInfo.InvariantCulture); }
            catch { try { Call(g, "Delete"); } catch (Exception ex) { AppLog.Error("GPO", "A GPO named \"New Group Policy Object\" could not be removed", ex); } throw; }
        }
        public string Folder(string id) { return GpoReader.PolicyFolder(pic.Pdc, pic.Domain, id); }
        DirectoryEntry Entry(string id) { return Discovery.Bind(pic.Pdc, "CN=" + id + ",CN=Policies,CN=System," + pic.Dn, new Account()); }
        public void Publish(string id, string extensions, int version)
        {
            using (DirectoryEntry e = Entry(id))
            {
                e.Properties["gPCMachineExtensionNames"].Value = extensions; e.Properties["versionNumber"].Value = version;
                e.Properties["flags"].Value = 1;      // these GPOs hold no user settings
                e.CommitChanges();
            }
        }
        public string Check(string id, string extensions, int version)
        {
            using (DirectoryEntry e = Entry(id))
                if (Convert.ToString(e.Properties["gPCMachineExtensionNames"].Value, CultureInfo.InvariantCulture) != extensions || Convert.ToInt32(e.Properties["versionNumber"].Value, CultureInfo.InvariantCulture) != version) throw new InvalidDataException("The GPO object in AD is not what was written.");
            using (DirectoryEntry d = Discovery.Bind(pic.Pdc, pic.Dn, new Account())) using (DirectorySearcher s = new DirectorySearcher(d, "(gPLink=*" + id + "*)", new string[] { "distinguishedName" }, SearchScope.Subtree))
            { SearchResult r = s.FindOne(); if (r != null) throw new InvalidDataException("The new GPO is linked at " + r.Path + "."); }
            try { Call(Call(dom, "GetGPO", id), "GenerateReport", 0); return ""; }
            catch (Exception ex) { AppLog.Error("GPO", "GPMC report of " + id, ex); return "Group Policy Management could not build its report. Open the GPO there before you use it."; }
        }
        public void Delete(string id) { Call(Call(dom, "GetGPO", id), "Delete"); }
    }

    // The naming template, and every GPO that this app has created: a later step links and removes them by GUID, not by name.
    public static class GpoStore
    {
        public static string FileName = "", Template = GpoNames.DefaultTemplate, Prefix = "SEC", Version = "v1.0"; public static readonly List<CreatedGpo> Created = new List<CreatedGpo>();
        static bool loaded; static string File_ { get { return FileName.Length > 0 ? FileName : Path.Combine(Report.DefaultFolder(), "ADHardenCheck_gpos.xml"); } }
        public static void Reload() { loaded = false; Created.Clear(); Load(); }
        public static void Load()
        {
            if (loaded) return; loaded = true; if (!File.Exists(File_)) return;
            try
            {
                XmlReaderSettings s = new XmlReaderSettings(); s.DtdProcessing = DtdProcessing.Prohibit; s.XmlResolver = null; XmlDocument d = new XmlDocument(); d.XmlResolver = null; using (XmlReader r = XmlReader.Create(File_, s)) d.Load(r);
                XmlElement t = d.DocumentElement; Template = t.GetAttribute("template"); Prefix = t.GetAttribute("prefix"); Version = t.GetAttribute("nameversion"); if (Template.Length == 0) Template = GpoNames.DefaultTemplate;
                foreach (XmlElement e in d.GetElementsByTagName("gpo")) { CreatedGpo c = new CreatedGpo(); c.Id = e.GetAttribute("id"); c.Name = e.GetAttribute("name"); c.Area = e.GetAttribute("area"); c.Domain = e.GetAttribute("domain"); c.Source = e.GetAttribute("source"); c.Time = DateTime.ParseExact(e.GetAttribute("time"), "s", CultureInfo.InvariantCulture); Created.Add(c); }
            }
            catch (Exception ex) { AppLog.Error("GPO", "The record of created GPOs could not be read: " + File_, ex); try { File.Copy(File_, File_ + ".damaged", true); } catch { } }
        }
        public static void Save()
        {
            XmlWriterSettings s = new XmlWriterSettings(); s.Indent = true;
            using (XmlWriter w = XmlWriter.Create(File_, s))
            {
                w.WriteStartElement("hcgpos"); w.WriteAttributeString("version", "1"); w.WriteAttributeString("template", Template); w.WriteAttributeString("prefix", Prefix); w.WriteAttributeString("nameversion", Version);
                foreach (CreatedGpo c in Created) { w.WriteStartElement("gpo"); w.WriteAttributeString("id", c.Id); w.WriteAttributeString("name", c.Name); w.WriteAttributeString("area", c.Area); w.WriteAttributeString("domain", c.Domain); w.WriteAttributeString("source", c.Source); w.WriteAttributeString("time", c.Time.ToString("s", CultureInfo.InvariantCulture)); w.WriteEndElement(); }
                w.WriteEndElement();
            }
        }
    }
}
