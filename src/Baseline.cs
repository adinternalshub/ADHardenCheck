// ADInternals HardenCheck - tested baseline: the values that passed on one evaluated server.
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Xml;

namespace ADHardenCheck
{
    public enum Carrier { RegistryPolicy, RegistryTattoo, AuditPolicy, UserRight, DomainRoot, NeedsTest, Nothing }

    public sealed class BaselineItem
    {
        public string Category = "", Name = "", Type = "", Value = "";
        public CheckKind Kind; public Carrier Carrier; public bool Include; public string Note = "";
        public bool MultiLine { get { return Value.IndexOf('\n') >= 0; } }
        public string Shown { get { return Carrier == Carrier.Nothing ? "not set" : Regex.Replace(Value, @"\s*[\r\n]+\s*", " "); } }
    }

    public sealed class Baseline
    {
        public string Server = "", Build = "", Product = ""; public DateTime Captured;
        public int Pass, Total;
        public readonly List<BaselineItem> Items = new List<BaselineItem>();

        public int Included { get { int n = 0; foreach (BaselineItem i in Items) if (i.Include) n++; return n; } }

        // Only a verified, complete run is a proof. Anything else would put unproven values into a baseline.
        public static Baseline Capture(EvalRun r)
        {
            if (r == null || r.State != RunState.Complete) throw new InvalidOperationException("A baseline needs a complete, verified evaluation. This result is: " + (r == null ? "none" : r.StateText) + ".");
            Baseline b = new Baseline(); b.Server = r.Server; b.Build = r.Build; b.Product = r.Product; b.Captured = r.Collected; b.Pass = r.OverallPass; b.Total = r.OverallTotal;
            foreach (CheckResult k in r.AllChecks) if (k.State == CheckState.Pass) b.Items.Add(Item(k));
            if (r.Rules.Length > 0) foreach (BaselineItem i in b.Items) if (b.Unsure(i)) i.Include = false;
            b.Notes();
            return b;
        }

        // No proof that Windows Server 2025 uses this setting: not ticked in a new baseline, and the note says why.
        bool Unsure(BaselineItem i) { Rule u = Is2025 ? Rules2025.Find(i.Category, i.Name) : null; return u != null && u.Unconfirmed && i.Carrier != Carrier.Nothing; }
        public bool Is2025 { get { return Build.Split('.')[0] == Rules2025.Build.ToString(CultureInfo.InvariantCulture); } }
        void Notes() { foreach (BaselineItem i in Items) if (Unsure(i)) i.Note = ("No proof that Windows Server 2025 uses this setting. " + i.Note).Trim(); }

        static BaselineItem Item(CheckResult k)
        {
            BaselineItem i = new BaselineItem(); i.Category = k.Category; i.Name = k.Name; i.Type = k.Type; i.Kind = KindOf(k);
            i.Value = k.Type.Length > 0 ? k.Exact : Plain(i.Kind, k.Current);
            i.Carrier = k.IsSet ? CarrierOf(i.Kind, k.Name) : Carrier.Nothing;
            if (i.Carrier == Carrier.Nothing) i.Value = "";
            i.Include = i.Carrier != Carrier.Nothing && i.Carrier != Carrier.NeedsTest;
            i.Note = NoteOf(i);
            return i;
        }

        static CheckKind KindOf(CheckResult k)
        {
            if (k.Category == "AuditPolicy") return CheckKind.Audit;
            if (k.Category == "LSAPolicy") return CheckKind.UserRight;
            if (k.Category == "SAMPolicy") return CheckKind.Sam;
            return k.Name.IndexOf('\\') > 0 ? CheckKind.Registry : CheckKind.Unknown;
        }

        // "Count: 2; SId: S-1-5-19, S-1-5-20" -> "S-1-5-19, S-1-5-20"; "AuditingInformation: 0x3" -> "Success and Failure"
        internal static string Plain(CheckKind kind, string current)
        {
            if (kind == CheckKind.UserRight)
            {
                Match m = Regex.Match(current, @"SId:\s*(.*)$", RegexOptions.IgnoreCase);
                string v = m.Success ? m.Groups[1].Value.Trim() : current;
                return string.Equals(v, "NONE", StringComparison.OrdinalIgnoreCase) ? "" : v;
            }
            if (kind == CheckKind.Audit)
            {
                Match m = Regex.Match(current, @"AuditingInformation:\s*0x([0-9a-fA-F]+)");
                if (!m.Success) return current;
                int f = int.Parse(m.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) & 3;
                return f == 3 ? "Success and Failure" : f == 1 ? "Success" : f == 2 ? "Failure" : "No Auditing";
            }
            return Regex.Replace(current, @"^value:\s*", "", RegexOptions.IgnoreCase);
        }

        public static Carrier CarrierOf(CheckKind kind, string name)
        {
            switch (kind)
            {
                case CheckKind.Audit: return Carrier.AuditPolicy;
                case CheckKind.UserRight: return Carrier.UserRight;
                case CheckKind.Sam: return Carrier.DomainRoot;
                case CheckKind.Unknown: return Carrier.NeedsTest;
            }
            if (name.IndexOf(@"\SharedAccess\Parameters\FirewallPolicy\", StringComparison.OrdinalIgnoreCase) >= 0) return Carrier.NeedsTest;
            if (name.StartsWith(@"SOFTWARE\Policies\", StringComparison.OrdinalIgnoreCase) || name.StartsWith(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\", StringComparison.OrdinalIgnoreCase)) return Carrier.RegistryPolicy;
            return Carrier.RegistryTattoo;
        }

        public static string CarrierText(Carrier c)
        {
            switch (c)
            {
                case Carrier.RegistryPolicy: return "Registry policy";
                case Carrier.RegistryTattoo: return "Registry value (stays after GPO removal)";
                case Carrier.AuditPolicy: return "Advanced audit policy";
                case Carrier.UserRight: return "User rights";
                case Carrier.DomainRoot: return "Domain-root GPO";
                case Carrier.NeedsTest: return "Needs a lab test";
                default: return "Nothing to enforce";
            }
        }

        static string NoteOf(BaselineItem i)
        {
            if (i.Carrier == Carrier.Nothing) return "Passes while not set.";
            if (i.Carrier == Carrier.DomainRoot) return "Works on DCs only from a GPO linked to the domain root. Affects every account.";
            if (i.Carrier == Carrier.NeedsTest) return i.Name.IndexOf("FirewallPolicy", StringComparison.OrdinalIgnoreCase) >= 0 ? "A firewall GPO writes another key than the tool reads. Test first." : "Not recognised. Test first.";
            if (i.Kind == CheckKind.UserRight)
            {
                string n = "Replaces the whole member list." + (i.Value.Length == 0 ? " The list is empty." : "");
                if (i.Value.IndexOf("S-1-5-21-", StringComparison.Ordinal) >= 0) n += " Holds a SID of one domain: not valid in another domain.";
                return n;
            }
            if (i.MultiLine) return "Text with several lines.";
            return "";
        }

        // ---- file ----
        public void Save(string file)
        {
            XmlWriterSettings s = new XmlWriterSettings(); s.Indent = true; s.NewLineHandling = NewLineHandling.Entitize; s.CheckCharacters = true;
            using (XmlWriter w = XmlWriter.Create(file, s))
            {
                w.WriteStartElement("hcbaseline"); w.WriteAttributeString("version", "1"); w.WriteAttributeString("server", Server); w.WriteAttributeString("build", Build); w.WriteAttributeString("product", Product);
                w.WriteAttributeString("captured", Captured.ToString("s", CultureInfo.InvariantCulture)); w.WriteAttributeString("pass", Pass.ToString(CultureInfo.InvariantCulture)); w.WriteAttributeString("total", Total.ToString(CultureInfo.InvariantCulture));
                foreach (BaselineItem i in Items)
                {
                    w.WriteStartElement("check"); w.WriteAttributeString("category", i.Category); w.WriteAttributeString("name", i.Name); w.WriteAttributeString("kind", i.Kind.ToString()); w.WriteAttributeString("type", i.Type);
                    w.WriteAttributeString("set", i.Carrier == Carrier.Nothing ? "0" : "1"); w.WriteAttributeString("include", i.Include ? "1" : "0"); w.WriteAttributeString("value", i.Value); w.WriteEndElement();
                }
                w.WriteEndElement();
            }
        }

        public static Baseline Load(string file)
        {
            XmlReaderSettings s = new XmlReaderSettings(); s.DtdProcessing = DtdProcessing.Prohibit; s.XmlResolver = null;
            XmlDocument d = new XmlDocument(); d.XmlResolver = null;
            using (XmlReader r = XmlReader.Create(file, s)) d.Load(r);
            XmlElement root = d.DocumentElement;
            if (root == null || root.Name != "hcbaseline" || root.GetAttribute("version") != "1") throw new InvalidDataException("This is not a HardenCheck baseline of version 1.");
            Baseline b = new Baseline(); b.Server = root.GetAttribute("server"); b.Build = root.GetAttribute("build"); b.Product = root.GetAttribute("product");
            DateTime t; if (DateTime.TryParseExact(root.GetAttribute("captured"), "s", CultureInfo.InvariantCulture, DateTimeStyles.None, out t)) b.Captured = t;
            int.TryParse(root.GetAttribute("pass"), out b.Pass); int.TryParse(root.GetAttribute("total"), out b.Total);
            foreach (XmlNode n in root.ChildNodes)
            {
                XmlElement e = n as XmlElement; if (e == null || e.Name != "check") continue;
                BaselineItem i = new BaselineItem(); i.Category = e.GetAttribute("category"); i.Name = e.GetAttribute("name"); i.Type = e.GetAttribute("type"); i.Value = e.GetAttribute("value");
                CheckKind k; if (i.Name.Length == 0 || !Enum.TryParse(e.GetAttribute("kind"), out k) || !Enum.IsDefined(typeof(CheckKind), k)) throw new InvalidDataException("A check in the baseline is damaged: " + i.Name);
                i.Kind = k;
                // The way a GPO carries the value is worked out again, so an edited file cannot change it.
                i.Carrier = e.GetAttribute("set") == "0" ? Carrier.Nothing : CarrierOf(i.Kind, i.Name);
                i.Include = e.GetAttribute("include") == "1" && i.Carrier != Carrier.Nothing; i.Note = NoteOf(i);
                b.Items.Add(i);
            }
            b.Notes(); return b;
        }
    }
}
