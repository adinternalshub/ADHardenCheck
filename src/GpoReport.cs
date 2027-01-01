// ADInternals HardenCheck - HTML report of planned or created GPOs and their conflicts
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ADHardenCheck
{
    public static class GpoReport
    {
        static string H(string s) { return Report.H(s); }
        static string Tone(Clash k) { return k == Clash.Same || k == Clash.NewWins ? "ok" : k == Clash.LinkOrder ? "warn" : "bad"; }
        public static int Count(List<Conflict> l, GpoPlan p) { Dictionary<string, bool> d = new Dictionary<string, bool>(); foreach (Conflict c in l) if (c.Plan == p && c.Kind != Clash.Same) d[c.Ours.Id] = true; return d.Count; }
        public static CreatedGpo MadeAs(GpoSet s, GpoPlan p) { CreatedGpo m = null; foreach (CreatedGpo c in GpoStore.Created) if (string.Equals(c.Domain, s.Domain, StringComparison.OrdinalIgnoreCase) && string.Equals(c.Name, p.Name, StringComparison.OrdinalIgnoreCase) && c.Area == p.Area) m = c; return m; }

        // pic is null when the domain has not been read. Then the report must not look like "no conflicts".
        public static string Html(GpoSet set, DomainPicture pic, List<Conflict> conflicts, string source)
        {
            StringBuilder b = new StringBuilder(Report.Head("GPO report", "GPOs for the domain controllers of " + set.Domain));
            b.Append("<section><h2>GPOs</h2><p class=\"mute\">Values from ").Append(H(source)).Append(". The GPOs are created without a link: no server changes until you link them.</p><table><tr><th>GPO name</th><th>Area</th><th class=\"n\">Values</th><th class=\"n\">Conflicts</th><th>Link later to</th><th>State</th></tr>");
            foreach (GpoPlan p in set.Chosen)
            {
                CreatedGpo m = MadeAs(set, p); int n = Count(conflicts, p);
                b.Append("<tr><td><b>").Append(H(p.Name)).Append("</b></td><td>").Append(H(p.Title)).Append("</td><td class=\"n\">").Append(p.Settings.Count).Append("</td><td class=\"n\">").Append(pic == null ? "not checked" : n.ToString(CultureInfo.InvariantCulture)).Append("</td><td>").Append(H(p.LinkTo)).Append("</td><td>").Append(m == null ? "Planned" : "Created " + H(m.Time.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)) + "<br><span class=\"mono\">" + H(m.Id) + "</span>").Append("</td></tr>");
            }
            b.Append("</table></section><section><h2>Conflicts with existing GPOs</h2>");
            if (pic == null) b.Append("<p class=\"warn\">Not checked. Use \"Check conflicts\" first.</p>");
            else
            {
                b.Append("<p class=\"mute\">").Append(pic.Gpos.Count).Append(" linked GPO(s) read from ").Append(H(pic.Pdc)).Append(", ").Append(H(pic.Read.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))).Append("</p>");
                if (pic.Problems.Count > 0) { b.Append("<div class=\"note\"><b>Not complete</b><ul>"); foreach (string s in pic.Problems) b.Append("<li>").Append(H(s)).Append("</li>"); b.Append("</ul></div>"); }
                if (conflicts.Count == 0) b.Append("<p>").Append(pic.Problems.Count > 0 ? "No conflict was found in the GPOs that could be read." : "No existing GPO sets one of these values.").Append("</p>");
                else
                {
                    b.Append("<table><tr><th>Setting</th><th>New value</th><th>Existing GPO</th><th>Its value</th><th>Result</th></tr>");
                    foreach (Conflict c in conflicts) b.Append("<tr><td class=\"mono\">").Append(H(c.Ours.Title)).Append("</td><td>").Append(H(c.Ours.Shown)).Append("</td><td>").Append(H(c.Gpo.Name)).Append("<br><span class=\"mute\">").Append(H(Place(c.Link))).Append("</span></td><td>").Append(H(c.Theirs.Shown)).Append("</td><td><span class=\"").Append(Tone(c.Kind)).Append("\">").Append(H(GpoConflicts.KindText(c.Kind))).Append("</span><br>").Append(H(c.Text)).Append("</td></tr>");
                    b.Append("</table>");
                }
            }
            b.Append("</section>");
            foreach (GpoPlan p in set.Chosen)
            {
                b.Append("<section><h2>").Append(H(p.Name)).Append("</h2><table><tr><th>Setting</th><th>Value</th><th>Impact check</th></tr>");
                foreach (GpoSetting s in p.Settings) b.Append("<tr><td class=\"mono\">").Append(H(s.Title)).Append("</td><td>").Append(H(s.Shown)).Append("</td><td class=\"").Append(s.Proof == "No proof" ? "warn" : s.Proof == "Not measurable" ? "mute" : "ok").Append("\">").Append(H(s.Proof)).Append("</td></tr>");
                b.Append("</table></section>");
            }
            if (set.Left.Count > 0)
            {
                b.Append("<section><h2>Left out</h2><table><tr><th>Setting</th><th>Value</th><th>Reason</th></tr>");
                foreach (LeftOut l in set.Left) b.Append("<tr><td class=\"mono\">").Append(H(l.Name)).Append("</td><td>").Append(H(l.Value)).Append("</td><td>").Append(H(l.Reason)).Append("</td></tr>");
                b.Append("</table></section>");
            }
            return b.Append(Report.Foot("Compared: registry policy, security settings, audit policy and registry preferences. Not compared: scripts, security filtering, item-level targeting and values that were set by hand.")).ToString();
        }
        public static string Place(GpoLink k) { return k.Where + ", link order " + k.Order + (k.Enforced ? ", enforced" : ""); }
    }
}
