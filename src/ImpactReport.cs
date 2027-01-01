// ADInternals HardenCheck - HTML report of the impact check and the tested baseline
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ADHardenCheck
{
    public static class ImpactReport
    {
        public const int MaxClients = 500;
        static string H(string s) { return Report.H(s); }
        static string Tone(Verdict v) { return v == Verdict.Blocked ? "bad" : v == Verdict.NoData ? "warn" : "ok"; }
        static string T(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture); }

        // Most frequent first, over all DCs.
        public static List<Offender> Clients(AreaSummary s)
        {
            List<Offender> l = new List<Offender>(); foreach (AreaResult r in s.Dcs) l.AddRange(r.Offenders);
            l.Sort(delegate(Offender a, Offender b) { int c = b.Count.CompareTo(a.Count); return c != 0 ? c : string.Compare(a.Client, b.Client, StringComparison.OrdinalIgnoreCase); });
            return l;
        }

        public static string Html(List<AreaSummary> areas, List<DcFacts> dcs, Baseline baseline)
        {
            StringBuilder b = new StringBuilder(Report.Head("impact report", "What would break if these settings were enforced"));
            int days = 0; DateTime read = DateTime.MinValue; foreach (DcFacts f in dcs) { days = f.WindowDays; if (f.Now > read) read = f.Now; }
            b.Append("<section><h2>Result</h2><p class=\"mute\">").Append(dcs.Count).Append(" domain controller(s), last ").Append(days).Append(" day(s), read ").Append(H(T(read))).Append("</p>");
            b.Append("<table><tr><th>Setting</th><th>Verdict</th><th class=\"n\">Events</th><th>Reason</th></tr>");
            foreach (AreaSummary s in areas) b.Append("<tr><td><b>").Append(H(s.Area.Title)).Append("</b></td><td class=\"").Append(Tone(s.Verdict)).Append("\">").Append(H(Impact.VerdictText(s.Verdict))).Append("</td><td class=\"n\">").Append(s.Events).Append("</td><td>").Append(H(s.Reason)).Append("</td></tr>");
            b.Append("</table><p class=\"mute\"><b>Ready</b>: recorded for the whole time and nobody was affected. <b>Blocked</b>: at least one client would fail. <b>No data</b>: no proof either way, do not enforce. <b>Already enforced</b>: the setting is on.</p></section>");

            foreach (AreaSummary s in areas)
            {
                b.Append("<section><h2>").Append(H(s.Area.Title)).Append(" &middot; <span class=\"").Append(Tone(s.Verdict)).Append("\">").Append(H(Impact.VerdictText(s.Verdict))).Append("</span></h2>");
                b.Append("<p>").Append(H(s.Area.Affected)).Append("</p>");
                b.Append("<table><tr><th>Domain controller</th><th>Setting now</th><th>Verdict</th><th class=\"n\">Events</th><th>Reason</th></tr>");
                foreach (AreaResult r in s.Dcs) b.Append("<tr><td>").Append(H(r.Dc)).Append("</td><td>").Append(H(r.State)).Append("</td><td class=\"").Append(Tone(r.Verdict)).Append("\">").Append(H(Impact.VerdictText(r.Verdict))).Append("</td><td class=\"n\">").Append(r.Events).Append("</td><td>").Append(H(r.Reason)).Append("</td></tr>");
                b.Append("</table>");
                List<Offender> l = Clients(s);
                if (l.Count > 0)
                {
                    b.Append("<h3>Affected clients and accounts</h3><p>").Append(H(s.Area.Fix)).Append("</p><table><tr><th>Client</th><th>Account</th><th>What was seen</th><th class=\"n\">Times</th><th>Last</th><th>Domain controller</th></tr>");
                    for (int i = 0; i < l.Count && i < MaxClients; i++) { Offender o = l[i]; b.Append("<tr><td>").Append(H(o.Client)).Append("</td><td>").Append(H(o.Account)).Append("</td><td>").Append(H(o.Detail)).Append("</td><td class=\"n\">").Append(o.Count).Append("</td><td>").Append(H(T(o.Last))).Append("</td><td>").Append(H(o.Dc)).Append("</td></tr>"); }
                    b.Append("</table>"); if (l.Count > MaxClients) b.Append("<p class=\"warn\">").Append(MaxClients).Append(" of ").Append(l.Count).Append(" rows are shown.</p>");
                }
                b.Append("</section>");
            }
            if (baseline != null)
            {
                b.Append("<section><h2>Tested baseline</h2><p class=\"mute\">").Append(baseline.Included).Append(" of ").Append(baseline.Items.Count).Append(" values chosen &middot; passed on ").Append(H(baseline.Server)).Append(baseline.Build.Length > 0 ? ", build " + H(baseline.Build) : "").Append(", ").Append(H(T(baseline.Captured))).Append("</p>");
                b.Append("<table><tr><th>Category</th><th>Check</th><th>Value</th><th>Carried by</th><th>Impact</th></tr>");
                foreach (BaselineItem i in baseline.Items)
                {
                    if (!i.Include) continue; AreaSummary a = Of(areas, i);
                    b.Append("<tr><td>").Append(H(i.Category)).Append("</td><td class=\"mono\">").Append(H(i.Name)).Append("</td><td>").Append(H(i.Shown)).Append("</td><td>").Append(H(Baseline.CarrierText(i.Carrier))).Append("</td><td class=\"").Append(a == null ? "mute" : Tone(a.Verdict)).Append("\">").Append(H(ImpactText(areas, i))).Append("</td></tr>");
                }
                b.Append("</table></section>");
            }
            return b.Append(Report.Foot("This report shows what the events of the chosen days prove. A client that was not used in that time is not listed.")).ToString();
        }

        public static AreaSummary Of(List<AreaSummary> areas, BaselineItem i)
        {
            string k = Impact.AreaOf(i.Category, i.Name); if (k.Length == 0 || areas == null) return null;
            foreach (AreaSummary s in areas) if (s.Area.Key == k) return s; return null;
        }
        public static string ImpactText(List<AreaSummary> areas, BaselineItem i)
        {
            if (Impact.AreaOf(i.Category, i.Name).Length == 0) return "Not measurable";
            AreaSummary s = Of(areas, i); return s == null ? "Not checked yet" : Impact.VerdictText(s.Verdict);
        }
    }
}
