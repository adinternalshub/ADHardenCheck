// ADInternals HardenCheck - pilot rollout: the text that is confirmed, and the HTML report
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace ADHardenCheck
{
    public static class RolloutReport
    {
        public const string NoRestore = "Removing a GPO does not bring every old value back: some user rights, audit settings and registry values can stay as they are. The old values are saved in this record. After \"Stop rollout\", use \"Restore old values\" to write them back.";
        static string H(string s) { return Report.H(s); }
        public static string T(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture); }
        static string Tone(Mark m) { return m == Mark.Ok ? "ok" : m == Mark.Bad ? "bad" : "warn"; }
        public static string Part(RolloutMember m) { return m.Step == 1 ? "Pilot" : "Step " + m.Step; }

        // ---- shown before the confirmation ----
        public static string Confirm(RolloutPrep p, bool first)
        {
            StringBuilder b = new StringBuilder(); RolloutRecord r = p.Record;
            if (p.Accounts != null) b.AppendLine("This GPO changes the password and lockout policy of the whole domain " + r.Domain + ", for every account.").AppendLine("It is linked to the domain root, and only domain controllers may apply it.").AppendLine();
            else if (first) b.AppendLine("Only " + p.Dcs[0].Host + " gets these GPOs. They are linked to the Domain Controllers OU at position 1, and the security filter lets only this DC apply them.").AppendLine();
            else b.AppendLine(p.Everyone ? "After this step every DC in the Domain Controllers OU has these GPOs, also DCs that you add later." : "These DCs are added. All other DCs stay as they are.").AppendLine();
            foreach (RolloutGpo g in p.Gpos) if (p.Accounts != null || !g.DomainRoot) b.AppendLine("GPO " + g.Name + ": " + g.Settings.Count + " value(s)"); b.AppendLine();
            if (p.Accounts != null) { RolloutMember d = p.Dcs[0]; foreach (GpoSetting s in p.Accounts.Settings) { string v; d.Before.TryGetValue(s.Id, out v); b.AppendLine("   " + s.Title + ": " + RolloutRules.Show(s.Id, v) + " -> " + s.Shown); } }
            else foreach (RolloutMember m in p.Dcs) b.AppendLine(m.Host + ": " + p.Changes(m) + " of " + m.Before.Count + " value(s) change. The old values are saved first.");
            List<string> win = new List<string>(); foreach (Conflict c in p.Clashes) if (c.Kind == Clash.LinkOrder || c.Kind == Clash.NewWins) { string t = c.Ours.Title + ": " + c.Ours.Shown + ", instead of " + c.Theirs.Shown + " from " + c.Gpo.Name; if (!win.Contains(t)) win.Add(t); }
            if (win.Count > 0) { b.AppendLine().AppendLine("These values replace those of existing GPOs:"); foreach (string x in win) b.AppendLine("- " + x); }
            if (p.Warnings.Count > 0) { b.AppendLine().AppendLine("Look at this first:"); foreach (string x in p.Warnings) b.AppendLine("- " + x); }
            b.AppendLine().AppendLine(NoRestore).AppendLine("If a step fails, this step is taken back."); return b.ToString();
        }

        static string Compared(RolloutRecord r, RolloutMember m)
        {
            Mark k; string v = Validation.Verdict(r, m, out k); return "<td>" + H(m.ScoreBefore == null ? "not saved" : m.ScoreBefore.Text) + "</td><td>" + H(m.ScoreAfter == null ? "not read" : m.ScoreAfter.Text) + "</td><td class=\"" + Tone(k) + "\">" + H(v) + "</td>";
        }

        // ---- report ----
        public static string Html(RolloutRecord r, List<string> gate)
        {
            StringBuilder b = new StringBuilder(Report.Head("pilot rollout report", "Domain controllers of " + r.Domain));
            b.Append("<section><h2>Rollout</h2><table><tr><th>State</th><td class=\"").Append(r.Status == RolloutRecord.Running ? "ok" : r.Status == RolloutRecord.Stopped ? "mute" : "bad").Append("\">").Append(H(r.Phase)).Append("</td></tr><tr><th>Started</th><td>").Append(H(T(r.Started))).Append(" by ").Append(H(r.By)).Append("</td></tr><tr><th>Watch time</th><td>").Append(H(RolloutRules.WatchText(r.WatchHours))).Append("</td></tr></table>");
            if (r.Status == RolloutRecord.Running && !r.Everyone) { if (gate.Count == 0) b.Append("<p class=\"ok\">The rollout can go on to the next DCs.</p>"); else { b.Append("<div class=\"note\"><b>Not ready for the next DCs</b><ul>"); foreach (string x in gate) b.Append("<li>").Append(H(x)).Append("</li>"); b.Append("</ul></div>"); } }
            b.Append("<p>").Append(H(NoRestore)).Append("</p></section><section><h2>GPOs</h2><table><tr><th>GPO</th><th>GUID</th><th class=\"n\">Version</th><th class=\"n\">Values</th><th>Link</th></tr>");
            foreach (RolloutGpo g in r.Gpos) b.Append("<tr><td><b>").Append(H(g.Name)).Append("</b></td><td class=\"mono\">").Append(H(g.Id)).Append("</td><td class=\"n\">").Append(g.Version).Append("</td><td class=\"n\">").Append(g.Settings.Count).Append("</td><td>").Append(!g.Linked ? "Not linked" : g.DomainRoot ? "Domain root" : "Domain Controllers OU").Append("</td></tr>");
            b.Append("</table></section><section><h2>Domain controllers</h2><table><tr><th>DC</th><th>Part</th><th>Since</th><th>Last check</th><th>Result</th><th>Score before</th><th>Score after</th><th>Compared with before</th></tr>");
            foreach (RolloutMember m in r.Dcs) b.Append("<tr><td><b>").Append(H(m.Host)).Append("</b></td><td>").Append(H(Part(m))).Append("</td><td>").Append(H(T(m.Since))).Append("</td><td>").Append(m.Last == null ? "-" : H(T(m.Last.Time))).Append("</td><td class=\"").Append(m.Last == null ? "warn" : Tone(m.Last.Result)).Append("\">").Append(m.Last == null ? "Not checked" : H(RolloutRules.MarkText(m.Last.Result))).Append("</td>").Append(Compared(r, m)).Append("</tr>");
            b.Append("</table>"); if (r.Outside.Count > 0) { b.Append("<h3>Other DCs</h3><ul>"); foreach (CheckLine x in r.Outside) b.Append("<li class=\"").Append(x.State == Mark.Ok ? "mute" : Tone(x.State)).Append("\">").Append(H(x.Text)).Append("</li>"); b.Append("</ul>"); } b.Append("</section>");
            foreach (RolloutMember m in r.Dcs)
            {
                b.Append("<section><h2>").Append(H(m.Host)).Append("</h2>"); Mark k; string verdict = Validation.Verdict(r, m, out k);
                b.Append("<h3>Before and after</h3><p class=\"").Append(Tone(k)).Append("\"><b>").Append(H(verdict)).Append("</b></p><p>Before: ").Append(H(T(m.Since))).Append(m.Last == null ? "" : ". After: " + H(T(m.Last.Time))).Append("</p><table><tr><th>Area</th><th>Point</th><th>Before</th><th>After</th><th>Result</th></tr>");
                foreach (CompareRow x in Validation.Rows(r, m)) b.Append("<tr><td>").Append(H(x.Area)).Append("</td><td>").Append(H(x.Name)).Append("</td><td>").Append(H(x.Before)).Append("</td><td>").Append(H(x.After)).Append("</td><td class=\"").Append(x.State == Trend.Better ? "ok" : x.State == Trend.Worse ? "bad" : x.State == Trend.Same ? "mute" : "warn").Append("\">").Append(H(Validation.TrendText(x.State))).Append("</td></tr>"); b.Append("</table>");
                if (r.Status == RolloutRecord.Stopped)
                {
                    b.Append("<h3>Rollback</h3><p class=\"").Append(m.Restored ? "ok" : m.RestoreTime.HasValue ? "bad" : "warn").Append("\">").Append(m.Restored ? "Old values restored " + H(T(m.RestoreTime.Value)) : m.RestoreTime.HasValue ? "Not fully restored, last try " + H(T(m.RestoreTime.Value)) : "The links are gone. The old values were not written back.").Append("</p>");
                    if (m.Restore.Count > 0) { b.Append("<table><tr><th>Result</th><th>Detail</th></tr>"); foreach (CheckLine x in m.Restore) b.Append("<tr><td class=\"").Append(Tone(x.State)).Append("\">").Append(H(x.State == Mark.Ok ? "Restored" : RolloutRules.MarkText(x.State))).Append("</td><td>").Append(H(x.Text)).Append("</td></tr>"); b.Append("</table>"); }
                }
                b.Append("<h3>Last check</h3>");
                if (m.Last == null) b.Append("<p class=\"warn\">Not checked yet.</p>"); else { b.Append("<table><tr><th>Check</th><th>Result</th><th>Detail</th></tr>"); foreach (CheckLine x in m.Last.Lines) b.Append("<tr><td>").Append(H(x.Area)).Append("</td><td class=\"").Append(Tone(x.State)).Append("\">").Append(H(RolloutRules.MarkText(x.State))).Append("</td><td>").Append(H(x.Text)).Append("</td></tr>"); b.Append("</table>"); }
                b.Append("<h3>Values</h3><table><tr><th>Setting</th><th>Before</th><th>GPO</th><th>At the last check</th></tr>");
                foreach (GpoSetting s in r.Settings()) { string was, now = null; m.Before.TryGetValue(s.Id, out was); if (m.Last != null) m.Last.Values.TryGetValue(s.Id, out now); b.Append("<tr><td class=\"mono\">").Append(H(s.Title)).Append("</td><td>").Append(H(RolloutRules.Show(s.Id, was))).Append("</td><td>").Append(H(s.Shown)).Append("</td><td class=\"").Append(now == null ? "warn" : RolloutRules.Reached(s, now) ? "ok" : "bad").Append("\">").Append(H(RolloutRules.Show(s.Id, now))).Append("</td></tr>"); } b.Append("</table>");
                if (m.Last != null && m.Last.Clients.Count > 0) { b.Append("<h3>Clients affected</h3><table><tr><th>Client</th><th>Account</th><th>What</th><th class=\"n\">Events</th><th>Last</th></tr>"); foreach (Offender o in m.Last.Clients) b.Append("<tr><td>").Append(H(o.Client)).Append("</td><td>").Append(H(o.Account)).Append("</td><td>").Append(H(o.Detail)).Append("</td><td class=\"n\">").Append(o.Count).Append("</td><td>").Append(H(T(o.Last))).Append("</td></tr>"); b.Append("</table>"); }
                b.Append("</section>");
            }
            b.Append("<section><h2>Log</h2>"); foreach (string x in r.Log) b.Append("<div class=\"mono\">").Append(H(x)).Append("</div>");
            return b.Append("</section>").Append(Report.Foot("A check can only see what Windows records. A client that did not connect during the watch time does not appear here.")).ToString();
        }
    }
}
