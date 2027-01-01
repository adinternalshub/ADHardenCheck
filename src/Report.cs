// ADInternals HardenCheck - HTML report and CSV export
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;

namespace ADHardenCheck
{
    public static class Report
    {
        internal static string H(string s) { return WebUtility.HtmlEncode(s ?? ""); }

        static string Tone(EvalRun r)
        {
            switch (r.State)
            {
                case RunState.Complete: case RunState.ScoreOnly: return "ok";
                case RunState.Partial: return "warn";
                case RunState.Stopped: case RunState.Unverified: return "bad";
                default: return "mute";
            }
        }

        public static string Head(string kind, string sub)
        {
            StringBuilder b = new StringBuilder();
            b.Append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>").Append(H(Brand.Name)).Append(" ").Append(H(kind)).Append("</title><style>");
            b.Append("body{margin:0;font-family:'Segoe UI',Arial,sans-serif;font-size:14px;line-height:20px;color:#17212F;background:#F2F5F9}");
            b.Append("header{background:#0B2545;color:#fff;padding:18px 28px}header h1{margin:0;font-size:20px;line-height:26px}header p{margin:2px 0 0;color:#C6DCF3;font-size:13px}");
            b.Append("main{padding:24px 28px;max-width:1200px;margin:0 auto}section{background:#fff;border:1px solid #D8DFE7;border-radius:10px;padding:18px 20px;margin:0 0 18px}");
            b.Append("h2{margin:0 0 10px;font-size:16px}h3{margin:16px 0 6px;font-size:14px}table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #D8DFE7;vertical-align:top}");
            b.Append("th{font-size:13px;color:#4A5768;background:#F2F5F9}td.n,th.n{text-align:right}.ok{color:#0B7A53;font-weight:600}.bad{color:#B42318;font-weight:600}.mute{color:#4A5768}.warn{color:#8A5200;font-weight:600}");
            b.Append(".bar{height:10px;border-radius:5px;background:#E1E7EE;min-width:120px}.bar i{display:block;height:10px;border-radius:5px;background:#12A26F}");
            b.Append(".note{background:#FDECEA;color:#B42318;border-radius:8px;padding:10px 14px;margin:0 0 10px}.mono{font-family:Consolas,monospace;font-size:13px;word-break:break-all}");
            b.Append("footer{padding:0 28px 28px;max-width:1200px;margin:0 auto;color:#4A5768;font-size:13px}footer a{color:#0F62B8}</style></head><body>");
            b.Append("<header><h1>").Append(H(Brand.Name)).Append(" ").Append(H(kind)).Append("</h1><p>").Append(H(sub)).Append(" &middot; created ").Append(H(DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))).Append("</p></header><main>");
            return b.ToString();
        }
        public static string Foot(string text)
        {
            StringBuilder b = new StringBuilder();
            b.Append("</main><footer>").Append(H(text)).Append(" ");
            b.Append("This report contains server names and security settings: treat it as confidential.<br>");
            b.Append(H(Brand.Name)).Append(" ").Append(H(Brand.Version)).Append(" &middot; ").Append(H(Brand.Copyright)).Append(Brand.License.Length > 0 ? ". " + H(Brand.License) : "").Append(" &middot; ");
            b.Append("<a href=\"").Append(H(Brand.Site)).Append("\">").Append(H(Brand.Site)).Append("</a> &middot; <a href=\"mailto:").Append(H(Brand.Mail)).Append("\">").Append(H(Brand.Mail)).Append("</a></footer></body></html>");
            return b.ToString();
        }

        public static string Html(List<EvalRun> runs)
        {
            StringBuilder b = new StringBuilder();
            b.Append(Head("report", Brand.Tagline));

            b.Append("<section><h2>Results by server</h2><table><tr><th>Server</th><th>Build</th><th>Install type</th><th>Result</th><th>Score</th><th class=\"n\">Checks passed</th><th class=\"n\">Categories scored</th><th>Source</th></tr>");
            foreach (EvalRun r in runs)
            {
                b.Append("<tr><td><b>").Append(H(r.Server)).Append("</b></td><td>").Append(H(r.Build)).Append("</td><td>").Append(H(Ui.InstallText(r.InstallType))).Append("</td>");
                b.Append("<td class=\"").Append(Tone(r)).Append("\">").Append(H(r.StateText)).Append("</td><td>").Append(H(r.PercentText)).Append("</td>");
                b.Append("<td class=\"n\">").Append(r.HasOverall ? r.OverallPass + " of " + r.OverallTotal : "not counted").Append("</td>");
                b.Append("<td class=\"n\">").Append(H(r.ScoredText)).Append("</td><td>").Append(H(r.Source)).Append("</td></tr>");
            }
            b.Append("</table></section>");

            foreach (EvalRun r in runs)
            {
                b.Append("<section><h2>").Append(H(r.Server)).Append(" &middot; <span class=\"").Append(Tone(r)).Append("\">").Append(H(r.StateText)).Append("</span> &middot; ").Append(H(r.PercentText)).Append("</h2>");
                if (r.Message.Length > 0) b.Append("<div class=\"note\">").Append(H(r.Message)).Append("</div>");
                if (r.RulesNote.Length > 0 && r.State != RunState.Partial) b.Append("<p class=\"warn\">").Append(H(r.RulesNote)).Append("</p>");
                b.Append("<p class=\"mute\">").Append(H(r.Product)).Append(" &middot; build ").Append(H(r.Build)).Append(" &middot; ").Append(H(Ui.InstallText(r.InstallType))).Append(" &middot; ").Append(H(r.Source));
                if (r.SelfCheck.Length > 0) b.Append(" &middot; self-check: ").Append(H(r.SelfCheck));
                b.Append("</p>");
                if (r.Categories.Count > 0)
                {
                    b.Append("<h3>Categories</h3><table><tr><th>Category</th><th>Score</th><th class=\"n\">Passed</th><th class=\"n\">Checks</th><th>Result</th></tr>");
                    foreach (CategoryResult c in r.Categories)
                    {
                        double w = c.Scored && c.Total > 0 ? c.Passed * 100.0 / c.Total : 0;
                        b.Append("<tr><td>").Append(H(c.Name)).Append("</td><td><div class=\"bar\"><i style=\"width:").Append(w.ToString("0.##", CultureInfo.InvariantCulture)).Append("%\"></i></div></td>");
                        b.Append("<td class=\"n\">").Append(c.Scored ? c.Passed.ToString(CultureInfo.InvariantCulture) : "-").Append("</td><td class=\"n\">").Append(c.Total).Append("</td>");
                        b.Append("<td>").Append(c.Scored ? H(c.PercentText) : "<span class=\"" + (!c.Reached ? "mute" : c.Unread > 0 ? "warn" : "bad") + "\">" + H(c.NoScoreText) + "</span>").Append("</td></tr>");
                    }
                    b.Append("</table>");
                }
                if (r.HasChecks)
                {
                    b.Append("<h3>Checks that did not pass" + (r.State == RunState.Partial ? " or could not be read" : "") + "</h3><table><tr><th>Category</th><th>Check</th><th>Current value</th><th>Result</th></tr>");
                    foreach (CheckResult k in r.AllChecks)
                    {
                        if (k.State == CheckState.Pass) continue;
                        b.Append("<tr><td>").Append(H(k.Category)).Append("</td><td class=\"mono\">").Append(H(k.Name)).Append("</td><td>").Append(H(k.Current)).Append("</td><td class=\"").Append(k.State == CheckState.NotRead ? "warn" : "bad").Append("\">").Append(k.StateText).Append("</td></tr>");
                    }
                    b.Append("</table>");
                }
                b.Append("</section>");
            }
            b.Append(Foot("A failed check is a configuration gap, not a vulnerability. Windows Server 2028 is preview software; names and checks may change."));
            return b.ToString();
        }

        static string Q(string s) { return "\"" + (s ?? "").Replace("\"", "\"\"") + "\""; }

        public static string Csv(List<EvalRun> runs)
        {
            StringBuilder b = new StringBuilder();
            b.AppendLine("Server,Build,RunState,Category,Result,Check,CurrentValue,BitMask");
            foreach (EvalRun r in runs)
                foreach (CheckResult k in r.AllChecks)
                    b.AppendLine(string.Join(",", new string[] { Q(r.Server), Q(r.Build), Q(r.StateText), Q(k.Category), Q(k.StateText), Q(k.Name), Q(k.Current), Q("0x" + k.Mask.ToString("X", CultureInfo.InvariantCulture)) }));
            return b.ToString();
        }

        public static string DefaultFolder()
        {
            string d = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ADHardenCheck");
            try { Directory.CreateDirectory(d); } catch { d = Path.GetTempPath(); }
            return d;
        }
    }
}
