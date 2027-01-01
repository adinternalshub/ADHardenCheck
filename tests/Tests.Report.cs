using System;
using System.Collections.Generic;
using ADHardenCheck;

static partial class Tests
{
    static void ReportTests(string raw)
    {
        DcFacts f = Dc(20348); Ev(f, "ds", 2889, "10.0.0.5:1", "LAB\\<script>x</script>", "1"); DcFacts g = Dc(26100); g.Host = "DC2"; g.Error = "RPC <down>";
        List<DcFacts> l = new List<DcFacts> { f, g }; string h = ImpactReport.Html(Impact.Summarise(l), l, Baseline.Capture(Parse(raw)));
        Check(!h.Contains("<script>") && h.Contains("&lt;script&gt;") && h.Contains("RPC &lt;down&gt;"), "names from events cannot put code into the report");
        Check(h.Contains("10.0.0.5") && h.Contains("Blocked") && h.Contains("No data") && h.Contains("Tested baseline") && h.EndsWith("</html>"), "report holds client, verdicts and baseline");
        foreach (string t in new string[] { "table", "section", "tr", "main" }) Check(Count(h, "<" + t) == Count(h, "</" + t + ">"), "report tags are closed: " + t);
        string old = Report.Html(new List<EvalRun> { Parse(raw) }); Check(old.Contains("<title>" + Brand.Name + " report</title>") && old.Contains(Brand.Tagline) && old.Contains("A failed check is a configuration gap") && old.EndsWith("</html>"), "the score report is unchanged by the shared header");
    }
    static int Count(string s, string w) { int n = 0, i = -1; while ((i = s.IndexOf(w, i + 1, StringComparison.Ordinal)) >= 0) n++; return n; }
}
