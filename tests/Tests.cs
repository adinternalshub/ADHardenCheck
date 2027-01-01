// Test runner. Run tests\run-tests.cmd.
using System;
using System.IO;

static partial class Tests
{
    static int failed, count;
    static void Check(bool ok, string what) { count++; if (!ok) { failed++; Console.WriteLine("FAIL  " + what); } }

    [STAThread]
    static int Main(string[] a)
    {
        string raw = File.ReadAllText(a[0]);
        // The fonts are made once for one display scaling, so each scaling has its own run: Tests.exe <sample> 1.5
        ADHardenCheck.Dpi.Factor = a.Length > 1 ? float.Parse(a[1], System.Globalization.CultureInfo.InvariantCulture) : 1f;
        if (a.Length > 1) { LayoutTests(raw); return Done(); }
        ParserTests(raw); BaselineTests(raw); ImpactTests(); ReportTests(raw); GpoTests(raw); RolloutTests(); ValidationTests(); RulesTests(raw, Path.GetDirectoryName(a[0])); DriftTests(raw); SnapshotTests(raw); TrendTests(); LayoutTests(raw);
        return Done();
    }
    static int Done()
    {
        Console.WriteLine(failed == 0 ? "All " + count + " checks passed." : failed + " of " + count + " checks failed.");
        return failed == 0 ? 0 : 1;
    }
}
