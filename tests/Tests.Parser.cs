// Parser regression tests. Run tests\run-tests.cmd. sample-complete.txt is a real 35/237 run.
using System;
using System.Collections.Generic;
using System.IO;
using ADHardenCheck;

static partial class Tests
{
    static string[] Lines(string s) { return s.Replace("\r\n", "\n").TrimEnd('\n').Split('\n'); }   // same as LocalRun.Capture
    static EvalRun Parse(string s) { return Parser.Parse(Lines(s), "TEST", "Saved output"); }
    static CheckResult Find(EvalRun r, string end) { foreach (CheckResult k in r.AllChecks) if (k.Name.EndsWith(end)) return k; return null; }
    static int Count(EvalRun r, string cat) { foreach (CategoryResult c in r.Categories) if (c.Name == cat) return c.Checks.Count; return -1; }
    // Replaces the empty legal notice text. "tail" is what follows the value; null keeps the real bitmask.
    static string Banner(string raw, string text)
    {
        int p = raw.IndexOf("LegalNoticeText"), v = raw.IndexOf("[Value: ]", p);
        return raw.Substring(0, v) + "[Value: " + text + "]" + raw.Substring(v + 9);
    }

    static void ParserTests(string raw)
    {
        EvalRun r = Parse(raw);
        Check(r.State == RunState.Complete && r.PercentText == "14.76%", "unchanged output is Complete, 14.76%");

        string[] banners = {
            "One line only",
            "WARNING\r\n\r\nAuthorised users only.\r\nActivity is monitored.",   // one-word line looks like a category header
            "WARNING\r\r\nText mode line ends",                                  // CRLF in the value printed in text mode
            "First\r\n\t\t\t\tIndented like a check name\r\nlast",
            "First\r\n[see policy 12]\r\nlast" };
        for (int i = 0; i < banners.Length; i++)
        {
            r = Parse(Banner(raw, banners[i]));
            Check(r.State == RunState.Complete && Count(r, "InteractiveLogonAndLockScreen") == 16 && r.Categories.Count == 25, "banner " + i + ": Complete, 16 checks, 25 categories  " + r.Message);
            CheckResult t = Find(r, "LegalNoticeText");
            Check(t != null && t.State == CheckState.Fail && t.Current.IndexOfAny(new char[] { '\r', '\n', '\t' }) < 0, "banner " + i + ": value kept on one line");
        }

        // The state must come from the mask behind the last line of the value, and the next check must not inherit it.
        string set = Banner(raw, "WARNING\r\nlast");
        int q = set.IndexOf("last]");
        set = set.Substring(0, q) + set.Substring(q).Replace("0x10c]", "0x14c]");
        int u = set.IndexOf("last][BitMask: 0xc]"); set = set.Substring(0, u) + "last][BitMask: 0x4c]" + set.Substring(u + "last][BitMask: 0xc]".Length);
        set = set.Replace("[ 3 / 16 ]", "[ 4 / 16 ]").Replace("[   3 /  16 ]", "[   4 /  16 ]").Replace("[  35 / 237 ]", "[  36 / 237 ]");
        r = Parse(set);
        Check(r.State == RunState.Complete && r.PercentText == "15.18%", "hardened multi-line banner: Complete, 36/237  " + r.Message);
        Check(Find(r, "LegalNoticeText") != null && Find(r, "LegalNoticeText").State == CheckState.Pass, "hardened multi-line banner passes");

        // A value that never closes stays unverified, costs one check only, and the message names it.
        int e = raw.IndexOf("[Value: ]", raw.IndexOf("LegalNoticeText"));
        int eol = raw.IndexOf("\r\n", e);
        r = Parse(raw.Substring(0, e) + "[Value: cut off" + raw.Substring(eol));
        Check(r.State == RunState.Unverified && r.Message.Contains("LegalNoticeText"), "cut-off value: Unverified and named  " + r.Message);
        Check(Count(r, "InteractiveLogonAndLockScreen") == 15 && r.Categories.Count == 25, "cut-off value: the other checks are still read");

        // The guard must still catch a real mismatch.
        r = Parse(raw.Replace("[  35 / 237 ]", "[  36 / 237 ]"));
        Check(r.State == RunState.Unverified, "wrong overall total is still Unverified");

    }
}
