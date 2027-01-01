// ADInternals HardenCheck - result model and parser for the verbose output of MSHardenedPolicyEval.exe
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.RegularExpressions;

namespace ADHardenCheck
{
    public enum CheckState { Pass, Fail, Error, NotRead }   // NotRead: the app had no right to read the value

    public enum RunState
    {
        Complete,      // every category scored, totals verified
        Stopped,       // the tool ended before it scored every category
        Partial,       // the app's own rules, but not every value could be read: no score
        Unverified,    // output parsed, but the totals do not match what the tool printed
        ScoreOnly,     // overall figures read from event 1000, no per-check data
        NotSupported,  // the tool or its event log is not present on the server
        Failed         // could not collect (access, network, time-out)
    }

    public sealed class CheckResult
    {
        public string Category;
        public string Name;
        public string Current;
        public ulong Mask;
        public CheckState State;
        public int Order;
        public string Type = "";    // REG_DWORD, REG_SZ ... as printed; empty for policies that are not registry values
        public string Exact = "";   // the value as printed, with its line breaks; Current is the one-line form for lists
        public bool IsSet { get { return Current != "not set" && State != CheckState.NotRead; } }
        public string StateText { get { return State == CheckState.NotRead ? "Not read" : State.ToString(); } }
    }

    public sealed class CategoryResult
    {
        public string Name;
        public int Order;
        public readonly List<CheckResult> Checks = new List<CheckResult>();
        public bool Scored;        // the tool printed a score line for this category
        public int ToolPass;
        public int ToolTotal;
        public bool Reached = true; // false: listed from a reference run only

        public int Total { get { return Checks.Count > 0 ? Checks.Count : ToolTotal; } }
        public int Passed
        {
            get
            {
                if (Checks.Count == 0) return ToolPass;
                int n = 0;
                foreach (CheckResult c in Checks) if (c.State == CheckState.Pass) n++;
                return n;
            }
        }
        public int Unread { get { int n = 0; foreach (CheckResult c in Checks) if (c.State == CheckState.NotRead) n++; return n; } }
        // What to show in place of the percentage when the category has no score.
        public string NoScoreText { get { return !Reached ? "Not reached" : Unread == 0 ? "Stopped" : Unread == Checks.Count ? "Not read" : (Checks.Count - Unread) + " of " + Checks.Count + " read"; } }
        public bool HasError
        {
            get { foreach (CheckResult c in Checks) if (c.State == CheckState.Error) return true; return false; }
        }
        public string PercentText { get { return Total > 0 ? EvalRun.Truncated(Passed, Total) : "-"; } }
    }

    public sealed class EvalRun
    {
        public string Server = "";
        public string Domain = "";
        public string Product = "";
        public string Build = "";
        public string InstallType = "";
        public string Source = "";          // Live run, Remote run, Saved output, Event log
        public string Host = "";            // name used to reach the server; empty for saved output
        public bool Local;                  // collected on the machine the app runs on
        public bool IsDc;                   // the server is a domain controller
        public DateTime Collected = DateTime.Now;
        public RunState State = RunState.Failed;
        public string Message = "";         // why it failed, stopped or is unverified
        public readonly List<CategoryResult> Categories = new List<CategoryResult>();

        public bool HasOverall;
        public int OverallPass;
        public int OverallTotal;
        public bool Aborted;
        public string AbortStatus = "";
        public int ScoreCount;
        public string SelfCheck = "";

        public int EventId;                 // 1000 or 1001 when read from the event log
        public string EventText = "";
        public DateTime EventTime;
        public string RawOutput = "";
        public string Rules = "";           // the app's own rule set; empty = scored by Microsoft's tool
        public string RulesNote
        {
            get
            {
                return Rules.Length == 0 ? "" : "Scored with " + Rules + ". " + Rules2025.LeftOut.Length + " settings that only Windows Server 2028 has are left out, so do not compare this score with a 2028 score. For "
                    + Rules2025.UnconfirmedCount + " settings there is no proof that 2025 uses them.";
            }
        }

        public bool Backfilled;             // categories that were never reached were added from a complete run

        public bool HasChecks
        {
            get { foreach (CategoryResult c in Categories) if (c.Checks.Count > 0) return true; return false; }
        }
        // "11 of 25" when the full category list is known, otherwise "11, then stopped".
        public string ScoredText
        {
            get
            {
                if (Categories.Count == 0) return "-";
                if (State == RunState.Complete || State == RunState.Partial || Backfilled) return ScoredCategories + " of " + Categories.Count;
                return ScoredCategories + ", then stopped";
            }
        }
        public int ScoredCategories
        {
            get { int n = 0; foreach (CategoryResult c in Categories) if (c.Scored) n++; return n; }
        }
        public int ReadChecks { get { int n = 0; foreach (CheckResult k in AllChecks) if (k.State != CheckState.NotRead) n++; return n; } }
        public int ReadPass { get { int n = 0; foreach (CheckResult k in AllChecks) if (k.State == CheckState.Pass) n++; return n; } }
        public int PartialPass
        {
            get { int n = 0; foreach (CategoryResult c in Categories) if (c.Scored) n += c.Passed; return n; }
        }
        public int PartialTotal
        {
            get { int n = 0; foreach (CategoryResult c in Categories) if (c.Scored) n += c.Total; return n; }
        }
        public IEnumerable<CheckResult> AllChecks
        {
            get { foreach (CategoryResult c in Categories) foreach (CheckResult k in c.Checks) yield return k; }
        }
        public CheckResult FirstError
        {
            get { foreach (CheckResult k in AllChecks) if (k.State == CheckState.Error) return k; return null; }
        }
        public double Percent { get { return HasOverall && OverallTotal > 0 ? OverallPass * 100.0 / OverallTotal : -1; } }
        public string PercentText { get { return HasOverall && OverallTotal > 0 ? Truncated(OverallPass, OverallTotal) : "No score"; } }

        public string StateText
        {
            get
            {
                switch (State)
                {
                    case RunState.Complete: return "Run complete";
                    case RunState.Stopped: return "Stopped" + (AbortStatus.Length > 0 ? ", " + AbortStatus : "");
                    case RunState.Partial: return "Partial, not a score";
                    case RunState.Unverified: return "Unverified";
                    case RunState.ScoreOnly: return "Score only";
                    case RunState.NotSupported: return "Tool not present";
                    default: return "Not collected";
                }
            }
        }

        // The tool truncates its percentages (35 / 237 = 14.7679% is printed as 14.76%), so this does the same.
        public static string Truncated(int pass, int total)
        {
            if (total <= 0) return "-";
            long v = (long)pass * 10000L / total;
            return (v / 100).ToString(CultureInfo.InvariantCulture) + "." + (v % 100).ToString("00", CultureInfo.InvariantCulture) + "%";
        }
        public static string FromTimes100(int v)
        {
            return (v / 100).ToString(CultureInfo.InvariantCulture) + "." + (v % 100).ToString("00", CultureInfo.InvariantCulture) + "%";
        }
    }

    // Reads the output of "MSHardenedPolicyEval.exe -v".
    // The tool prints no pass or fail. Each check prints its current value and a running bitmask:
    // when the mask changes on a line, that check passed. The parser then holds its own totals
    // against the totals the tool prints and marks the run Unverified when they differ.
    public static class Parser
    {
        static readonly Regex RxAbort = new Regex(@"MSHardenedPolicyGetScore\(\).*status:\s*0x([0-9a-fA-F]+).*scoreCount:\s*(\d+)", RegexOptions.Compiled);
        static readonly Regex RxError = new Regex(@"^\s*ERROR:\s*(.+?)\s*$", RegexOptions.Compiled);
        static readonly Regex RxOverall = new Regex(@"^\s*Overall Score:.*\[\s*(\d+)\s*/\s*(\d+)\s*\]", RegexOptions.Compiled);
        static readonly Regex RxScore = new Regex(@"^\s*(\w+) Score:.*?\[\s*(\d+)\s*/\s*(\d+)\s*\]", RegexOptions.Compiled);
        static readonly Regex RxValue = new Regex(@"^\s*\[(.*?)\]?\[+BitMask:\s*0x([0-9a-fA-F]+)\]", RegexOptions.Compiled);
        static readonly Regex RxWord = new Regex(@"^\s*(\w+)\s*$", RegexOptions.Compiled);
        static readonly Regex RxVal2 = new Regex(@"Value:\s*(.*)$", RegexOptions.Compiled);

        static readonly Regex RxTail = new Regex(@"\[+BitMask:\s*0x[0-9a-fA-F]+\]+\s*$", RegexOptions.Compiled);

        // A text value can hold line breaks (a logon banner, LegalNoticeText, usually does). The tool prints them
        // as they are, so the bitmask of that check is on a later line. Returns the index of that line, or -1 when
        // the value never closes: the next check or a score line comes first.
        static int ValueEnd(string[] lines, int start, int checkIndent)
        {
            for (int j = start + 1; j < lines.Length; j++)
            {
                string l = lines[j];
                if (l == null) continue;
                if (RxTail.IsMatch(l)) return RxValue.IsMatch(l) && Indent(l) > checkIndent ? -1 : j;
                if (RxAbort.IsMatch(l) || RxOverall.IsMatch(l) || RxScore.IsMatch(l)) return -1;
            }
            return -1;
        }
        static string JoinValue(string[] lines, int start, int end)
        {
            List<string> parts = new List<string>();
            for (int j = start; j <= end; j++) if (lines[j] != null && lines[j].Trim().Length > 0) parts.Add(lines[j].Trim());
            return string.Join(" ", parts.ToArray());
        }

        static readonly Regex RxRules = new Regex(@"^(HardenCheck rules \d+ for Windows Server \d+) - ", RegexOptions.Compiled);
        static readonly Regex RxUnread = new Regex(@"^\s*NOT READ:\s*(.+?)\s*$", RegexOptions.Compiled);
        static readonly Regex RxPartial = new Regex(@"^\s*No overall score: (\d+) of (\d+) checks could be read, (\d+) of them pass\s*$", RegexOptions.Compiled);
        static readonly Regex RxType = new Regex(@"\[Type:\s*(REG_\w+)\]", RegexOptions.Compiled);

        static string ExactValue(string[] lines, int start, int end)
        {
            List<string> parts = new List<string>();
            for (int j = start; j <= end; j++) parts.Add((lines[j] ?? "").TrimEnd('\r'));
            string t = string.Join("\r\n", parts.ToArray());
            int v = t.IndexOf("[Value: ", StringComparison.Ordinal); Match tail = RxTail.Match(t);
            if (v < 0 || !tail.Success) return "";
            v += 8; int e = tail.Index; if (e > v && t[e - 1] == ']') e--;
            return e > v ? t.Substring(v, e - v) : "";
        }

        static bool IsValue(string l) { return RxValue.IsMatch(l) || RxError.IsMatch(l) || RxUnread.IsMatch(l); }
        static int Indent(string s)
        {
            int n = 0;
            foreach (char ch in s)
            {
                if (ch == '\t') n += 8; else if (ch == ' ') n += 1; else break;
            }
            return n;
        }

        public static EvalRun Parse(string[] lines, string server, string source)
        {
            EvalRun run = new EvalRun();
            run.Server = server ?? "";
            run.Source = source ?? "";
            run.RawOutput = string.Join("\r\n", lines);
            foreach (string l in lines) if (l != null && l.Length > 0) { Match own = RxRules.Match(l); if (own.Success) run.Rules = own.Groups[1].Value; break; }

            // Pass 1: the indent of check names is the indent of the line just above a value or ERROR line.
            Dictionary<int, int> votes = new Dictionary<int, int>();
            string prev = null;
            foreach (string line in lines)
            {
                if (line == null || line.Trim().Length == 0) continue;
                bool valueLine = IsValue(line);
                if (valueLine && prev != null && !IsValue(prev))
                {
                    int ind = Indent(prev);
                    int c; votes.TryGetValue(ind, out c); votes[ind] = c + 1;
                }
                prev = line;
            }
            int checkIndent = -1, best = 0;
            foreach (KeyValuePair<int, int> kv in votes) if (kv.Value > best) { best = kv.Value; checkIndent = kv.Key; }

            Dictionary<string, int[]> toolTotals = new Dictionary<string, int[]>(StringComparer.OrdinalIgnoreCase);
            CategoryResult cat = null; int[] partial = null;
            string check = null;
            ulong last = 0;
            int order = 0;
            List<string> unread = new List<string>();

            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i]; int first = i;
                if (line == null) continue;
                if (cat != null && check != null && line.TrimStart().StartsWith("[", StringComparison.Ordinal) && Indent(line) > checkIndent && !RxValue.IsMatch(line))
                {
                    int end = ValueEnd(lines, i, checkIndent);
                    if (end < 0) { unread.Add(cat.Name + ": " + check); check = null; continue; }
                    line = JoinValue(lines, i, end);
                    i = end;
                }
                Match m = RxAbort.Match(line);
                if (m.Success)
                {
                    run.Aborted = true;
                    run.AbortStatus = "0x" + m.Groups[1].Value.ToUpperInvariant();
                    run.ScoreCount = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                    continue;
                }
                if (cat != null && check != null)
                {
                    m = RxError.Match(line);
                    if (m.Success)
                    {
                        CheckResult e = new CheckResult();
                        e.Category = cat.Name; e.Name = check; e.Current = m.Groups[1].Value; e.State = CheckState.Error; e.Mask = last; e.Order = order++;
                        cat.Checks.Add(e);
                        check = null;
                        continue;
                    }
                    m = RxUnread.Match(line);
                    if (m.Success && run.Rules.Length > 0)
                    {
                        CheckResult e = new CheckResult();
                        e.Category = cat.Name; e.Name = check; e.Current = m.Groups[1].Value; e.State = CheckState.NotRead; e.Mask = last; e.Order = order++;
                        cat.Checks.Add(e);
                        check = null;
                        continue;
                    }
                }
                m = RxPartial.Match(line);
                if (m.Success && run.Rules.Length > 0) { partial = new int[] { int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture), int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture), int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture) }; continue; }
                m = RxOverall.Match(line);
                if (m.Success)
                {
                    run.HasOverall = true;
                    run.OverallPass = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
                    run.OverallTotal = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture);
                    continue;
                }
                m = RxScore.Match(line);
                if (m.Success)
                {
                    toolTotals[m.Groups[1].Value] = new int[] { int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture), int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture) };
                    cat = null; check = null;
                    continue;
                }
                if (cat != null && check != null)
                {
                    m = RxValue.Match(line);
                    if (m.Success)
                    {
                        string current = m.Groups[1].Value;
                        ulong mask = ulong.Parse(m.Groups[2].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                        Match v = RxVal2.Match(current);
                        if (v.Success) current = v.Groups[1].Value;
                        current = current.Replace("][", "; ").Replace("] [", "; ").Trim('[', ']');
                        if (current == "<UNDEFINED>") current = "not set";
                        CheckResult k = new CheckResult();
                        k.Category = cat.Name; k.Name = check; k.Current = current; k.Mask = mask;
                        Match ty = RxType.Match(line); if (ty.Success) { k.Type = ty.Groups[1].Value; k.Exact = ExactValue(lines, first, i); }
                        k.State = mask != last ? CheckState.Pass : CheckState.Fail; k.Order = order++;
                        cat.Checks.Add(k);
                        last = mask; check = null;
                        continue;
                    }
                }
                if (line.Trim().Length == 0 || checkIndent < 0) continue;
                int indent = Indent(line);
                if (indent < checkIndent)
                {
                    m = RxWord.Match(line);
                    if (m.Success)
                    {
                        cat = new CategoryResult();
                        cat.Name = m.Groups[1].Value; cat.Order = run.Categories.Count;
                        run.Categories.Add(cat);
                        last = 0; check = null;
                    }
                }
                else if (indent == checkIndent && cat != null)
                {
                    check = line.Trim();
                }
            }

            // Headers such as "Summary" look like a category but hold no checks: drop them.
            run.Categories.RemoveAll(delegate(CategoryResult c) { return c.Checks.Count == 0; });
            for (int i = 0; i < run.Categories.Count; i++) run.Categories[i].Order = i;

            // Control: the parsed numbers must match the numbers of the tool.
            List<string> problems = new List<string>();
            if (run.Categories.Count == 0) problems.Add("No checks were found in the output. The format may be different in this build.");
            foreach (string u in unread) problems.Add("The value of a check could not be read (" + u + ").");
            int matched = 0;
            foreach (CategoryResult c in run.Categories)
            {
                int[] t;
                if (!toolTotals.TryGetValue(c.Name, out t)) { if (partial != null && c.Unread == 0) problems.Add("Every check of " + c.Name + " was read, but it has no score."); continue; }
                if (c.Unread > 0) problems.Add(c.Name + " has a score, but not every check was read.");
                c.Scored = true; c.ToolPass = t[0]; c.ToolTotal = t[1]; matched++;
                if (t[0] != c.Passed || t[1] != c.Checks.Count)
                    problems.Add(string.Format(CultureInfo.InvariantCulture, "{0}: counted {1}/{2}, the tool says {3}/{4}.", c.Name, c.Passed, c.Checks.Count, t[0], t[1]));
            }
            foreach (string name in toolTotals.Keys)
            {
                bool found = false;
                foreach (CategoryResult c in run.Categories) if (string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase)) { found = true; break; }
                if (!found) problems.Add("The tool scored a category that could not be parsed: " + name + ".");
            }
            if (run.HasOverall)
            {
                int pass = 0, total = 0;
                foreach (CategoryResult c in run.Categories)
                {
                    if (!c.Scored) problems.Add("The run finished, but the tool printed no score for " + c.Name + ".");
                    pass += c.Passed; total += c.Checks.Count;
                }
                if (pass != run.OverallPass || total != run.OverallTotal)
                    problems.Add(string.Format(CultureInfo.InvariantCulture, "Overall: counted {0}/{1}, the tool says {2}/{3}.", pass, total, run.OverallPass, run.OverallTotal));
            }
            else if (partial != null)
            {
                int all = 0; foreach (CategoryResult c in run.Categories) all += c.Checks.Count;
                if (partial[0] != run.ReadChecks || partial[1] != all || partial[2] != run.ReadPass || partial[0] >= all)
                    problems.Add(string.Format(CultureInfo.InvariantCulture, "Partial result: counted {0} read of {1}, {2} passed, the output says {3} of {4}, {5}.", run.ReadChecks, all, run.ReadPass, partial[0], partial[1], partial[2]));
            }
            else if (run.Aborted)
            {
                if (matched != run.ScoreCount)
                    problems.Add(string.Format(CultureInfo.InvariantCulture, "The tool says it scored {0} categories, but {1} were matched.", run.ScoreCount, matched));
            }
            else if (run.Categories.Count > 0)
            {
                problems.Add("The output has neither an overall score nor a status line, so it is not known whether the evaluation finished.");
            }

            if (problems.Count > 0)
            {
                run.State = RunState.Unverified;
                run.Message = string.Join(" ", problems.ToArray());
                run.SelfCheck = "Failed: " + problems[0];
            }
            else if (run.HasOverall)
            {
                run.State = RunState.Complete;
                run.SelfCheck = string.Format(CultureInfo.InvariantCulture, "{0} of {0} category totals and the overall total match the tool", run.Categories.Count);
            }
            else if (partial != null)
            {
                run.State = RunState.Partial;
                run.Message = string.Format(CultureInfo.InvariantCulture, "Partial result, not a score: {0} of {1} checks could be read, and {2} of them pass. The others are marked \"Not read\".", partial[0], partial[1], partial[2]);
                run.SelfCheck = string.Format(CultureInfo.InvariantCulture, "{0} of {0} scored category totals match the tool", matched);
            }
            else
            {
                run.State = RunState.Stopped;
                CheckResult err = run.FirstError;
                run.Message = string.Format(CultureInfo.InvariantCulture, "The tool scored {0} categories and stopped with status {1}.", run.ScoreCount, run.AbortStatus)
                    + (err != null ? " " + err.Category + ": " + err.Name + " - " + err.Current + "." : "");
                run.SelfCheck = string.Format(CultureInfo.InvariantCulture, "{0} of {0} scored category totals match the tool", matched);
            }
            if (run.Rules.Length > 0) run.SelfCheck = run.SelfCheck.Replace("match the tool", "add up");
            AppLog.Debug("Parser", string.Format(CultureInfo.InvariantCulture, "{0} ({1}): {2} lines, check indent {3}, {4} categories, {5} score lines, overall={6}, aborted={7} {8}, state={9}, self-check: {10}",
                run.Server, run.Source, lines.Length, checkIndent, run.Categories.Count, toolTotals.Count, run.HasOverall ? run.OverallPass + "/" + run.OverallTotal : "none", run.Aborted, run.AbortStatus, run.State, run.SelfCheck));
            if (problems.Count > 0) AppLog.Warn("Parser", run.Server + ": " + run.Message);
            return run;
        }
    }
}
