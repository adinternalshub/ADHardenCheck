// Tests of the window (nothing cut off or outside), of the change comparison and of the snapshots.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Windows.Forms;
using ADHardenCheck;
using CheckState = ADHardenCheck.CheckState;

static partial class Tests
{
    static EvalRun Sample(string raw, DateTime at) { EvalRun r = Parser.Parse(raw.Replace("\r\n", "\n").Split('\n'), "DC01", "Live run"); r.Host = "DC01"; r.Collected = at; return r; }
    static CheckResult Pick(EvalRun r, CheckState s, string category) { foreach (CheckResult k in r.AllChecks) if (k.State == s && (category == null || k.Category == category)) return k; return null; }

    static void DriftTests(string raw)
    {
        DateTime t0 = new DateTime(2027, 1, 1, 10, 0, 0); EvalRun a = Sample(raw, t0), b = Sample(raw, t0.AddHours(1));
        Check(Drift.Compare(a, b).Count == 0, "drift: two equal runs have no change");
        CheckResult good = Pick(b, CheckState.Pass, null), bad = Pick(b, CheckState.Fail, null); good.State = CheckState.Fail; bad.State = CheckState.Pass;
        List<DriftItem> l = Drift.Compare(a, b);
        Check(l.Count == 2 && l[0].Kind == DriftKind.NowFails && l[0].Name == good.Name, "drift: a check that fails now comes first");
        Check(l.Count == 2 && l[1].Kind == DriftKind.NowPasses && l[1].Name == bad.Name, "drift: a check that passes now is listed");
        good.State = CheckState.NotRead; Check(Drift.Compare(a, b).Count == 1, "drift: a check that was not read is no change");
        good.State = CheckState.Pass; bad.State = CheckState.Fail; string keep = bad.Current; bad.Current = "another value"; l = Drift.Compare(a, b);
        Check(l.Count == 1 && l[0].Kind == DriftKind.ValueChanged && l[0].Before == keep && l[0].After == "another value", "drift: a changed value is shown with before and after"); bad.Current = keep;
        CheckResult ra = Pick(a, CheckState.Pass, "LSAPolicy") ?? Pick(a, CheckState.Fail, "LSAPolicy"), rb = null; foreach (CheckResult k in b.AllChecks) if (k.Category == ra.Category && k.Name == ra.Name) rb = k;
        string ka = ra.Current; ra.Current = "Count: 2; Sid: S-1-5-32-544, S-1-5-32-551"; rb.Current = "Count: 2; Sid: S-1-5-32-551, S-1-5-32-544"; Check(Drift.Compare(a, b).Count == 0, "drift: another order of the same accounts is no change");
        rb.Current = "Count: 2; Sid: S-1-5-32-549, S-1-5-32-544"; Check(Drift.Compare(a, b).Count == 1, "drift: another account is a change"); ra.Current = rb.Current = ka;
        foreach (CategoryResult c in b.Categories) if (c.Name == bad.Category) c.Checks.Remove(bad); l = Drift.Compare(a, b); Check(l.Count == 1 && l[0].Kind == DriftKind.Gone && l[0].After == "-", "drift: a check that is no longer there");
        l = Drift.Compare(b, a); Check(l.Count == 1 && l[0].Kind == DriftKind.Added && l[0].Before == "-", "drift: a new check");
        DriftItem x = new DriftItem(); x.Name = "a\"b"; x.Before = "=1+1"; x.After = "-"; string csv = Drift.Csv(new List<DriftItem>(new DriftItem[] { x })); Check(csv.Contains("\"a\"\"b\"") && csv.Contains("\"'=1+1\"") && csv.Contains(",\"-\""), "drift: CSV quotes values and defuses formulas");
        Check(MainForm.ShortPath(@"SYSTEM\A\B\DomainProfile\Logging\LogFilePath") == @"...\DomainProfile\Logging\LogFilePath" && MainForm.ShortPath("SeBackupPrivilege") == "SeBackupPrivilege", "drift: a long registry path keeps its end");
    }

    static void SnapshotTests(string raw)
    {
        string old = Snapshots.Folder; Snapshots.Folder = Path.Combine(Path.GetTempPath(), "ADHardenCheck_Snap_" + Guid.NewGuid().ToString("N"));
        try
        {
            DateTime t0 = new DateTime(2027, 1, 1, 10, 0, 0); EvalRun r = Sample(raw, t0); Snapshots.Save(r);
            Check(Snapshots.Times("dc01").Count == 1 && Snapshots.Times("DC0").Count == 0 && Snapshots.Times("DC01.x").Count == 0, "snapshot: found by server name, not by part of it");
            EvalRun back = Snapshots.Load("DC01", t0); Check(back != null && back.Collected == t0 && back.PercentText == r.PercentText && Drift.Compare(back, r).Count == 0, "snapshot: read back without a difference");
            Check(Snapshots.Before(r).Count == 0, "snapshot: a run is not compared with itself");
            EvalRun s = Sample(raw, t0.AddHours(1)); s.Source = "Saved output"; Snapshots.Save(s); Check(Snapshots.Times("DC01").Count == 1, "snapshot: an opened file is not kept");
            EvalRun p = Sample(raw, t0.AddHours(1)); p.State = RunState.Stopped; Snapshots.Save(p); Check(Snapshots.Times("DC01").Count == 1, "snapshot: a stopped run is not kept");
            for (int i = 1; i <= Snapshots.Keep + 3; i++) Snapshots.Save(Sample(raw, t0.AddMinutes(i))); List<DateTime> all = Snapshots.Times("DC01");
            Check(all.Count == Snapshots.Keep && all[0] == t0.AddMinutes(Snapshots.Keep + 3), "snapshot: only the newest are kept, newest first");
            EvalRun o = Sample(raw, t0); o.Server = "DC01_A"; Snapshots.Save(o); Check(Snapshots.Times("DC01").Count == Snapshots.Keep && Snapshots.Times("DC01_A").Count == 1, "snapshot: servers with similar names stay apart");
            string mine = Path.Combine(Snapshots.Folder, "notes.txt"); File.WriteAllText(mine, "x"); Snapshots.Clear(); Check(File.Exists(mine) && Directory.GetFiles(Snapshots.Folder).Length == 1, "snapshot: Clear deletes only the app's own files");
        }
        finally { try { Directory.Delete(Snapshots.Folder, true); } catch { } Snapshots.Folder = old; }
    }

    static void TrendTests()
    {
        double lo, hi; Sparkline.Range(new List<double>(new double[] { 90.29, 90.71, 80.59 }), out lo, out hi); Check(lo == 80 && hi == 100, "trend: axis around high scores");
        Sparkline.Range(new List<double>(new double[] { 9.7 }), out lo, out hi); Check(lo == 0 && hi == 20, "trend: axis around a low score");
        Sparkline.Range(new List<double>(new double[] { 100 }), out lo, out hi); Check(lo == 80 && hi == 100, "trend: axis at 100%");
        Sparkline.Range(new List<double>(), out lo, out hi); Check(lo == 0 && hi == 100, "trend: axis without a score");
    }

    // Windows and Form.Size do not let a window grow beyond the screen. Build servers have a small one, so the test lifts that limit for its window.
    sealed class AnySize : NativeWindow
    {
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int w, int t, uint flags);
        public static void Set(Form f, int w, int h) { AnySize a = new AnySize(); a.AssignHandle(f.Handle); try { SetWindowPos(f.Handle, IntPtr.Zero, 0, 0, w, h, 0x16); } finally { a.ReleaseHandle(); } }   // no move, no z-order, no activation
        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m); if (m.Msg != 0x24) return;   // WM_GETMINMAXINFO: ptMaxTrackSize is the fifth of five points
            System.Runtime.InteropServices.Marshal.WriteInt32(m.LParam, 32, 20000); System.Runtime.InteropServices.Marshal.WriteInt32(m.LParam, 36, 20000);
        }
    }

    // Opens the real window off the screen and looks at every page: no text cut off, nothing outside its area.
    static void LayoutTests(string raw)
    {
        string old = Snapshots.Folder; Snapshots.Folder = Path.Combine(Path.GetTempPath(), "ADHardenCheck_None_" + Guid.NewGuid().ToString("N"));
        try
        {
            foreach (Size size in new Size[] { new Size(1480, 920), new Size(1306, 830), new Size(1000, 660) })
                using (MainForm f = new MainForm(null, false))
                {
                    f.StartPosition = FormStartPosition.Manual; f.ShowInTaskbar = false; f.WindowState = FormWindowState.Normal; f.MinimumSize = Size.Empty; f.Location = new Point(-9000, -9000); f.Show(); AnySize.Set(f, Dpi.S(size.Width), Dpi.S(size.Height));
                    string at = size.Width + "x" + size.Height + " at " + Dpi.Factor * 100 + "%: "; if (f.Width != Dpi.S(size.Width) || f.Height != Dpi.S(size.Height)) { Check(false, "layout " + at + "the window did not take the size, so nothing was checked"); continue; }
                    EvalRun r = Sample(raw, DateTime.Now); ((List<EvalRun>)Member(f, "runs").GetValue(f)).Add(r); Call(f, "RefreshAll"); Call(f, "SetCurrent", r);
                    List<string> wrong = new List<string>();
                    foreach (string page in new string[] { "targets", "fleet", "dash", "explore", "checks", "compare", "changes", "harden", "baseline", "impact", "gpo", "rollout", "events", "console", "about" }) { Call(f, "ShowPage", page); Application.DoEvents(); Look(f, page, wrong); }
                    Check(wrong.Count == 0, "layout " + at + string.Join("; ", wrong.ToArray()));
                }
        }
        finally { Snapshots.Folder = old; }
    }
    static FieldInfo Member(object o, string name) { return o.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public); }
    static void Call(object o, string name, params object[] a) { o.GetType().GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public).Invoke(o, a); }
    static void Look(Control c, string page, List<string> wrong)
    {
        foreach (Control k in c.Controls)
        {
            if (!k.Visible) continue; string t = (k.Text ?? "").Replace("\n", " "); if (t.Length > 40) t = t.Substring(0, 40); string id = page + " " + k.GetType().Name + " \"" + t + "\"";
            bool slim = k is NavButton && ((NavButton)k).Slim || k is Label && k.Parent is NavPanel && ((NavPanel)k.Parent).Slim;
            if (k is Button && !(k is NavButton) && t.Length > 0) { Size p = TextRenderer.MeasureText(k.Text, k.Font); if (p.Width > k.Width || p.Height > k.Height) wrong.Add(id + " is cut off"); }
            Label l = k as Label; if (l != null && !slim && t.Length > 0 && !l.AutoEllipsis && (!l.AutoSize || l is WrapLabel)) { int w = Math.Max(1, l.ClientSize.Width - l.Padding.Horizontal); if (TextRenderer.MeasureText(l.Text, l.Font, new Size(w, 10000), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height + l.Padding.Vertical > l.Height + 1) wrong.Add(id + " is cut off"); }
            ScrollableControl sc = c as ScrollableControl; bool scrolls = sc != null && sc.AutoScroll; Rectangle area = c.ClientRectangle;
            if (!scrolls && !(c is TabControl) && !(c is DataGridView) && !(c is ToolStrip) && !(k is ScrollBar) && (k.Right > area.Right + 1 || k.Bottom > area.Bottom + 1)) wrong.Add(id + " is outside");
            // A note at the bottom sits at the edge of its page, and the part that fills the page ends above it.
            if (k is WrapLabel && k.Dock == DockStyle.Bottom) { int end = 0; foreach (Control o in c.Controls) if (o.Visible) { end = Math.Max(end, o.Bottom); if (o.Dock == DockStyle.Fill && o.Bottom > k.Top + 1) wrong.Add(id + " covers " + o.GetType().Name); } if (Math.Abs(end - c.DisplayRectangle.Bottom) > 1) wrong.Add(id + " leaves a gap below"); }
            // The frame must be a real border. Painted inside, it scrolls with the rows and cuts their text.
            DataGridView g = k as DataGridView; if (g != null && g.BorderStyle != BorderStyle.FixedSingle) wrong.Add(page + " table has no real border"); if (g == null) Look(k, page, wrong); else foreach (DataGridViewColumn q in g.Columns) if (q.Visible && TextRenderer.MeasureText(q.HeaderText, Ui.Bold).Width > q.Width) wrong.Add(page + " column \"" + q.HeaderText + "\" is cut off");
        }
    }
}
