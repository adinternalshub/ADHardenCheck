// ADInternals HardenCheck - page "What changed"
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace ADHardenCheck
{
    public partial class MainForm
    {
        ComboBox cmbDrift, cmbDriftOld; DataGridView gridDrift; KpiBox dFail, dPass, dValue, dScore; Label lblDrift, lblDriftHint; List<DriftItem> drift = new List<DriftItem>(); EvalRun driftFile; Button btnDriftCsv;
        string driftKey = ""; EvalRun driftOld;

        sealed class OldRun { public DateTime Time; public EvalRun File; public override string ToString() { return File != null ? "File: " + File.Server : Time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); } }

        Control BuildChanges()
        {
            Panel page = new Panel(); Label title = Title("What changed", "", out lblDrift);
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbDrift = new ComboBox(); cmbDrift.DropDownStyle = ComboBoxStyle.DropDownList; cmbDrift.Width = 220; cmbDrift.SelectedIndexChanged += delegate { if (!syncing && cmbDrift.SelectedIndex >= 0) SetCurrent(runs[cmbDrift.SelectedIndex]); };
            cmbDriftOld = new ComboBox(); cmbDriftOld.DropDownStyle = ComboBoxStyle.DropDownList; cmbDriftOld.Width = 200; cmbDriftOld.SelectedIndexChanged += delegate { if (!syncing) FillDriftRows(); };
            Button file = Ui.MakeButton("Compare with a file...", false); file.Width = 160; file.Click += delegate { DriftWithFile(); };
            btnDriftCsv = Ui.MakeButton("Export CSV...", false); btnDriftCsv.Width = 110; btnDriftCsv.Click += delegate { ExportDrift(); };
            f.Controls.Add(FlowLabel("Server")); f.Controls.Add(cmbDrift); f.Controls.Add(FlowLabel("Compare with")); f.Controls.Add(cmbDriftOld); f.Controls.Add(file); f.Controls.Add(btnDriftCsv);
            TableLayoutPanel kp = new TableLayoutPanel(); kp.Dock = DockStyle.Top; kp.Height = 84; kp.ColumnCount = 4; kp.RowCount = 1; for (int i = 0; i < 4; i++) kp.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            dFail = Kpi(kp, 0); dPass = Kpi(kp, 1); dValue = Kpi(kp, 2); dScore = Kpi(kp, 3);
            gridDrift = Plain(); gridDrift.Columns.Add(Ui.Col("k", "Change", 60)); gridDrift.Columns.Add(Ui.Col("c", "Category", 90)); gridDrift.Columns.Add(Ui.Col("t", "Check", 240)); gridDrift.Columns.Add(Ui.Col("b", "Before", 120)); gridDrift.Columns.Add(Ui.Col("a", "Now", 120));
            gridDrift.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e) { if (e.RowIndex >= 0) ExploreCategory(((DriftItem)gridDrift.Rows[e.RowIndex].Tag).Category); };
            lblDriftHint = new WrapLabel(36); lblDriftHint.Dock = DockStyle.Bottom; lblDriftHint.BackColor = Ui.Tint; lblDriftHint.ForeColor = Ui.BrandDark; lblDriftHint.Padding = new Padding(10, 0, 10, 0); lblDriftHint.TextAlign = ContentAlignment.MiddleLeft;
            page.Controls.Add(gridDrift); page.Controls.Add(lblDriftHint); page.Controls.Add(kp); page.Controls.Add(f); page.Controls.Add(lblDrift); page.Controls.Add(title);
            return page;
        }

        // The end of a registry path tells the checks apart, not its start.
        internal static string ShortPath(string name) { string[] p = name.Split('\\'); return p.Length < 5 ? name : "...\\" + p[p.Length - 3] + "\\" + p[p.Length - 2] + "\\" + p[p.Length - 1]; }

        void FillDrift()
        {
            if (gridDrift == null) return;
            syncing = true; cmbDriftOld.Items.Clear();
            if (current != null) foreach (DateTime t in Snapshots.Before(current)) { OldRun o = new OldRun(); o.Time = t; cmbDriftOld.Items.Add(o); }
            if (driftFile != null) { OldRun o = new OldRun(); o.File = driftFile; cmbDriftOld.Items.Insert(0, o); }
            if (cmbDriftOld.Items.Count > 0) cmbDriftOld.SelectedIndex = 0;
            syncing = false; FillDriftRows();
        }
        EvalRun OldOf(OldRun o)
        {
            if (o == null || current == null) return null; if (o.File != null) return o.File;
            string key = current.Server + "|" + o.Time.Ticks; if (key != driftKey) { driftKey = key; driftOld = Snapshots.Load(current.Server, o.Time); } return driftOld;
        }
        void FillDriftRows()
        {
            gridDrift.Rows.Clear(); drift = new List<DriftItem>(); EvalRun old = OldOf(cmbDriftOld.SelectedItem as OldRun); btnDriftCsv.Enabled = false;
            if (current == null || old == null || !current.HasChecks)
            {
                lblDrift.Text = current == null ? "Evaluate a server first." : !current.HasChecks ? "This result has no single checks. Run a full evaluation." : "There is no earlier evaluation of " + current.Server + " yet. The app keeps each full evaluation from now on. You can also compare with a saved output file.";
                foreach (KpiBox k in new KpiBox[] { dFail, dPass, dValue, dScore }) k.Set(k == dFail ? "Now fail" : k == dPass ? "Now pass" : k == dValue ? "Other changes" : "Score", "-", Ui.Ink);
                lblDriftHint.Text = "Each full evaluation is saved in the Desktop folder ADHardenCheck\\Snapshots (the newest " + Snapshots.Keep + " per server). The files contain security settings: treat them as confidential."; return;
            }
            drift = Drift.Compare(old, current); int bad = Drift.Count(drift, DriftKind.NowFails), good = Drift.Count(drift, DriftKind.NowPasses); btnDriftCsv.Enabled = drift.Count > 0;
            lblDrift.Text = current.Server + ": " + (driftFile != null && old == driftFile ? "file " + old.Server : old.Collected.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)) + " compared with " + current.Collected.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ". " + (drift.Count == 0 ? "Nothing changed." : drift.Count + " change(s). Double-click a row to open its category.");
            dFail.Set("Now fail", bad.ToString(CultureInfo.InvariantCulture), bad > 0 ? Ui.Bad : Ui.Ink); dPass.Set("Now pass", good.ToString(CultureInfo.InvariantCulture), good > 0 ? Ui.Ok : Ui.Ink); dValue.Set("Other changes", (drift.Count - bad - good).ToString(CultureInfo.InvariantCulture), Ui.Ink);
            dScore.Set("Score", old.PercentText + "  \u2192  " + current.PercentText, Ui.Ink);
            foreach (DriftItem i in drift)
            {
                int n = gridDrift.Rows.Add(i.Text, i.Category, ShortPath(i.Name), i.Before, i.After); DataGridViewRow w = gridDrift.Rows[n]; w.Tag = i; CheckInfo ci = Catalog.Find(i.Category, i.Name); w.Cells["t"].ToolTipText = (ci != null && ci.Title.Length > 0 && ci.Title != i.Name ? ci.Title + "\n" : "") + i.Name;
                w.Cells["k"].Style.Font = Ui.Bold; w.Cells["k"].Style.ForeColor = i.Kind == DriftKind.NowFails ? Ui.Bad : i.Kind == DriftKind.NowPasses ? Ui.Ok : Ui.Sub;
            }
            lblDriftHint.Text = bad == 0 ? "No check got worse." : current.IsDc ? "On a domain controller, a value that changes back is often set by a GPO. GPO creation > Check conflicts shows which linked GPO sets a value." : "A value that changes back is often set by a GPO or by a management tool.";
        }
        void DriftWithFile()
        {
            if (current == null) { MessageBox.Show(this, "Evaluate a server first.", Brand.Name); return; }
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Title = "Open the earlier output to compare with"; d.Filter = "Text files (*.txt;*.log)|*.txt;*.log|All files (*.*)|*.*"; d.InitialDirectory = Report.DefaultFolder(); if (d.ShowDialog(this) != DialogResult.OK) return;
                try { EvalRun r = Parser.Parse(File.ReadAllLines(d.FileName), Path.GetFileNameWithoutExtension(d.FileName), "Saved output"); if (!r.HasChecks) { MessageBox.Show(this, "This file contains no checks. Choose a file from \"Save raw output\" or the output of the tool with -v.", Brand.Name); return; } r.Collected = File.GetLastWriteTime(d.FileName); driftFile = r; FillDrift(); }
                catch (Exception ex) { MessageBox.Show(this, "The file could not be opened: " + ex.Message, Brand.Name); }
            }
        }
        void ExportDrift()
        {
            string f = Ask("Export the changes", "CSV file (*.csv)|*.csv", "ADHardenCheck_changes_" + Stamp() + ".csv"); if (f == null) return;
            try { File.WriteAllText(f, Drift.Csv(drift), new UTF8Encoding(true)); Say("Changes saved: " + f); } catch (Exception ex) { MessageBox.Show(this, "The file could not be saved: " + ex.Message, Brand.Name); }
        }
        // The card on the dashboard: compares with the evaluation before this one.
        void DriftSignal(EvalRun r)
        {
            if (!r.HasChecks || (r.Source != "Live run" && r.Source != "Remote run")) return; List<DateTime> t = Snapshots.Before(r); if (t.Count == 0) return;
            OldRun o = new OldRun(); o.Time = t[0]; EvalRun old = OldOf(o); if (old == null) return; List<DriftItem> l = Drift.Compare(old, r); if (l.Count == 0) return;
            int bad = Drift.Count(l, DriftKind.NowFails), good = Drift.Count(l, DriftKind.NowPasses); List<string> cats = new List<string>(); foreach (DriftItem i in l) if (i.Kind == DriftKind.NowFails && !cats.Contains(i.Category)) cats.Add(i.Category);
            SignalCard c = Signal(bad > 0 ? Ui.Bad : Ui.Ok, "Changed since " + t[0].ToString("dd MMM HH:mm", CultureInfo.InvariantCulture), bad + " check(s) now fail, " + good + " now pass, " + (l.Count - bad - good) + " other change(s)." + (cats.Count > 0 ? " Worse: " + string.Join(", ", cats.ToArray()) + "." : ""));
            c.AddAction("Show what changed", bad > 0, delegate { ShowPage("changes"); }); signals.Controls.Add(c);
        }
    }
}
