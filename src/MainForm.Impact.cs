// ADInternals HardenCheck - pages: tested baseline, impact check
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ADHardenCheck
{
    public partial class MainForm
    {
        // Baseline
        Baseline baseline; DataGridView gridBase; ComboBox cmbBase; Label lblBase; KpiBox bTicked, bBlocked, bUnknown;
        // Impact
        readonly List<DcFacts> facts = new List<DcFacts>(); List<AreaSummary> areas;
        DataGridView gridAreas, gridWho, gridPerDc; CheckedListBox lstDcs; ComboBox cmbDays; Label lblImpact, lblAreaHelp; TabControl tabsImpact; Button btnImpact, btnAudit, btnAuditBack;

        static Color VerdictColor(Verdict v) { return v == Verdict.Blocked ? Ui.Bad : v == Verdict.NoData ? Ui.Warn : Ui.Ok; }
        static Label Strip(string text) { WrapLabel l = new WrapLabel(34); l.Edge = Ui.Action; l.Dock = DockStyle.Top; l.BackColor = Ui.Tint; l.ForeColor = Ui.BrandDark; l.Padding = new Padding(14, 0, 10, 0); l.TextAlign = ContentAlignment.MiddleLeft; l.Text = text; return l; }

        // ---------------------------------------------------------------- tested baseline
        Control BuildBaseline()
        {
            Panel page = new Panel(); Label title = Title("Tested baseline", "", out lblBase);
            Label strip = Strip("A baseline holds the values that passed on one evaluated server. Nothing on this page changes a server.");
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbBase = new ComboBox(); cmbBase.DropDownStyle = ComboBoxStyle.DropDownList; cmbBase.Width = 220;
            Button b1 = Ui.MakeButton("Create from this server", true); b1.Width = 180; b1.Click += delegate { CaptureBaseline(); };
            Button b2 = Ui.MakeButton("Save...", false); b2.Width = 80; b2.Click += delegate { SaveBaseline(); };
            Button b3 = Ui.MakeButton("Open...", false); b3.Width = 80; b3.Click += delegate { LoadBaseline(); };
            Button b4 = Ui.MakeButton("Tick all", false); b4.Width = 80; b4.Click += delegate { TickBaseline(true); };
            Button b5 = Ui.MakeButton("Clear ticks", false); b5.Width = 90; b5.Click += delegate { TickBaseline(false); };
            cmbBase.DropDown += delegate { FillBaselineServers(); };
            f.Controls.Add(FlowLabel("Server")); f.Controls.Add(cmbBase); f.Controls.Add(b1); f.Controls.Add(b3); f.Controls.Add(b2); f.Controls.Add(b4); f.Controls.Add(b5);

            TableLayoutPanel k = new TableLayoutPanel(); k.Dock = DockStyle.Top; k.Height = 82; k.ColumnCount = 3; k.Padding = new Padding(0, 0, 0, 8);
            for (int i = 0; i < 3; i++) k.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.3f));
            bTicked = new KpiBox(); bBlocked = new KpiBox(); bUnknown = new KpiBox(); foreach (KpiBox x in new KpiBox[] { bTicked, bBlocked, bUnknown }) { x.Dock = DockStyle.Fill; x.Margin = new Padding(x == bTicked ? 0 : 6, 3, x == bUnknown ? 0 : 6, 3); k.Controls.Add(x); }

            gridBase = new DataGridView(); Ui.StyleGrid(gridBase); gridBase.Dock = DockStyle.Fill; gridBase.ReadOnly = false; gridBase.ShowCellToolTips = true;
            DataGridViewCheckBoxColumn cc = new DataGridViewCheckBoxColumn(); cc.Name = "on"; cc.HeaderText = "Use"; cc.FillWeight = 24; cc.MinimumWidth = Dpi.S(44); gridBase.Columns.Add(cc);
            gridBase.Columns.Add(Ui.Col("cat", "Category", 85)); gridBase.Columns.Add(Ui.Col("chk", "Check", 210)); gridBase.Columns.Add(Ui.Col("val", "Value", 90)); gridBase.Columns.Add(Ui.Col("how", "How a GPO carries it", 115)); gridBase.Columns.Add(Ui.Col("imp", "Impact", 65)); gridBase.Columns.Add(Ui.Col("note", "Note", 165));
            for (int i = 1; i < gridBase.Columns.Count; i++) gridBase.Columns[i].ReadOnly = true;
            gridBase.CurrentCellDirtyStateChanged += delegate { if (gridBase.IsCurrentCellDirty) gridBase.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            gridBase.CellValueChanged += delegate(object s, DataGridViewCellEventArgs e)
            {
                if (syncing || e.RowIndex < 0 || e.ColumnIndex != 0) return;
                BaselineItem i = gridBase.Rows[e.RowIndex].Tag as BaselineItem; if (i == null) return;
                i.Include = Convert.ToBoolean(gridBase.Rows[e.RowIndex].Cells[0].Value, CultureInfo.InvariantCulture); CountBaseline();
            };
            page.Controls.Add(gridBase); page.Controls.Add(k); page.Controls.Add(f); page.Controls.Add(strip); page.Controls.Add(lblBase); page.Controls.Add(title);
            page.VisibleChanged += delegate { if (page.Visible) { FillBaselineServers(); FillBaseline(); } };
            return page;
        }

        void FillBaselineServers()
        {
            int keep = cmbBase.SelectedIndex; cmbBase.Items.Clear();
            foreach (EvalRun r in runs) cmbBase.Items.Add(r.Server + "  (" + r.StateText + ")");
            if (cmbBase.Items.Count > 0) cmbBase.SelectedIndex = keep >= 0 && keep < cmbBase.Items.Count ? keep : Math.Max(0, runs.IndexOf(current));
        }
        void CaptureBaseline()
        {
            if (cmbBase.SelectedIndex < 0) { MessageBox.Show(this, "Run a full evaluation on the Targets page first.", Brand.Name); return; }
            try { baseline = Baseline.Capture(runs[cmbBase.SelectedIndex]); FillBaseline(); Say("Baseline created from " + baseline.Server + ": " + baseline.Items.Count + " passing checks, " + baseline.Included + " ticked."); }
            catch (InvalidOperationException ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }
        void SaveBaseline()
        {
            if (baseline == null) { MessageBox.Show(this, "Create a baseline first.", Brand.Name); return; }
            string f = Ask("Save tested baseline", "Tested baseline (*.hcbaseline)|*.hcbaseline", "ADHardenCheck_" + baseline.Server + "_" + Stamp() + ".hcbaseline"); if (f == null) return;
            try { baseline.Save(f); Say("Baseline saved: " + f); } catch (Exception ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }
        void LoadBaseline()
        {
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Filter = "Tested baseline (*.hcbaseline)|*.hcbaseline|All files|*.*"; d.InitialDirectory = Report.DefaultFolder();
                if (d.ShowDialog(this) != DialogResult.OK) return;
                try { baseline = Baseline.Load(d.FileName); FillBaseline(); Say("Baseline opened: " + d.FileName); } catch (Exception ex) { MessageBox.Show(this, "The file could not be opened. " + ex.Message, Brand.Name); }
            }
        }
        void TickBaseline(bool on)
        {
            if (baseline == null) return;
            foreach (BaselineItem i in baseline.Items) i.Include = on && i.Carrier != Carrier.Nothing && i.Carrier != Carrier.NeedsTest;
            FillBaseline();
        }
        void FillBaseline()
        {
            syncing = true; gridBase.Rows.Clear();
            if (baseline != null) foreach (BaselineItem i in baseline.Items)
            {
                string imp = ImpactReport.ImpactText(areas, i); AreaSummary a = ImpactReport.Of(areas, i);
                DataGridViewRow w = gridBase.Rows[gridBase.Rows.Add(i.Include, i.Category, ShortName(i.Name), i.Shown, Baseline.CarrierText(i.Carrier), imp, i.Note)]; w.Tag = i;
                w.Cells["chk"].ToolTipText = i.Name; w.Cells["val"].ToolTipText = i.Value; w.Cells["note"].ToolTipText = i.Note;
                if (i.Carrier == Carrier.Nothing) { w.Cells["on"].ReadOnly = true; w.DefaultCellStyle.ForeColor = Ui.Sub; }
                if (i.Carrier == Carrier.NeedsTest) w.Cells["how"].Style.ForeColor = Ui.Warn;
                w.Cells["imp"].Style.ForeColor = a == null ? Ui.Sub : VerdictColor(a.Verdict);
            }
            syncing = false; CountBaseline();
        }
        // The end of a registry path says what it is; the full path is in the tooltip.
        static string ShortName(string n) { string[] p = n.Split('\\'); return p.Length <= 3 ? n : "...\\" + p[p.Length - 2] + "\\" + p[p.Length - 1]; }
        void CountBaseline()
        {
            int blocked = 0, unknown = 0;
            if (baseline != null) foreach (BaselineItem i in baseline.Items) { if (!i.Include) continue; AreaSummary a = ImpactReport.Of(areas, i); if (a != null && a.Verdict == Verdict.Blocked) blocked++; else if (a == null || a.Verdict == Verdict.NoData) unknown++; }
            bTicked.Set("Values chosen", baseline == null ? "-" : baseline.Included + " of " + baseline.Items.Count, Ui.Ink);
            bBlocked.Set("Chosen, but blocked by clients", baseline == null ? "-" : blocked.ToString(CultureInfo.InvariantCulture), blocked > 0 ? Ui.Bad : Ui.Ink);
            bUnknown.Set("Chosen, without impact proof", baseline == null ? "-" : unknown.ToString(CultureInfo.InvariantCulture), Ui.Ink);
            lblBase.Text = baseline == null ? "Evaluate a hardened, tested DC, then create the baseline from it." : baseline.Server + (baseline.Build.Length > 0 ? ", build " + baseline.Build : "") + ", " + baseline.Captured.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ", " + baseline.Pass + " of " + baseline.Total + " checks passed.";
        }

        // ---------------------------------------------------------------- impact check
        Control BuildImpact()
        {
            Panel page = new Panel(); Label title = Title("Impact check", "", out lblImpact); lblImpact.Text = "Shows who would break before you enforce a setting on all domain controllers.";
            Label strip = Strip("Checking only reads events and settings. Only \"Turn on auditing\" and \"Turn auditing back\" change a server, and both ask first.");

            Panel side = new Panel(); side.Dock = DockStyle.Right; side.Width = 268; side.Padding = new Padding(10, 0, 0, 0);
            Label l1 = H2("Domain controllers"); l1.AutoSize = false; l1.Dock = DockStyle.Top; l1.Height = 24;
            lstDcs = new CheckedListBox(); lstDcs.Dock = DockStyle.Fill; lstDcs.CheckOnClick = true; lstDcs.IntegralHeight = false; lstDcs.BorderStyle = BorderStyle.None;
            FlowLayoutPanel btns = new FlowLayoutPanel(); btns.Dock = DockStyle.Bottom; btns.FlowDirection = FlowDirection.TopDown; btns.WrapContents = false; btns.Height = 222; btns.Padding = new Padding(0, 6, 0, 0);
            FlowLayoutPanel days = new FlowLayoutPanel(); days.Size = new Size(256, 32); days.Margin = new Padding(0); cmbDays = new ComboBox(); cmbDays.DropDownStyle = ComboBoxStyle.DropDownList; cmbDays.Width = 130; cmbDays.Items.AddRange(new object[] { "Last 7 days", "Last 14 days", "Last 30 days" }); cmbDays.SelectedIndex = 0;
            days.Controls.Add(FlowLabel("Window")); days.Controls.Add(cmbDays);
            btnImpact = Ui.MakeButton("Check impact", true); btnImpact.Width = 252; btnImpact.Click += delegate { RunImpact(); };
            btnAudit = Ui.MakeButton("Turn on auditing...", false); btnAudit.Width = 252; btnAudit.Click += delegate { TurnOnAuditing(); };
            btnAuditBack = Ui.MakeButton("Turn auditing back...", false); btnAuditBack.Width = 252; btnAuditBack.Click += delegate { TurnAuditingBack(); };
            Button ex = Ui.MakeButton("Export impact report...", false); ex.Width = 252; ex.Click += delegate { ExportImpact(); };
            btns.Controls.Add(days); btns.Controls.Add(btnImpact); btns.Controls.Add(btnAudit); btns.Controls.Add(btnAuditBack); btns.Controls.Add(ex);
            side.Controls.Add(Ui.Frame(lstDcs)); side.Controls.Add(l1); side.Controls.Add(btns);

            gridAreas = new DataGridView(); Ui.StyleGrid(gridAreas); gridAreas.Dock = DockStyle.Fill;
            gridAreas.Columns.Add(Ui.Col("t", "Setting", 90)); gridAreas.Columns.Add(Ui.Col("v", "Verdict", 60)); gridAreas.Columns.Add(Ui.Col("e", "Events", 35)); gridAreas.Columns.Add(Ui.Col("w", "Reason", 300));
            gridAreas.CurrentCellChanged += delegate { if (!syncing) FillArea(); };
            tabsImpact = new TabControl(); tabsImpact.Dock = DockStyle.Fill; TabPage t1 = new TabPage("Affected clients and accounts"), t2 = new TabPage("Result per domain controller");
            gridWho = new DataGridView(); Ui.StyleGrid(gridWho); gridWho.Dock = DockStyle.Fill;
            gridWho.Columns.Add(Ui.Col("c", "Client", 90)); gridWho.Columns.Add(Ui.Col("a", "Account", 110)); gridWho.Columns.Add(Ui.Col("d", "What was seen", 160)); gridWho.Columns.Add(Ui.Col("n", "Times", 35)); gridWho.Columns.Add(Ui.Col("l", "Last", 75)); gridWho.Columns.Add(Ui.Col("dc", "Domain controller", 90));
            gridPerDc = new DataGridView(); Ui.StyleGrid(gridPerDc); gridPerDc.Dock = DockStyle.Fill;
            gridPerDc.Columns.Add(Ui.Col("dc", "Domain controller", 90)); gridPerDc.Columns.Add(Ui.Col("s", "Setting now", 90)); gridPerDc.Columns.Add(Ui.Col("v", "Verdict", 60)); gridPerDc.Columns.Add(Ui.Col("e", "Events", 35)); gridPerDc.Columns.Add(Ui.Col("w", "Reason", 260));
            lblAreaHelp = new WrapLabel(32); lblAreaHelp.Dock = DockStyle.Top; lblAreaHelp.ForeColor = Ui.Sub; lblAreaHelp.TextAlign = ContentAlignment.MiddleLeft; lblAreaHelp.BackColor = Color.White; lblAreaHelp.Padding = new Padding(6, 0, 6, 0);
            t1.Controls.Add(gridWho); t1.Controls.Add(lblAreaHelp); t2.Controls.Add(gridPerDc); tabsImpact.TabPages.Add(t1); tabsImpact.TabPages.Add(t2);
            Panel top = new Panel(); top.Dock = DockStyle.Top; top.Height = 246; top.Controls.Add(gridAreas); page.Resize += delegate { top.Height = Math.Max(Dpi.S(118), Math.Min(Dpi.S(254), page.Height * 4 / 10)); };
            Panel gap = new Panel(); gap.Dock = DockStyle.Top; gap.Height = 8; Panel gap0 = new Panel(); gap0.Dock = DockStyle.Top; gap0.Height = 8;
            page.Controls.Add(tabsImpact); page.Controls.Add(gap); page.Controls.Add(top); page.Controls.Add(side); page.Controls.Add(gap0); page.Controls.Add(strip); page.Controls.Add(lblImpact); page.Controls.Add(title);
            page.VisibleChanged += delegate { if (page.Visible) { FillDcs(); if (areas == null) FillAreas(); } };
            return page;
        }

        sealed class DcItem { public Target T; public override string ToString() { return T.Host; } }
        void FillDcs()
        {
            Dictionary<string, bool> was = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < lstDcs.Items.Count; i++) was[lstDcs.Items[i].ToString()] = lstDcs.GetItemChecked(i);
            lstDcs.Items.Clear();
            // Every listed DC counts, also an older one without Microsoft's tool: its clients break just the same.
            foreach (Target t in targets) { DcItem d = new DcItem(); d.T = t; bool on; lstDcs.Items.Add(d, !was.TryGetValue(t.Host, out on) || on); }
            if (targets.Count == 0 && !busy) lblImpact.Text = "No server listed yet. Use Find servers on the Targets page: choose the domain or forest, so that no DC is missed.";
            else if (areas == null) lblImpact.Text = "Shows who would break before you enforce a setting on all domain controllers.";
        }
        List<Target> PickedDcs() { List<Target> l = new List<Target>(); foreach (object o in lstDcs.CheckedItems) l.Add(((DcItem)o).T); return l; }
        void ImpactBusy(bool on, string text) { SetBusy(on, text); btnImpact.Enabled = btnAudit.Enabled = btnAuditBack.Enabled = !on; }

        void RunImpact()
        {
            if (busy) return; List<Target> sel = PickedDcs();
            if (sel.Count == 0) { MessageBox.Show(this, "Tick at least one domain controller. The list comes from the Targets page.", Brand.Name); return; }
            int days = cmbDays.SelectedIndex == 2 ? 30 : cmbDays.SelectedIndex == 1 ? 14 : 7; Account a = ReadAccount(); int all = lstDcs.Items.Count;
            List<DcFacts> got = new List<DcFacts>(); ImpactBusy(true, "Checking the impact on " + sel.Count + " domain controller(s)...");
            ImpactReader.Start(sel, a, days, delegate(string s) { AppLog.Info("Impact", s); Ui2(delegate { status.Text = s; }); },
                delegate(DcFacts f) { lock (got) got.Add(f); },
                delegate { Ui2(delegate
                {
                    facts.Clear(); facts.AddRange(got); facts.Sort(delegate(DcFacts x, DcFacts y) { return string.Compare(x.Host, y.Host, StringComparison.OrdinalIgnoreCase); });
                    areas = Impact.Summarise(facts); FillAreas(); CountBaseline();
                    lblImpact.Text = sel.Count + " of " + all + " listed domain controller(s), last " + days + " days, read " + DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + "." + (sel.Count < all ? " The others were not checked." : "");
                    ImpactBusy(false, "Impact check finished.");
                }); });
        }

        void FillAreas()
        {
            syncing = true; gridAreas.Rows.Clear();
            if (areas == null) foreach (Area a in Impact.Areas) gridAreas.Rows[gridAreas.Rows.Add(a.Title, "Not checked", "", a.Affected)].DefaultCellStyle.ForeColor = Ui.Sub;
            else foreach (AreaSummary s in areas)
            {
                DataGridViewRow w = gridAreas.Rows[gridAreas.Rows.Add(s.Area.Title, Impact.VerdictText(s.Verdict), s.Events, s.Reason)]; w.Tag = s;
                w.Cells["v"].Style.ForeColor = w.Cells["v"].Style.SelectionForeColor = VerdictColor(s.Verdict); w.Cells["v"].Style.Font = Ui.Bold; w.Cells["w"].ToolTipText = s.Reason;
            }
            syncing = false; FillArea();
        }
        void FillArea()
        {
            gridWho.Rows.Clear(); gridPerDc.Rows.Clear(); AreaSummary s = gridAreas.CurrentRow == null ? null : gridAreas.CurrentRow.Tag as AreaSummary;
            if (s == null) { lblAreaHelp.Text = "Run the check, then select a setting above."; return; }
            List<Offender> l = ImpactReport.Clients(s); lblAreaHelp.Text = l.Count == 0 ? s.Area.Title + ": no client was recorded. " + s.Reason : s.Area.Fix + (l.Count > 2000 ? " Showing 2000 of " + l.Count + "." : "");
            for (int i = 0; i < l.Count && i < 2000; i++) { Offender o = l[i]; gridWho.Rows.Add(o.Client, o.Account, o.Detail, o.Count, o.Last.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), o.Dc); }
            foreach (AreaResult r in s.Dcs) { DataGridViewRow w = gridPerDc.Rows[gridPerDc.Rows.Add(r.Dc, r.State, Impact.VerdictText(r.Verdict), r.Events, r.Reason)]; w.Cells["v"].Style.ForeColor = VerdictColor(r.Verdict); w.Cells["w"].ToolTipText = r.Reason; }
        }

        void ExportImpact()
        {
            if (areas == null) { MessageBox.Show(this, "Run the impact check first.", Brand.Name); return; }
            string f = Ask("Export impact report", "HTML (*.html)|*.html", "ADHardenCheck_impact_" + Stamp() + ".html"); if (f == null) return;
            try { File.WriteAllText(f, ImpactReport.Html(areas, facts, baseline), new UTF8Encoding(false)); Say("Impact report saved: " + f); } catch (Exception ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }

        // A change of servers: show exactly what will be changed, and go on only after the typed word.
        bool ConfirmTyped(string heading, string text, string word)
        {
            using (Form d = new Form())
            {
                d.Text = Brand.Name; d.Font = Ui.Base; d.ClientSize = new Size(640, 460); d.FormBorderStyle = FormBorderStyle.FixedDialog; d.MaximizeBox = d.MinimizeBox = false; d.StartPosition = FormStartPosition.CenterParent; d.BackColor = Color.White;
                Label h = H2(heading); h.Location = new Point(16, 14); d.Controls.Add(h);
                TextBox t = new TextBox(); t.Multiline = true; t.ReadOnly = true; t.ScrollBars = ScrollBars.Vertical; t.BackColor = Ui.Ground; t.Text = text; t.SetBounds(16, 42, 608, 330); t.TabStop = false; d.Controls.Add(t);
                Lbl("Type " + word + " to go on:", 16, 386, d); TextBox w = Box(16, 406, 200, d);
                Button ok = Ui.MakeButton("Go on", true); ok.SetBounds(424, 404, 96, 30); ok.Enabled = false; ok.DialogResult = DialogResult.OK; d.Controls.Add(ok);
                Button no = Ui.MakeButton("Cancel", false); no.SetBounds(528, 404, 96, 30); no.DialogResult = DialogResult.Cancel; d.Controls.Add(no);
                w.TextChanged += delegate { ok.Enabled = w.Text.Trim() == word; }; d.CancelButton = no; d.ActiveControl = w; Dpi.Fit(d);
                return d.ShowDialog(this) == DialogResult.OK && w.Text.Trim() == word;
            }
        }

        void TurnOnAuditing()
        {
            if (busy) return; if (areas == null) { MessageBox.Show(this, "Run the impact check first. It finds out which auditing is missing.", Brand.Name); return; }
            List<KeyValuePair<string, AuditSwitch>> todo = new List<KeyValuePair<string, AuditSwitch>>(); StringBuilder b = new StringBuilder(); List<string> gpo = new List<string>();
            foreach (DcFacts f in facts)
            {
                List<AuditSwitch> m = AuditPlan.Missing(f, gpo); if (m.Count == 0) continue; b.AppendLine(f.Host);
                foreach (AuditSwitch s in m) { todo.Add(new KeyValuePair<string, AuditSwitch>(f.Host, s)); b.AppendLine("   - " + s.Title + (s.Cost.Length > 0 ? "  [" + s.Cost + "]" : "")); }
                b.AppendLine();
            }
            if (todo.Count == 0) { MessageBox.Show(this, gpo.Count > 0 ? "Nothing to turn on here. A GPO holds this auditing off: " + string.Join(", ", gpo.ToArray()) : "No missing auditing was found on the checked domain controllers.", Brand.Name); return; }
            b.AppendLine("These switches only record events. They do not refuse any client."); b.AppendLine("Each change is stored with its old value: \"Turn auditing back\" restores it."); b.AppendLine("A GPO that sets the same value wins at the next policy refresh.");
            if (gpo.Count > 0) b.AppendLine("Held off by a GPO, not changed: " + string.Join(", ", gpo.ToArray()));
            if (!ConfirmTyped("Turn on " + todo.Count + " audit switch(es)", b.ToString(), "AUDIT")) return;
            Account a = ReadAccount();
            RunAudit("Turning on auditing", todo.Count, delegate(int i) { return todo[i].Key + ": " + todo[i].Value.Title; }, delegate(int i) { AuditPlan.TurnOn(todo[i].Key, a, todo[i].Value); }, "Wait for the full window, then check again. Until then the verdict stays No data.");
        }

        void TurnAuditingBack()
        {
            if (busy) return; List<AuditStore.Entry> l = AuditStore.Entries(); l.Reverse();
            if (l.Count == 0) { MessageBox.Show(this, "This app has not turned on any auditing.", Brand.Name); return; }
            StringBuilder b = new StringBuilder(); foreach (AuditStore.Entry e in l) b.AppendLine(e.Host + ": " + e.Receipt.Value + "  back to " + (e.Receipt.Existed ? e.Receipt.Before : "not set"));
            if (!ConfirmTyped("Turn " + l.Count + " audit switch(es) back", b.ToString(), "BACK")) return;
            Account a = ReadAccount();
            RunAudit("Turning auditing back", l.Count, delegate(int i) { return l[i].Host + ": " + l[i].Receipt.Value; }, delegate(int i) { AuditPlan.TurnBack(l[i], a); }, "");
        }

        void RunAudit(string what, int count, Func<int, string> name, Action<int> step, string after)
        {
            ImpactBusy(true, what + "...");
            Thread th = new Thread(delegate()
            {
                StringBuilder bad = new StringBuilder(); int ok = 0;
                for (int i = 0; i < count; i++)
                {
                    string n = name(i); Ui2(delegate { status.Text = what + ": " + n; });
                    try { step(i); ok++; } catch (Exception ex) { bad.AppendLine(n + " - " + ex.Message); AppLog.Error("Impact", n, ex); }
                }
                Ui2(delegate
                {
                    ImpactBusy(false, what + ": " + ok + " of " + count + " done.");
                    MessageBox.Show(this, ok + " of " + count + " done." + (bad.Length > 0 ? "\r\n\r\nNot done:\r\n" + bad : "") + (after.Length > 0 && ok > 0 ? "\r\n\r\n" + after : ""), Brand.Name, MessageBoxButtons.OK, bad.Length > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
                });
            });
            th.IsBackground = true; th.Start();
        }
    }
}
