// ADInternals HardenCheck - page: Pilot rollout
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
        bool rollBusy; RolloutState rstate; readonly Dictionary<string, bool> rgpoOff = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase), rdcOn = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase); List<string> rnotes = new List<string>();
        ComboBox cmbRollDomain, cmbRollWatch; DataGridView gridRollGpo, gridRollDc, gridRollLine, gridRollVal, gridRollClient, gridRollCmp; TabPage tabRollCheck, tabRollCmp, tabRollVal, tabRollClient, tabRollNote; Label lblRollCmp; TextBox txtRollNotes; Label lblRoll, stripRoll; TabControl tabsRoll; Button btnRollRead, btnRollStart, btnRollCheck, btnRollMore, btnRollPwd, btnRollStop, btnRollValid, btnRollBack, btnRollPack, btnRollExport;

        Control BuildRollout()
        {
            RolloutStore.Load(); Panel page = new Panel(); Label title = Title("Pilot rollout", "", out lblRoll); Label strip = stripRoll = Strip("First one DC, then a check, then the rest. Nothing changes before you type the confirmation.");
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbRollDomain = new ComboBox(); cmbRollDomain.DropDownStyle = ComboBoxStyle.DropDownList; cmbRollDomain.Width = 170; cmbRollDomain.SelectedIndexChanged += delegate { if (!syncing) { rstate = null; rnotes.Clear(); rgpoOff.Clear(); rdcOn.Clear(); FillRollout(); } };
            cmbRollWatch = new ComboBox(); cmbRollWatch.DropDownStyle = ComboBoxStyle.DropDownList; cmbRollWatch.Width = 130; foreach (int h in RolloutRules.Watch) cmbRollWatch.Items.Add(RolloutRules.WatchText(h)); cmbRollWatch.SelectedIndex = 0;
            new ToolTip().SetToolTip(cmbRollWatch, "How long the DCs of one step must run without a problem before the next step is allowed.");
            f.Controls.Add(FlowLabel("Domain")); f.Controls.Add(cmbRollDomain); f.Controls.Add(FlowLabel("Watch time")); f.Controls.Add(cmbRollWatch); btnRollExport = Roll(f, "Export report...", 120, false, ExportRollout); btnRollPack = Roll(f, "Rollback package...", 140, false, SavePackage); btnRollExport.Margin = new Padding(12, btnRollExport.Margin.Top, btnRollExport.Margin.Right, btnRollExport.Margin.Bottom);
            new ToolTip().SetToolTip(btnRollPack, "A ZIP with one script per DC and the report. It puts the old values back when the app cannot reach the DC.");

            FlowLayoutPanel g = new FlowLayoutPanel(); Ui.Bar(g);
            btnRollRead = Roll(g, "Read state", 100, true, ReadRollout); btnRollStart = Roll(g, "Start pilot...", 110, false, StartPilot); btnRollCheck = Roll(g, "Check now", 100, false, CheckRollout); btnRollMore = Roll(g, "Roll out to ticked DCs...", 170, false, MoreDcs);
            btnRollPwd = Roll(g, "Password GPO...", 125, false, PasswordGpo); btnRollValid = Roll(g, "Validate", 90, false, ValidateRollout); btnRollStop = Roll(g, "Stop rollout...", 115, false, StopRollout); btnRollBack = Roll(g, "Restore old values...", 150, false, RestoreOld);
            new ToolTip().SetToolTip(btnRollValid, "Check now, plus a new score of each DC, compared with the state from before.");

            gridRollGpo = Ticks(50); gridRollGpo.Columns.Add(Ui.Col("name", "GPO", 150)); gridRollGpo.Columns.Add(Ui.Col("n", "Values", 46)); gridRollGpo.Columns.Add(Ui.Col("s", "State", 110));
            gridRollDc = Ticks(50); gridRollDc.Columns.Add(Ui.Col("host", "Domain controller", 130)); gridRollDc.Columns.Add(Ui.Col("role", "Role", 80)); gridRollDc.Columns.Add(Ui.Col("part", "Part", 48)); gridRollDc.Columns.Add(Ui.Col("last", "Last check", 88)); gridRollDc.Columns.Add(Ui.Col("res", "Result", 82));
            foreach (DataGridView x in new DataGridView[] { gridRollGpo, gridRollDc }) for (int i = 1; i < x.Columns.Count; i++) x.Columns[i].ReadOnly = true;
            gridRollGpo.CellValueChanged += delegate(object s, DataGridViewCellEventArgs e) { if (syncing || e.RowIndex < 0 || e.ColumnIndex != 0) return; CreatedGpo c = gridRollGpo.Rows[e.RowIndex].Tag as CreatedGpo; if (c == null) return; if (Convert.ToBoolean(gridRollGpo.Rows[e.RowIndex].Cells[0].Value, CultureInfo.InvariantCulture)) rgpoOff.Remove(c.Id); else rgpoOff[c.Id] = true; };
            gridRollDc.CellValueChanged += delegate(object s, DataGridViewCellEventArgs e) { if (syncing || e.RowIndex < 0 || e.ColumnIndex != 0) return; string h = Convert.ToString(gridRollDc.Rows[e.RowIndex].Tag, CultureInfo.InvariantCulture); if (Convert.ToBoolean(gridRollDc.Rows[e.RowIndex].Cells[0].Value, CultureInfo.InvariantCulture)) rdcOn[h] = true; else rdcOn.Remove(h); };
            gridRollDc.CurrentCellChanged += delegate { if (!syncing) FillRollDetail(); };
            TableLayoutPanel top = new TableLayoutPanel(); top.Dock = DockStyle.Top; top.Height = 210; top.ColumnCount = 2; top.RowCount = 1; top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42)); top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58)); top.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); gridRollGpo.Margin = new Padding(0, 0, 8, 0); gridRollDc.Margin = new Padding(0); top.Controls.Add(gridRollGpo, 0, 0); top.Controls.Add(gridRollDc, 1, 0);

            tabsRoll = new TabControl(); tabsRoll.Dock = DockStyle.Fill; tabRollCheck = new TabPage("Check results"); tabRollCmp = new TabPage("Before and after"); tabRollVal = new TabPage("Values"); tabRollClient = new TabPage("Clients affected"); tabRollNote = new TabPage("Notes");
            gridRollLine = Plain(); gridRollLine.Columns.Add(Ui.Col("a", "Check", 50)); gridRollLine.Columns.Add(Ui.Col("r", "Result", 45)); gridRollLine.Columns.Add(Ui.Col("t", "Detail", 320));
            gridRollVal = Plain(); gridRollVal.Columns.Add(Ui.Col("t", "Setting", 160)); gridRollVal.Columns.Add(Ui.Col("b", "Before", 100)); gridRollVal.Columns.Add(Ui.Col("g", "GPO", 100)); gridRollVal.Columns.Add(Ui.Col("n", "At the last check", 100));
            gridRollClient = Plain(); gridRollClient.Columns.Add(Ui.Col("c", "Client", 100)); gridRollClient.Columns.Add(Ui.Col("u", "Account", 110)); gridRollClient.Columns.Add(Ui.Col("d", "What", 170)); gridRollClient.Columns.Add(Ui.Col("n", "Events", 40)); gridRollClient.Columns.Add(Ui.Col("l", "Last", 75));
            gridRollCmp = Plain(); gridRollCmp.Columns.Add(Ui.Col("a", "Area", 50)); gridRollCmp.Columns.Add(Ui.Col("n", "Point", 140)); gridRollCmp.Columns.Add(Ui.Col("b", "Before", 120)); gridRollCmp.Columns.Add(Ui.Col("c", "After", 150)); gridRollCmp.Columns.Add(Ui.Col("t", "Result", 60));
            lblRollCmp = new WrapLabel(26); lblRollCmp.Dock = DockStyle.Top; lblRollCmp.TextAlign = ContentAlignment.MiddleLeft; lblRollCmp.Padding = new Padding(4, 0, 0, 0); lblRollCmp.BackColor = Color.White;
            txtRollNotes = new TextBox(); txtRollNotes.Multiline = true; txtRollNotes.ReadOnly = true; txtRollNotes.ScrollBars = ScrollBars.Vertical; txtRollNotes.BackColor = Color.White; txtRollNotes.BorderStyle = BorderStyle.None; txtRollNotes.Dock = DockStyle.Fill;
            tabRollCheck.Controls.Add(gridRollLine); tabRollCmp.Controls.Add(gridRollCmp); tabRollCmp.Controls.Add(lblRollCmp); tabRollVal.Controls.Add(gridRollVal); tabRollClient.Controls.Add(gridRollClient); tabRollNote.Controls.Add(txtRollNotes); tabRollNote.Padding = new Padding(8); tabRollNote.BackColor = Color.White; tabsRoll.TabPages.AddRange(new TabPage[] { tabRollCheck, tabRollCmp, tabRollVal, tabRollClient, tabRollNote });
            Panel gap = new Panel(); gap.Dock = DockStyle.Top; gap.Height = 8; page.Controls.Add(tabsRoll); page.Controls.Add(gap); page.Controls.Add(top); page.Controls.Add(g); page.Controls.Add(f); page.Controls.Add(strip); page.Controls.Add(lblRoll); page.Controls.Add(title);
            // While a worker runs it may be changing the record, so the page is not filled then.
            page.Resize += delegate { top.Height = Math.Max(Dpi.S(118), Math.Min(Dpi.S(230), page.Height * 3 / 10)); };      // leaves room for the details in a small window
            page.VisibleChanged += delegate { if (page.Visible && !rollBusy) { FillRollDomains(); FillRollout(); } }; return page;
        }
        static Button Roll(Control bar, string text, int width, bool main, Action click) { Button b = Ui.MakeButton(text, main); b.Width = width; b.Click += delegate { click(); }; bar.Controls.Add(b); return b; }
        static DataGridView Plain() { DataGridView g = new DataGridView(); Ui.StyleGrid(g); g.Dock = DockStyle.Fill; return g; }
        static DataGridView Ticks(int width)
        {
            DataGridView g = Plain(); g.ReadOnly = false; DataGridViewCheckBoxColumn c = new DataGridViewCheckBoxColumn(); c.Name = "on"; c.HeaderText = "Use"; c.FillWeight = 24; c.MinimumWidth = Dpi.S(width - 6); g.Columns.Add(c);
            g.CurrentCellDirtyStateChanged += delegate { if (g.IsCurrentCellDirty && g.CurrentCell.ColumnIndex == 0) g.CommitEdit(DataGridViewDataErrorContexts.Commit); }; return g;
        }

        // ---------------------------------------------------------------- show
        string RollDomain { get { return Convert.ToString(cmbRollDomain.SelectedItem, CultureInfo.InvariantCulture); } }
        RolloutRecord Roll_ { get { return RollDomain.Length == 0 ? null : RolloutStore.For(RollDomain); } }
        void FillRollDomains()
        {
            string was = RollDomain; List<string> l = Discovery.DomainsOf(targets, myDomain);
            foreach (RolloutRecord r in RolloutStore.All) if (r.Active) Discovery.AddDomain(l, r.Domain); foreach (CreatedGpo c in GpoStore.Created) Discovery.AddDomain(l, c.Domain);
            syncing = true; cmbRollDomain.Items.Clear(); foreach (string d in l) cmbRollDomain.Items.Add(d); int i = l.IndexOf(was); if (l.Count > 0) cmbRollDomain.SelectedIndex = i < 0 ? 0 : i; syncing = false; if (i < 0) { rstate = null; rnotes.Clear(); rgpoOff.Clear(); rdcOn.Clear(); }
        }
        List<CreatedGpo> RollGpos() { List<CreatedGpo> l = new List<CreatedGpo>(); foreach (CreatedGpo c in GpoStore.Created) if (string.Equals(c.Domain, RollDomain, StringComparison.OrdinalIgnoreCase)) l.Add(c); return l; }

        void FillRollout()
        {
            if (gridRollGpo == null) return; RolloutRecord r = Roll_; bool live = r != null && r.Active; List<CreatedGpo> mine = RollGpos(); string keep = gridRollDc.CurrentRow == null ? "" : Convert.ToString(gridRollDc.CurrentRow.Tag, CultureInfo.InvariantCulture); syncing = true;
            gridRollGpo.Rows.Clear(); int ticked = 0;
            foreach (CreatedGpo c in mine)
            {
                RolloutGpo in_ = live ? r.Gpos.Find(delegate(RolloutGpo x) { return string.Equals(x.Id, c.Id, StringComparison.OrdinalIgnoreCase); }) : null; GpoState s = null; if (rstate != null) rstate.Gpos.TryGetValue(c.Id, out s); bool pwd = c.Area == "Accounts", on = live ? in_ != null : !pwd && !rgpoOff.ContainsKey(c.Id); if (on) ticked++;
                string state = in_ != null ? (in_.Linked ? "Linked to the " + (in_.DomainRoot ? "domain root" : "DC OU") : "Not linked") : live ? (pwd ? "Last step" : "Not in this rollout") : pwd ? "Last step, after all DCs" : s == null ? "Not read yet" : Short(RolloutRules.GpoStops(s, c.Name));
                DataGridViewRow w = gridRollGpo.Rows[gridRollGpo.Rows.Add(on, c.Name, in_ != null ? in_.Settings.Count.ToString(CultureInfo.InvariantCulture) : s != null && s.Exists ? s.Settings.Count.ToString(CultureInfo.InvariantCulture) : "-", state)]; w.Tag = c; w.Cells["on"].ReadOnly = live || pwd; w.Cells["name"].ToolTipText = c.Name + " " + c.Id; w.Cells["s"].ToolTipText = s == null ? state : string.Join("\r\n", RolloutRules.GpoStops(s, c.Name).ToArray());
                Tint(w.Cells["s"], in_ != null && in_.Linked || state == "Ready" ? Ui.Ok : state == "Problem, see Notes" ? Ui.Bad : Ui.Sub); if (!on) w.DefaultCellStyle.ForeColor = Ui.Sub;
            }

            gridRollDc.Rows.Clear(); List<string> hosts = new List<string>(); if (rstate != null) foreach (RolloutDc d in rstate.Dcs) hosts.Add(d.Host); else foreach (Target t in targets) if (t.IsDc && string.Equals(t.Domain, RollDomain, StringComparison.OrdinalIgnoreCase)) hosts.Add(t.Full);
            if (r != null) foreach (RolloutMember m in r.Dcs) if (!hosts.Exists(delegate(string x) { return string.Equals(x, m.Host, StringComparison.OrdinalIgnoreCase); })) hosts.Add(m.Host);
            foreach (string h in hosts)
            {
                RolloutDc d = rstate == null ? null : rstate.Dc(h); RolloutMember m = live ? r.Member(h) : null; string role = d == null ? "-" : d.InOu ? d.Role : "Outside the DC OU", res = m == null ? "" : m.Last == null ? "Not checked" : RolloutRules.MarkText(m.Last.Result); CheckLine o = live && m == null ? r.Outside.Find(delegate(CheckLine x) { return string.Equals(x.Area, h, StringComparison.OrdinalIgnoreCase); }) : null; if (o != null) res = o.State == Mark.Ok ? "Unchanged" : RolloutRules.MarkText(o.State);
                RolloutMember old = live || r == null ? null : r.Member(h);      // from the stopped rollout: its old values may still have to go back
                if (old != null) res = old.Restored ? "Restored" : old.RestoreTime.HasValue ? "Not restored fully" : "Old values saved";
                DataGridViewRow w = gridRollDc.Rows[gridRollDc.Rows.Add(m != null || rdcOn.ContainsKey(h), h, role, m == null ? "-" : RolloutReport.Part(m), m != null && m.Last != null ? RolloutReport.T(m.Last.Time) : o != null && r.OutsideTime.HasValue ? RolloutReport.T(r.OutsideTime.Value) : old != null && old.RestoreTime.HasValue ? RolloutReport.T(old.RestoreTime.Value) : "-", res)]; w.Tag = h; w.Cells["on"].ReadOnly = m != null || (d != null && !d.InOu); w.Cells["host"].ToolTipText = h; if (o != null) w.Cells["res"].ToolTipText = o.Text;
                Tint(w.Cells["res"], old != null ? (old.Restored ? Ui.Ok : old.RestoreTime.HasValue ? Ui.Bad : Ui.Warn) : m == null && o == null || (m != null && m.Last == null) ? Ui.Sub : Tone(o != null ? o.State : m.Last.Result)); if (string.Equals(h, keep, StringComparison.OrdinalIgnoreCase)) gridRollDc.CurrentCell = w.Cells["host"];
            }
            if (live) cmbRollWatch.SelectedIndex = Math.Max(0, Array.IndexOf(RolloutRules.Watch, r.WatchHours)); syncing = false;

            List<string> gate = live ? RolloutRules.Gate(r, DateTime.Now) : new List<string>();
            lblRoll.Text = RolloutStore.Problem.Length > 0 ? RolloutStore.Problem : RollDomain.Length == 0 ? "No domain yet. On the Targets page choose Domain, type its name and click Find servers." : live ? (r.Status == RolloutRecord.Running ? "Running: " + r.Phase + ". " + (r.Everyone ? "Every DC of the OU has the GPOs." : gate.Count == 0 ? "The next DCs can follow." : gate.Count == 1 ? gate[0] : gate.Count + " points are open before the next DCs. See Notes.") : r.Status == RolloutRecord.Writing ? "The last step was interrupted. Use \"Stop rollout\" to take the links away." : "Not everything could be taken back. See Notes, then use \"Stop rollout\" again.") : Open(r) > 0 ? "The last rollout was stopped. " + Open(r) + " DC(s) can still have values of its GPOs. Use \"Restore old values\"." : mine.Count == 0 ? "No GPO was created for this domain yet. Use the GPO creation page first." : ticked + " GPO(s) ready to choose. Tick one DC as the pilot.";
            StringBuilder b = new StringBuilder(); if (gate.Count > 0) { b.AppendLine("Open before the next DCs:"); foreach (string x in gate) b.AppendLine("- " + x); b.AppendLine(); } if (rnotes.Count > 0) { foreach (string x in rnotes) b.AppendLine("- " + x); b.AppendLine(); }
            if (r != null) { b.AppendLine((live ? "Log of this rollout:" : "The last rollout was stopped. Log:")); for (int i = r.Log.Count - 1; i >= 0; i--) b.AppendLine(r.Log[i]); } if (b.Length == 0) b.Append("Nothing to report yet."); txtRollNotes.Text = b.ToString(); tabRollNote.Text = "Notes" + (gate.Count + rnotes.Count > 0 ? " (" + (gate.Count + rnotes.Count) + ")" : "");
            RollButtons(); FillRollDetail();
        }
        // DCs of a stopped rollout whose old values are not back.
        static int Open(RolloutRecord r) { return r == null || r.Status != RolloutRecord.Stopped ? 0 : r.Dcs.FindAll(delegate(RolloutMember m) { return !m.Restored; }).Count; }
        static string Short(List<string> stops) { return stops.Count == 0 ? "Ready" : "Problem, see Notes"; }
        // Also on the selected row: a problem must not turn black there.
        static void Tint(DataGridViewCell c, Color x) { c.Style.ForeColor = c.Style.SelectionForeColor = x; }
        static Color Tone(Mark m) { return m == Mark.Ok ? Ui.Ok : m == Mark.Bad ? Ui.Bad : Ui.Warn; }
        void RollButtons()
        {
            RolloutRecord r = Roll_; bool live = r != null && r.Active, run = live && r.Status == RolloutRecord.Running, idle = !busy && RollDomain.Length > 0 && RolloutStore.Problem.Length == 0;
            cmbRollDomain.Enabled = !busy; cmbRollWatch.Enabled = !busy && !live; btnRollRead.Enabled = idle; btnRollStart.Enabled = idle && !live; btnRollCheck.Enabled = idle && run; btnRollMore.Enabled = idle && run && !r.Everyone; btnRollStop.Enabled = idle && live; btnRollValid.Enabled = idle && run; btnRollBack.Enabled = idle && Open(r) > 0; btnRollExport.Enabled = btnRollPack.Enabled = idle && r != null; btnRollPwd.Enabled = idle && run && r.Everyone && PasswordOne(r) != null;
            stripRoll.Text = (live ? "" : "First one DC, then a check, then the rest. Nothing changes before you type the confirmation. ") + RolloutRules.WhyGrey(r, r != null && PasswordOne(r) != null, Open(r));
        }
        CreatedGpo PasswordOne(RolloutRecord r) { CreatedGpo p = null; foreach (CreatedGpo c in RollGpos()) if (c.Area == "Accounts") p = c; return r.Gpos.Exists(delegate(RolloutGpo g) { return g.DomainRoot; }) ? null : p; }

        void FillRollDetail()
        {
            if (rollBusy) return; gridRollLine.Rows.Clear(); gridRollVal.Rows.Clear(); gridRollClient.Rows.Clear(); gridRollCmp.Rows.Clear(); lblRollCmp.Text = ""; RolloutRecord r = Roll_; RolloutMember m = r == null || gridRollDc.CurrentRow == null ? null : r.Member(Convert.ToString(gridRollDc.CurrentRow.Tag, CultureInfo.InvariantCulture)); int bad = 0, diff = 0, worse = 0;
            if (m != null)
            {
                Mark verdict; string say = Validation.Verdict(r, m, out verdict); lblRollCmp.Text = say + ". Before: " + RolloutReport.T(m.Since) + (m.Last == null ? "" : ", after: " + RolloutReport.T(m.Last.Time)) + (m.ScoreAfter == null && m.Last != null ? ". Use \"Validate\" to read the score too." : ""); lblRollCmp.ForeColor = Tone(verdict);
                List<CompareRow> cmp = Validation.Rows(r, m); for (Trend k = Trend.Worse; k >= Trend.Same; k--) foreach (CompareRow x in cmp) { if (x.State != k) continue; if (k == Trend.Worse) worse++; DataGridViewRow w = gridRollCmp.Rows[gridRollCmp.Rows.Add(x.Area, x.Name, x.Before, x.After, Validation.TrendText(x.State))]; Tint(w.Cells["t"], k == Trend.Better ? Ui.Ok : k == Trend.Worse ? Ui.Bad : k == Trend.Same ? Ui.Sub : Ui.Warn); foreach (DataGridViewCell y in w.Cells) y.ToolTipText = Convert.ToString(y.Value, CultureInfo.InvariantCulture); }
                if (r.Status == RolloutRecord.Stopped && m.Restore.Count > 0) for (Mark k = Mark.Bad; k >= Mark.Ok; k--) foreach (CheckLine x in m.Restore) { if (x.State != k) continue; if (k == Mark.Bad) bad++; DataGridViewRow w = gridRollLine.Rows[gridRollLine.Rows.Add(x.Area, x.State == Mark.Ok ? "Restored" : RolloutRules.MarkText(x.State), x.Text)]; Tint(w.Cells["r"], Tone(x.State)); w.Cells["t"].ToolTipText = x.Text; }
                else if (m.Last != null) { List<CheckLine> l = new List<CheckLine>(m.Last.Lines); for (Mark k = Mark.Bad; k >= Mark.Ok; k--) foreach (CheckLine x in l) { if (x.State != k) continue; if (k > Mark.Note) bad++; DataGridViewRow w = gridRollLine.Rows[gridRollLine.Rows.Add(x.Area, RolloutRules.MarkText(x.State), x.Text)]; Tint(w.Cells["r"], Tone(x.State)); w.Cells["t"].ToolTipText = x.Text; } } if (m.Last != null) { foreach (Offender o in m.Last.Clients) gridRollClient.Rows.Add(o.Client, o.Account, o.Detail, o.Count, RolloutReport.T(o.Last)); }
                foreach (GpoSetting s in r.Settings()) { string was, now = null; m.Before.TryGetValue(s.Id, out was); if (m.Last != null) m.Last.Values.TryGetValue(s.Id, out now); bool ok = now != null && RolloutRules.Reached(s, now); if (!ok && m.Last != null) diff++; DataGridViewRow w = gridRollVal.Rows[gridRollVal.Rows.Add(ShortName(s.Title), RolloutRules.Show(s.Id, was), s.Shown, m.Last == null ? "not checked" : RolloutRules.Show(s.Id, now))]; Tint(w.Cells["n"], m.Last == null ? Ui.Sub : ok ? Ui.Ok : Ui.Bad); foreach (DataGridViewCell y in w.Cells) y.ToolTipText = Convert.ToString(y.Value, CultureInfo.InvariantCulture); w.Cells["t"].ToolTipText = s.Title; }
            }
            tabRollCheck.Text = "Check results" + (bad > 0 ? " (" + bad + ")" : ""); tabRollCmp.Text = "Before and after" + (worse > 0 ? " (" + worse + " worse)" : ""); tabRollVal.Text = "Values" + (diff > 0 ? " (" + diff + " different)" : ""); tabRollClient.Text = "Clients affected" + (gridRollClient.Rows.Count > 0 ? " (" + gridRollClient.Rows.Count + ")" : "");
        }

        // ---------------------------------------------------------------- work
        bool RollReady(bool write)
        {
            if (busy) return false; if (RollDomain.Length == 0) { MessageBox.Show(this, "No domain is known yet. This computer is not in a domain, or no DC answered.\r\n\r\nOn the Targets page choose Domain, type its name and click Find servers.", Brand.Name); return false; } if (RolloutStore.Problem.Length > 0) { MessageBox.Show(this, RolloutStore.Problem, Brand.Name); return false; }
            if (!ReadAccount().UseCurrent) { MessageBox.Show(this, "A rollout uses your Windows logon. Choose the current logon on the Targets page, or start HardenCheck as the other user.", Brand.Name); return false; }
            if (write && !GpmcHost.Installed) { MessageBox.Show(this, GpmcHost.Missing, Brand.Name); return false; } return true;
        }
        // One worker at a time, always with a fresh view of the domain.
        void RollWork(string text, bool writing, Action<IRolloutHost, Action<string>> work, Action<string> done)
        {
            string domain = RollDomain; gpoWriting = writing; rollBusy = true; SetBusy(true, text); RollButtons(); Action<string> log = delegate(string s) { AppLog.Info("Rollout", s); Ui2(delegate { status.Text = s; }); };
            GpoThread(delegate { string err = ""; try { work(new AdRolloutHost(domain, log), log); } catch (Exception ex) { err = ex.Message; AppLog.Error("Rollout", text, ex); } Ui2(delegate { gpoWriting = rollBusy = false; SetBusy(false, err.Length > 0 ? "Not finished. See the message." : "Done."); FillRollout(); done(err); }); });
        }
        void RollFail(string what, string err) { MessageBox.Show(this, what + "\r\n\r\n" + err, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        static string Lines(List<string> l) { return "- " + string.Join("\r\n- ", l.ToArray()); }

        void ReadRollout()
        {
            if (!RollReady(false)) return; List<string> ids = new List<string>(); foreach (CreatedGpo c in RollGpos()) ids.Add(c.Id); RolloutRecord r = Roll_; if (r != null && r.Active) foreach (RolloutGpo g in r.Gpos) if (!ids.Contains(g.Id)) ids.Add(g.Id); RolloutState s = null; rstate = null;
            RollWork("Reading " + RollDomain + "...", false, delegate(IRolloutHost h, Action<string> log) { s = h.Read(ids); }, delegate(string err)
            {
                if (err.Length > 0) { RollFail("The domain could not be read.", err); return; } SetRollState(s); FillRollout();
            });
        }
        void SetRollState(RolloutState s)
        {
            rstate = s; rnotes = new List<string>(); if (s == null) return; RolloutRecord r = Roll_;
            if (r != null && r.Active) rnotes.AddRange(RolloutRules.Drift(r, s)); else foreach (CreatedGpo c in RollGpos()) { GpoState g; if (c.Area != "Accounts" && s.Gpos.TryGetValue(c.Id, out g)) rnotes.AddRange(RolloutRules.GpoStops(g, c.Name)); } if (s.Picture != null) rnotes.AddRange(s.Picture.Problems);
        }
        List<string> TickedDcs() { List<string> l = new List<string>(); foreach (DataGridViewRow w in gridRollDc.Rows) if (Convert.ToBoolean(w.Cells["on"].Value, CultureInfo.InvariantCulture)) l.Add(Convert.ToString(w.Tag, CultureInfo.InvariantCulture)); return l; }

        void StartPilot()
        {
            if (!RollReady(true)) return; List<string> dcs = TickedDcs(); if (dcs.Count != 1) { MessageBox.Show(this, dcs.Count == 0 ? "Tick the DC that goes first." : "Tick only one DC. The others follow after the check.", Brand.Name); return; }
            List<CreatedGpo> use = RollGpos().FindAll(delegate(CreatedGpo c) { return c.Area != "Accounts" && !rgpoOff.ContainsKey(c.Id); }); if (use.Count == 0) { MessageBox.Show(this, "No GPO is ticked. Create the GPOs on the GPO creation page first.", Brand.Name); return; }
            int watch = RolloutRules.Watch[cmbRollWatch.SelectedIndex]; string domain = RollDomain; List<DcFacts> f = new List<DcFacts>(facts); RolloutPrep p = null;
            RollWork("Preparing the pilot on " + dcs[0] + "...", false, delegate(IRolloutHost h, Action<string> log) { p = Rollouts.PrepareStart(h, domain, use, dcs[0], watch, f, log); string old = Rollback.Unrestored(RolloutStore.For(domain), dcs[0]); if (old.Length > 0) p.Warnings.Add(old); }, delegate(string err)
            {
                if (!Prepared(p, err, "The pilot was not started.")) return; string name = p.Dcs[0].Host.Split('.')[0];
                if (!ConfirmTyped("Apply " + p.Gpos.Count + " GPO(s) to " + p.Dcs[0].Host, RolloutReport.Confirm(p, true), name)) { Say("The pilot was not started."); return; }
                Write("Starting the pilot...", "Rollout started in " + domain + ", pilot " + p.Dcs[0].Host, "The pilot was not started.", p, delegate(IRolloutHost h, Action<string> log) { Rollouts.Start(h, p, log); });
            });
        }
        bool Prepared(RolloutPrep p, string err, string what)
        {
            if (err.Length > 0) { RollFail(what, err); return false; } if (p.State != null) { SetRollState(p.State); FillRollout(); }
            if (p.Stops.Count == 0) return true; foreach (string x in p.Stops) AppLog.Warn("Rollout", x); RollFail(what + " Nothing was changed.", Lines(p.Stops)); return false;
        }
        // The change, then the refresh, then the first check. A problem after the change does not undo it: the record shows it.
        void Write(string text, string action, string failed, RolloutPrep p, Action<IRolloutHost, Action<string>> step)
        {
            List<string> notes = new List<string>(); bool changed = false; RolloutRecord r = p.Record; rdcOn.Clear();
            RollWork(text, true, delegate(IRolloutHost h, Action<string> log)
            {
                try { step(h, log); } catch (Exception ex) { Harden.LogAction(action + ": failed. " + ex.Message.Replace("\r\n", " ")); throw; }
                changed = true; Harden.LogAction(action); notes.AddRange(Rollouts.Push(h, r, p.Accounts != null ? r.Dcs : p.Dcs, 12, delegate { Thread.Sleep(5000); }, log)); Ui2(delegate { gpoWriting = false; });      // from here on it only reads
                try { Rollouts.Check(h, r, log); } catch (Exception ex) { AppLog.Error("Rollout", "First check", ex); notes.Add("The first check could not be made: " + ex.Message); }
            }, delegate(string err)
            {
                if (err.Length > 0 && !changed) { RollFail(failed, err); return; } rnotes.AddRange(notes); FillRollout(); tabsRoll.SelectedTab = tabRollCheck; List<string> now = new List<string>(); foreach (RolloutMember m in p.Accounts != null ? r.Dcs : p.Dcs) { RolloutMember x = r.Member(m.Host); now.Add(m.Host + ": " + (x == null || x.Last == null ? "not checked yet" : RolloutRules.MarkText(x.Last.Result))); }
                MessageBox.Show(this, "The GPOs are linked.\r\n\r\n" + Lines(now) + (notes.Count > 0 ? "\r\n\r\n" + Lines(notes) : "") + "\r\n\r\nSave the rollback package now and keep it outside these DCs. Use \"Validate\" after the watch time (" + RolloutRules.WatchText(r.WatchHours) + ").", Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            });
        }
        void CheckRollout()
        {
            if (!RollReady(false)) return; RolloutRecord r = Roll_; RollWork("Checking the rollout...", false, delegate(IRolloutHost h, Action<string> log) { Rollouts.Check(h, r, log); }, delegate(string err) { if (err.Length > 0) RollFail("The check is not complete.", err); else { int n = 0; foreach (RolloutMember m in r.Dcs) if (!m.Last.Passed) n++; tabsRoll.SelectedTab = tabRollCheck; Say(n == 0 ? "Every DC of the rollout passed the check." : n + " DC(s) did not pass the check."); } });
        }
        void ValidateRollout()
        {
            if (!RollReady(false)) return; RolloutRecord r = Roll_; RollWork("Comparing with the state from before...", false, delegate(IRolloutHost h, Action<string> log) { Rollouts.Validate(h, r, log); }, delegate(string err)
            {
                if (err.Length > 0) { RollFail("The comparison is not complete.", err); return; } tabsRoll.SelectedTab = tabRollCmp; List<string> l = new List<string>(); foreach (RolloutMember m in r.Dcs) { Mark k; l.Add(m.Host + ": " + Validation.Verdict(r, m, out k)); }
                Say("Comparison done."); MessageBox.Show(this, Lines(l) + "\r\n\r\nThe tab \"Before and after\" and the report show the details.", Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            });
        }
        void MoreDcs()
        {
            if (!RollReady(true)) return; RolloutRecord r = Roll_; List<string> gate = RolloutRules.Gate(r, DateTime.Now); if (gate.Count > 0) { RollFail("The next DCs cannot follow yet.", Lines(gate)); return; }
            List<string> add = TickedDcs().FindAll(delegate(string x) { return r.Member(x) == null; }); if (add.Count == 0) { MessageBox.Show(this, "Tick the DCs that follow. Use \"Read state\" if the list is not complete.", Brand.Name); return; } List<DcFacts> f = new List<DcFacts>(facts); RolloutPrep p = null;
            RollWork("Preparing " + add.Count + " DC(s)...", false, delegate(IRolloutHost h, Action<string> log) { p = Rollouts.PrepareMore(h, r, add, f, log); }, delegate(string err)
            {
                if (!Prepared(p, err, "No DC was added.")) return; if (!ConfirmTyped(p.Everyone ? "Roll out to all DCs of " + r.Domain : "Add " + p.Dcs.Count + " DC(s) to the rollout", RolloutReport.Confirm(p, false), r.Domain)) { Say("No DC was added."); return; }
                Write("Rolling out...", "Rollout in " + r.Domain + " extended to " + string.Join(", ", add.ToArray()), "No DC was added.", p, delegate(IRolloutHost h, Action<string> log) { Rollouts.More(h, p, log); });
            });
        }
        void PasswordGpo()
        {
            if (!RollReady(true)) return; RolloutRecord r = Roll_; CreatedGpo c = PasswordOne(r); if (c == null) return; RolloutPrep p = null;
            RollWork("Preparing the password GPO...", false, delegate(IRolloutHost h, Action<string> log) { p = Rollouts.PrepareAccounts(h, r, c, log); }, delegate(string err)
            {
                if (!Prepared(p, err, "The password GPO was not linked.")) return; if (!ConfirmTyped("Change the password policy of " + r.Domain, RolloutReport.Confirm(p, false), r.Domain)) { Say("The password GPO was not linked."); return; }
                Write("Linking the password GPO...", "Password GPO linked in " + r.Domain + ": " + c.Name + " " + c.Id, "The password GPO was not linked.", p, delegate(IRolloutHost h, Action<string> log) { Rollouts.LinkAccounts(h, p, log); });
            });
        }
        void StopRollout()
        {
            if (!RollReady(true)) return; RolloutRecord r = Roll_; StringBuilder b = new StringBuilder("The links of this rollout are removed, and the GPOs get their standard filter back. Then Group Policy is refreshed on these DCs. The GPOs themselves stay.\r\n\r\n"); foreach (RolloutGpo g in r.Gpos) b.AppendLine("GPO " + g.Name); b.AppendLine(); foreach (RolloutMember m in r.Dcs) b.AppendLine(m.Host); b.AppendLine().AppendLine(RolloutReport.NoRestore);
            if (!ConfirmTyped("Stop the rollout in " + r.Domain, b.ToString(), "STOP")) { Say("The rollout goes on."); return; } List<string> left = null, notes = new List<string>();
            RollWork("Stopping the rollout...", true, delegate(IRolloutHost h, Action<string> log) { left = Rollouts.Stop(h, r, log); Harden.LogAction("Rollout stopped in " + r.Domain + (left.Count > 0 ? ", not complete: " + string.Join("; ", left.ToArray()) : "")); if (left.Count == 0) notes = Rollouts.Release(h, r, 12, delegate { Thread.Sleep(5000); }, log); }, delegate(string err)
            {
                if (err.Length > 0 && left == null) { RollFail("The rollout was not stopped.", err); return; } rstate = null; rnotes = new List<string>(left); rnotes.AddRange(notes); FillRollout();
                if (left.Count > 0) RollFail("Not everything could be taken back.", Lines(left)); else MessageBox.Show(this, "The links are removed." + (notes.Count > 0 ? "\r\n\r\n" + Lines(notes) : "") + "\r\n\r\n" + RolloutReport.NoRestore, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
            });
        }
        void RestoreOld()
        {
            if (!RollReady(false)) return; RolloutRecord r = Roll_; RestorePrep p = null;
            RollWork("Comparing with the saved values...", false, delegate(IRolloutHost h, Action<string> log) { p = Rollouts.PrepareRestore(h, r, log); }, delegate(string err)
            {
                if (err.Length > 0) { RollFail("The old values were not restored.", err); return; } if (p.Stops.Count > 0) { RollFail("The old values were not restored. Nothing was changed.", Lines(p.Stops)); return; }
                if (!p.Dcs.Exists(delegate(RestoreDc d) { return d.Problem.Length == 0; })) { List<string> l = new List<string>(); foreach (RestoreDc d in p.Dcs) l.Add(d.Member.Host + ": " + d.Problem); RollFail("No DC can be restored now. Nothing was changed.", Lines(l)); return; }
                bool changed = false; int n = p.Count(RestoreKind.Changed);
                if (n > 0)
                {
                    List<string> l = new List<string>(); foreach (RestoreDc d in p.Dcs) if (d.Problem.Length == 0) foreach (RestoreItem i in d.Items) if (i.Kind == RestoreKind.Changed && l.Count < 12) l.Add(d.Member.Host + ", " + ShortName(i.Setting.Title) + ": " + i.Why); if (n > l.Count) l.Add((n - l.Count) + " more");
                    DialogResult a = MessageBox.Show(this, n + " value(s) were changed by someone after the rollout.\r\n\r\n" + Lines(l) + "\r\n\r\nPut the old values there too? \"No\" leaves them as they are.", Brand.Name, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2); if (a == DialogResult.Cancel) { Say("No value was restored."); return; } changed = a == DialogResult.Yes;
                }
                string text = Rollback.Confirm(p, changed); if (p.Count(RestoreKind.Write) + (changed ? n : 0) > 0 && !ConfirmTyped("Restore the old values in " + r.Domain, text, r.Domain)) { Say("No value was restored."); return; }
                List<string> bad = null;
                RollWork("Restoring the old values...", true, delegate(IRolloutHost h, Action<string> log)
                {
                    // The confirmation may have been open for a long time.
                    RestorePrep q = Rollouts.PrepareRestore(h, r, log); if (q.Stops.Count > 0) throw new InvalidOperationException(q.Stops[0]); if (Rollback.Confirm(q, changed) != text) throw new InvalidOperationException("The values on the DCs changed while the confirmation was open. Nothing was written. Start again.");
                    bad = Rollouts.Restore(h, q, changed, log); Harden.LogAction("Old values restored in " + r.Domain + (bad.Count > 0 ? ", not complete: " + string.Join("; ", bad.ToArray()) : ""));
                }, delegate(string e2)
                {
                    if (bad == null) { RollFail("The old values were not restored.", e2); return; } rnotes = new List<string>(bad); FillRollout(); tabsRoll.SelectedTab = tabRollCheck;
                    if (e2.Length > 0 || bad.Count > 0) RollFail("Not every value is restored.", e2.Length > 0 ? e2 : Lines(bad)); else MessageBox.Show(this, "Every value that the app can write is back, and was read again on each DC." + (p.Count(RestoreKind.Manual) + (changed ? 0 : n) > 0 ? "\r\n\r\nSome values were left as they are. \"Check results\" and the report name them." : "") + "\r\n\r\nSome values take effect only after a restart.", Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                });
            });
        }
        void SavePackage()
        {
            RolloutRecord r = Roll_; if (r == null) return; string f = Ask("Save rollback package", "ZIP (*.zip)|*.zip", "ADHardenCheck_rollback_" + r.Domain + "_" + Stamp() + ".zip"); if (f == null) return;
            try { using (FileStream s = new FileStream(f, FileMode.Create, FileAccess.ReadWrite)) Rollback.Package(r, s); Say("Rollback package saved: " + f); } catch (Exception ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }
        void ExportRollout()
        {
            RolloutRecord r = Roll_; if (r == null) { MessageBox.Show(this, "There is no rollout to report yet.", Brand.Name); return; } string f = Ask("Export rollout report", "HTML (*.html)|*.html", "ADHardenCheck_rollout_" + r.Domain + "_" + Stamp() + ".html"); if (f == null) return;
            try { File.WriteAllText(f, RolloutReport.Html(r, RolloutRules.Gate(r, DateTime.Now)), new UTF8Encoding(false)); Say("Rollout report saved: " + f); } catch (Exception ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }
    }
}
