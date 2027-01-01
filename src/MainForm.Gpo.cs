// ADInternals HardenCheck - page: GPO creation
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
        bool gpoWriting; GpoSet gset; DomainPicture gpic; List<Conflict> gclash = new List<Conflict>();
        readonly Dictionary<string, string> gnames = new Dictionary<string, string>(); readonly Dictionary<string, bool> gskip = new Dictionary<string, bool>();
        ComboBox cmbGpoDomain; TextBox txtGpoPrefix, txtGpoVersion, txtGpoTemplate; CheckBox chkNoProof; DataGridView gridGpo, gridGpoVal, gridGpoLeft, gridGpoClash; Label lblGpo; TextBox txtGpoNotes; TabControl tabsGpo; Button btnGpoCheck, btnGpoCreate;

        Control BuildGpo()
        {
            GpoStore.Load(); Panel page = new Panel(); Label title = Title("GPO creation", "", out lblGpo);
            Label strip = Strip("New GPOs are created without a link, so no server changes. Existing GPOs are only read.");
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbGpoDomain = new ComboBox(); cmbGpoDomain.DropDownStyle = ComboBoxStyle.DropDownList; cmbGpoDomain.Width = 150; cmbGpoDomain.SelectedIndexChanged += delegate { if (!syncing) { gpic = null; gnames.Clear(); gskip.Clear(); FillGpo(); } };
            txtGpoPrefix = new TextBox(); txtGpoPrefix.Width = 70; txtGpoPrefix.Text = GpoStore.Prefix; txtGpoVersion = new TextBox(); txtGpoVersion.Width = 56; txtGpoVersion.Text = GpoStore.Version; txtGpoTemplate = new TextBox(); txtGpoTemplate.Width = 210; txtGpoTemplate.Text = GpoStore.Template;
            foreach (TextBox t in new TextBox[] { txtGpoPrefix, txtGpoVersion, txtGpoTemplate }) t.TextChanged += delegate { FillGpo(); };
            ToolTip tip = new ToolTip(); tip.SetToolTip(txtGpoTemplate, "Placeholders: {Prefix} {Area} {Version} {Domain} {Date}. Each name can also be edited in the list.");
            Button b0 = Ui.MakeButton("Reset names", false); b0.Width = 96; b0.Click += delegate { gnames.Clear(); FillGpo(); };
            f.Controls.Add(FlowLabel("Domain")); f.Controls.Add(cmbGpoDomain); f.Controls.Add(FlowLabel("Prefix")); f.Controls.Add(txtGpoPrefix); f.Controls.Add(FlowLabel("Version")); f.Controls.Add(txtGpoVersion); f.Controls.Add(FlowLabel("Names")); f.Controls.Add(txtGpoTemplate); f.Controls.Add(b0);

            FlowLayoutPanel g = new FlowLayoutPanel(); Ui.Bar(g);
            btnGpoCheck = Ui.MakeButton("Check conflicts", true); btnGpoCheck.Width = 130; btnGpoCheck.Click += delegate { ReadGpoDomain(null); };
            btnGpoCreate = Ui.MakeButton("Create unlinked GPOs...", false); btnGpoCreate.Width = 170; btnGpoCreate.Click += delegate { CreateGpos(); };
            Button b3 = Ui.MakeButton("Export GPO report...", false); b3.Width = 150; b3.Click += delegate { ExportGpo(); };
            chkNoProof = new CheckBox(); chkNoProof.Text = "Include values without impact data"; chkNoProof.AutoSize = true; chkNoProof.Margin = new Padding(12, 8, 0, 0); chkNoProof.CheckedChanged += delegate { FillGpo(); };
            g.Controls.Add(btnGpoCheck); g.Controls.Add(btnGpoCreate); g.Controls.Add(b3); g.Controls.Add(chkNoProof);

            gridGpo = new DataGridView(); Ui.StyleGrid(gridGpo); gridGpo.Dock = DockStyle.Fill; gridGpo.ReadOnly = false; gridGpo.EditMode = DataGridViewEditMode.EditOnKeystrokeOrF2;
            DataGridViewCheckBoxColumn cc = new DataGridViewCheckBoxColumn(); cc.Name = "on"; cc.HeaderText = "Use"; cc.FillWeight = 24; cc.MinimumWidth = Dpi.S(44); gridGpo.Columns.Add(cc);
            gridGpo.Columns.Add(Ui.Col("area", "Area", 125)); gridGpo.Columns.Add(Ui.Col("name", "GPO name (double-click to edit)", 190)); gridGpo.Columns.Add(Ui.Col("n", "Values", 38)); gridGpo.Columns.Add(Ui.Col("left", "Left out", 42)); gridGpo.Columns.Add(Ui.Col("c", "Conflicts", 55)); gridGpo.Columns.Add(Ui.Col("s", "State", 130));
            for (int i = 1; i < gridGpo.Columns.Count; i++) gridGpo.Columns[i].ReadOnly = gridGpo.Columns[i].Name != "name";
            gridGpo.CurrentCellDirtyStateChanged += delegate { if (gridGpo.IsCurrentCellDirty && gridGpo.CurrentCell.ColumnIndex == 0) gridGpo.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            gridGpo.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e) { if (e.RowIndex >= 0 && gridGpo.Columns[e.ColumnIndex].Name == "name") gridGpo.BeginEdit(false); };
            gridGpo.CellValueChanged += delegate(object s, DataGridViewCellEventArgs e)
            {
                if (syncing || e.RowIndex < 0) return; GpoPlan p = gridGpo.Rows[e.RowIndex].Tag as GpoPlan; if (p == null) return; object v = gridGpo.Rows[e.RowIndex].Cells[e.ColumnIndex].Value;
                if (e.ColumnIndex == 0) { if (Convert.ToBoolean(v, CultureInfo.InvariantCulture)) gskip.Remove(p.Area); else gskip[p.Area] = true; } else if (gridGpo.Columns[e.ColumnIndex].Name == "name") gnames[p.Area] = Convert.ToString(v, CultureInfo.InvariantCulture).Trim(); else return;
                Ui2(FillGpo);      // not inside the event: the grid does not allow its rows to be replaced there
            };
            gridGpo.CurrentCellChanged += delegate { if (!syncing) FillGpoDetail(); };

            tabsGpo = new TabControl(); tabsGpo.Dock = DockStyle.Fill; TabPage t1 = new TabPage("Values"), t2 = new TabPage("Conflicts"), t3 = new TabPage("Left out"), t4 = new TabPage("Not compared");
            gridGpoVal = new DataGridView(); Ui.StyleGrid(gridGpoVal); gridGpoVal.Dock = DockStyle.Fill; gridGpoVal.Columns.Add(Ui.Col("t", "Setting", 200)); gridGpoVal.Columns.Add(Ui.Col("v", "Value", 180)); gridGpoVal.Columns.Add(Ui.Col("p", "Impact check", 70));
            gridGpoClash = new DataGridView(); Ui.StyleGrid(gridGpoClash); gridGpoClash.Dock = DockStyle.Fill; gridGpoClash.Columns.Add(Ui.Col("t", "Setting", 120)); gridGpoClash.Columns.Add(Ui.Col("v", "New value", 65)); gridGpoClash.Columns.Add(Ui.Col("g", "Existing GPO", 110)); gridGpoClash.Columns.Add(Ui.Col("o", "Its value", 65)); gridGpoClash.Columns.Add(Ui.Col("k", "Result", 75)); gridGpoClash.Columns.Add(Ui.Col("w", "What it means", 190));
            gridGpoLeft = new DataGridView(); Ui.StyleGrid(gridGpoLeft); gridGpoLeft.Dock = DockStyle.Fill; gridGpoLeft.Columns.Add(Ui.Col("t", "Setting", 130)); gridGpoLeft.Columns.Add(Ui.Col("v", "Value", 60)); gridGpoLeft.Columns.Add(Ui.Col("w", "Reason", 260));
            txtGpoNotes = new TextBox(); txtGpoNotes.Multiline = true; txtGpoNotes.ReadOnly = true; txtGpoNotes.ScrollBars = ScrollBars.Vertical; txtGpoNotes.BackColor = Color.White; txtGpoNotes.BorderStyle = BorderStyle.None; txtGpoNotes.Dock = DockStyle.Fill;
            t1.Controls.Add(gridGpoVal); t2.Controls.Add(gridGpoClash); t3.Controls.Add(gridGpoLeft); t4.Controls.Add(txtGpoNotes); t4.Padding = new Padding(8); t4.BackColor = Color.White; tabsGpo.TabPages.AddRange(new TabPage[] { t1, t2, t3, t4 });
            Panel top = new Panel(); top.Dock = DockStyle.Top; top.Height = 246; top.Controls.Add(gridGpo); page.Resize += delegate { top.Height = Math.Max(Dpi.S(118), Math.Min(Dpi.S(254), page.Height * 4 / 10)); }; Panel gap = new Panel(); gap.Dock = DockStyle.Top; gap.Height = 8;
            page.Controls.Add(tabsGpo); page.Controls.Add(gap); page.Controls.Add(top); page.Controls.Add(g); page.Controls.Add(f); page.Controls.Add(strip); page.Controls.Add(lblGpo); page.Controls.Add(title);
            page.VisibleChanged += delegate { if (page.Visible) { FillGpoDomains(); FillGpo(); } };
            return page;
        }

        void FillGpoDomains()
        {
            string was = Convert.ToString(cmbGpoDomain.SelectedItem, CultureInfo.InvariantCulture); List<string> l = Discovery.DomainsOf(targets, myDomain);
            syncing = true; cmbGpoDomain.Items.Clear(); foreach (string d in l) cmbGpoDomain.Items.Add(d); int i = l.IndexOf(was); if (l.Count > 0) cmbGpoDomain.SelectedIndex = i < 0 ? 0 : i; syncing = false;
            if (i < 0 && was.Length > 0) { gpic = null; gnames.Clear(); gskip.Clear(); }
        }

        string gpoVersions = ""; readonly ToolTip tipGpo = new ToolTip();
        string GpoDomain { get { return Convert.ToString(cmbGpoDomain.SelectedItem, CultureInfo.InvariantCulture); } }
        void FillGpo()
        {
            if (gridGpo == null) return; string domain = GpoDomain, keep = gridGpo.CurrentRow == null ? "" : ((GpoPlan)gridGpo.CurrentRow.Tag).Area;
            List<string> dcs = new List<string>(); if (gpic != null) dcs.AddRange(gpic.Dcs); else foreach (Target t in targets) if (t.IsDc && string.Equals(t.Domain, domain, StringComparison.OrdinalIgnoreCase)) dcs.Add(t.Full);
            gset = GpoPlanner.Build(domain, gpic == null ? "" : gpic.Sid, baseline, dcs, facts, chkNoProof.Checked);
            foreach (GpoPlan p in gset.Gpos) { string n; p.Name = gnames.TryGetValue(p.Area, out n) ? n : GpoNames.Fill(txtGpoTemplate.Text, txtGpoPrefix.Text, p.Area, txtGpoVersion.Text, domain, DateTime.Now); if (gskip.ContainsKey(p.Area)) p.Use = false; }
            gclash = gpic == null ? new List<Conflict>() : GpoConflicts.Find(gset, gpic.Gpos);

            syncing = true; gridGpo.Rows.Clear(); int chosen = 0, values = 0;
            foreach (GpoPlan p in gset.Gpos)
            {
                int left = 0; foreach (LeftOut l in gset.Left) if (l.Area == p.Area) left++; int n = GpoReport.Count(gclash, p); string bad = NameProblem(p); CreatedGpo made = GpoReport.MadeAs(gset, p);
                string state = p.Settings.Count == 0 ? "No values" : !p.Use ? "Not chosen" : made != null ? "Created " + made.Time.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : bad.Length > 0 ? bad : gpic == null ? "Conflicts not checked yet" : "Can be created";
                DataGridViewRow w = gridGpo.Rows[gridGpo.Rows.Add(p.Use, p.Title, p.Name, p.Settings.Count, left, !p.Use ? "" : gpic == null ? "-" : n.ToString(CultureInfo.InvariantCulture), state)]; w.Tag = p; w.Cells["s"].ToolTipText = state; w.Cells["name"].ToolTipText = p.Name;
                if (p.Settings.Count == 0) { w.Cells["on"].ReadOnly = w.Cells["name"].ReadOnly = true; w.DefaultCellStyle.ForeColor = Ui.Sub; }
                else if (p.Use) { chosen++; values += p.Settings.Count; w.Cells["s"].Style.ForeColor = made != null ? Ui.Ok : bad.Length > 0 ? Ui.Bad : gpic == null ? Ui.Sub : Ui.Ok; if (n > 0) w.Cells["c"].Style.ForeColor = Ui.Warn; }
                if (p.Area == keep) gridGpo.CurrentCell = w.Cells["area"];
            }
            syncing = false;
            Dictionary<string, string> builds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string d in dcs) { foreach (Target t in targets) if (t.Build.Length > 0 && (string.Equals(t.Full, d, StringComparison.OrdinalIgnoreCase) || string.Equals(t.Host, d, StringComparison.OrdinalIgnoreCase))) builds[d] = t.Build; foreach (DcFacts x in facts) if (x.Build > 0 && x.Is(d)) builds[d] = x.Build.ToString(CultureInfo.InvariantCulture); }
            gpoVersions = GpoPlanner.VersionWarning(baseline, builds); lblGpo.ForeColor = gpoVersions.Length > 0 ? Ui.Warn : Ui.Sub;
            lblGpo.Text = gpoVersions.Length > 0 ? gpoVersions : domain.Length == 0 ? "No domain yet. On the Targets page choose Domain, type its name and click Find servers." : baseline == null ? "Create or open a tested baseline first. Its ticked values go into the GPOs." : chosen + " GPO(s) with " + values + " value(s), from the baseline of " + baseline.Server + ".";
            StringBuilder b = new StringBuilder(); if (gpic == null) b.Append("The domain has not been read yet. Use \"Check conflicts\"."); else { foreach (string s in gpic.Problems) b.AppendLine("- " + s); if (gpic.Problems.Count == 0) b.AppendLine("Every linked GPO could be read."); b.AppendLine().AppendLine("Never compared: scripts, security filtering, item-level targeting and values that were set by hand."); }
            txtGpoNotes.Text = (gpoVersions.Length > 0 ? gpoVersions + "\r\n\r\n" : "") + b.ToString(); tipGpo.SetToolTip(lblGpo, lblGpo.Text); tabsGpo.TabPages[3].Text = "Not compared" + (gpic != null && gpic.Problems.Count > 0 ? " (" + gpic.Problems.Count + ")" : "");
            FillGpoDetail();
        }
        string NameProblem(GpoPlan p)
        {
            if (!p.Use) return ""; List<string> others = new List<string>(); foreach (GpoPlan x in gset.Chosen) if (x != p) others.Add(x.Name);
            return GpoNames.Problem(p.Name, others, gpic == null ? null : gpic.Names);
        }
        void FillGpoDetail()
        {
            gridGpoVal.Rows.Clear(); gridGpoLeft.Rows.Clear(); gridGpoClash.Rows.Clear(); GpoPlan p = gridGpo.CurrentRow == null ? null : gridGpo.CurrentRow.Tag as GpoPlan; if (p == null) return; int c = 0, l = 0;
            foreach (GpoSetting s in p.Settings) { DataGridViewRow w = gridGpoVal.Rows[gridGpoVal.Rows.Add(ShortName(s.Title), s.Shown, s.Proof)]; w.Cells["t"].ToolTipText = s.Title; w.Cells["v"].ToolTipText = s.Shown; w.Cells["p"].Style.ForeColor = s.Proof == "No proof" ? Ui.Warn : s.Proof == "Not measurable" ? Ui.Sub : Ui.Ok; }
            foreach (LeftOut x in gset.Left) { if (x.Area != p.Area) continue; l++; DataGridViewRow w = gridGpoLeft.Rows[gridGpoLeft.Rows.Add(ShortName(x.Name), x.Value, x.Reason)]; w.Cells["t"].ToolTipText = x.Name; w.Cells["w"].ToolTipText = x.Reason; }
            foreach (Conflict x in gclash)
            {
                if (x.Plan != p) continue; if (x.Kind != Clash.Same) c++; DataGridViewRow w = gridGpoClash.Rows[gridGpoClash.Rows.Add(ShortName(x.Ours.Title), x.Ours.Shown, x.Gpo.Name + " (" + GpoReport.Place(x.Link) + ")", x.Theirs.Shown, GpoConflicts.KindText(x.Kind), x.Text)];
                w.Cells["k"].Style.ForeColor = x.Kind == Clash.Same || x.Kind == Clash.NewWins ? Ui.Ok : x.Kind == Clash.LinkOrder ? Ui.Warn : Ui.Bad; foreach (DataGridViewCell y in w.Cells) y.ToolTipText = Convert.ToString(y.Value, CultureInfo.InvariantCulture); w.Cells["t"].ToolTipText = x.Ours.Title;
            }
            tabsGpo.TabPages[0].Text = "Values (" + p.Settings.Count + ")"; tabsGpo.TabPages[1].Text = gpic == null ? "Conflicts (not checked)" : "Conflicts (" + c + ")"; tabsGpo.TabPages[2].Text = "Left out (" + l + ")";
        }

        // Closing now would end the worker in the middle of its changes in the domain.
        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (gpoWriting && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; MessageBox.Show(this, "Group Policy is being changed. Wait until this is finished.", Brand.Name); }
            base.OnFormClosing(e);
        }
        void GpoBusy(bool on, string text) { SetBusy(on, text); btnGpoCheck.Enabled = btnGpoCreate.Enabled = cmbGpoDomain.Enabled = !on; }
        bool GpoReady()
        {
            if (busy) return false; if (GpoDomain.Length == 0) { MessageBox.Show(this, "No domain is known yet. This computer is not in a domain, or no DC answered.\r\n\r\nOn the Targets page choose Domain, type its name and click Find servers.", Brand.Name); return false; }
            if (!ReadAccount().UseCurrent) { MessageBox.Show(this, "GPOs are read and created with your Windows logon. Choose the current logon on the Targets page, or start HardenCheck as the other user.", Brand.Name); return false; }
            return true;
        }
        void GpoThread(ThreadStart work) { Thread t = new Thread(work); t.IsBackground = true; t.SetApartmentState(ApartmentState.STA); t.Start(); }

        void ReadGpoDomain(Action then)
        {
            if (!GpoReady()) return; string domain = GpoDomain; GpoBusy(true, "Reading the GPOs of " + domain + "...");
            GpoThread(delegate
            {
                DomainPicture p = null; string err = ""; try { p = GpoReader.Read(domain, delegate(string s) { AppLog.Info("GPO", s); Ui2(delegate { status.Text = s; }); }); } catch (Exception ex) { err = ex.Message; AppLog.Error("GPO", "Reading " + domain, ex); }
                Ui2(delegate
                {
                    // A failed read also drops the older picture: a stale one must not look current.
                    gpic = p; FillGpo(); GpoBusy(false, p == null ? "The GPOs of " + domain + " could not be read." : p.Gpos.Count + " linked GPO(s) read, " + p.Problems.Count + " note(s).");
                    if (p == null) { MessageBox.Show(this, "The GPOs of " + domain + " could not be read.\r\n\r\n" + err, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
                    if (then != null) then(); else tabsGpo.SelectedIndex = 1;
                });
            });
        }

        void CreateGpos()
        {
            if (!GpoReady()) return; if (baseline == null) { MessageBox.Show(this, "Create or open a tested baseline first.", Brand.Name); return; }
            if (gset.Chosen.Count == 0) { MessageBox.Show(this, "No GPO is ticked.", Brand.Name); return; }
            if (!GpmcHost.Installed) { MessageBox.Show(this, GpmcHost.Missing, Brand.Name); return; }
            ReadGpoDomain(ConfirmGpos);      // always against the domain as it is now
        }
        string GpoSummary()
        {
            StringBuilder b = new StringBuilder(); int clash = 0;
            foreach (GpoPlan p in gset.Chosen) { int n = GpoReport.Count(gclash, p), np = 0; clash += n; foreach (GpoSetting s in p.Settings) if (s.Proof == "No proof") np++; b.AppendLine(p.Name).AppendLine("   " + p.Settings.Count + " value(s), " + n + " conflict(s)" + (np > 0 ? ", " + np + " without impact data" : "") + ". Link later to: " + p.LinkTo + "."); }
            b.AppendLine().AppendLine("Domain: " + gpic.Domain + ", created on " + gpic.Pdc + ".").AppendLine("The GPOs are not linked. No server and no existing GPO changes.").AppendLine("If one of them fails, all GPOs of this run are removed again.");
            if (clash > 0) b.AppendLine("Look at the Conflicts tab before you link them."); if (gpic.Problems.Count > 0) b.AppendLine().AppendLine("The conflict check is not complete:"); foreach (string s in gpic.Problems) b.AppendLine("- " + s);
            return b.ToString();
        }
        void ConfirmGpos()
        {
            List<GpoPlan> c = gset.Chosen; if (c.Count == 0) { MessageBox.Show(this, "No values are left after the check. Look at the Left out tab.", Brand.Name); return; }
            StringBuilder bad = new StringBuilder(); foreach (GpoPlan p in c) { string x = NameProblem(p); if (x.Length > 0) bad.AppendLine((p.Name.Length == 0 ? p.Title : p.Name) + ": " + x); }
            if (bad.Length > 0) { MessageBox.Show(this, "Change these names first:\r\n\r\n" + bad, Brand.Name); return; }
            if (!ConfirmTyped("Create " + c.Count + " unlinked GPO(s)", (gpoVersions.Length > 0 ? "WARNING: " + gpoVersions + "\r\n\r\n" : "") + GpoSummary(), gpic.Domain)) { Say("No GPO was created."); return; }
            GpoSet set = gset; DomainPicture pic = gpic; string source = "baseline of " + baseline.Server; gpoWriting = true; GpoBusy(true, "Creating GPOs in " + pic.Domain + "...");
            GpoThread(delegate
            {
                List<CreatedGpo> made = null; string err = ""; try { made = GpoCreator.Run(new GpmcHost(pic), set, source, delegate(string s) { AppLog.Info("GPO", s); Ui2(delegate { status.Text = s; }); }); } catch (Exception ex) { err = ex.Message; AppLog.Error("GPO", "Creation in " + pic.Domain, ex); }
                Ui2(delegate { GpoDone(pic, made, err); });
            });
        }
        void GpoDone(DomainPicture pic, List<CreatedGpo> made, string err)
        {
            gpoWriting = false;
            if (made == null) { Harden.LogAction("GPO creation in " + pic.Domain + " failed: " + err.Replace("\r\n", " ")); GpoBusy(false, "No GPO was created."); MessageBox.Show(this, "The GPOs were not created.\r\n\r\n" + err, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            StringBuilder b = new StringBuilder();
            foreach (CreatedGpo m in made) { GpoStore.Created.Add(m); pic.Names.Add(m.Name); Harden.LogAction("GPO created in " + m.Domain + ", not linked: " + m.Name + " " + m.Id); b.AppendLine(m.Name + "  " + m.Id + (m.Note.Length > 0 ? "\r\n   " + m.Note : "")); }
            SaveGpoStore(); FillGpo(); GpoBusy(false, made.Count + " GPO(s) created in " + pic.Domain + ", not linked.");
            MessageBox.Show(this, made.Count + " GPO(s) created in " + pic.Domain + ". They are not linked.\r\n\r\n" + b, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        void SaveGpoStore()
        {
            GpoStore.Template = txtGpoTemplate.Text; GpoStore.Prefix = txtGpoPrefix.Text; GpoStore.Version = txtGpoVersion.Text;
            try { GpoStore.Save(); } catch (Exception ex) { AppLog.Error("GPO", "The record of created GPOs could not be saved", ex); MessageBox.Show(this, "The list of created GPOs could not be saved: " + ex.Message, Brand.Name); }
        }
        void ExportGpo()
        {
            if (gset == null || gset.Chosen.Count == 0) { MessageBox.Show(this, "There is no GPO to report yet.", Brand.Name); return; }
            string f = Ask("Export GPO report", "HTML (*.html)|*.html", "ADHardenCheck_gpo_" + gset.Domain + "_" + Stamp() + ".html"); if (f == null) return;
            try { File.WriteAllText(f, GpoReport.Html(gset, gpic, gclash, baseline == null ? "the impact check" : "the baseline of " + baseline.Server), new UTF8Encoding(false)); SaveGpoStore(); Say("GPO report saved: " + f); } catch (Exception ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }
    }
}
