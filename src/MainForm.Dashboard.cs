// ADInternals HardenCheck - posture dashboard
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ADHardenCheck
{
    public partial class MainForm
    {
        CardPanel hero; ComboBox cmbDash; Label lblDashTitle, lblDashSub, banner; FlowLayoutPanel chips, signals;
        HardeningWheel wheel; PostureGauge gauge; Sparkline spark; CategoryMap map; KpiBox k1, k2, k3, k4; DataGridView gridPrio; Label lblMapHead;

        void SetCurrent(EvalRun r) { current = r; SyncCombos(); FillDashboard(); FillChecks(); FillHarden(); FillExplorer(); FillDrift(); }

        static CardPanel Card(string caption, out Label head)
        {
            CardPanel c = new CardPanel(); c.Dock = DockStyle.Fill; c.Padding = new Padding(14, 10, 14, 12);
            head = new Label(); head.Text = caption; head.Font = Ui.H2; head.Dock = DockStyle.Top; head.Height = 26; head.ForeColor = Ui.Ink;
            return c;
        }
        static Label Chip(string text, Color back, Color fore)
        {
            Label l = new Label(); l.Text = text; l.AutoSize = true; l.BackColor = back; l.ForeColor = fore; l.Font = Ui.Small; l.Padding = Dpi.P(8, 3, 8, 3); l.Margin = Dpi.P(0, 0, 6, 4); l.UseMnemonic = false;
            return l;
        }

        Control BuildDashboard()
        {
            Panel page = new Panel();
            hero = new CardPanel(); hero.Dock = DockStyle.Top; hero.Padding = new Padding(20, 10, 14, 10); hero.Edge = Ui.Action;
            Panel top = new Panel(); top.Dock = DockStyle.Top; top.Height = 40; top.BackColor = Color.White;
            lblDashTitle = new TitleLabel(); lblDashTitle.Font = Ui.Semi(19f); lblDashTitle.Dock = DockStyle.Fill; lblDashTitle.Text = "Posture dashboard";
            lblDashSub = new WrapLabel(24); lblDashSub.Dock = DockStyle.Top; lblDashSub.ForeColor = Ui.Sub; lblDashSub.BackColor = Color.White; lblDashSub.Text = "No server collected yet. Use the Targets page, or open saved output.";
            chips = new FlowLayoutPanel(); chips.Dock = DockStyle.Top; chips.AutoSize = true; chips.AutoSizeMode = AutoSizeMode.GrowAndShrink; chips.WrapContents = true; chips.Padding = new Padding(0, 6, 0, 0); chips.BackColor = Color.White; chips.Visible = false;
            FlowLayoutPanel right = new FlowLayoutPanel(); right.Dock = DockStyle.Right; right.FlowDirection = FlowDirection.RightToLeft; right.WrapContents = false; right.AutoSize = true; right.AutoSizeMode = AutoSizeMode.GrowAndShrink; right.Padding = new Padding(0, 4, 0, 0);
            cmbDash = new ComboBox(); cmbDash.DropDownStyle = ComboBoxStyle.DropDownList; cmbDash.Width = 230; cmbDash.Margin = new Padding(8, 6, 3, 0);
            cmbDash.SelectedIndexChanged += delegate { if (!syncing && cmbDash.SelectedIndex >= 0) SetCurrent(runs[cmbDash.SelectedIndex]); };
            Button bExplore = Ui.MakeButton("Explore and customise", true); bExplore.Width = 170; bExplore.Click += delegate { ShowPage("explore"); };
            Button bRe = Ui.MakeButton("Evaluate again", false); bRe.Width = 120; bRe.Click += delegate { ReEvaluate(current, null); };
            Button bRep = Ui.MakeButton("Export report", false); bRep.Width = 110; bRep.Click += delegate { ExportHtml(); };
            right.Controls.Add(bExplore); right.Controls.Add(bRe); right.Controls.Add(bRep); right.Controls.Add(cmbDash);
            top.Controls.Add(lblDashTitle); top.Controls.Add(right);

            banner = new WrapLabel(34); banner.Dock = DockStyle.Top; banner.Visible = false; banner.Padding = new Padding(12, 0, 12, 0); banner.TextAlign = ContentAlignment.MiddleLeft; banner.Font = Ui.Bold; banner.UseMnemonic = false;

            TableLayoutPanel grid = new TableLayoutPanel(); grid.Dock = DockStyle.Fill; grid.ColumnCount = 3; grid.RowCount = 2;
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 30f)); grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40f)); grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 30f));
            grid.RowStyles.Add(new RowStyle(SizeType.Absolute, 256f)); grid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            Label h;
            CardPanel cWheel = Card("Hardening wheel", out h); cWheel.Margin = new Padding(0, 8, 6, 6);
            wheel = new HardeningWheel(); wheel.Dock = DockStyle.Fill; wheel.CategoryPicked += delegate(object s, CategoryPickedEventArgs e) { ExploreCategory(e.Category.Name); };
            Label wl = new WrapLabel(18); wl.Dock = DockStyle.Bottom; wl.ForeColor = Ui.Sub; wl.Font = Ui.Small; wl.Text = "Size = number of checks. Fill = passed. Click to explore.";
            cWheel.Controls.Add(wheel); cWheel.Controls.Add(wl); cWheel.Controls.Add(h);

            Label hp; CardPanel cPost = Card("Posture", out hp); cPost.Margin = new Padding(6, 8, 6, 6);
            gauge = new PostureGauge(); gauge.Dock = DockStyle.Top; gauge.Height = 80;
            Label tl = new Label(); tl.Dock = DockStyle.Top; tl.Height = 20; tl.Text = "Score trend of this server"; tl.Font = Ui.Bold; tl.ForeColor = Ui.Sub;
            spark = new Sparkline(); spark.Dock = DockStyle.Fill;
            cPost.Controls.Add(spark); cPost.Controls.Add(tl); cPost.Controls.Add(gauge); cPost.Controls.Add(hp);

            TableLayoutPanel kp = new TableLayoutPanel(); kp.Dock = DockStyle.Fill; kp.ColumnCount = 2; kp.RowCount = 2; kp.Margin = new Padding(6, 8, 0, 6);
            kp.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f)); kp.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f)); kp.RowStyles.Add(new RowStyle(SizeType.Percent, 50f)); kp.RowStyles.Add(new RowStyle(SizeType.Percent, 50f));
            k1 = new KpiBox(); k2 = new KpiBox(); k3 = new KpiBox(); k4 = new KpiBox();
            KpiBox[] ks = new KpiBox[] { k1, k2, k3, k4 };
            for (int i = 0; i < 4; i++) { ks[i].Dock = DockStyle.Fill; ks[i].Margin = new Padding(i % 2 == 0 ? 0 : 4, i < 2 ? 0 : 4, i % 2 == 0 ? 4 : 0, i < 2 ? 4 : 0); kp.Controls.Add(ks[i], i % 2, i / 2); }

            CardPanel cMap = Card("Category map", out lblMapHead); cMap.Margin = new Padding(0, 6, 6, 0);
            map = new CategoryMap(); map.Dock = DockStyle.Fill; map.CategoryPicked += delegate(object s, CategoryPickedEventArgs e) { ExploreCategory(e.Category.Name); };
            FlowLayoutPanel lf = new FlowLayoutPanel(); lf.Dock = DockStyle.Bottom; lf.AutoSize = true; lf.AutoSizeMode = AutoSizeMode.GrowAndShrink; lf.Padding = new Padding(0, 5, 0, 0);
            lf.Controls.Add(Chip("0%", Palette.Tint(Palette.Coral, 60), Palette.Darker(Palette.Coral, 0.8))); lf.Controls.Add(Chip("50%", Palette.Tint(Palette.Amber, 70), Palette.Darker(Palette.Amber, 0.7))); lf.Controls.Add(Chip("100%", Palette.Tint(Palette.Green, 60), Palette.Darker(Palette.Green, 0.8))); lf.Controls.Add(Chip("not reached", Palette.Tint(Palette.Slate, 80), Ui.Sub)); lf.Controls.Add(Chip("stopped here", Ui.BadBg, Ui.Bad)); lf.Controls.Add(Chip("not read", Ui.WarnBg, Ui.Warn));
            cMap.Controls.Add(map); cMap.Controls.Add(lf); cMap.Controls.Add(lblMapHead);
            grid.SetColumnSpan(cMap, 2);

            Panel rightCol = new Panel(); rightCol.Dock = DockStyle.Fill; rightCol.Margin = new Padding(6, 6, 0, 0); rightCol.AutoScroll = true;
            signals = new FlowLayoutPanel(); signals.Dock = DockStyle.Top; signals.FlowDirection = FlowDirection.TopDown; signals.WrapContents = false; signals.AutoSize = true; signals.AutoSizeMode = AutoSizeMode.GrowAndShrink; signals.Padding = new Padding(0); signals.Margin = new Padding(0);
            Label hq; CardPanel cPrio = Card("Priorities", out hq); cPrio.Margin = new Padding(0); cPrio.Dock = DockStyle.Top; cPrio.Height = 300;
            gridPrio = new DataGridView(); Ui.StyleGrid(gridPrio); gridPrio.Dock = DockStyle.Fill; gridPrio.ColumnHeadersHeight = Dpi.S(28); gridPrio.RowTemplate.Height = Dpi.S(25);
            gridPrio.Columns.Add(Ui.Col("cat", "Category", 120)); gridPrio.Columns.Add(Ui.Col("fail", "Failing", 40)); gridPrio.Columns.Add(Ui.Col("share", "Share", 40)); gridPrio.Columns.Add(Ui.Col("known", "Known", 50));
            gridPrio.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e) { if (e.RowIndex >= 0) ExploreCategory(Convert.ToString(gridPrio.Rows[e.RowIndex].Cells["cat"].Value, CultureInfo.InvariantCulture)); };
            Label pl = new WrapLabel(18); pl.Dock = DockStyle.Bottom; pl.Font = Ui.Small; pl.ForeColor = Ui.Sub; pl.Text = "Share = part of all failing checks. Known = checks with a documented target. Double-click a row to explore.";
            cPrio.Controls.Add(gridPrio); cPrio.Controls.Add(pl); cPrio.Controls.Add(hq);
            rightCol.Controls.Add(cPrio); rightCol.Controls.Add(signals);
            rightCol.Resize += delegate { foreach (Control c in signals.Controls) c.Width = CardWidth(); };

            grid.Controls.Add(cWheel, 0, 0); grid.Controls.Add(cPost, 1, 0); grid.Controls.Add(kp, 2, 0); grid.Controls.Add(cMap, 0, 1); grid.Controls.Add(rightCol, 2, 1);
            page.Controls.Add(Scroller(grid, 580, 690)); page.Controls.Add(banner);
            hero.Controls.Add(chips); hero.Controls.Add(lblDashSub); hero.Controls.Add(top); page.Controls.Add(hero);
            // As high as its lines: the chips wrap in a narrow window.
            EventHandler fit = delegate { int high = hero.Padding.Vertical; foreach (Control c in hero.Controls) if (c == top || (c == chips ? current != null : current == null)) high += c.Height; if (hero.Height != high) hero.Height = high; }; chips.SizeChanged += fit; lblDashSub.SizeChanged += fit; chips.VisibleChanged += fit; lblDashSub.VisibleChanged += fit; fit(null, null);
            return page;
        }

        void ExploreCategory(string name)
        {
            ShowPage("explore");
            if (tree == null) return;
            foreach (TreeNode n in tree.Nodes) if (n.Tag is CategoryResult && ((CategoryResult)n.Tag).Name == name) { tree.CollapseAll(); n.Expand(); tree.SelectedNode = n; n.EnsureVisible(); break; }
        }

        int CardWidth() { return Math.Max(Dpi.S(160), signals.Parent.Width - SystemInformation.VerticalScrollBarWidth - Dpi.S(6)); }
        SignalCard Signal(Color tone, string caption, string body)
        {
            SignalCard c = new SignalCard(tone, caption, body); c.Width = CardWidth(); c.Margin = Dpi.P(0, 0, 0, 6);
            return c;
        }

        void FillDashboard()
        {
            if (wheel == null) return;
            EvalRun r = current;
            signals.SuspendLayout(); signals.Controls.Clear(); chips.Controls.Clear(); gridPrio.Rows.Clear();
            if (r == null)
            {
                lblDashTitle.Text = "Posture dashboard"; lblDashSub.Text = "No server collected yet. Use the Targets page, or open saved output."; lblDashSub.Visible = true; chips.Visible = false; banner.Visible = false;
                wheel.SetData(null); wheel.Center = "No data"; wheel.Under = ""; gauge.Percent = -1; gauge.Invalidate(); spark.SetData(null); map.SetData(null);
                k1.Set("Checks passed", "-", Ui.Ink); k2.Set("Checks failing", "-", Ui.Ink); k3.Set("Categories scored", "-", Ui.Ink); k4.Set("Credential path", "-", Ui.Ink);
                signals.ResumeLayout(); return;
            }
            lblDashTitle.Text = r.Server; hero.Edge = Ui.StateColor(r.State); hero.Invalidate();
            lblDashSub.Visible = false; chips.Visible = true;
            chips.Controls.Add(Chip(r.StateText, r.State == RunState.Complete || r.State == RunState.ScoreOnly ? Ui.OkBg : (r.State == RunState.NotSupported || r.State == RunState.Partial ? Ui.WarnBg : Ui.BadBg), Ui.StateColor(r.State)));
            if (r.Product.Length > 0) chips.Controls.Add(Chip(r.Product, Ui.Tint, Ui.Action));
            if (r.Build.Length > 0) chips.Controls.Add(Chip("build " + r.Build, Ui.Tint, Ui.Action));
            if (r.InstallType.Length > 0) chips.Controls.Add(Chip(Ui.InstallText(r.InstallType), string.Equals(r.InstallType, "Server Core", StringComparison.OrdinalIgnoreCase) ? Ui.OkBg : Ui.WarnBg, string.Equals(r.InstallType, "Server Core", StringComparison.OrdinalIgnoreCase) ? Ui.Ok : Ui.Warn));
            chips.Controls.Add(Chip(r.IsDc ? "Domain controller" : (r.Host.Length == 0 ? "Saved output" : "Member server"), Ui.Ground, Ui.Sub));
            chips.Controls.Add(Chip(r.Source + " - " + r.Collected.ToString("dd MMM HH:mm", CultureInfo.InvariantCulture), Ui.Ground, Ui.Sub));

            bool bad = r.State == RunState.Stopped || r.State == RunState.Unverified || r.State == RunState.Failed;
            bool own = r.Rules.Length > 0 && r.State == RunState.Complete; banner.Visible = bad || own || r.State == RunState.NotSupported || r.State == RunState.ScoreOnly || r.State == RunState.Partial;
            banner.BackColor = bad ? Ui.BadBg : (own || r.State == RunState.ScoreOnly ? Ui.Tint : Ui.WarnBg); banner.ForeColor = bad ? Ui.Bad : (own || r.State == RunState.ScoreOnly ? Ui.Action : Ui.Warn);
            if (own) banner.Text = r.RulesNote; else
            if (r.State == RunState.Stopped) banner.Text = "The evaluation did not finish, so there is no overall score. " + r.Message;
            else if (r.State == RunState.Unverified) banner.Text = "No score is shown: the result could not be verified against the totals the tool printed. " + r.Message;
            else if (r.State == RunState.ScoreOnly) banner.Text = "Score only: these figures come from event 1000 of " + r.EventTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ". Run a full evaluation to see categories and checks.";
            else banner.Text = r.Message;

            int checks = 0; foreach (CheckResult k in r.AllChecks) checks++; bool part = r.State == RunState.Partial;
            bool show = r.HasOverall && r.State != RunState.Unverified;
            wheel.SetData(r.Categories); wheel.Center = show ? r.PercentText : (r.State == RunState.Unverified ? "Unverified" : r.State == RunState.Partial ? "Partial" : "No score"); wheel.Under = show ? r.OverallPass + " of " + r.OverallTotal : (r.State == RunState.Stopped ? "evaluation stopped" : r.State == RunState.Partial ? r.ReadChecks + " of " + checks + " read" : "");
            gauge.ShowReference = r.Rules.Length == 0; gauge.Percent = show ? r.Percent : -1; gauge.PercentText = show ? r.PercentText : ""; gauge.Invalidate();
            spark.ShowReference = r.Rules.Length == 0; spark.SetData(History.For(r.Server));
            map.SetData(r.Categories); lblMapHead.Text = "Category map" + (r.Categories.Count > 0 ? "  -  " + r.ScoredText + " scored" : "");

            int total = 0, pass = 0, fail = 0, err = 0, unsetPass = 0, known = 0;
            foreach (CategoryResult c in r.Categories) if (c.Scored) { total += c.Total; pass += c.Passed; }
            foreach (CheckResult k in r.AllChecks) { if (k.State == CheckState.Error) err++; if (k.State == CheckState.Pass && k.Current == "not set") unsetPass++; if (Catalog.Find(k.Category, k.Name).Documented) known++; }
            if (r.HasOverall) { total = r.OverallTotal; pass = r.OverallPass; }
            if (part) { total = r.ReadChecks; pass = r.ReadPass; }
            fail = total - pass;
            k1.Set(r.HasOverall ? "Checks passed" : part ? "Passed (of the checks read)" : "Passed (scored only)", total > 0 ? pass.ToString(CultureInfo.InvariantCulture) : "-", Ui.Ok);
            k2.Set(part ? "Failing / not read" : err > 0 ? "Failing / errors" : "Checks failing", total > 0 ? fail + (part ? " / " + (checks - r.ReadChecks) : err > 0 ? " / " + err : "") : "-", Ui.Bad);
            k3.Set("Categories scored", r.Categories.Count == 0 ? "-" : (r.State == RunState.Complete || part || r.Backfilled ? r.ScoredCategories + " of " + r.Categories.Count : r.ScoredCategories + " then stop"), r.Categories.Count > 0 && r.ScoredCategories < r.Categories.Count ? Ui.Bad : Ui.Ink);
            int cp = 0, ct = 0; bool cAll = true;
            foreach (string n in new string[] { "AuthenticationAndCredentials", "CredentialAndLSAProtection", "NTLMLess" }) { CategoryResult c = r.Categories.Find(delegate(CategoryResult z) { return z.Name == n; }); if (c != null && c.Scored) { cp += c.Passed; ct += c.Total; } else cAll = false; }
            k4.Set("Credential path" + (cAll ? "" : " (partial)"), ct > 0 ? cp + " of " + ct : "-", cp == 0 && ct > 0 ? Ui.Bad : Ui.Ink);

            // ---- signals ----
            DriftSignal(r);
            CheckResult blocking = Changes.BlockingCheck(r);
            if (blocking != null)
            {
                SignalCard c = Signal(Ui.Bad, "Evaluation blocked by a missing registry value",
                    blocking.Name + " was reported as \"" + blocking.Current + "\" and the tool stopped after " + r.ScoreCount + " categories." +
                    (Changes.KnownRepair(blocking) ? " Known cause: this value is missing on servers that never had a security template applied. Creating it as DWORD 0 (the value found where the run completes) lets the evaluation finish and adds one passing check." : " This is not the documented case (RecoveryConsole\\SetCommand). The value can still be created with a value you choose; verify it against Microsoft's baseline first."));
                if (r.Host.Length > 0) c.AddAction(Changes.KnownRepair(blocking) ? "Repair and evaluate again..." : "Create the value and evaluate again...", true, delegate { Repair(r, blocking); });
                else c.AddAction("Needs a live evaluation", false, delegate { ShowPage("targets"); });
                c.AddAction("Show the check", false, delegate { ExploreCategory(blocking.Category); });
                signals.Controls.Add(c);
            }
            if (r.State == RunState.Unverified) signals.Controls.Add(Signal(Ui.Bad, "Result not verified", r.Message));
            if (r.InstallType.Length > 0 && !string.Equals(r.InstallType, "Server Core", StringComparison.OrdinalIgnoreCase) && r.HasOverall && r.Rules.Length == 0)
                signals.Controls.Add(Signal(Ui.Warn, "Desktop Experience install", "From build 29706 only Server Core installs with the hardened values on (Microsoft's example: 80.59%). A Desktop Experience server starts low; the gap is configuration, not vulnerabilities."));
            if (r.Categories.Count > 0)
            {
                CategoryResult top = null; List<string> wins = new List<string>();
                foreach (CategoryResult c in r.Categories)
                {
                    if (!c.Scored) continue;
                    if (top == null || c.Total - c.Passed > top.Total - top.Passed) top = c;
                    if (c.Passed < c.Total && c.Total - c.Passed <= 3) wins.Add(c.Name + " (" + (c.Total - c.Passed) + ")");
                }
                if (top != null && top.Total - top.Passed > 0)
                {
                    SignalCard c = Signal(Palette.Indigo, "Largest gap: " + top.Name, (top.Total - top.Passed) + " of " + top.Total + " checks fail. " + (Catalog.Category(top.Name) != null ? Catalog.Category(top.Name).Covers + "." : ""));
                    string tn = top.Name; c.AddAction("Explore", true, delegate { ExploreCategory(tn); }); if (r.Rules.Length == 0) c.AddAction("Preview enabling", false, delegate { PreviewCategory(tn); });
                    signals.Controls.Add(c);
                }
                if (wins.Count > 0) signals.Controls.Add(Signal(Ui.Ok, "Quick wins: " + wins.Count + " categor" + (wins.Count == 1 ? "y" : "ies") + " within 3 checks of 100%", string.Join(", ", wins.ToArray())));
                CategoryResult ntlm = r.Categories.Find(delegate(CategoryResult z) { return z.Name == "NTLMLess"; });
                if (r.Rules.Length == 0 && ntlm != null && ntlm.Scored && ntlm.Passed == 0) signals.Controls.Add(Signal(Palette.Teal, "NTLMLess 0 of " + ntlm.Total + " is expected", "Microsoft has not hardened NTLM blocking in this preview, so this block of failures says nothing unusual about the server."));
                if (unsetPass > 0) signals.Controls.Add(Signal(Palette.Teal, unsetPass + " check(s) pass while not set", "Here 'not set' does not mean 'failed': the event log Retention values pass without a value. Read the result, not the value."));
                if (r.Rules.Length == 0 && checks > 0) signals.Controls.Add(Signal(Palette.Indigo, "Knowledge base: " + known + " of " + checks + " checks have a documented target", "For these the explorer shows impact, benefit and a test, and can apply them one by one. The rest can be enabled through the category."));
            }
            if (r.IsDc) signals.Controls.Add(Signal(Ui.Warn, "Domain controller", "Audit, user rights and account policy come from domain GPOs here. Prefer a GPO for anything you decide to enable; a local change is reverted at the next refresh."));
            if (r.Local && !part && !LocalRun.IsElevated()) signals.Controls.Add(Signal(Ui.Sub, "Not elevated", LocalRun.NoUac));
            if ((DateTime.Now - r.Collected).TotalHours > 24) signals.Controls.Add(Signal(Ui.Warn, "Stale result", "Collected " + r.Collected.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ". Evaluate again before deciding anything."));
            signals.ResumeLayout();

            // ---- priorities ----
            List<CategoryResult> prio = new List<CategoryResult>(r.Categories);
            prio.Sort(delegate(CategoryResult x, CategoryResult y) { int a = x.Scored ? x.Total - x.Passed : -1, b = y.Scored ? y.Total - y.Passed : -1; int c = b.CompareTo(a); return c != 0 ? c : x.Order.CompareTo(y.Order); });
            foreach (CategoryResult c in prio)
            {
                if (!c.Scored || c.Passed == c.Total) continue;
                int kn = 0; foreach (CheckResult k in c.Checks) if (k.State != CheckState.Pass && Rules2025.Info(r, k).Documented) kn++;
                int i = gridPrio.Rows.Add(c.Name, (c.Total - c.Passed).ToString(CultureInfo.InvariantCulture), fail > 0 ? ((c.Total - c.Passed) * 100.0 / fail).ToString("0", CultureInfo.InvariantCulture) + "%" : "-", c.Checks.Count > 0 ? kn + " of " + (c.Total - c.Passed) : "-");
                gridPrio.Rows[i].Cells["fail"].Style.ForeColor = Ui.Bad; gridPrio.Rows[i].Cells["fail"].Style.Font = Ui.Bold;
            }
        }

        // Runs a full evaluation of the same server again and replaces the result.
        void ReEvaluate(EvalRun r, Action<EvalRun> done)
        {
            if (busy) return;
            if (r == null) { MessageBox.Show(this, "Collect a server first.", Brand.Name); return; }
            if (r.Host.Length == 0) { MessageBox.Show(this, "This result is saved output. Evaluate the server on the Targets page.", Brand.Name); ShowPage("targets"); return; }
            Account a = ReadAccount();
            SetBusy(true, "Evaluating " + r.Server + " again...");
            Thread th = new Thread(delegate()
            {
                EvalRun after = null; string error = null;
                try { Target t = new Target(); t.Host = r.Host; t.IsLocal = r.Local; t.Domain = r.Domain; t.IsDc = r.IsDc; after = Collector.One(t, CollectMode.FullEvaluation, a, Log); }
                catch (Exception ex) { error = ex.Message; AppLog.Error("Collect", r.Server, ex); }
                Ui2(delegate
                {
                    SetBusy(false, error != null ? "The evaluation failed: " + error : r.Server + ": " + after.StateText + ", " + after.PercentText + " (before: " + r.PercentText + ").");
                    if (after != null) { AddRun(after); SetCurrent(after); if (done != null) done(after); }
                });
            });
            th.IsBackground = true; th.Start();
        }

        // Creates the value that blocks the evaluation, then evaluates again.
        void Repair(EvalRun r, CheckResult blocking)
        {
            if (busy) return;
            if (r.Local && !LocalRun.IsElevated()) { MessageBox.Show(this, LocalRun.NoUac, Brand.Name); return; }
            string data = "0";
            if (!Changes.KnownRepair(blocking))
            {
                data = Prompt("Create the missing value", "HKLM\\" + blocking.Name + "\r\n\r\nThis case is not documented. Type the DWORD value to create (check Microsoft's security baseline first):", "0");
                if (data == null) return;
                try { Reg.ParseDword(data); } catch { MessageBox.Show(this, "Not a number.", Brand.Name); return; }
            }
            if (!ConfirmChange(r, "Create the missing registry value", "HKLM\\" + blocking.Name + " = DWORD " + data, 1)) return;
            Account a = ReadAccount();
            SetBusy(true, "Repairing " + r.Server + "...");
            Thread th = new Thread(delegate()
            {
                Receipt rc = null; string error = null;
                try { rc = Changes.ApplyRegistry(r, a, blocking.Name, "DWORD", data, "repair of the blocking value"); }
                catch (Exception ex) { error = ex.Message; AppLog.Error("Change", "Repair on " + r.Server, ex); }
                Ui2(delegate
                {
                    SetBusy(false, error != null ? "The repair failed: " + error : "Value created (" + rc.After + "). Evaluating again...");
                    if (error != null) { MessageBox.Show(this, "The value could not be created: " + error, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
                    ReEvaluate(r, delegate(EvalRun after)
                    {
                        string msg = after.State == RunState.Complete
                            ? "The evaluation now completes: " + after.PercentText + " (" + after.OverallPass + " of " + after.OverallTotal + "). Before the repair it stopped after " + r.ScoreCount + " categories."
                            : "The value was created, but the evaluation is still " + after.StateText + ". " + after.Message;
                        MessageBox.Show(this, msg + "\r\n\r\nThe change is in ADHardenCheck_changes.log and can be reverted on the explorer page.", Brand.Name, MessageBoxButtons.OK, after.State == RunState.Complete ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    });
                });
            });
            th.IsBackground = true; th.Start();
        }

        string Prompt(string title, string text, string value)
        {
            using (Form d = new Form())
            {
                d.Text = Brand.Name + " - " + title; d.FormBorderStyle = FormBorderStyle.FixedDialog; d.MaximizeBox = false; d.MinimizeBox = false; d.StartPosition = FormStartPosition.CenterParent; d.ClientSize = new Size(520, 190); d.Font = Ui.Base; d.BackColor = Color.White;
                Label l = new Label(); l.Text = text; l.SetBounds(16, 14, 488, 96); l.UseMnemonic = false;
                TextBox t = new TextBox(); t.Text = value; t.SetBounds(16, 114, 300, 23);
                Button ok = Ui.MakeButton("OK", true); ok.SetBounds(336, 150, 80, 30); ok.DialogResult = DialogResult.OK;
                Button no = Ui.MakeButton("Cancel", false); no.SetBounds(424, 150, 80, 30); no.DialogResult = DialogResult.Cancel;
                d.Controls.Add(l); d.Controls.Add(t); d.Controls.Add(ok); d.Controls.Add(no); d.AcceptButton = ok; d.CancelButton = no; Dpi.Fit(d);
                return d.ShowDialog(this) == DialogResult.OK ? t.Text.Trim() : null;
            }
        }

        void PreviewCategory(string name)
        {
            ShowPage("harden");
            syncing = true;
            foreach (DataGridViewRow row in gridHard.Rows) { CategoryResult c = row.Tag as CategoryResult; row.Cells["on"].Value = c != null && c.Name == name; }
            syncing = false; UpdateProjection(); WhatIfLocal();
        }
    }
}
