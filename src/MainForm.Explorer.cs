// ADInternals HardenCheck - explore and customise: every category, every check, target, impact, test, apply, revert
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
        ComboBox cmbExp, cmbTargetType; TreeView tree; TextBox txtExpSearch, txtExpOverview, txtTarget, txtTestCmd, txtExpOut; Label lblExp, lblExpTitle, lblMethod, lblTargetInfo; FlowLayoutPanel chipsExp; TabControl tabsExp;
        Button btnApplyOne, btnRevertOne, btnReadNow, btnRunTest; bool treeSync;
        readonly Dictionary<string, string> customTargets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        static string Key(CheckResult k) { return k.Category + "|" + k.Name; }

        Control BuildExplorer()
        {
            Panel page = new Panel();
            Label title = Title("Explore and customise", "", out lblExp);

            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            FlowLayoutPanel f2 = new FlowLayoutPanel(); Ui.Bar(f2);
            cmbExp = new ComboBox(); cmbExp.DropDownStyle = ComboBoxStyle.DropDownList; cmbExp.Width = 220; cmbExp.Margin = new Padding(3, 4, 3, 0);
            cmbExp.SelectedIndexChanged += delegate { if (!syncing && cmbExp.SelectedIndex >= 0) SetCurrent(runs[cmbExp.SelectedIndex]); };
            txtExpSearch = new TextBox(); txtExpSearch.Width = 200; txtExpSearch.Margin = new Padding(3, 5, 3, 0); txtExpSearch.TextChanged += delegate { FillExplorer(); };
            Button exp = Ui.MakeButton("Expand all", false); exp.Width = 90; exp.Click += delegate { tree.ExpandAll(); };
            Button col = Ui.MakeButton("Collapse", false); col.Width = 80; col.Click += delegate { tree.CollapseAll(); };
            Button tick = Ui.MakeButton("Tick failing", false); tick.Width = 95; tick.Click += delegate { TickFailing(); };
            Button untick = Ui.MakeButton("Untick all", false); untick.Width = 85; untick.Click += delegate { SetAllChecked(false); };
            Button save = Ui.MakeButton("Save profile...", false); save.Width = 110; save.Click += delegate { SaveProfile(); };
            Button load = Ui.MakeButton("Load profile...", false); load.Width = 110; load.Click += delegate { LoadProfile(); };
            Button prev = Ui.MakeButton("Preview ticked", false); prev.Width = 115; prev.Click += delegate { PreviewChecks(TickedChecks()); };
            Button apply = Ui.MakeButton("Apply ticked...", true); apply.Width = 115; apply.Click += delegate { ApplyChecks(TickedChecks()); };
            Button revert = Ui.MakeButton("Revert last change", false); revert.Width = 140; revert.Click += delegate { RevertLast(); };
            f.Controls.Add(FlowLabel("Server")); f.Controls.Add(cmbExp); f.Controls.Add(FlowLabel("Find")); f.Controls.Add(txtExpSearch); f.Controls.Add(exp); f.Controls.Add(col); f.Controls.Add(tick); f.Controls.Add(untick);
            f2.Controls.Add(prev); f2.Controls.Add(apply); f2.Controls.Add(revert); Button all = Ui.MakeButton("Revert all...", false); all.Width = 95; all.Click += delegate { RevertAll(); }; f2.Controls.Add(all); f2.Controls.Add(save); f2.Controls.Add(load);

            SplitContainer sp = new SplitContainer(); sp.Dock = DockStyle.Fill; sp.SplitterWidth = 8; sp.BackColor = Ui.Ground;
            tree = new TreeView(); tree.Dock = DockStyle.Fill; tree.CheckBoxes = true; tree.HideSelection = false; tree.ShowLines = false; tree.ItemHeight = Dpi.S(23); tree.BorderStyle = BorderStyle.None; tree.Font = Ui.Bold; tree.FullRowSelect = true;
            tree.AfterCheck += delegate(object s, TreeViewEventArgs e)
            {
                if (treeSync) return; treeSync = true;
                try { if (e.Node.Tag is CategoryResult) foreach (TreeNode ch in e.Node.Nodes) ch.Checked = e.Node.Checked; } finally { treeSync = false; }
                CountTicked();
            };
            tree.AfterSelect += delegate { FillDetail(); };
            sp.Panel1.Controls.Add(Ui.Frame(tree));

            Panel det = new Panel(); det.Dock = DockStyle.Fill; det.BackColor = Color.White; det.Padding = new Padding(12, 8, 12, 8);
            Panel dh = new Panel(); dh.Dock = DockStyle.Top; dh.Height = 56;
            lblExpTitle = new Label(); lblExpTitle.Font = Ui.H2; lblExpTitle.AutoSize = false; lblExpTitle.Dock = DockStyle.Top; lblExpTitle.Height = 24; lblExpTitle.Text = "Select a category or a check"; lblExpTitle.UseMnemonic = false; lblExpTitle.AutoEllipsis = true;
            chipsExp = new FlowLayoutPanel(); chipsExp.Dock = DockStyle.Fill; chipsExp.WrapContents = true; chipsExp.Padding = new Padding(0, 2, 0, 0);
            dh.Controls.Add(chipsExp); dh.Controls.Add(lblExpTitle);

            tabsExp = new TabControl(); tabsExp.Dock = DockStyle.Fill;
            TabPage t1 = new TabPage("Overview"), t2 = new TabPage("Target and apply"), t3 = new TabPage("Test");
            txtExpOverview = new TextBox(); txtExpOverview.Multiline = true; txtExpOverview.ReadOnly = true; txtExpOverview.BorderStyle = BorderStyle.None; txtExpOverview.BackColor = Color.White; txtExpOverview.Dock = DockStyle.Fill; txtExpOverview.ScrollBars = ScrollBars.Vertical; t1.Controls.Add(txtExpOverview); t1.Padding = new Padding(8);

            Panel tp = new Panel(); tp.Dock = DockStyle.Fill; tp.Padding = new Padding(8);
            lblTargetInfo = new WrapLabel(40); lblTargetInfo.Dock = DockStyle.Top; lblTargetInfo.ForeColor = Ui.Sub; lblTargetInfo.UseMnemonic = false;
            FlowLayoutPanel tf = new FlowLayoutPanel(); Ui.Bar(tf);
            txtTarget = new TextBox(); txtTarget.Width = 300; txtTarget.Margin = new Padding(0, 5, 6, 0); txtTarget.TextChanged += delegate { RememberCustom(); };
            cmbTargetType = new ComboBox(); cmbTargetType.DropDownStyle = ComboBoxStyle.DropDownList; cmbTargetType.Width = 90; cmbTargetType.Items.AddRange(new object[] { "DWORD", "SZ", "MULTI" }); cmbTargetType.Margin = new Padding(0, 4, 0, 0);
            tf.Controls.Add(FlowLabel("Value to apply")); tf.Controls.Add(txtTarget); tf.Controls.Add(cmbTargetType);
            lblMethod = new WrapLabel(58); lblMethod.Dock = DockStyle.Top; lblMethod.UseMnemonic = false;
            FlowLayoutPanel tb = new FlowLayoutPanel(); Ui.Bar(tb);
            btnApplyOne = Ui.MakeButton("Apply this check...", true); btnApplyOne.Width = 150; btnApplyOne.Click += delegate { CheckResult k = SelectedCheck(); if (k != null) ApplyChecks(new List<CheckResult>(new CheckResult[] { k })); };
            btnRevertOne = Ui.MakeButton("Revert this check", false); btnRevertOne.Width = 140; btnRevertOne.Click += delegate { RevertCheck(SelectedCheck()); };
            Button copy = Ui.MakeButton("Copy command", false); copy.Width = 120; copy.Click += delegate { CheckResult k = SelectedCheck(); if (k != null) { Clipboard.SetText(ApplyCommand(k)); Say("Command copied."); } };
            tb.Controls.Add(btnApplyOne); tb.Controls.Add(btnRevertOne); tb.Controls.Add(copy);
            Label note = new Label(); note.Dock = DockStyle.Fill; note.ForeColor = Ui.Sub; note.UseMnemonic = false;
            note.Text = "Applying one check writes exactly that value, nothing else. The value before the change is kept in ADHardenCheck_changes.log and can be reverted. A value set by Group Policy is overwritten again at the next refresh: put it in the GPO instead.";
            tp.Controls.Add(note); tp.Controls.Add(tb); tp.Controls.Add(lblMethod); tp.Controls.Add(tf); tp.Controls.Add(lblTargetInfo);
            t2.Controls.Add(tp);

            Panel tt = new Panel(); tt.Dock = DockStyle.Fill; tt.Padding = new Padding(8);
            FlowLayoutPanel tb2 = new FlowLayoutPanel(); Ui.Bar(tb2);
            btnReadNow = Ui.MakeButton("Read the value now", false); btnReadNow.Width = 150; btnReadNow.Click += delegate { ReadNow(SelectedCheck()); };
            btnRunTest = Ui.MakeButton("Run the test command", true); btnRunTest.Width = 165; btnRunTest.Click += delegate { RunTest(SelectedCheck()); };
            Button re = Ui.MakeButton("Evaluate the server again", false); re.Width = 175; re.Click += delegate { ReEvaluate(current, null); };
            tb2.Controls.Add(btnReadNow); tb2.Controls.Add(btnRunTest); tb2.Controls.Add(re);
            Label tl = new Label(); tl.Dock = DockStyle.Top; tl.Height = 20; tl.Text = "Test command (PowerShell, runs on the selected server; editable):"; tl.ForeColor = Ui.Sub;
            txtTestCmd = new TextBox(); txtTestCmd.Dock = DockStyle.Top; txtTestCmd.Multiline = true; txtTestCmd.Height = 60; txtTestCmd.ScrollBars = ScrollBars.Vertical; txtTestCmd.Font = Ui.Mono;
            Label tn = new Label(); tn.Dock = DockStyle.Fill; tn.ForeColor = Ui.Sub; tn.UseMnemonic = false;
            tn.Text = "Three ways to test: read the registry value or audit setting as it is now; run the behaviour test the knowledge base suggests; or evaluate the whole server again and compare the check in the result.";
            tt.Controls.Add(tn); tt.Controls.Add(txtTestCmd); tt.Controls.Add(tl); tt.Controls.Add(tb2);
            t3.Controls.Add(tt);
            tabsExp.TabPages.Add(t1); tabsExp.TabPages.Add(t2); tabsExp.TabPages.Add(t3);

            Panel outP = new Panel(); outP.Dock = DockStyle.Bottom; outP.Height = 170; outP.Padding = new Padding(0, 6, 0, 0);
            Label ol = new Label(); ol.Dock = DockStyle.Top; ol.Height = 18; ol.Text = "Output"; ol.Font = Ui.Bold; ol.ForeColor = Ui.Sub;
            txtExpOut = new TextBox(); txtExpOut.Multiline = true; txtExpOut.ReadOnly = true; txtExpOut.ScrollBars = ScrollBars.Vertical; txtExpOut.Dock = DockStyle.Fill; txtExpOut.BackColor = Ui.Ground; txtExpOut.Font = Ui.Mono;
            outP.Controls.Add(txtExpOut); outP.Controls.Add(ol);

            det.Resize += delegate { outP.Height = Math.Max(Dpi.S(80), Math.Min(Dpi.S(170), det.Height * 3 / 10)); };      // the description comes first in a low window
            det.Controls.Add(tabsExp); det.Controls.Add(outP); det.Controls.Add(dh);
            sp.Panel2.Controls.Add(det);
            EventHandler place = delegate { try { if (sp.Width > 700) sp.SplitterDistance = (int)(sp.Width * 0.46); } catch { } };
            sp.SizeChanged += place; page.VisibleChanged += place; page.VisibleChanged += delegate { if (page.Visible) ShowTreeTop(); };
            page.Controls.Add(sp); page.Controls.Add(f2); page.Controls.Add(f); page.Controls.Add(lblExp); page.Controls.Add(title);
            return page;
        }

        // ---------------------------------------------------------------- tree
        // A hidden tree keeps no scroll position, so the list is moved to its start when the page is shown.
        bool treeTop; void ShowTreeTop() { if (treeTop && tree.Visible && tree.IsHandleCreated && tree.Nodes.Count > 0) { treeTop = false; BeginInvoke(new MethodInvoker(delegate { if (tree.Nodes.Count > 0) tree.TopNode = tree.Nodes[0]; })); } }
        void FillExplorer()
        {
            if (tree == null) return;
            EvalRun r = current; string q = txtExpSearch.Text.Trim();
            string selected = tree.SelectedNode != null && tree.SelectedNode.Tag is CheckResult ? Key((CheckResult)tree.SelectedNode.Tag) : null; string selectedCat = tree.SelectedNode != null && tree.SelectedNode.Tag is CategoryResult ? ((CategoryResult)tree.SelectedNode.Tag).Name : null;
            treeSync = true; tree.BeginUpdate(); tree.Nodes.Clear();
            if (r != null)
                foreach (CategoryResult c in r.Categories)
                {
                    CategoryInfo ci = Catalog.Category(c.Name);
                    TreeNode n = new TreeNode(c.Name + "    " + (c.Scored ? c.Passed + " / " + c.Total + "    " + c.PercentText : (c.Unread > 0 ? c.NoScoreText : c.Reached ? "stopped here" : "not reached")) + (ci != null ? "    -  " + ci.Covers : ""));
                    n.Tag = c; n.ForeColor = c.Scored ? (c.Passed == c.Total ? Ui.Ok : Ui.Ink) : Ui.NoScoreColor(c); n.NodeFont = Ui.Bold;
                    int shown = 0;
                    foreach (CheckResult k in c.Checks)
                    {
                        CheckInfo info = Rules2025.Info(current, k);
                        Rule own = RuleOf(k); string target = own != null && !customTargets.ContainsKey(Key(k)) ? own.Expected : TargetFor(k, info);
                        if (q.Length > 0 && k.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && info.Title.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && c.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                        TreeNode ch = new TreeNode((k.State == CheckState.Pass ? "PASS   " : (k.State == CheckState.Fail ? "FAIL   " : k.State == CheckState.NotRead ? "NOT READ   " : "ERROR  ")) + (info.Title != k.Name && info.Documented ? info.Title + "   [" + Short(k.Name) + "]" : k.Name) + "    current: " + k.Current + (target.Length > 0 ? "    target: " + target : ""));
                        ch.Tag = k; ch.NodeFont = Ui.Base; ch.ForeColor = k.State == CheckState.Pass ? Ui.Ok : (k.State == CheckState.Fail ? Ui.Bad : Ui.Warn);
                        n.Nodes.Add(ch); shown++;
                        if (selected != null && Key(k) == selected) tree.SelectedNode = ch;
                    }
                    if (q.Length > 0 && shown == 0 && c.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    tree.Nodes.Add(n);
                    if (q.Length > 0) n.Expand();
                    if (selectedCat == c.Name) tree.SelectedNode = n;
                }
            // Something to read from the start: the first category with a gap.
            bool first = tree.SelectedNode == null && tree.Nodes.Count > 0;
            if (first) { tree.SelectedNode = tree.Nodes[0]; foreach (TreeNode n in tree.Nodes) { CategoryResult c = (CategoryResult)n.Tag; if (c.Passed < c.Total) { tree.SelectedNode = n; break; } } }
            tree.EndUpdate(); treeSync = false; if (first) treeTop = true; ShowTreeTop();
            if (r == null) lblExp.Text = "No server evaluated yet. Run a full evaluation on the Targets page, or open saved output.";
            else if (!r.HasChecks) lblExp.Text = r.Server + " - this result has no per-check data (" + r.Source + "). Run a full evaluation.";
            else lblExp.Text = r.Server + " - expand a category to see its checks; tick the ones to enable, adjust the value, preview, apply, test. " + Catalog.Count + " checks are in the knowledge base.";
            CountTicked(); FillDetail();
        }
        static string Short(string name) { int i = name.LastIndexOf('\\'); return i > 0 && name.Length > 48 ? "..." + name.Substring(Math.Max(0, name.LastIndexOf('\\', i - 1))) : name; }
        Rule RuleOf(CheckResult k) { return k != null && current != null && current.Rules.Length > 0 ? Rules2025.Find(k.Category, k.Name) : null; }
        string TargetFor(CheckResult k, CheckInfo info) { string c; return customTargets.TryGetValue(Key(k), out c) ? c : info.Target; }

        void CountTicked() { int n = TickedChecks().Count; if (n > 0) lblExp.Text = n + " check(s) ticked. " + lblExp.Text.Substring(lblExp.Text.IndexOf(" - ") > 0 ? 0 : 0); }
        List<CheckResult> TickedChecks()
        {
            List<CheckResult> l = new List<CheckResult>();
            foreach (TreeNode n in tree.Nodes) foreach (TreeNode ch in n.Nodes) if (ch.Checked && ch.Tag is CheckResult) l.Add((CheckResult)ch.Tag);
            return l;
        }
        void SetAllChecked(bool on) { treeSync = true; foreach (TreeNode n in tree.Nodes) { n.Checked = on; foreach (TreeNode ch in n.Nodes) ch.Checked = on; } treeSync = false; CountTicked(); }
        void TickFailing()
        {
            TreeNode scope = tree.SelectedNode; if (scope != null && scope.Tag is CheckResult) scope = scope.Parent;
            treeSync = true;
            foreach (TreeNode n in tree.Nodes)
            {
                if (scope != null && n != scope) continue;
                bool any = false;
                foreach (TreeNode ch in n.Nodes) { CheckResult k = ch.Tag as CheckResult; Rule u = RuleOf(k); bool on = k != null && k.State != CheckState.Pass && k.State != CheckState.NotRead && (u == null || !u.Unconfirmed && !u.Locked) && TargetFor(k, Rules2025.Info(current, k)).Length > 0; ch.Checked = on; any |= on; }
                n.Checked = any; if (any) n.Expand();
            }
            treeSync = false; CountTicked();
            string left = current != null && current.Rules.Length > 0 ? " Firewall, account policy and settings that are not confirmed for 2025 are left out." : "";
            Say((scope != null ? "Failing checks with a known target ticked in " + ((CategoryResult)scope.Tag).Name + "." : "Failing checks with a known target ticked in every category.") + left);
        }

        CheckResult SelectedCheck() { return tree.SelectedNode == null ? null : tree.SelectedNode.Tag as CheckResult; }

        // ---------------------------------------------------------------- detail
        void FillDetail()
        {
            chipsExp.Controls.Clear();
            TreeNode n = tree.SelectedNode;
            if (n == null) { lblExpTitle.Text = "Select a category or a check"; txtExpOverview.Text = ""; lblTargetInfo.Text = ""; lblMethod.Text = ""; txtTarget.Text = ""; txtTestCmd.Text = ""; return; }
            EvalRun r = current;
            if (n.Tag is CategoryResult)
            {
                CategoryResult c = (CategoryResult)n.Tag; CategoryInfo ci = Catalog.Category(c.Name);
                lblExpTitle.Text = c.Name;
                chipsExp.Controls.Add(Chip(c.Scored ? c.Passed + " / " + c.Total + "  " + c.PercentText : (c.Unread > 0 ? c.NoScoreText : c.Reached ? "Stopped here" : "Not reached"), c.Scored ? Ui.Tint : c.Unread > 0 ? Ui.WarnBg : Ui.BadBg, c.Scored ? Ui.Action : c.Unread > 0 ? Ui.Warn : Ui.Bad));
                chipsExp.Controls.Add(Chip("selector: " + (ci != null ? ci.Selector : Harden.DefaultSelector(c.Name)), Ui.Ground, Ui.Sub));
                int kn = 0; foreach (CheckResult k in c.Checks) if (Rules2025.Info(current, k).Documented) kn++;
                chipsExp.Controls.Add(Chip(kn + " of " + c.Checks.Count + " targets known", Ui.Ground, Ui.Sub));
                StringBuilder b = new StringBuilder();
                if (ci != null)
                {
                    b.AppendLine("WHAT IT COVERS"); b.AppendLine(ci.Covers); b.AppendLine();
                    b.AppendLine("IMPACT IF THE WHOLE CATEGORY IS ENABLED"); b.AppendLine(ci.Impact); b.AppendLine();
                    b.AppendLine("BENEFIT"); b.AppendLine(ci.Benefit); b.AppendLine();
                    b.AppendLine("HOW TO TEST"); b.AppendLine(ci.Test); b.AppendLine();
                    if (ci.DcNote.Length > 0) { b.AppendLine("ON A DOMAIN CONTROLLER"); b.AppendLine(ci.DcNote); b.AppendLine(); }
                }
                b.AppendLine("CHECKS"); foreach (CheckResult k in c.Checks) b.AppendLine("  " + k.StateText.ToUpperInvariant().PadRight(c.Unread > 0 ? 8 : 5) + "  " + k.Name + "  (" + k.Current + ")");
                txtExpOverview.Text = b.ToString();
                lblTargetInfo.Text = r != null && r.Rules.Length > 0 ? "Tick the category to choose all its checks. Then use Preview ticked and Apply ticked." : "Whole category: " + Const.ToolName + " -ap " + (ci != null ? ci.Selector : Harden.DefaultSelector(c.Name)) + " on the Harden page. Here: tick the checks below and apply only those.";
                lblMethod.Text = ""; txtTarget.Text = ""; txtTestCmd.Text = ci != null ? ci.Test : "";
                btnApplyOne.Enabled = false; btnRevertOne.Enabled = false; btnReadNow.Enabled = false; btnRunTest.Enabled = current != null && current.Host.Length > 0 && ci != null && IsCommand(ci.Test);
                return;
            }
            CheckResult ck = (CheckResult)n.Tag; CheckInfo info = Rules2025.Info(current, ck);
            lblExpTitle.Text = info.Documented && info.Title != ck.Name ? info.Title : ck.Name;
            chipsExp.Controls.Add(Chip(ck.StateText, ck.State == CheckState.Pass ? Ui.OkBg : ck.State == CheckState.NotRead ? Ui.WarnBg : Ui.BadBg, Ui.CheckColor(ck.State)));
            chipsExp.Controls.Add(Chip(ck.Category, Ui.Tint, Ui.Action));
            chipsExp.Controls.Add(Chip(info.Kind.ToString(), Ui.Ground, Ui.Sub));
            Rule own = RuleOf(ck);
            if (own != null) chipsExp.Controls.Add(Chip(own.Unconfirmed ? "not confirmed for 2025" : "HardenCheck rule", own.Unconfirmed ? Ui.WarnBg : Ui.OkBg, own.Unconfirmed ? Ui.Warn : Ui.Ok));
            else chipsExp.Controls.Add(Chip(info.Documented ? "target: " + info.Source : "target unknown", info.Documented ? Ui.OkBg : Ui.WarnBg, info.Documented ? Ui.Ok : Ui.Warn));
            StringBuilder o = new StringBuilder();
            o.AppendLine("CHECK"); o.AppendLine(ck.Name); o.AppendLine();
            if (own != null) { o.AppendLine("EXPECTED ON WINDOWS SERVER 2025"); o.AppendLine(own.Expected + (own.Unconfirmed ? "  -  there is no proof that 2025 uses this setting" : "")); o.AppendLine(); }
            o.AppendLine("RESULT IN THE LAST EVALUATION"); o.AppendLine(ck.StateText + "  -  current value: " + ck.Current + "  -  bitmask after this line: 0x" + ck.Mask.ToString("X", CultureInfo.InvariantCulture)); o.AppendLine();
            o.AppendLine("IMPACT IF ENABLED"); o.AppendLine(info.Impact.Length > 0 ? info.Impact : "(no note)"); o.AppendLine();
            o.AppendLine("BENEFIT"); o.AppendLine(info.Benefit.Length > 0 ? info.Benefit : "(no note)"); o.AppendLine();
            o.AppendLine("RISK AND SIDE EFFECTS"); o.AppendLine(info.Risk.Length > 0 ? info.Risk : "(none known)"); o.AppendLine();
            if (info.DcNote.Length > 0) { o.AppendLine("NOTE" + (r != null && r.IsDc ? " (THIS IS A DOMAIN CONTROLLER)" : "")); o.AppendLine(info.DcNote); o.AppendLine(); }
            if (own == null) o.AppendLine("SOURCE OF THE TARGET"); if (own == null) o.AppendLine(info.Documented ? info.Source + ". Microsoft has not published the 2028 table; verify in a lab." : "The hardened value is not known here. Enable it through the category (-ap " + Harden.DefaultSelector(ck.Category) + "), or type a value after checking Microsoft's baseline.");
            txtExpOverview.Text = o.ToString();

            string cust; bool hasCustom = customTargets.TryGetValue(Key(ck), out cust);
            syncing = true; txtTarget.Text = hasCustom ? cust : info.Target; syncing = false;
            cmbTargetType.Enabled = info.Kind == CheckKind.Registry; cmbTargetType.SelectedItem = info.ValueType == "SZ" || info.ValueType == "MULTI" ? info.ValueType : "DWORD";
            lblTargetInfo.Text = (info.Documented ? "Hardened target: " + info.Target + (hasCustom ? "   (your value: " + cust + ")" : "") : "No documented target. Type the value to apply; leave it empty to skip this check.") + "\r\nCurrent: " + ck.Current;
            lblMethod.Text = own != null && own.Reason.Length > 0 && (own.Locked || !hasCustom) ? own.Reason : "Method: " + MethodText(ck, info);
            if (own != null) lblTargetInfo.Text = "Expected: " + own.Expected + (hasCustom ? "   (your value: " + cust + ")" : "") + "\r\nCurrent: " + ck.Current;
            bool canApply = ck.State != CheckState.NotRead && (own == null || !own.Locked) && r != null && r.Host.Length > 0 && (info.Kind == CheckKind.Registry || info.Kind == CheckKind.Audit || info.Kind == CheckKind.UserRight);
            btnApplyOne.Enabled = canApply; btnRevertOne.Enabled = LastReceipt(ck) != null; btnReadNow.Enabled = r != null && r.Host.Length > 0 && (info.Kind == CheckKind.Registry || info.Kind == CheckKind.Audit);
            txtTestCmd.Text = IsCommand(info.Test) ? info.Test : ReadCommand(ck, info);
            btnRunTest.Enabled = r != null && r.Host.Length > 0 && txtTestCmd.Text.Length > 0;
        }
        // A test note is a command when it starts with a cmdlet or a well-known tool.
        static bool IsCommand(string t)
        {
            t = (t ?? "").Trim(); if (t.Length == 0) return false;
            foreach (string p in new string[] { "Get-", "Resolve-", "auditpol", "secedit", "net accounts", "winrm", "nltest", "ipconfig", "qwinsta", "cmdkey", "gpresult", "Select-" }) if (t.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        void RememberCustom()
        {
            if (syncing) return; CheckResult k = SelectedCheck(); if (k == null) return;
            CheckInfo info = Rules2025.Info(current, k); string v = txtTarget.Text.Trim();
            if (v == info.Target) customTargets.Remove(Key(k)); else customTargets[Key(k)] = v;
        }
        static string ReadCommand(CheckResult k, CheckInfo info)
        {
            if (info.Kind == CheckKind.Audit) return "auditpol /get /subcategory:\"" + k.Name + "\"";
            if (info.Kind == CheckKind.Registry && k.Name.IndexOf('\\') > 0) { string key, val; Reg.Split(k.Name, out key, out val); return "Get-ItemProperty 'HKLM:\\" + key + "' -Name '" + val + "' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty '" + val + "'"; }
            if (info.Kind == CheckKind.UserRight) return "secedit /export /areas USER_RIGHTS /cfg $env:TEMP\\ur.inf | Out-Null; Select-String '" + k.Name + "' $env:TEMP\\ur.inf";
            if (info.Kind == CheckKind.Sam) return "net accounts";
            return "";
        }
        string MethodText(CheckResult k, CheckInfo info)
        {
            switch (info.Kind)
            {
                case CheckKind.Registry: { string key, val; Reg.Split(k.Name, out key, out val); return "registry value HKLM\\" + key + " \\ " + val + " is written directly (" + (current != null && current.Local ? "local registry" : "StdRegProv over WMI") + "). Type: " + cmbTargetType.SelectedItem + "."; }
                case CheckKind.Audit: return "auditpol /set /subcategory:\"" + k.Name + "\" with the success and failure flags of the target. The previous setting is read first and kept for revert.";
                case CheckKind.UserRight: return "secedit /configure with an INF that sets " + k.Name + " to the listed members (by SID). The whole list is replaced." + (current != null && current.IsDc ? " On this DC the Default Domain Controllers Policy will set it back at the next refresh: change the GPO instead." : "");
                case CheckKind.Sam: return "not applied by the app: account policy on a DC is the domain policy. Set it in the Default Domain Policy (Computer Configuration > Windows Settings > Security Settings > Account Policies) or a PSO, or use the category on the Harden page.";
                default: return "unknown check type: enable it through the category on the Harden page.";
            }
        }
        string ApplyCommand(CheckResult k)
        {
            CheckInfo info = Rules2025.Info(current, k); string target = TargetFor(k, info); Rule u = RuleOf(k); if (u != null && u.Locked) return u.Reason;
            switch (info.Kind)
            {
                case CheckKind.Registry: { string key, val; Reg.Split(k.Name, out key, out val); string t = Convert.ToString(cmbTargetType.SelectedItem); return "reg add \"HKLM\\" + key + "\" /v \"" + val + "\" /t " + (t == "SZ" ? "REG_SZ" : (t == "MULTI" ? "REG_MULTI_SZ" : "REG_DWORD")) + " /d \"" + target + "\" /f"; }
                case CheckKind.Audit: return "auditpol /set /subcategory:\"" + k.Name + "\" /success:" + (target.IndexOf("Success", StringComparison.OrdinalIgnoreCase) >= 0 ? "enable" : "disable") + " /failure:" + (target.IndexOf("Failure", StringComparison.OrdinalIgnoreCase) >= 0 ? "enable" : "disable");
                case CheckKind.UserRight: return Changes.UserRightInf(k.Name, target);
                default: return Const.ToolName + " -ap " + Harden.DefaultSelector(k.Category) + "   (whole category; no per-check command exists for this type)";
            }
        }

        // ---------------------------------------------------------------- preview, apply, revert
        sealed class PlanItem { public CheckResult Check; public CheckInfo Info; public string Target; public string Type; public string Skip = ""; }
        List<PlanItem> Plan(List<CheckResult> list)
        {
            List<PlanItem> plan = new List<PlanItem>();
            foreach (CheckResult k in list)
            {
                PlanItem p = new PlanItem(); p.Check = k; p.Info = Rules2025.Info(current, k); p.Target = TargetFor(k, p.Info);
                p.Type = p.Info.ValueType == "SZ" || p.Info.ValueType == "MULTI" ? p.Info.ValueType : "DWORD";
                if (SelectedCheck() == k && cmbTargetType.SelectedItem != null) p.Type = Convert.ToString(cmbTargetType.SelectedItem);
                Rule u = RuleOf(k); if (u != null && u.Locked) p.Skip = u.Reason;
                else if (k.State == CheckState.NotRead) p.Skip = "the value now could not be read, so a change could not be undone";
                else if (p.Target.Length == 0) p.Skip = u != null && u.Reason.Length > 0 ? u.Reason : "no target value";
                else if (p.Info.Kind == CheckKind.Sam) p.Skip = "domain account policy: set it in the Default Domain Policy";
                else if (p.Info.Kind == CheckKind.Unknown) p.Skip = "unknown check type: use the category";
                else if (k.State == CheckState.Pass && !customTargets.ContainsKey(Key(k))) p.Skip = "already passing";
                plan.Add(p);
            }
            return plan;
        }
        void PreviewChecks(List<CheckResult> list)
        {
            if (list.Count == 0) { MessageBox.Show(this, "Tick at least one check first.", Brand.Name); return; }
            EvalRun r = current; List<PlanItem> plan = Plan(list);
            int doable = 0; foreach (PlanItem p in plan) if (p.Skip.Length == 0) doable++;
            int now = r.HasOverall ? r.OverallPass : r.PartialPass, total = r.HasOverall ? r.OverallTotal : r.PartialTotal;
            StringBuilder b = new StringBuilder();
            b.AppendLine("PREVIEW for " + r.Server + ": " + list.Count + " check(s) ticked, " + doable + " would be applied one by one. Nothing has been changed.");
            if (r.State == RunState.Partial) b.AppendLine("No score, this is a partial result. Of the " + r.ReadChecks + " checks that could be read, " + r.ReadPass + " pass now, and up to " + (r.ReadPass + doable) + " if every applied check then passes.");
            else b.AppendLine("Score now " + EvalRun.Truncated(now, total) + " (" + now + " / " + total + ")  ->  up to " + EvalRun.Truncated(now + doable, total) + " (" + (now + doable) + " / " + total + ") if every applied check then passes. This is an upper bound.");
            b.AppendLine();
            foreach (PlanItem p in plan)
            {
                b.AppendLine((p.Skip.Length > 0 ? "SKIP   " : "APPLY  ") + p.Check.Category + "  |  " + p.Check.Name);
                b.AppendLine("       current: " + p.Check.Current + "   ->   target: " + (p.Target.Length > 0 ? p.Target : "(none)") + (p.Skip.Length > 0 ? "   (" + p.Skip + ")" : "   via " + p.Info.Kind));
                if (p.Skip.Length == 0 && RuleOf(p.Check) != null && RuleOf(p.Check).Unconfirmed) b.AppendLine("       note:   there is no proof that Windows Server 2025 uses this setting");
                if (p.Skip.Length == 0) { if (p.Info.Impact.Length > 0) b.AppendLine("       impact: " + p.Info.Impact); if (p.Info.Risk.Length > 0) b.AppendLine("       risk:   " + p.Info.Risk); }
            }
            txtExpOut.Text = b.ToString(); Say("Preview written for " + list.Count + " check(s).");
        }
        void ApplyChecks(List<CheckResult> list)
        {
            if (busy) return;
            EvalRun r = current;
            if (r == null || list.Count == 0) { MessageBox.Show(this, "Tick at least one check first.", Brand.Name); return; }
            if (r.Host.Length == 0) { MessageBox.Show(this, "This result is saved output. Evaluate the server on the Targets page first.", Brand.Name); return; }
            if (r.Local && !LocalRun.IsElevated()) { MessageBox.Show(this, LocalRun.NoUac, Brand.Name); return; }
            List<PlanItem> plan = Plan(list); List<PlanItem> todo = new List<PlanItem>();
            foreach (PlanItem p in plan) if (p.Skip.Length == 0) todo.Add(p);
            if (todo.Count == 0) { PreviewChecks(list); MessageBox.Show(this, "None of the ticked checks can be applied individually. See the preview for the reason of each.", Brand.Name); return; }
            string cmd = todo.Count == 1 ? ApplyCommand(todo[0].Check) : todo.Count + " individual changes (registry values, audit subcategories, user rights) - see the preview";
            PreviewChecks(list);
            if (!ConfirmChange(r, "Enable " + todo.Count + " check(s) individually", cmd, todo.Count)) return;
            Account a = ReadAccount();
            SetBusy(true, "Applying " + todo.Count + " check(s) on " + r.Server + "...");
            Thread th = new Thread(delegate()
            {
                StringBuilder b = new StringBuilder(); int ok = 0;
                Harden.LogAction(r.Server + "  START  per-check apply of " + todo.Count + " check(s)  before=" + r.PercentText + "  by=" + Environment.UserDomainName + "\\" + Environment.UserName);
                foreach (PlanItem p in todo)
                {
                    try
                    {
                        Receipt rc;
                        if (p.Info.Kind == CheckKind.Registry) rc = Changes.ApplyRegistry(r, a, p.Check.Name, p.Type, p.Target, p.Check.Category);
                        else if (p.Info.Kind == CheckKind.Audit) rc = Changes.ApplyAudit(r, a, p.Check.Name, p.Target);
                        else rc = Changes.ApplyUserRight(r, a, p.Check.Name, p.Target, Changes.Members(p.Check.Current));
                        b.AppendLine("DONE   " + p.Check.Name + "   " + (rc.Existed ? rc.BeforeType + " " + rc.Before : "not set") + "  ->  " + rc.After + (rc.Note.Length > 0 && p.Info.Kind != CheckKind.Registry ? "   (" + rc.Note + ")" : "")); ok++;
                    }
                    catch (Exception ex) { b.AppendLine("FAILED " + p.Check.Name + "   " + ex.Message); AppLog.Error("Change", p.Check.Name, ex); }
                }
                Harden.LogAction(r.Server + "  END    per-check apply: " + ok + " of " + todo.Count + " done");
                Ui2(delegate
                {
                    txtExpOut.Text = "APPLIED on " + r.Server + ": " + ok + " of " + todo.Count + " change(s) done. Evaluating again to validate...\r\n\r\n" + b;
                    SetBusy(false, ok + " change(s) applied. Evaluating again...");
                    ReEvaluate(r, delegate(EvalRun after)
                    {
                        StringBuilder v = new StringBuilder(); int met = 0;
                        foreach (PlanItem p in todo)
                        {
                            CheckResult n = null; foreach (CheckResult k in after.AllChecks) if (k.Category == p.Check.Category && k.Name == p.Check.Name) { n = k; break; }
                            string res = n == null ? "not found in the new result" : n.StateText + " (current: " + n.Current + ")";
                            if (n != null && n.State == CheckState.Pass) met++;
                            v.AppendLine((n != null && n.State == CheckState.Pass ? "MET     " : "UNMET   ") + p.Check.Name + "   before: " + p.Check.State + "   after: " + res);
                        }
                        txtExpOut.Text = "VALIDATION after the change on " + r.Server + ": " + met + " of " + todo.Count + " applied check(s) now pass. Score " + r.PercentText + " -> " + after.PercentText + ".\r\n"
                            + (met < todo.Count ? "A check that stays unmet may need a restart, may be overwritten by Group Policy, or the value the tool wants may differ from the baseline value. Read the value now to see what is on the server.\r\n" : "")
                            + "\r\n" + v + "\r\nCHANGES\r\n" + b;
                        ShowPage("explore");
                    });
                });
            });
            th.IsBackground = true; th.Start();
        }
        Receipt LastReceipt(CheckResult k)
        {
            if (k == null || current == null) return null;
            string key, val; Reg.Split(k.Name, out key, out val);
            for (int i = Changes.Receipts.Count - 1; i >= 0; i--)
            {
                Receipt rc = Changes.Receipts[i];
                if (rc.Reverted || !string.Equals(rc.Server, current.Server, StringComparison.OrdinalIgnoreCase)) continue;
                if ((rc.Kind == "Registry" && string.Equals(rc.Key, key, StringComparison.OrdinalIgnoreCase) && string.Equals(rc.Value, val, StringComparison.OrdinalIgnoreCase)) || (rc.Kind != "Registry" && string.Equals(rc.Value, k.Name, StringComparison.OrdinalIgnoreCase))) return rc;
            }
            return null;
        }
        void RevertCheck(CheckResult k) { Receipt rc = LastReceipt(k); if (rc == null) { Say("No change of this check to revert in this session."); return; } RevertReceipt(rc); }
        void RevertLast()
        {
            if (current == null) return;
            for (int i = Changes.Receipts.Count - 1; i >= 0; i--) if (!Changes.Receipts[i].Reverted && string.Equals(Changes.Receipts[i].Server, current.Server, StringComparison.OrdinalIgnoreCase)) { RevertReceipt(Changes.Receipts[i]); return; }
            Say("No change to revert for " + current.Server + " in this session.");
        }
        // Every change of this session on this server, newest first. One that fails does not stop the others.
        void RevertAll()
        {
            if (busy || current == null) return; EvalRun r = current; List<Receipt> l = Changes.Open(r.Server); if (l.Count == 0) { Say("No change to revert for " + r.Server + " in this session."); return; }
            if (r.Local && !LocalRun.IsElevated()) { MessageBox.Show(this, LocalRun.NoUac, Brand.Name); return; }
            if (!ConfirmChange(r, "Revert all changes of this session", l.Count + " change(s), newest first", l.Count)) return;
            Account a = ReadAccount(); SetBusy(true, "Reverting " + l.Count + " change(s)...");
            Thread th = new Thread(delegate()
            {
                StringBuilder b = new StringBuilder(); int ok = 0;
                foreach (Receipt rc in l) try { Changes.Revert(r, a, rc); ok++; b.AppendLine("REVERTED  " + rc); } catch (Exception ex) { b.AppendLine("FAILED    " + rc.Value + "   " + ex.Message); AppLog.Error("Change", "Revert " + rc.Value, ex); }
                Ui2(delegate { SetBusy(false, ok + " of " + l.Count + " change(s) reverted. Evaluating again..."); txtExpOut.Text = ok + " of " + l.Count + " change(s) reverted on " + r.Server + ".\r\n\r\n" + b; ReEvaluate(r, null); });
            });
            th.IsBackground = true; th.Start();
        }
        void RevertReceipt(Receipt rc)
        {
            if (busy) return; EvalRun r = current;
            if (!ConfirmChange(r, "Revert a change", rc.Kind + " " + (rc.Key.Length > 0 ? rc.Key + "\\" : "") + rc.Value + "  ->  " + (rc.Existed ? rc.BeforeType + " " + rc.Before : "delete the value"), 1)) return;
            Account a = ReadAccount(); SetBusy(true, "Reverting...");
            Thread th = new Thread(delegate()
            {
                string error = null;
                try { Changes.Revert(r, a, rc); } catch (Exception ex) { error = ex.Message; AppLog.Error("Change", "Revert", ex); }
                Ui2(delegate { SetBusy(false, error != null ? "The revert failed: " + error : "Reverted. Evaluating again..."); txtExpOut.Text = (error != null ? "REVERT FAILED: " + error : "REVERTED: " + rc) + "\r\n"; if (error == null) ReEvaluate(r, null); });
            });
            th.IsBackground = true; th.Start();
        }

        // ---------------------------------------------------------------- tests
        void ReadNow(CheckResult k)
        {
            if (k == null || current == null || busy) return; EvalRun r = current; CheckInfo info = Rules2025.Info(current, k); Account a = ReadAccount();
            SetBusy(true, "Reading " + k.Name + "...");
            Thread th = new Thread(delegate()
            {
                string text;
                try
                {
                    if (info.Kind == CheckKind.Registry) { string key, val; Reg.Split(k.Name, out key, out val); RegValue v = Reg.Read(r, a, key, val); text = "HKLM\\" + key + "\\" + val + " = " + v + "   (evaluation said: " + k.Current + ", target: " + TargetFor(k, info) + ")"; }
                    else text = string.Join("\r\n", Harden.PowerShell(r, a, ReadCommand(k, info), Log));
                }
                catch (Exception ex) { text = "ERROR: " + ex.Message; AppLog.Error("Test", k.Name, ex); }
                Ui2(delegate { txtExpOut.Text = "READ NOW on " + r.Server + " at " + DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "\r\n" + text; SetBusy(false, "Value read."); });
            });
            th.IsBackground = true; th.Start();
        }
        void RunTest(CheckResult k)
        {
            if (current == null || busy) return; EvalRun r = current; string cmd = txtTestCmd.Text.Trim(); if (cmd.Length == 0) return; Account a = ReadAccount();
            SetBusy(true, "Running the test on " + r.Server + "...");
            Thread th = new Thread(delegate()
            {
                string text;
                try { text = string.Join("\r\n", Harden.PowerShell(r, a, cmd, Log)); } catch (Exception ex) { text = "ERROR: " + ex.Message; AppLog.Error("Test", cmd, ex); }
                Ui2(delegate { txtExpOut.Text = "TEST on " + r.Server + "\r\n> " + cmd + "\r\n\r\n" + (text.Trim().Length == 0 ? "(no output)" : text); SetBusy(false, "Test finished."); });
            });
            th.IsBackground = true; th.Start();
        }

        // ---------------------------------------------------------------- profiles
        void SaveProfile()
        {
            List<CheckResult> l = TickedChecks(); if (l.Count == 0) { MessageBox.Show(this, "Tick the checks to save first.", Brand.Name); return; }
            string f = Ask("Save hardening profile", "Hardening profile (*.hcprofile)|*.hcprofile", "ADHardenCheck_profile_" + Stamp() + ".hcprofile"); if (f == null) return;
            StringBuilder b = new StringBuilder(); b.AppendLine("# " + Brand.Name + " hardening profile. Category<TAB>Check<TAB>Target<TAB>Type. Targets marked with * are your own values.");
            foreach (CheckResult k in l) { CheckInfo i = Rules2025.Info(current, k); string t = TargetFor(k, i); b.AppendLine(k.Category + "\t" + k.Name + "\t" + (customTargets.ContainsKey(Key(k)) ? "*" : "") + t + "\t" + i.ValueType); }
            try { File.WriteAllText(f, b.ToString(), new UTF8Encoding(true)); Say("Profile saved: " + f); } catch (Exception ex) { MessageBox.Show(this, ex.Message, Brand.Name); }
        }
        void LoadProfile()
        {
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Filter = "Hardening profile (*.hcprofile)|*.hcprofile|All files|*.*"; d.InitialDirectory = Report.DefaultFolder();
                if (d.ShowDialog(this) != DialogResult.OK) return;
                Dictionary<string, string> want = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string line in File.ReadAllLines(d.FileName)) { if (line.StartsWith("#") || line.Trim().Length == 0) continue; string[] p = line.Split('\t'); if (p.Length >= 3) want[p[0] + "|" + p[1]] = p[2]; }
                int hit = 0; treeSync = true;
                foreach (TreeNode n in tree.Nodes) { bool any = false; foreach (TreeNode ch in n.Nodes) { CheckResult k = ch.Tag as CheckResult; string t = null; bool on = k != null && want.TryGetValue(Key(k), out t); if (on) { hit++; if (t != null && t.StartsWith("*")) customTargets[Key(k)] = t.Substring(1); } ch.Checked = on; any |= on; } n.Checked = any; if (any) n.Expand(); }
                treeSync = false; CountTicked(); FillExplorer();
                Say(hit + " of " + want.Count + " profile entries matched checks of " + (current == null ? "this result" : current.Server) + ".");
            }
        }
    }
}
