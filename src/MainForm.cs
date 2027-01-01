// ADInternals HardenCheck - main window
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ADHardenCheck
{
    public partial class MainForm : Form
    {
        readonly List<EvalRun> runs = new List<EvalRun>();
        readonly List<Target> targets = new List<Target>();
        EvalRun current;
        bool busy, syncing;

        Panel content; readonly Dictionary<string, Control> pages = new Dictionary<string, Control>();
        readonly Dictionary<string, NavButton> navButtons = new Dictionary<string, NavButton>(); NavPanel nav; bool navChosen;
        ToolStripStatusLabel status;

        // Targets
        RadioButton rbThis, rbOne, rbDomain, rbForest, rbCurrent, rbPwd, rbScore, rbFull;
        TextBox txtName, txtBind, txtUser, txtPwd, txtLog; Label lblFound; DataGridView gridTargets; Button btnFind, btnRun;
        // Fleet
        KpiBox kTotal, kDone, kStopped, kNone; DataGridView gridFleet;
        // Checks
        ComboBox cmbChecks, cmbCat, cmbResult; TextBox txtSearch, txtCheck; DataGridView gridChecks; Label lblChecks;
        // Compare
        ComboBox cmbA, cmbB; CheckBox chkDiff; DataGridView gridCmpCat, gridCmpChk; Label lblCmp;
        // Harden
        ComboBox cmbHard; DataGridView gridHard, gridVal; TextBox txtHard; KpiBox hNow, hIf; Label lblHard; TabControl tabsHard;
        // App console
        CheckBox chkDebug, chkFollow; TextBox txtLogFilter; RichTextBox rtbLog; Label lblLogCount; DateTime consoleFrom = DateTime.MinValue; int logShown, logTotal, logErrors, logWarnings; readonly bool debugMode;
        // Events
        TextBox txtEvHost; DataGridView gridEvents; Label lblEv;

        public MainForm(string open, bool debug)
        {
            debugMode = debug;
            Text = Brand.Name; Font = Ui.Base; BackColor = Ui.Ground; ForeColor = Ui.Ink;
            AutoScaleMode = AutoScaleMode.None; StartPosition = FormStartPosition.CenterScreen; Size = new Size(1480, 920);
            try { using (Bitmap b = Ui.Logo(64)) Icon = Icon.FromHandle(b.GetHicon()); } catch { }

            content = new Panel(); content.Dock = DockStyle.Fill; content.Padding = new Padding(16); content.BackColor = Ui.Ground;
            Controls.Add(content);
            Controls.Add(BuildNav());
            Controls.Add(BuildHeader());
            StatusStrip ss = new StatusStrip(); ss.BackColor = Color.White; ss.SizingGrip = true; ss.Font = Ui.Base;
            status = new ToolStripStatusLabel("Ready. Nothing has been read yet."); status.Spring = true; status.TextAlign = ContentAlignment.MiddleLeft;
            ToolStripStatusLabel right = new ToolStripStatusLabel("adinternalshub.com  -  v" + Brand.Version); right.ForeColor = Ui.Sub;
            ss.Items.Add(status); ss.Items.Add(right);
            Controls.Add(ss);

            History.Load();
            AddPage("targets", BuildTargets()); AddPage("fleet", BuildFleet()); AddPage("dash", BuildDashboard()); AddPage("explore", BuildExplorer());
            AddPage("changes", BuildChanges()); AddPage("checks", BuildChecks()); AddPage("compare", BuildCompare()); AddPage("harden", BuildHarden()); AddPage("baseline", BuildBaseline()); AddPage("impact", BuildImpact()); AddPage("gpo", BuildGpo()); AddPage("rollout", BuildRollout()); AddPage("events", BuildEvents()); AddPage("console", BuildConsole()); AddPage("about", BuildAbout());
            ShowPage("targets");
            RefreshAll();

            // The window opens with everything visible: maximised on a small screen, otherwise centred.
            Dpi.Fit(this); Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            MinimumSize = new Size(Math.Min(Dpi.S(1000), wa.Width), Math.Min(Dpi.S(660), wa.Height));
            bool small = wa.Width < Dpi.S(1560) || wa.Height < Dpi.S(960); Size = new Size(Math.Min(Dpi.S(1480), wa.Width), Math.Min(Dpi.S(920), wa.Height)); if (small) WindowState = FormWindowState.Maximized;
            SizeChanged += delegate { FitNav(); }; FitNav();

            Shown += delegate
            {
                if (!string.IsNullOrEmpty(open)) OpenFile(open); FindMyDomain();
            };
        }

        // ---------------------------------------------------------------- shell
        Control BuildHeader()
        {
            HeaderBar h = new HeaderBar(Environment.UserDomainName + "\\" + Environment.UserName, LocalRun.IsElevated()); h.Dock = DockStyle.Top; h.Height = HeaderBar.High;
            Button burger = new Button(); burger.FlatStyle = FlatStyle.Flat; burger.FlatAppearance.BorderSize = 0; burger.FlatAppearance.MouseOverBackColor = HeaderBar.Mid; burger.FlatAppearance.MouseDownBackColor = HeaderBar.Mid; burger.BackColor = HeaderBar.Dark; burger.Cursor = Cursors.Hand; burger.AccessibleName = "Show or hide the menu names"; burger.SetBounds(10, 16, 40, 36);
            burger.Paint += delegate(object o, PaintEventArgs e) { using (Pen p = new Pen(Color.White, Dpi.S(2))) for (int i = -1; i < 2; i++) { int y = burger.Height / 2 + i * Dpi.S(6); e.Graphics.DrawLine(p, burger.Width / 2 - Dpi.S(9), y, burger.Width / 2 + Dpi.S(9), y); } };
            burger.Click += delegate { navChosen = true; nav.Slim = !nav.Slim; }; new ToolTip().SetToolTip(burger, "Show or hide the menu names"); h.Controls.Add(burger);
            return h;
        }

        Control BuildNav()
        {
            nav = new NavPanel(); Color teal = Color.FromArgb(0x0B, 0x83, 0x8B), amber = Color.FromArgb(0xB8, 0x5C, 0x00), slate = Ui.Sub;
            nav.AddGroup("COLLECT"); Nav("targets", "Targets", "\uE968", teal); Nav("fleet", "Fleet overview", "\uE80A", teal);
            nav.AddGroup("ANALYSE"); Nav("dash", "Posture dashboard", "\uE9D9", Ui.Action); Nav("explore", "Explore and customise", "\uE721", Ui.Action); Nav("checks", "Checks", "\uE9D5", Ui.Action); Nav("compare", "Compare servers", "\uE8AB", Ui.Action); Nav("changes", "What changed", "\uE81C", Ui.Action);
            nav.AddGroup("HARDEN"); Nav("harden", "Harden by category", "\uEA18", amber); Nav("baseline", "Tested baseline", "\uE73E", amber); Nav("impact", "Impact check", "\uE7BA", amber); Nav("gpo", "GPO creation", "\uE8A5", amber); Nav("rollout", "Pilot rollout", "\uE7C1", amber);
            nav.AddGroup("MONITOR"); Nav("events", "Event log", "\uE8FD", Ui.Ok); Nav("console", "App console", "\uE756", Ui.Ok);
            ContextMenuStrip m = new ContextMenuStrip(); m.Items.Add("HTML report...", null, delegate { ExportHtml(); }); m.Items.Add("Checks as CSV...", null, delegate { ExportCsv(); }); m.Items.Add("Raw output of this server...", null, delegate { SaveRaw(); });
            NavButton ex = null; ex = nav.Add("Export", "\uE78C", slate, true, delegate { m.Show(ex, new Point(ex.Width, 0)); });
            navButtons["about"] = nav.Add("About", "\uE946", slate, true, delegate { ShowPage("about"); });
            return nav;
        }
        void Nav(string key, string text, string icon, Color tone) { navButtons[key] = nav.Add(text, icon, tone, false, delegate { ShowPage(key); }); }
        // A narrow window gets the icon menu by itself, until the user chooses with the menu button.
        void FitNav() { if (navChosen || WindowState == FormWindowState.Minimized) return; bool slim = ClientSize.Width < Dpi.S(1180); if (slim != nav.Slim) nav.Slim = slim; }

        // Gives a page part a least height: in a low window it scrolls instead of being squeezed.
        static Panel Scroller(Control inner, int least) { return Scroller(inner, least, least); }
        // A narrow page (under 900) may need more height, because its content wraps.
        static Panel Scroller(Control inner, int least, int leastNarrow)
        {
            Panel p = new Panel(); p.Dock = DockStyle.Fill; p.AutoScroll = true; inner.Dock = DockStyle.Top; p.Controls.Add(inner);
            p.Resize += delegate { inner.Height = Math.Max(Dpi.S(p.Width < Dpi.S(900) ? leastNarrow : least), p.ClientSize.Height); }; return p;
        }

        void AddPage(string key, Control page) { page.Dock = DockStyle.Fill; page.Visible = false; pages[key] = page; content.Controls.Add(page); }

        void ShowPage(string key)
        {
            foreach (KeyValuePair<string, Control> kv in pages) kv.Value.Visible = kv.Key == key;
            AppLog.Debug("UI", "Page: " + key);
            foreach (KeyValuePair<string, NavButton> kv in navButtons) kv.Value.Active = kv.Key == key;
        }

        static Label Title(string text, string sub, out Label subLabel)
        {
            Label l = new TitleLabel(); l.Text = text; l.Font = Ui.H1; l.Dock = DockStyle.Top; l.Height = 34; l.ForeColor = Ui.Ink;
            subLabel = new WrapLabel(24); subLabel.Text = sub; subLabel.Dock = DockStyle.Top; subLabel.ForeColor = Ui.Sub;
            return l;
        }
        static Label H2(string text) { Label l = new Label(); l.Text = text; l.Font = Ui.H2; l.AutoSize = true; l.ForeColor = Ui.Ink; return l; }
        void Say(string text) { status.Text = text; AppLog.Info("Status", text); }
        void Ui2(Action a) { if (IsDisposed) return; try { BeginInvoke(a); } catch { } }

        // ---------------------------------------------------------------- targets
        Control BuildTargets()
        {
            Panel page = new Panel();
            Label sub; Label title = Title("Targets", "Choose where to read the hardening score: this server, one DC, a domain or a whole forest. Collecting changes nothing on a server.", out sub);

            FlowLayoutPanel left = new FlowLayoutPanel(); left.Dock = DockStyle.Fill; left.FlowDirection = FlowDirection.TopDown; left.WrapContents = false; left.AutoScroll = true;

            GroupBox g1 = new GroupBox(); g1.Text = "1. Scope"; g1.Size = new Size(372, 196); g1.Font = Ui.Bold;
            rbThis = Radio("This server", 12, 22, g1); rbOne = Radio("One domain controller", 170, 22, g1); rbDomain = Radio("Domain", 12, 46, g1); rbForest = Radio("Forest", 170, 46, g1);
            Lbl("Domain, forest or DC name", 12, 76, g1); txtName = Box(12, 94, 348, g1);
            Lbl("Bind to this DC (optional)", 12, 122, g1); txtBind = Box(12, 140, 348, g1);
            Label n1 = Lbl("Only the typed name is contacted. Trusts are not enumerated.", 12, 168, g1); n1.ForeColor = Ui.Sub; n1.Font = Ui.Small;
            rbThis.Checked = true;
            EventHandler scopeChanged = delegate { txtName.Enabled = !rbThis.Checked; txtBind.Enabled = rbDomain.Checked || rbForest.Checked; };
            rbThis.CheckedChanged += scopeChanged; rbOne.CheckedChanged += scopeChanged; rbDomain.CheckedChanged += scopeChanged; rbForest.CheckedChanged += scopeChanged;
            scopeChanged(null, EventArgs.Empty);

            GroupBox g2 = new GroupBox(); g2.Text = "2. Account"; g2.Size = new Size(372, 184); g2.Font = Ui.Bold;
            rbCurrent = Radio("Current Windows logon, also with a smart card", 12, 22, g2); rbPwd = Radio("User name and password", 12, 46, g2);
            Lbl("User name", 12, 74, g2); txtUser = Box(12, 92, 168, g2); Lbl("Password", 192, 74, g2); txtPwd = Box(192, 92, 168, g2); txtPwd.UseSystemPasswordChar = true;
            Label n2 = Lbl("Format DOMAIN\\name. Kept in memory for this session only.", 12, 122, g2); n2.ForeColor = Ui.Sub; n2.Font = Ui.Small;
            Button card = Ui.MakeButton("Start again with another smart card...", false); card.SetBounds(12, 146, 260, 28); card.Font = Ui.Base; card.Click += delegate { SmartCard(); }; g2.Controls.Add(card);
            rbCurrent.Checked = true;
            EventHandler acctChanged = delegate { txtUser.Enabled = rbPwd.Checked; txtPwd.Enabled = rbPwd.Checked; };
            rbCurrent.CheckedChanged += acctChanged; rbPwd.CheckedChanged += acctChanged; acctChanged(null, EventArgs.Empty);

            GroupBox g3 = new GroupBox(); g3.Text = "3. What to collect"; g3.Size = new Size(372, 128); g3.Font = Ui.Bold;
            rbScore = Radio("Score only", 12, 22, g3);
            Label n3 = Lbl("Reads events 1000 and 1001. Nothing runs on the server.", 30, 42, g3); n3.ForeColor = Ui.Sub; n3.Font = Ui.Small;
            rbFull = Radio("Full evaluation", 12, 64, g3);
            Label n4 = Lbl("Reads every check. 2028: built-in tool with -v. 2025: own rules.\r\nRemote servers need administrator rights.", 30, 84, g3); n4.ForeColor = Ui.Sub; n4.Font = Ui.Small;
            rbFull.Checked = true;

            btnFind = Ui.MakeButton("Find servers", false); btnFind.Click += delegate { FindTargets(); };
            btnRun = Ui.MakeButton("Run on selected", true); btnRun.Click += delegate { RunSelected(); };
            Button btnOpen = Ui.MakeButton("Open saved output...", false); btnOpen.Click += delegate { OpenFileDialogRun(); };
            Button btnClear = Ui.MakeButton("Clear all results", false); btnClear.Click += delegate { ClearResults(true); };
            left.Controls.Add(g1); left.Controls.Add(g2); left.Controls.Add(g3);
            // The action buttons stay in view; only the boxes above them scroll in a low window.
            TableLayoutPanel act = new TableLayoutPanel(); act.Dock = DockStyle.Bottom; act.Height = 80; act.ColumnCount = 2; act.RowCount = 2; act.Padding = new Padding(0, 4, 20, 0);
            for (int i = 0; i < 2; i++) { act.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f)); act.RowStyles.Add(new RowStyle(SizeType.Percent, 50f)); }
            Button[] four = new Button[] { btnFind, btnRun, btnOpen, btnClear }; for (int i = 0; i < 4; i++) { four[i].Dock = DockStyle.Fill; four[i].Margin = new Padding(3); act.Controls.Add(four[i], i % 2, i / 2); }
            Panel leftCol = new Panel(); leftCol.Dock = DockStyle.Left; leftCol.Width = 400; leftCol.Controls.Add(left); leftCol.Controls.Add(act);

            Panel rightp = new Panel(); rightp.Dock = DockStyle.Fill; rightp.Padding = new Padding(8, 0, 0, 0);
            Panel bar = new Panel(); bar.Dock = DockStyle.Top; bar.Height = 38;
            lblFound = new Label(); lblFound.Text = "4. Servers: none yet"; lblFound.Font = Ui.H2; lblFound.AutoSize = true; lblFound.Location = new Point(0, 9); bar.Controls.Add(lblFound);
            Button all = Ui.MakeButton("Select all", false); all.Width = 90; all.Click += delegate { foreach (Target t in targets) t.Selected = t.Supported; FillTargets(); };
            Button none = Ui.MakeButton("Clear", false); none.Width = 70; none.Click += delegate { foreach (Target t in targets) t.Selected = false; FillTargets(); };
            FlowLayoutPanel pick = new FlowLayoutPanel(); pick.Dock = DockStyle.Right; pick.AutoSize = true; pick.WrapContents = false; all.Margin = new Padding(0, 3, 6, 3); none.Margin = new Padding(0, 3, 0, 3); pick.Controls.Add(all); pick.Controls.Add(none); bar.Controls.Add(pick);

            gridTargets = new DataGridView(); Ui.StyleGrid(gridTargets); gridTargets.Dock = DockStyle.Fill; gridTargets.ReadOnly = false;
            DataGridViewCheckBoxColumn cc = new DataGridViewCheckBoxColumn(); cc.Name = "sel"; cc.HeaderText = "Run"; cc.FillWeight = 28; cc.MinimumWidth = Dpi.S(44); gridTargets.Columns.Add(cc);
            gridTargets.Columns.Add(Ui.Col("host", "Server", 120)); gridTargets.Columns.Add(Ui.Col("dom", "Domain", 80)); gridTargets.Columns.Add(Ui.Col("os", "Operating system", 120));
            gridTargets.Columns.Add(Ui.Col("build", "Build", 45)); gridTargets.Columns.Add(Ui.Col("tool", "Hardening tool", 90)); gridTargets.Columns.Add(Ui.Col("st", "Status", 110));
            for (int i = 1; i < gridTargets.Columns.Count; i++) gridTargets.Columns[i].ReadOnly = true;
            gridTargets.CurrentCellDirtyStateChanged += delegate { if (gridTargets.IsCurrentCellDirty) gridTargets.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            gridTargets.CellValueChanged += delegate(object s, DataGridViewCellEventArgs e)
            {
                if (syncing || e.RowIndex < 0 || e.ColumnIndex != 0) return;
                Target t = gridTargets.Rows[e.RowIndex].Tag as Target; if (t == null) return;
                t.Selected = Convert.ToBoolean(gridTargets.Rows[e.RowIndex].Cells[0].Value, CultureInfo.InvariantCulture); CountTargets();
            };

            txtLog = new TextBox(); txtLog.Multiline = true; txtLog.ReadOnly = true; txtLog.ScrollBars = ScrollBars.Vertical; txtLog.Dock = DockStyle.Bottom; txtLog.Height = 120; txtLog.BackColor = Color.White; txtLog.Font = Ui.F(8.5f, FontStyle.Regular);
            Label note = new WrapLabel(22); note.Dock = DockStyle.Bottom; note.ForeColor = Ui.Sub; note.Text = "Windows Server 2028 is scored by Microsoft's tool, 2025 by the app's own rules (Full evaluation). Older servers are listed and skipped.";
            rightp.Controls.Add(gridTargets); rightp.Controls.Add(note); rightp.Controls.Add(txtLog); rightp.Controls.Add(bar);

            page.Controls.Add(rightp); page.Controls.Add(leftCol); page.Controls.Add(sub); page.Controls.Add(title);
            return page;
        }
        static RadioButton Radio(string text, int x, int y, Control parent) { RadioButton r = new RadioButton(); r.Text = text; r.Font = Ui.Base; r.AutoSize = true; r.Location = new Point(x, y); parent.Controls.Add(r); return r; }
        static Label Lbl(string text, int x, int y, Control parent) { Label l = new Label(); l.Text = text; l.Font = Ui.Base; l.AutoSize = true; l.Location = new Point(x, y); parent.Controls.Add(l); return l; }
        static TextBox Box(int x, int y, int w, Control parent) { TextBox t = new TextBox(); t.Font = Ui.Base; t.SetBounds(x, y, w, 23); parent.Controls.Add(t); return t; }

        void Log(string text) { AppLog.Info("Collect", text); Ui2(delegate { txtLog.AppendText(DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture) + "  " + text + "\r\n"); }); }

        // Windows itself asks for the PIN, in its own window. The app never sees it. No elevation is asked for.
        void SmartCard()
        {
            string exe = Application.ExecutablePath;
            if (MessageBox.Show(this, "Windows starts the app a second time with the account on the smart card, and asks for the PIN in a console window. The app never sees the PIN.\r\n\r\n"
                + "- The account must be allowed to sign in on this computer and to read " + exe + "\r\n- The results in this window are not carried over.\r\n- You do not need this when you are already signed in with the right smart card.\r\n\r\nContinue?", Brand.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            try { using (System.Diagnostics.Process p = System.Diagnostics.Process.Start(LocalRun.SmartCardStart(exe))) { } Say("Windows asks for the PIN in a console window."); }
            catch (Exception ex) { AppLog.Error("App", "runas /smartcard", ex); MessageBox.Show(this, "Windows could not start it: " + ex.Message, Brand.Name); }
        }

        Account ReadAccount()
        {
            Account a = new Account();
            a.UseCurrent = rbCurrent.Checked; a.User = txtUser.Text.Trim(); a.Password = txtPwd.Text;
            return a;
        }

        void FindTargets()
        {
            if (busy) return;
            string name = txtName.Text.Trim(), bind = txtBind.Text.Trim();
            Account a = ReadAccount();
            if (!a.UseCurrent && a.User.Length == 0) { MessageBox.Show(this, "Type a user name, or choose the current Windows logon.", Brand.Name); return; }
            if (rbThis.Checked)
            {
                Target t = new Target(); t.Host = Environment.MachineName; t.IsLocal = true; EvalRun own = new EvalRun(); LocalRun.Facts(own); t.Tool = Evaluator.Supports(own.Product, own.Build) ? "HardenCheck rules" : File.Exists(LocalRun.ToolPath) ? "Present" : "Not present (older OS)"; t.Selected = true;
                EvalRun f = new EvalRun(); LocalRun.Facts(f); t.Os = f.Product; t.Build = f.Build;
                t.IsDc = LocalRun.IsDomainController(); t.Domain = myDomain; SetTargets(new List<Target>(new Target[] { t })); if (t.IsDc) DescribeTarget(t, new Account()); return;
            }
            if (name.Length == 0) { MessageBox.Show(this, "Type the domain, forest or DC name first.", Brand.Name); return; }
            if (rbOne.Checked)
            {
                Target t = new Target(); t.Host = name; t.Tool = "Unknown"; t.Selected = true; t.IsLocal = Collector.IsLocal(name);
                SetTargets(new List<Target>(new Target[] { t })); DescribeTarget(t, a); return;
            }
            bool forest = rbForest.Checked;
            SetBusy(true, "Finding domain controllers in " + name + "...");
            Thread th = new Thread(delegate()
            {
                List<Target> found = null; string error = null;
                try { found = forest ? Discovery.ForestDcs(name, bind, a, Log) : Discovery.DomainDcs(name, bind, a, Log); }
                catch (Exception ex) { error = ex.Message; AppLog.Error("LDAP", "Discovery in " + name + " failed", ex); }
                Ui2(delegate
                {
                    SetBusy(false, error == null ? found.Count + " domain controller(s) found in " + name + "." : "Discovery failed: " + error);
                    if (error != null) { Log("Discovery failed: " + error + (bind.Length == 0 ? "  Tip: type a DC name in 'Bind to this DC'." : "")); return; }
                    SetTargets(found);
                });
            });
            th.IsBackground = true; th.Start();
        }

        // The domain of this computer. The GPO and rollout pages offer it without a search on the Targets page.
        string myDomain = "";
        void FindMyDomain()
        {
            Thread th = new Thread(delegate() { string d = Discovery.MyDomain(); Ui2(delegate { myDomain = d; if (d.Length == 0) return; foreach (Target t in targets) if (t.IsLocal && t.Domain.Length == 0) t.Domain = d; FillTargets(); DomainsChanged(); }); });
            th.IsBackground = true; th.Start();
        }
        // "This server" and "One domain controller" give only a name. The server itself says which domain it serves.
        void DescribeTarget(Target t, Account a)
        {
            Thread th = new Thread(delegate() { Target x = Discovery.Describe(t.Host, a); Ui2(delegate { if (x == null || !targets.Contains(t)) return; t.Domain = x.Domain; t.Dns = x.Dns; t.IsDc = true; FillTargets(); DomainsChanged(); }); });
            th.IsBackground = true; th.Start();
        }
        void DomainsChanged() { if (busy) return; if (cmbGpoDomain.Visible) { FillGpoDomains(); FillGpo(); } if (cmbRollDomain.Visible) { FillRollDomains(); FillRollout(); } }

        void SetTargets(List<Target> list) { targets.Clear(); targets.AddRange(list); FillTargets(); }

        void FillTargets()
        {
            syncing = true;
            gridTargets.Rows.Clear();
            foreach (Target t in targets)
            {
                int i = gridTargets.Rows.Add(t.Selected, t.Host, t.Domain, t.Os, t.Build, t.Tool, t.Status);
                gridTargets.Rows[i].Tag = t;
                if (!t.Supported) gridTargets.Rows[i].DefaultCellStyle.ForeColor = Ui.Sub;
            }
            syncing = false;
            CountTargets();
        }
        void CountTargets()
        {
            int sel = 0; foreach (Target t in targets) if (t.Selected) sel++;
            lblFound.Text = "4. Servers: " + targets.Count + " listed, " + sel + " selected";
            btnRun.Text = sel > 0 ? "Run on " + sel + " selected" : "Run on selected";
        }
        void SetStatus(Target t, string text)
        {
            t.Status = text;
            foreach (DataGridViewRow r in gridTargets.Rows) if (r.Tag == t) { r.Cells["st"].Value = text; break; }
        }
        void SetBusy(bool on, string text) { busy = on; btnFind.Enabled = !on; btnRun.Enabled = !on; Cursor = on ? Cursors.AppStarting : Cursors.Default; Say(text); }

        void RunSelected()
        {
            if (busy) return;
            if (targets.Count == 0) { FindTargets(); if (targets.Count == 0) return; }
            List<Target> sel = new List<Target>(); int remote = 0;
            foreach (Target t in targets) if (t.Selected) { sel.Add(t); if (!(t.IsLocal || Collector.IsLocal(t.Host))) remote++; }
            if (sel.Count == 0) { MessageBox.Show(this, "Select at least one server.", Brand.Name); return; }
            CollectMode mode = rbScore.Checked ? CollectMode.ScoreOnly : CollectMode.FullEvaluation;
            Account a = ReadAccount();
            if (mode == CollectMode.FullEvaluation && remote > 0)
            {
                string q = "Full evaluation starts " + Const.ToolName + " -v on " + remote + " remote server(s) through WMI.\r\n\r\n"
                    + "- For this evaluation the tool is started with -v only, so no setting is applied or removed.\r\n"
                    + "- Its output is written to a temporary file in the Temp folder of each server, read over the admin share and deleted.\r\n"
                    + "- On Windows Server 2025 the app does not start this tool. It reads the values itself; only auditpol runs there, with a temporary file that is deleted.\r\n"
                    + "- You need administrator rights on those servers. Endpoint protection may report a process started through WMI.\r\n\r\nContinue?";
                if (MessageBox.Show(this, q, Brand.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            }
            SetBusy(true, "Collecting from " + sel.Count + " server(s)...");
            foreach (Target t in sel) SetStatus(t, "Queued");
            int left = sel.Count;
            Collector.Start(sel, mode, a, Log,
                delegate(Target t, EvalRun r)
                {
                    Ui2(delegate
                    {
                        AddRun(r); SetStatus(t, r.StateText + (r.HasOverall ? "  " + r.PercentText : "")); left--;
                        Log(r.Server + ": " + r.StateText + (r.Message.Length > 0 ? " - " + r.Message : ""));
                        Say("Collecting... " + left + " server(s) left.");
                    });
                },
                delegate { Ui2(delegate { SetBusy(false, "Collection finished: " + sel.Count + " server(s)."); RefreshAll(); if (sel.Count > 1) ShowPage("fleet"); else { ShowPage("dash"); } }); });
        }

        void OpenFileDialogRun()
        {
            using (OpenFileDialog d = new OpenFileDialog())
            {
                d.Title = "Open saved output of " + Const.ToolName + " -v"; d.Filter = "Text files (*.txt;*.log)|*.txt;*.log|All files (*.*)|*.*"; d.Multiselect = true;
                if (d.ShowDialog(this) != DialogResult.OK) return;
                foreach (string f in d.FileNames) OpenFile(f);
            }
        }
        void OpenFile(string file)
        {
            try
            {
                string[] lines = File.ReadAllLines(file);
                EvalRun r = Parser.Parse(lines, Path.GetFileNameWithoutExtension(file), "Saved output");
                r.Collected = File.GetLastWriteTime(file);
                AddRun(r); RefreshAll(); SetCurrent(r); ShowPage("dash");
                Say("Opened " + file + ": " + r.StateText + ".");
            }
            catch (Exception ex) { AppLog.Error("File", "Open " + file, ex); MessageBox.Show(this, "The file could not be opened: " + ex.Message, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }
        // Removes results from this session. No file is deleted; the saved evaluations stay.
        void ClearResults(bool ask)
        {
            if (busy) return;
            if (runs.Count == 0 && targets.Count == 0) { Say("There is nothing to clear."); return; }
            if (ask && MessageBox.Show(this, "Remove all collected results and the server list from this window?\r\nExported reports and saved files are not touched.", Brand.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            runs.Clear(); targets.Clear(); current = null; txtLog.Clear(); FillTargets(); RefreshAll(); txtHard.Text = ""; gridVal.Rows.Clear(); txtExpOut.Text = "";
            Say("All results were cleared.");
        }
        void RemoveSelectedRun()
        {
            if (busy || gridFleet.CurrentRow == null) return;
            EvalRun r = gridFleet.CurrentRow.Tag as EvalRun; if (r == null) return;
            runs.Remove(r); if (current == r) current = runs.Count > 0 ? runs[0] : null;
            RefreshAll(); Say(r.Server + " was removed from the results.");
        }

        void AddRun(EvalRun r)
        {
            for (int i = 0; i < runs.Count; i++)
                if (string.Equals(runs[i].Server, r.Server, StringComparison.OrdinalIgnoreCase)) { runs[i] = r; if (current != null && string.Equals(current.Server, r.Server, StringComparison.OrdinalIgnoreCase)) current = r; History.Add(r); Snapshots.Save(r); RefreshAllSoon(); return; }
            runs.Add(r);
            if (current == null) current = r;
            History.Add(r); Snapshots.Save(r);
            RefreshAllSoon();
        }
        void RefreshAllSoon() { RefreshAll(); }

        // ---------------------------------------------------------------- fleet
        Control BuildFleet()
        {
            Panel page = new Panel();
            Label sub; Label title = Title("Fleet overview", "One row per server. Double-click a row to open its dashboard.", out sub);
            TableLayoutPanel kp = new TableLayoutPanel(); kp.Dock = DockStyle.Top; kp.Height = 84; kp.ColumnCount = 4; kp.RowCount = 1;
            for (int i = 0; i < 4; i++) kp.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            kTotal = Kpi(kp, 0); kDone = Kpi(kp, 1); kStopped = Kpi(kp, 2); kNone = Kpi(kp, 3);
            gridFleet = new DataGridView(); Ui.StyleGrid(gridFleet); gridFleet.Dock = DockStyle.Fill;
            gridFleet.Columns.Add(Ui.Col("srv", "Server", 110)); gridFleet.Columns.Add(Ui.Col("dom", "Domain", 80)); gridFleet.Columns.Add(Ui.Col("build", "Build", 60)); gridFleet.Columns.Add(Ui.Col("inst", "Install type", 80));
            gridFleet.Columns.Add(Ui.Col("res", "Result", 115)); gridFleet.Columns.Add(Ui.Col("score", "Score", 55)); gridFleet.Columns.Add(Ui.Col("pass", "Passed", 70)); gridFleet.Columns.Add(Ui.Col("cats", "Categories", 75));
            gridFleet.Columns.Add(Ui.Col("ev", "Event", 40)); gridFleet.Columns.Add(Ui.Col("src", "Source", 75)); gridFleet.Columns.Add(Ui.Col("when", "Collected", 115)); gridFleet.Columns.Add(Ui.Col("note", "Note", 170));
            FlowLayoutPanel fb = new FlowLayoutPanel(); fb.Dock = DockStyle.Top; fb.Height = 38; fb.FlowDirection = FlowDirection.RightToLeft; fb.WrapContents = false;
            Button clr = Ui.MakeButton("Clear all results", false); clr.Width = 130; clr.Click += delegate { ClearResults(true); };
            Button rem = Ui.MakeButton("Remove selected", false); rem.Width = 130; rem.Click += delegate { RemoveSelectedRun(); };
            Button hist = Ui.MakeButton("Clear score history", false); hist.Width = 150; hist.Click += delegate { if (MessageBox.Show(this, "Delete the saved score history of every server (the trend line on the dashboard) and the saved evaluations of the page What changed?", Brand.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes) { History.Clear(); Snapshots.Clear(); driftKey = ""; FillDashboard(); FillDrift(); } };
            fb.Controls.Add(clr); fb.Controls.Add(rem); fb.Controls.Add(hist);
            gridFleet.CellDoubleClick += delegate(object s, DataGridViewCellEventArgs e) { if (e.RowIndex < 0) return; EvalRun r = gridFleet.Rows[e.RowIndex].Tag as EvalRun; if (r != null) { SetCurrent(r); ShowPage("dash"); } };
            WrapLabel hint = new WrapLabel(36); hint.Edge = Ui.Amber; hint.Dock = DockStyle.Bottom; hint.ForeColor = Ui.Warn; hint.BackColor = Ui.WarnBg; hint.Padding = new Padding(10, 0, 0, 0); hint.TextAlign = ContentAlignment.MiddleLeft;
            hint.Text = "A stopped run is not a low score. A server whose evaluation stopped has no overall score and is never counted as passing or silent.";
            page.Controls.Add(gridFleet); page.Controls.Add(hint); page.Controls.Add(fb); page.Controls.Add(kp); page.Controls.Add(sub); page.Controls.Add(title);
            return page;
        }
        static KpiBox Kpi(TableLayoutPanel p, int col) { KpiBox k = new KpiBox(); k.Dock = DockStyle.Fill; k.Margin = new Padding(col == 0 ? 0 : 6, 0, col == 3 ? 0 : 6, 10); p.Controls.Add(k, col, 0); return k; }

        void FillFleet()
        {
            int done = 0, stopped = 0, none = 0;
            gridFleet.Rows.Clear();
            foreach (EvalRun r in runs)
            {
                if (r.State == RunState.Complete || r.State == RunState.ScoreOnly) done++;
                else if (r.State == RunState.Stopped || r.State == RunState.Partial || r.State == RunState.Unverified) stopped++;
                else none++;
                int i = gridFleet.Rows.Add(r.Server, r.Domain, r.Build, Ui.InstallText(r.InstallType), r.StateText, r.PercentText,
                    r.HasOverall ? r.OverallPass + " of " + r.OverallTotal : "not counted",
                    r.ScoredText,
                    r.EventId > 0 ? r.EventId.ToString(CultureInfo.InvariantCulture) : "", r.Source, r.Collected.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture),
                    ((DateTime.Now - r.Collected).TotalHours > 24 ? "Stale: older than 24 hours. " : "") + r.Message);
                gridFleet.Rows[i].Tag = r;
                gridFleet.Rows[i].Cells["res"].Style.ForeColor = Ui.StateColor(r.State); gridFleet.Rows[i].Cells["res"].Style.Font = Ui.Bold;
                gridFleet.Rows[i].Cells["score"].Style.Font = Ui.Bold; if (!r.HasOverall) gridFleet.Rows[i].Cells["score"].Style.ForeColor = Ui.StateColor(r.State);
            }
            kTotal.Set("Servers", runs.Count.ToString(CultureInfo.InvariantCulture), Ui.Ink); kDone.Set("Run complete", done.ToString(CultureInfo.InvariantCulture), Ui.Ok);
            kStopped.Set("Stopped, partial or unverified", stopped.ToString(CultureInfo.InvariantCulture), stopped > 0 ? Ui.Bad : Ui.Ink); kNone.Set("Not collected / tool not present", none.ToString(CultureInfo.InvariantCulture), Ui.Ink);
        }

        static string Join(string sep, params string[] parts) { List<string> l = new List<string>(); foreach (string p in parts) if (!string.IsNullOrEmpty(p)) l.Add(p); return string.Join(sep, l.ToArray()); }

        // ---------------------------------------------------------------- checks
        Control BuildChecks()
        {
            Panel page = new Panel();
            Label title = Title("Checks", "", out lblChecks);
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbChecks = new ComboBox(); cmbChecks.DropDownStyle = ComboBoxStyle.DropDownList; cmbChecks.Width = 200;
            cmbChecks.SelectedIndexChanged += delegate { if (!syncing && cmbChecks.SelectedIndex >= 0) SetCurrent(runs[cmbChecks.SelectedIndex]); };
            txtSearch = new TextBox(); txtSearch.Width = 240; txtSearch.TextChanged += delegate { FillCheckRows(); };
            cmbCat = new ComboBox(); cmbCat.DropDownStyle = ComboBoxStyle.DropDownList; cmbCat.Width = 230; cmbCat.SelectedIndexChanged += delegate { if (!syncing) FillCheckRows(); };
            cmbResult = new ComboBox(); cmbResult.DropDownStyle = ComboBoxStyle.DropDownList; cmbResult.Width = 90; cmbResult.Items.AddRange(new object[] { "All", "Pass", "Fail", "Error", "Not read" }); cmbResult.SelectedIndex = 0;
            cmbResult.SelectedIndexChanged += delegate { FillCheckRows(); };
            f.Controls.Add(FlowLabel("Server")); f.Controls.Add(cmbChecks); f.Controls.Add(FlowLabel("Search")); f.Controls.Add(txtSearch); f.Controls.Add(FlowLabel("Category")); f.Controls.Add(cmbCat); f.Controls.Add(FlowLabel("Result")); f.Controls.Add(cmbResult);
            gridChecks = new DataGridView(); Ui.StyleGrid(gridChecks); gridChecks.Dock = DockStyle.Fill;
            gridChecks.Columns.Add(Ui.Col("res", "Result", 35)); gridChecks.Columns.Add(Ui.Col("cat", "Category", 90)); gridChecks.Columns.Add(Ui.Col("chk", "Check", 260)); gridChecks.Columns.Add(Ui.Col("val", "Current value", 110)); gridChecks.Columns.Add(Ui.Col("mask", "Bitmask", 50));
            gridChecks.SelectionChanged += delegate { ShowCheck(); };
            Panel bottom = new Panel(); bottom.Dock = DockStyle.Bottom; bottom.Height = 112; bottom.Padding = new Padding(0, 6, 0, 0);
            txtCheck = new TextBox(); txtCheck.Multiline = true; txtCheck.ReadOnly = true; txtCheck.BackColor = Color.White; txtCheck.Dock = DockStyle.Fill; txtCheck.ScrollBars = ScrollBars.Vertical;
            Button copy = Ui.MakeButton("Copy", false); copy.Dock = DockStyle.Right; copy.Width = 70; copy.Click += delegate { if (txtCheck.Text.Length > 0) Clipboard.SetText(txtCheck.Text); };
            bottom.Controls.Add(txtCheck); bottom.Controls.Add(copy);
            page.Controls.Add(gridChecks); page.Controls.Add(bottom); page.Controls.Add(f); page.Controls.Add(lblChecks); page.Controls.Add(title);
            return page;
        }
        static Label FlowLabel(string text) { Label l = new Label(); l.Text = text; l.AutoSize = true; l.Margin = new Padding(6, 7, 2, 0); l.ForeColor = Ui.Sub; return l; }

        void FillChecks()
        {
            syncing = true;
            string keep = cmbCat.SelectedItem as string;
            cmbCat.Items.Clear(); cmbCat.Items.Add("All categories");
            if (current != null) foreach (CategoryResult c in current.Categories) if (c.Checks.Count > 0) cmbCat.Items.Add(c.Name);
            int idx = keep == null ? 0 : cmbCat.Items.IndexOf(keep); cmbCat.SelectedIndex = idx < 0 ? 0 : idx;
            syncing = false;
            FillCheckRows();
        }
        void FillCheckRows()
        {
            if (gridChecks == null) return;
            gridChecks.Rows.Clear(); txtCheck.Text = "";
            if (current == null) { lblChecks.Text = "No server collected yet."; return; }
            if (!current.HasChecks) { lblChecks.Text = current.Server + " - no per-check data for this run (" + current.Source + "). Run a full evaluation or open saved output."; return; }
            string q = txtSearch.Text.Trim(); string cat = cmbCat.SelectedIndex > 0 ? (string)cmbCat.SelectedItem : null; string res = cmbResult.SelectedIndex > 0 ? (string)cmbResult.SelectedItem : null;
            int shown = 0, pass = 0, fail = 0, err = 0, unread = 0;
            foreach (CheckResult k in current.AllChecks)
            {
                if (cat != null && k.Category != cat) continue;
                if (res != null && k.StateText != res) continue;
                if (q.Length > 0 && k.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && k.Current.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                int i = gridChecks.Rows.Add(k.StateText, k.Category, k.Name, k.Current, "0x" + k.Mask.ToString("X", CultureInfo.InvariantCulture));
                gridChecks.Rows[i].Tag = k;
                gridChecks.Rows[i].Cells["res"].Style.ForeColor = Ui.CheckColor(k.State); gridChecks.Rows[i].Cells["res"].Style.Font = Ui.Bold;
                shown++; if (k.State == CheckState.Pass) pass++; else if (k.State == CheckState.Fail) fail++; else if (k.State == CheckState.NotRead) unread++; else err++;
            }
            lblChecks.Text = current.Server + " - " + shown + " checks shown: " + pass + " passed, " + fail + " failed" + (err > 0 ? ", " + err + " error" : "") + (unread > 0 ? ", " + unread + " not read" : "");
            ShowCheck();
        }
        void ShowCheck()
        {
            if (gridChecks.CurrentRow == null) { txtCheck.Text = ""; return; }
            CheckResult k = gridChecks.CurrentRow.Tag as CheckResult; if (k == null) return;
            StringBuilder b = new StringBuilder();
            b.AppendLine(k.Category + " - " + k.Name);
            b.AppendLine("Result: " + k.StateText + "    Current value: " + k.Current + "    Bitmask after this line: 0x" + k.Mask.ToString("X", CultureInfo.InvariantCulture));
            Rule own = current != null && current.Rules.Length > 0 ? Rules2025.Find(k.Category, k.Name) : null;
            if (k.State == CheckState.NotRead) b.AppendLine("The app could not read this value, so it is not known whether the check passes.");
            if (own != null) b.AppendLine("Expected on Windows Server 2025: " + own.Expected + "." + (own.Unconfirmed ? " There is no proof that 2025 uses this setting." : ""));
            else if (k.State == CheckState.Pass) b.AppendLine("The running bitmask changed on this line, so the check passed." + (k.Current == "not set" ? " It passes although the value is not set." : ""));
            else if (k.State == CheckState.Fail) b.AppendLine("The running bitmask did not change on this line, so the check failed. The server does not have the value the tool wants.");
            else b.AppendLine("The tool could not evaluate this check and ended the whole evaluation here. Every category after this one was never scored.");
            if (k.Category == "NTLMLess") b.AppendLine("Expected in this preview: Microsoft says NTLM blocking is not hardened yet.");
            b.AppendLine("The evaluation reads configured values. A missing value does not prove that the protection is missing: verify behaviour for the settings that matter.");
            txtCheck.Text = b.ToString();
        }

        // ---------------------------------------------------------------- compare
        Control BuildCompare()
        {
            Panel page = new Panel();
            Label title = Title("Compare servers", "", out lblCmp);
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbA = new ComboBox(); cmbA.DropDownStyle = ComboBoxStyle.DropDownList; cmbA.Width = 220; cmbB = new ComboBox(); cmbB.DropDownStyle = ComboBoxStyle.DropDownList; cmbB.Width = 220;
            chkDiff = new CheckBox(); chkDiff.Text = "Only differences"; chkDiff.AutoSize = true; chkDiff.Margin = new Padding(12, 6, 0, 0);
            EventHandler ch = delegate { if (!syncing) FillCompare(); };
            cmbA.SelectedIndexChanged += ch; cmbB.SelectedIndexChanged += ch; chkDiff.CheckedChanged += ch;
            f.Controls.Add(FlowLabel("Server A")); f.Controls.Add(cmbA); f.Controls.Add(FlowLabel("Server B")); f.Controls.Add(cmbB); f.Controls.Add(chkDiff);
            SplitContainer sp = new SplitContainer(); sp.Dock = DockStyle.Fill; sp.Orientation = Orientation.Horizontal; sp.SplitterWidth = 8; sp.BackColor = Ui.Ground;
            gridCmpCat = new DataGridView(); Ui.StyleGrid(gridCmpCat); gridCmpCat.Dock = DockStyle.Fill;
            gridCmpCat.Columns.Add(Ui.Col("cat", "Category", 150)); gridCmpCat.Columns.Add(Ui.Col("n", "Checks", 40)); gridCmpCat.Columns.Add(Ui.Col("a", "Server A", 80)); gridCmpCat.Columns.Add(Ui.Col("b", "Server B", 80)); gridCmpCat.Columns.Add(Ui.Col("d", "Difference", 70));
            gridCmpChk = new DataGridView(); Ui.StyleGrid(gridCmpChk); gridCmpChk.Dock = DockStyle.Fill;
            gridCmpChk.Columns.Add(Ui.Col("cat", "Category", 80)); gridCmpChk.Columns.Add(Ui.Col("chk", "Check that differs", 230)); gridCmpChk.Columns.Add(Ui.Col("a", "Server A", 110)); gridCmpChk.Columns.Add(Ui.Col("b", "Server B", 110));
            sp.Panel1.Controls.Add(gridCmpCat); sp.Panel2.Controls.Add(gridCmpChk);
            page.Controls.Add(sp); page.Controls.Add(f); page.Controls.Add(lblCmp); page.Controls.Add(title);
            return page;
        }

        void FillCompare()
        {
            gridCmpCat.Rows.Clear(); gridCmpChk.Rows.Clear();
            if (cmbA.SelectedIndex < 0 || cmbB.SelectedIndex < 0 || runs.Count < 2) { lblCmp.Text = "Collect at least two servers to compare them."; return; }
            EvalRun a = runs[cmbA.SelectedIndex], b = runs[cmbB.SelectedIndex];
            gridCmpCat.Columns["a"].HeaderText = a.Server; gridCmpCat.Columns["b"].HeaderText = b.Server; gridCmpChk.Columns["a"].HeaderText = a.Server; gridCmpChk.Columns["b"].HeaderText = b.Server;
            List<string> names = new List<string>();
            foreach (CategoryResult c in a.Categories) names.Add(c.Name);
            foreach (CategoryResult c in b.Categories) if (!names.Contains(c.Name)) names.Add(c.Name);
            int same = 0, diff = 0, nc = 0, unread = 0;
            foreach (string n in names)
            {
                CategoryResult ca = a.Categories.Find(delegate(CategoryResult c) { return c.Name == n; }), cb = b.Categories.Find(delegate(CategoryResult c) { return c.Name == n; });
                bool sa = ca != null && ca.Scored, sb = cb != null && cb.Scored;
                string d; Color col;
                if (!sa || !sb) { d = "Not comparable"; col = Ui.Sub; nc++; }
                else if (ca.Passed == cb.Passed && ca.Total == cb.Total) { d = "Same"; col = Ui.Ok; same++; }
                else { d = "Differs"; col = Ui.Warn; diff++; }
                if (chkDiff.Checked && d != "Differs") continue;
                int i = gridCmpCat.Rows.Add(n, (ca != null ? ca.Total : cb.Total).ToString(CultureInfo.InvariantCulture), Cell(ca), Cell(cb), d);
                gridCmpCat.Rows[i].Cells["d"].Style.ForeColor = col; gridCmpCat.Rows[i].Cells["d"].Style.Font = Ui.Bold;
            }
            lblCmp.Text = (a.Rules != b.Rules ? "These two servers were scored with different rules, so compare single checks, not the scores. " : "") + same + " of " + (same + diff) + " comparable categories are identical, " + diff + " differ" + (nc > 0 ? ", " + nc + " not comparable" : "") + ".";
            if (a.HasChecks && b.HasChecks)
            {
                Dictionary<string, CheckResult> map = new Dictionary<string, CheckResult>(StringComparer.OrdinalIgnoreCase);
                foreach (CheckResult k in b.AllChecks) map[k.Category + "|" + k.Name] = k;
                foreach (CheckResult k in a.AllChecks)
                {
                    CheckResult o; if (!map.TryGetValue(k.Category + "|" + k.Name, out o)) continue;
                    if (k.State == CheckState.NotRead || o.State == CheckState.NotRead) { unread++; continue; }   // not known is not a difference
                    if (k.State == o.State && k.Current == o.Current) continue;
                    gridCmpChk.Rows.Add(k.Category, k.Name, k.State + ": " + k.Current, o.State + ": " + o.Current);
                }
                if (unread > 0) lblCmp.Text += " " + unread + " check(s) not read, so not compared.";
            }
        }
        static string Cell(CategoryResult c) { if (c == null) return "-"; if (!c.Scored) return c.NoScoreText; return c.Passed + "  -  " + c.PercentText; }

        // ---------------------------------------------------------------- harden
        Control BuildHarden()
        {
            Panel page = new Panel();
            Label title = Title("Harden by category", "", out lblHard);
            WrapLabel warn = new WrapLabel(34); warn.Edge = Ui.Amber; warn.Dock = DockStyle.Top; warn.BackColor = Ui.WarnBg; warn.ForeColor = Ui.Warn; warn.Padding = new Padding(14, 0, 10, 0); warn.TextAlign = ContentAlignment.MiddleLeft;
            warn.Text = "This page changes security settings on the selected server. Preview first. Removing the values later is not an undo, and on a domain controller a GPO is the better place for them.";

            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            cmbHard = new ComboBox(); cmbHard.DropDownStyle = ComboBoxStyle.DropDownList; cmbHard.Width = 240;
            cmbHard.SelectedIndexChanged += delegate { if (!syncing && cmbHard.SelectedIndex >= 0) SetCurrent(runs[cmbHard.SelectedIndex]); };
            Button lag = Ui.MakeButton("Select all lagging", false); lag.Width = 140; lag.Click += delegate { CheckHard(true); };
            Button none = Ui.MakeButton("Clear selection", false); none.Width = 120; none.Click += delegate { CheckHard(false); };
            f.Controls.Add(FlowLabel("Server")); f.Controls.Add(cmbHard); f.Controls.Add(lag); f.Controls.Add(none);

            Panel side = new Panel(); side.Dock = DockStyle.Right; side.Width = 268; side.Padding = new Padding(10, 0, 0, 0);
            FlowLayoutPanel btns = new FlowLayoutPanel(); btns.Dock = DockStyle.Fill; btns.AutoScroll = true; btns.FlowDirection = FlowDirection.TopDown; btns.WrapContents = false;
            Button b1 = Ui.MakeButton("What-if: show the changes", true); b1.Width = 258; b1.Margin = new Padding(0, 0, 0, 6); b1.Click += delegate { WhatIfLocal(); };
            Button b2 = Ui.MakeButton("What-if on the server (-WhatIf)", false); b2.Width = 258; b2.Margin = new Padding(0, 0, 0, 6); b2.Click += delegate { RunHard("whatif"); };
            Button b3 = Ui.MakeButton("List selector names", false); b3.Width = 258; b3.Margin = new Padding(0, 0, 0, 6); b3.Click += delegate { RunHard("list"); };
            Button b4 = Ui.MakeButton("Enable selected categories...", false); b4.Width = 258; b4.Margin = new Padding(0, 0, 0, 6); b4.ForeColor = Ui.Bad; b4.FlatAppearance.BorderColor = Ui.Bad; b4.Click += delegate { RunHard("apply"); };
            Button b5 = Ui.MakeButton("Remove hardened values...", false); b5.Width = 258; b5.Margin = new Padding(0, 0, 0, 6); b5.Click += delegate { RunHard("restore"); };
            btns.Controls.Add(b1); btns.Controls.Add(b2); btns.Controls.Add(b3); btns.Controls.Add(b4); btns.Controls.Add(b5);
            hIf = new KpiBox(); hIf.Dock = DockStyle.Top; hIf.Height = 74;
            Panel gap = new Panel(); gap.Dock = DockStyle.Top; gap.Height = 8;
            hNow = new KpiBox(); hNow.Dock = DockStyle.Top; hNow.Height = 74;
            Panel gap2 = new Panel(); gap2.Dock = DockStyle.Top; gap2.Height = 8;
            side.Controls.Add(btns); side.Controls.Add(gap2); side.Controls.Add(hIf); side.Controls.Add(gap); side.Controls.Add(hNow);

            gridHard = new DataGridView(); Ui.StyleGrid(gridHard); gridHard.Dock = DockStyle.Fill; gridHard.ReadOnly = false;
            DataGridViewCheckBoxColumn cc = new DataGridViewCheckBoxColumn(); cc.Name = "on"; cc.HeaderText = "Enable"; cc.FillWeight = 32; cc.MinimumWidth = Dpi.S(54); gridHard.Columns.Add(cc);
            gridHard.Columns.Add(Ui.Col("cat", "Category", 125)); gridHard.Columns.Add(Ui.Col("sel", "Selector (edit)", 110)); gridHard.Columns.Add(Ui.Col("now", "Now", 80));
            gridHard.Columns.Add(Ui.Col("lag", "Failing", 38)); gridHard.Columns.Add(Ui.Col("then", "If enabled", 55)); gridHard.Columns.Add(Ui.Col("note", "Note", 170));
            foreach (DataGridViewColumn c in gridHard.Columns) { c.ReadOnly = !(c.Name == "on" || c.Name == "sel"); c.SortMode = DataGridViewColumnSortMode.NotSortable; }
            gridHard.CurrentCellDirtyStateChanged += delegate { if (gridHard.IsCurrentCellDirty && gridHard.CurrentCell is DataGridViewCheckBoxCell) gridHard.CommitEdit(DataGridViewDataErrorContexts.Commit); };
            gridHard.CellValueChanged += delegate(object s, DataGridViewCellEventArgs e) { if (!syncing && e.RowIndex >= 0 && e.ColumnIndex == 0) UpdateProjection(); };

            SplitContainer sp = new SplitContainer(); sp.Dock = DockStyle.Fill; sp.Orientation = Orientation.Horizontal; sp.SplitterWidth = 8; sp.BackColor = Ui.Ground;
            Panel upper = new Panel(); upper.Dock = DockStyle.Fill; upper.Controls.Add(gridHard); upper.Controls.Add(side);
            sp.Panel1.Controls.Add(upper);
            tabsHard = new TabControl(); tabsHard.Dock = DockStyle.Fill;
            TabPage t1 = new TabPage("What-if and output"); TabPage t2 = new TabPage("Validation after the change");
            txtHard = new TextBox(); txtHard.Multiline = true; txtHard.ReadOnly = true; txtHard.ScrollBars = ScrollBars.Vertical; txtHard.WordWrap = true; txtHard.Dock = DockStyle.Fill; txtHard.BackColor = Color.White;
            txtHard.Font = Ui.Mono;
            gridVal = new DataGridView(); Ui.StyleGrid(gridVal); gridVal.Dock = DockStyle.Fill;
            gridVal.Columns.Add(Ui.Col("cat", "Category", 130)); gridVal.Columns.Add(Ui.Col("b", "Before", 70)); gridVal.Columns.Add(Ui.Col("a", "After", 70)); gridVal.Columns.Add(Ui.Col("d", "Change", 50));
            gridVal.Columns.Add(Ui.Col("x", "Expected", 60)); gridVal.Columns.Add(Ui.Col("f", "Still failing", 55)); gridVal.Columns.Add(Ui.Col("v", "Verdict", 150));
            t1.Controls.Add(txtHard); t2.Controls.Add(gridVal); tabsHard.TabPages.Add(t1); tabsHard.TabPages.Add(t2);
            sp.Panel2.Controls.Add(tabsHard);
            EventHandler place = delegate { try { if (sp.Height > Dpi.S(300)) sp.SplitterDistance = Math.Min(sp.Height - Dpi.S(120), Math.Max(Dpi.S(366), (int)(sp.Height * 0.56))); } catch { } };
            sp.SizeChanged += place; page.VisibleChanged += place;

            page.Controls.Add(Scroller(sp, 500)); page.Controls.Add(f); page.Controls.Add(warn); page.Controls.Add(lblHard); page.Controls.Add(title);
            return page;
        }

        void FillHarden()
        {
            if (gridHard == null) return;
            syncing = true;
            gridHard.Rows.Clear();
            EvalRun r = current;
            if (r != null)
                foreach (CategoryResult c in r.Categories)
                {
                    int lagging = c.Scored ? c.Total - c.Passed : 0;
                    int i = gridHard.Rows.Add(false, c.Name, Harden.DefaultSelector(c.Name), c.Scored ? c.Passed + " / " + c.Total + "  " + c.PercentText : c.NoScoreText,
                        c.Scored ? lagging.ToString(CultureInfo.InvariantCulture) : "-", c.Scored ? c.Total + " / " + c.Total : "-", Harden.Note(c, r.IsDc));
                    gridHard.Rows[i].Tag = c;
                    if (lagging > 0) gridHard.Rows[i].Cells["lag"].Style.ForeColor = Ui.Bad; else gridHard.Rows[i].DefaultCellStyle.ForeColor = Ui.Sub;
                    if (!c.Scored) gridHard.Rows[i].Cells["on"].ReadOnly = true;
                }
            syncing = false;
            if (r == null) lblHard.Text = "No server evaluated yet. Run a full evaluation on the Targets page first.";
            else if (r.Categories.Count == 0) lblHard.Text = r.Server + " - this result has no categories (" + r.Source + "). Run a full evaluation first.";
            else if (r.Rules.Length > 0) lblHard.Text = r.Server + " - " + Harden.NotFor2025;
            else lblHard.Text = r.Server + " - tick the categories to enable, one or many. Preview with What-if, then enable. " + (r.Host.Length == 0 ? "This result is saved output: what-if works, enabling needs a live evaluation." : "");
            UpdateProjection();
        }

        void CheckHard(bool lagging)
        {
            syncing = true;
            foreach (DataGridViewRow row in gridHard.Rows)
            {
                CategoryResult c = row.Tag as CategoryResult;
                row.Cells["on"].Value = lagging && c != null && c.Scored && c.Passed < c.Total;
            }
            syncing = false; UpdateProjection();
        }

        List<CategoryResult> PickedCats()
        {
            List<CategoryResult> l = new List<CategoryResult>();
            foreach (DataGridViewRow row in gridHard.Rows) if (Convert.ToBoolean(row.Cells["on"].Value, CultureInfo.InvariantCulture) && row.Tag is CategoryResult) l.Add((CategoryResult)row.Tag);
            return l;
        }
        List<string> PickedSelectors()
        {
            List<string> l = new List<string>();
            foreach (DataGridViewRow row in gridHard.Rows)
                if (Convert.ToBoolean(row.Cells["on"].Value, CultureInfo.InvariantCulture))
                {
                    string sel = Convert.ToString(row.Cells["sel"].Value, CultureInfo.InvariantCulture).Trim();
                    if (!l.Contains(sel)) l.Add(sel);
                }
            return l;
        }

        // What the score would be if every check of the ticked categories passed. This is an upper bound.
        void Projection(EvalRun r, List<CategoryResult> picked, out int pass, out int total)
        {
            pass = r.HasOverall ? r.OverallPass : r.PartialPass; total = r.HasOverall ? r.OverallTotal : r.PartialTotal;
            foreach (CategoryResult c in picked) if (c.Scored) pass += c.Total - c.Passed;
        }
        void UpdateProjection()
        {
            EvalRun r = current;
            if (r == null || r.Categories.Count == 0) { hNow.Set("Score now", "-", Ui.Ink); hIf.Set("If enabled (upper bound)", "-", Ui.Ink); return; }
            int pass, total; Projection(r, PickedCats(), out pass, out total);
            int now = r.HasOverall ? r.OverallPass : r.PartialPass;
            hNow.Set(r.HasOverall ? "Score now" : "Now (scored categories only)", total > 0 ? EvalRun.Truncated(now, total) + "   " + now + " / " + total : "-", Ui.Ink);
            hIf.Set("If enabled (upper bound)", total > 0 ? EvalRun.Truncated(pass, total) + "   " + pass + " / " + total : "-", pass > now ? Ui.Ok : Ui.Ink);
        }

        // Calculated from the last evaluation. Nothing is started on the server.
        void WhatIfLocal()
        {
            EvalRun r = current; List<CategoryResult> picked = PickedCats();
            if (r != null && r.Rules.Length > 0) { MessageBox.Show(this, Harden.NotFor2025, Brand.Name); return; }
            if (r == null || picked.Count == 0) { MessageBox.Show(this, "Tick at least one category first.", Brand.Name); return; }
            int pass, total; Projection(r, picked, out pass, out total);
            int now = r.HasOverall ? r.OverallPass : r.PartialPass;
            StringBuilder b = new StringBuilder();
            b.AppendLine("WHAT-IF for " + r.Server + " - calculated from the evaluation of " + r.Collected.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ". Nothing was started on the server.");
            b.AppendLine();
            b.AppendLine("Command that enabling would run:   " + Const.ToolName + " " + Harden.ApplyArgs(PickedSelectors()));
            b.AppendLine("Score now:                         " + EvalRun.Truncated(now, total) + "  (" + now + " / " + total + ")" + (r.HasOverall ? "" : "  - scored categories only, the run has no overall score"));
            b.AppendLine("Score if every picked check passes: " + EvalRun.Truncated(pass, total) + "  (" + pass + " / " + total + ")   +" + (pass - now) + " checks");
            b.AppendLine("This is an upper bound. Microsoft says some checks stay unmet on domain controllers even when applied, and components that are not installed cannot pass.");
            foreach (CategoryResult c in picked)
            {
                b.AppendLine(); b.AppendLine(c.Name + "   now " + c.Passed + " / " + c.Total + "   ->   up to " + c.Total + " / " + c.Total + "   (" + (c.Total - c.Passed) + " value(s) would change)");
                string note = Harden.Note(c, r.IsDc); if (note.Length > 0) b.AppendLine("  NOTE: " + note);
                if (c.Checks.Count == 0) { b.AppendLine("  (no per-check data in this result)"); continue; }
                foreach (CheckResult k in c.Checks) if (k.State != CheckState.Pass) b.AppendLine("  would change   " + k.Name + "      current: " + k.Current);
            }
            b.AppendLine(); b.AppendLine("The hardened target value of each check is set by Microsoft's tables and is not printed by the evaluation. Use 'What-if on the server' to let the tool itself list what it would write.");
            txtHard.Text = b.ToString(); tabsHard.SelectedIndex = 0; Say("What-if calculated for " + picked.Count + " categor" + (picked.Count == 1 ? "y." : "ies."));
        }

        bool ConfirmChange(EvalRun r, string action, string command, int count)
        {
            using (Form d = new Form())
            {
                d.Text = Brand.Name + " - confirm the change"; d.FormBorderStyle = FormBorderStyle.FixedDialog; d.MaximizeBox = false; d.MinimizeBox = false; d.StartPosition = FormStartPosition.CenterParent;
                d.ClientSize = new Size(600, 400); d.Font = Ui.Base; d.BackColor = Color.White;
                Label t = new Label(); t.SetBounds(16, 14, 568, 232);
                t.Text = action + " on " + r.Server + (r.IsDc ? " (domain controller)" : "") + "\r\n\r\nCommand:  " + command + "\r\n\r\n"
                    + "- This changes security settings in " + count + " selector(s). Services and logons can be affected.\r\n"
                    + (r.Rules.Length > 0 ? "- Undo: the app can write the old values back until you close it. They also stay in ADHardenCheck_changes.log.\r\n"
                        : "- Removing the values later (-rp) returns standard Windows Server behaviour. It does not bring back your earlier settings.\r\n")
                    + "- On a server managed by Group Policy or OSConfig the change can conflict with that management.\r\n"
                    + (r.IsDc ? "- This is a domain controller. Microsoft and the author recommend a GPO for these values instead.\r\n" : "")
                    + "- A restart may be needed before every value takes effect.\r\n"
                    + "" + (r.Rules.Length > 0 ? "- " : "- Windows Server 2028 is preview software. ") + "Use a lab or an approved change, with a tested backup.";
                CheckBox c = new CheckBox(); c.Text = "I have previewed the change and have a tested way back (backup, snapshot or rebuild)."; c.SetBounds(16, 252, 568, 24);
                Label l = new Label(); l.Text = "Type the server name to confirm:  " + r.Server; l.SetBounds(16, 286, 568, 20);
                TextBox x = new TextBox(); x.SetBounds(16, 310, 300, 23);
                Button ok = Ui.MakeButton("Change the server", false); ok.SetBounds(336, 352, 150, 32); ok.ForeColor = Ui.Bad; ok.FlatAppearance.BorderColor = Ui.Bad; ok.Enabled = false; ok.DialogResult = DialogResult.OK;
                Button no = Ui.MakeButton("Cancel", true); no.SetBounds(496, 352, 88, 32); no.DialogResult = DialogResult.Cancel;
                EventHandler chk = delegate { ok.Enabled = c.Checked && string.Equals(x.Text.Trim(), r.Server, StringComparison.OrdinalIgnoreCase); };
                c.CheckedChanged += chk; x.TextChanged += chk;
                d.Controls.Add(t); d.Controls.Add(c); d.Controls.Add(l); d.Controls.Add(x); d.Controls.Add(ok); d.Controls.Add(no); d.CancelButton = no; Dpi.Fit(d);
                return d.ShowDialog(this) == DialogResult.OK;
            }
        }

        void RunHard(string kind)
        {
            if (busy) return;
            EvalRun r = current;
            if (r == null) { MessageBox.Show(this, "Evaluate a server first.", Brand.Name); return; }
            if (r.Host.Length == 0) { MessageBox.Show(this, "This result is saved output. Run a full evaluation of the server on the Targets page first, then come back.", Brand.Name); return; }
            if (r.Rules.Length > 0) { MessageBox.Show(this, Harden.NotFor2025, Brand.Name); return; }
            List<string> sel = PickedSelectors(); List<CategoryResult> picked = PickedCats();
            bool change = kind == "apply" || kind == "restore";
            if (kind != "list")
            {
                if (sel.Count == 0) { MessageBox.Show(this, "Tick at least one category first.", Brand.Name); return; }
                foreach (string x in sel) if (!Harden.ValidSelector(x)) { MessageBox.Show(this, "'" + x + "' is not a valid selector. Use letters, digits and underscore only.", Brand.Name); return; }
            }
            if (change)
            {
                if (r.Source != "Live run" && r.Source != "Remote run") { MessageBox.Show(this, "Run a full evaluation of this server first. A change is only allowed on top of a full, current evaluation.", Brand.Name); return; }
                if ((DateTime.Now - r.Collected).TotalMinutes > 60) { MessageBox.Show(this, "The evaluation of this server is older than one hour. Run it again first, so that before and after can be compared.", Brand.Name); return; }
                if (r.Local && !LocalRun.IsElevated()) { MessageBox.Show(this, LocalRun.NoUac, Brand.Name); return; }
            }
            Account a = ReadAccount();
            string args = kind == "apply" ? Harden.ApplyArgs(sel) : (kind == "restore" ? Harden.RestoreArgs(sel) : "");
            string ps = kind == "whatif" ? Harden.WhatIfCommand(sel) : (kind == "list" ? Harden.ListCommand : "");
            string shown = change ? Const.ToolName + " " + args : ps;
            if (change && !ConfirmChange(r, kind == "apply" ? "Enable the hardened values" : "Remove the hardened values", shown, sel.Count)) return;

            txtHard.Text = "> " + shown + "   (on " + r.Server + ")\r\n"; tabsHard.SelectedIndex = 0;
            SetBusy(true, (change ? "Changing " : "Asking ") + r.Server + "...");
            if (change) Harden.LogAction(r.Server + "  START  " + shown + "  before=" + r.PercentText + "  by=" + Environment.UserDomainName + "\\" + Environment.UserName);
            Thread th = new Thread(delegate()
            {
                string[] lines = null; string error = null; EvalRun after = null;
                try { lines = change ? Harden.Tool(r, a, args, Log) : Harden.PowerShell(r, a, ps, Log); }
                catch (Exception ex) { error = ex.Message; AppLog.Error("Harden", shown, ex); }
                if (lines != null) foreach (string ln in lines) AppLog.Debug("Harden", "> " + ln);
                if (change && error == null)
                {
                    try { Target t = new Target(); t.Host = r.Host; t.IsLocal = r.Local; t.Domain = r.Domain; t.IsDc = r.IsDc; after = Collector.One(t, CollectMode.FullEvaluation, a, Log); }
                    catch (Exception ex) { error = "The change ran, but the evaluation afterwards failed: " + ex.Message; }
                }
                Ui2(delegate
                {
                    StringBuilder b = new StringBuilder(txtHard.Text);
                    if (lines != null) foreach (string l in lines) b.AppendLine(l);
                    if (error != null) b.AppendLine("ERROR: " + error);
                    if (!change && lines != null && lines.Length == 0) b.AppendLine("(the command printed nothing)");
                    if (change) Harden.LogAction(r.Server + "  END    " + shown + "  " + (error != null ? "error=" + error : "after=" + (after != null ? after.PercentText + " " + after.StateText : "?")));
                    if (after != null)
                    {
                        FillValidation(r, after, picked, kind == "apply");
                        b.AppendLine(); b.AppendLine("Evaluated again: " + after.StateText + ", " + after.PercentText + " (before: " + r.PercentText + "). See the tab 'Validation after the change'.");
                        b.AppendLine("A restart may be needed before every value takes effect. The action was written to ADHardenCheck_actions.log in the Desktop folder ADHardenCheck.");
                        AddRun(after); SetCurrent(after);
                        tabsHard.SelectedIndex = 1;
                    }
                    txtHard.Text = b.ToString();
                    SetBusy(false, error != null ? "Finished with an error." : (change ? "The change was made and the server was evaluated again." : "Done. Nothing was changed."));
                });
            });
            th.IsBackground = true; th.Start();
        }

        // Before and after, category by category, for the categories that were picked.
        void FillValidation(EvalRun before, EvalRun after, List<CategoryResult> picked, bool applied)
        {
            gridVal.Rows.Clear();
            foreach (CategoryResult c in picked)
            {
                string name = c.Name;
                CategoryResult n = after.Categories.Find(delegate(CategoryResult z) { return z.Name == name; });
                string verdict; Color col;
                if (n == null || !n.Scored) { verdict = "Not scored after the change"; col = Ui.Bad; }
                else if (!applied) { verdict = n.Passed < c.Passed ? "Values removed" : "No change measured"; col = Ui.Ink; }
                else if (n.Passed == n.Total) { verdict = "Fully met"; col = Ui.Ok; }
                else if (n.Passed > c.Passed) { verdict = "Improved, " + (n.Total - n.Passed) + " still unmet"; col = Ui.Warn; }
                else { verdict = "No change measured - check the selector, GPO conflicts or a pending restart"; col = Ui.Bad; }
                int i = gridVal.Rows.Add(c.Name, c.Passed + " / " + c.Total, n != null && n.Scored ? n.Passed + " / " + n.Total : "-", n != null && n.Scored ? (n.Passed - c.Passed).ToString("+0;-0;0", CultureInfo.InvariantCulture) : "-",
                    applied ? c.Total + " / " + c.Total : "-", n != null && n.Scored ? (n.Total - n.Passed).ToString(CultureInfo.InvariantCulture) : "-", verdict);
                gridVal.Rows[i].Cells["v"].Style.ForeColor = col; gridVal.Rows[i].Cells["v"].Style.Font = Ui.Bold;
            }
            int j = gridVal.Rows.Add("OVERALL", before.HasOverall ? before.OverallPass + " / " + before.OverallTotal + "  " + before.PercentText : before.StateText,
                after.HasOverall ? after.OverallPass + " / " + after.OverallTotal + "  " + after.PercentText : after.StateText,
                before.HasOverall && after.HasOverall ? (after.OverallPass - before.OverallPass).ToString("+0;-0;0", CultureInfo.InvariantCulture) : "-", "-", after.HasOverall ? (after.OverallTotal - after.OverallPass).ToString(CultureInfo.InvariantCulture) : "-",
                after.State == RunState.Complete ? "Evaluation complete" : after.StateText);
            gridVal.Rows[j].DefaultCellStyle.Font = Ui.Bold;
        }

        // ---------------------------------------------------------------- events
        Control BuildEvents()
        {
            Panel page = new Panel();
            Label title = Title("Event log", "Events 1000 (completed) and 1001 (failed) of " + Const.Channel, out lblEv);
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            txtEvHost = new TextBox(); txtEvHost.Width = 280;
            Button read = Ui.MakeButton("Read events", true); read.Width = 110; read.Click += delegate { ReadEvents(); };
            f.Controls.Add(FlowLabel("Server (empty = this server)")); f.Controls.Add(txtEvHost); f.Controls.Add(read);
            gridEvents = new DataGridView(); Ui.StyleGrid(gridEvents); gridEvents.Dock = DockStyle.Fill;
            gridEvents.Columns.Add(Ui.Col("t", "Time", 60)); gridEvents.Columns.Add(Ui.Col("id", "Event", 30)); gridEvents.Columns.Add(Ui.Col("x", "Text", 330));
            page.Controls.Add(gridEvents); page.Controls.Add(f); page.Controls.Add(lblEv); page.Controls.Add(title);
            return page;
        }
        void ReadEvents()
        {
            string host = txtEvHost.Text.Trim(); Account a = ReadAccount();
            Say("Reading events...");
            Thread th = new Thread(delegate()
            {
                List<EventRow> rows = null; string error = null;
                try { rows = EventLogSource.Read(Collector.IsLocal(host) ? null : host, a, 100); } catch (Exception ex) { error = ex.Message; AppLog.Error("EventLog", "Read " + host, ex); }
                Ui2(delegate
                {
                    gridEvents.Rows.Clear();
                    if (error != null) { Say("Events could not be read: " + error); return; }
                    foreach (EventRow r in rows)
                    {
                        int i = gridEvents.Rows.Add(r.Time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), r.Id.ToString(CultureInfo.InvariantCulture), r.Text);
                        if (r.Id == 1001) gridEvents.Rows[i].DefaultCellStyle.ForeColor = Ui.Bad;
                    }
                    Say(rows.Count + " event(s) read.");
                });
            });
            th.IsBackground = true; th.Start();
        }

        // ---------------------------------------------------------------- app console
        Control BuildConsole()
        {
            Panel page = new Panel();
            Label sub; Label title = Title("App console", "Log file: " + (AppLog.FilePath.Length > 0 ? AppLog.FilePath : "(the log file could not be created)"), out sub);
            FlowLayoutPanel f = new FlowLayoutPanel(); Ui.Bar(f);
            chkDebug = new CheckBox(); chkDebug.Text = "Show debug lines"; chkDebug.AutoSize = true; chkDebug.Margin = new Padding(4, 7, 8, 0); chkDebug.Checked = debugMode;
            chkFollow = new CheckBox(); chkFollow.Text = "Follow"; chkFollow.AutoSize = true; chkFollow.Margin = new Padding(4, 7, 8, 0); chkFollow.Checked = true;
            txtLogFilter = new TextBox(); txtLogFilter.Width = 200;
            Button copy = Ui.MakeButton("Copy", false); copy.Width = 70; copy.Click += delegate { if (rtbLog.TextLength > 0) Clipboard.SetText(rtbLog.Text.Replace("\n", "\r\n")); Say("The console text was copied."); };
            Button clear = Ui.MakeButton("Clear view", false); clear.Width = 96; clear.Click += delegate { consoleFrom = DateTime.Now; RenderConsole(); };
            Button folder = Ui.MakeButton("Open log folder", false); folder.Width = 126; folder.Click += delegate { try { Process.Start(AppLog.Folder); } catch (Exception ex) { Say("The folder could not be opened: " + ex.Message); } };
            Button collect = Ui.MakeButton("Collect logs...", true); collect.Width = 120; collect.Click += delegate { CollectLogs(); };
            f.Controls.Add(chkDebug); f.Controls.Add(chkFollow); f.Controls.Add(FlowLabel("Filter")); f.Controls.Add(txtLogFilter); f.Controls.Add(copy); f.Controls.Add(clear); f.Controls.Add(folder); f.Controls.Add(collect);
            rtbLog = new RichTextBox(); rtbLog.Dock = DockStyle.Fill; rtbLog.ReadOnly = true; rtbLog.BackColor = Color.White; rtbLog.BorderStyle = BorderStyle.FixedSingle; rtbLog.WordWrap = false; rtbLog.DetectUrls = false; rtbLog.HideSelection = false;
            rtbLog.Font = Ui.Mono;
            lblLogCount = new Label(); lblLogCount.Dock = DockStyle.Bottom; lblLogCount.Height = 22; lblLogCount.ForeColor = Ui.Sub;
            chkDebug.CheckedChanged += delegate { RenderConsole(); };
            txtLogFilter.TextChanged += delegate { RenderConsole(); };
            page.Controls.Add(rtbLog); page.Controls.Add(lblLogCount); page.Controls.Add(f); page.Controls.Add(sub); page.Controls.Add(title);
            AppLog.Added += delegate(LogLine l) { Ui2(delegate { AppendConsole(l, true); }); };
            RenderConsole();
            return page;
        }

        bool ConsoleShows(LogLine l)
        {
            if (l.Time < consoleFrom) return false;
            if (l.Level == LogLevel.Debug && !chkDebug.Checked) return false;
            string q = txtLogFilter.Text.Trim();
            return q.Length == 0 || l.ToString().IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }
        static Color LevelColor(LogLevel l) { return l == LogLevel.Error ? Ui.Bad : (l == LogLevel.Warn ? Ui.Warn : (l == LogLevel.Debug ? Ui.Sub : Ui.Ink)); }

        void AppendConsole(LogLine l, bool live)
        {
            if (rtbLog == null || rtbLog.IsDisposed) return;
            if (live) { logTotal++; if (l.Level == LogLevel.Error) logErrors++; else if (l.Level == LogLevel.Warn) logWarnings++; }
            if (ConsoleShows(l))
            {
                rtbLog.SelectionStart = rtbLog.TextLength; rtbLog.SelectionLength = 0; rtbLog.SelectionColor = LevelColor(l.Level);
                rtbLog.AppendText(l.ToString() + "\n"); logShown++;
                if (chkFollow.Checked) { rtbLog.SelectionStart = rtbLog.TextLength; rtbLog.ScrollToCaret(); }
            }
            if (live) ConsoleCount();
        }
        void ConsoleCount()
        {
            lblLogCount.Text = logShown + " line(s) shown of " + logTotal + " - " + logErrors + " error(s), " + logWarnings + " warning(s)" + (chkDebug.Checked ? "" : " - debug lines are hidden; tick 'Show debug lines' to see them");
        }
        // Rebuilds the view from the lines kept in memory, so that the debug switch and the filter act on everything.
        void RenderConsole()
        {
            if (rtbLog == null) return;
            List<LogLine> all = AppLog.Snapshot();
            rtbLog.SuspendLayout(); rtbLog.Clear(); logShown = 0; logTotal = all.Count; logErrors = 0; logWarnings = 0;
            foreach (LogLine l in all) { if (l.Level == LogLevel.Error) logErrors++; else if (l.Level == LogLevel.Warn) logWarnings++; AppendConsole(l, false); }
            rtbLog.ResumeLayout(); ConsoleCount();
        }

        void CollectLogs()
        {
            DialogResult q = MessageBox.Show(this, "Collect the session logs, the action log and a diagnostics text into one ZIP in the Desktop folder ADHardenCheck.\r\n\r\n"
                + "Also include the raw tool output of the servers in this window? It lists server names and their security settings.\r\n\r\nYes = include it, No = logs only.",
                Brand.Name, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
            if (q == DialogResult.Cancel) return;
            try
            {
                string zip = AppLog.Collect(runs, q == DialogResult.Yes);
                Say("Logs collected: " + zip);
                try { Process.Start("explorer.exe", "/select,\"" + zip + "\""); } catch { }
            }
            catch (Exception ex) { AppLog.Error("Log", "Log collection failed", ex); MessageBox.Show(this, "The logs could not be collected: " + ex.Message, Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        // ---------------------------------------------------------------- about
        Control BuildAbout()
        {
            Panel page = new Panel(); page.AutoScroll = true;
            CardPanel card = new CardPanel(); card.Dock = DockStyle.Top; card.Height = 520; card.Padding = new Padding(24);
            PictureBox pb = new PictureBox(); pb.Image = Ui.Logo(96); pb.SetBounds(24, 24, 96, 96); card.Controls.Add(pb);
            int x = 146, y = 24;
            Label n = new Label(); n.Text = Brand.Name + " " + Brand.Version; n.Font = Ui.H1; n.AutoSize = true; n.Location = new Point(x, y); card.Controls.Add(n); y += 34;
            Label l1 = new Label(); l1.Text = Join("  -  ", Brand.License, Brand.Exe); l1.ForeColor = Ui.Sub; l1.AutoSize = true; l1.Location = new Point(x + 2, y); card.Controls.Add(l1); y += 24;
            Label l2 = new Label(); l2.Text = "Read the Windows Server 2028 hardening score check by check, preview a change, and harden category by category"; l2.ForeColor = Ui.Action; l2.Font = Ui.Bold; l2.AutoSize = true; l2.Location = new Point(x + 2, y); card.Controls.Add(l2); y += 42;
            string[][] rows = new string[][] { new string[]{"Tool", Brand.Exe}, new string[]{"Version", Brand.Version}, new string[]{"Author", Brand.Author + " - " + Brand.AuthorRole}, new string[]{"Team", Brand.Team},
                new string[]{"Website", Brand.Site}, new string[]{"Project", Brand.Project}, new string[]{"Contact", Brand.Mail} };
            foreach (string[] r in rows)
            {
                if (r[1].Length == 0) continue;
                Label k = new Label(); k.Text = r[0]; k.Font = Ui.Bold; k.AutoSize = true; k.Location = new Point(x + 2, y); card.Controls.Add(k);
                if (r[1].StartsWith("http", StringComparison.OrdinalIgnoreCase) || r[0] == "Contact")
                {
                    LinkLabel v = new LinkLabel(); v.Text = r[1]; v.AutoSize = true; v.Location = new Point(x + 80, y); v.LinkColor = Ui.Action; string url = r[0] == "Contact" ? "mailto:" + r[1] : r[1];
                    v.LinkClicked += delegate { try { Process.Start(url); } catch { } }; card.Controls.Add(v);
                }
                else { Label v = new Label(); v.Text = r[1]; v.UseMnemonic = false; v.AutoSize = true; v.Location = new Point(x + 80, y); card.Controls.Add(v); }
                y += 22;
            }
            y += 8;
            Button fb = Ui.MakeButton("Send feedback", true); fb.SetBounds(x + 2, y, 130, 30);
            fb.Click += delegate { try { Process.Start("mailto:" + Brand.Mail + "?subject=" + Uri.EscapeDataString(Brand.Name + " " + Brand.Version + " feedback")); } catch { } };
            Button cd = Ui.MakeButton("Copy diagnostics", false); cd.SetBounds(x + 142, y, 140, 30);
            cd.Click += delegate
            {
                Clipboard.SetText(AppLog.Diagnostics(runs)); Say("Diagnostics copied to the clipboard.");
            };
            Button cl = Ui.MakeButton("Collect logs...", false); cl.SetBounds(x + 292, y, 130, 30); cl.Click += delegate { CollectLogs(); };
            card.Controls.Add(fb); card.Controls.Add(cd); card.Controls.Add(cl); y += 44;
            Label cp = new Label(); cp.Text = Join(". ", Brand.Copyright, Brand.License) + "."; cp.ForeColor = Ui.Sub; cp.AutoSize = true; cp.Location = new Point(x + 2, y); card.Controls.Add(cp); y += 34;
            Label body = new Label(); body.AutoSize = false; body.UseMnemonic = false;
            body.Text = Brand.Name + " reads what MSHardenedPolicyEval reports and explains it. It shows the overall score, every category and every check, says clearly when an evaluation stopped before it scored, and compares servers side by side.\r\n\r\n"
                + "How it works\r\n"
                + "  -  Collecting only reads: the built-in tool is started with -v, so no setting is applied or removed.\r\n"
                + "  -  Changes happen only on the Harden page (whole categories with -ap) and the Explore page (single checks: registry, audit, user rights). Each shows a what-if first, asks for the typed server name, keeps the old value for revert and evaluates again to validate.\r\n"
                + "  -  When an evaluation stops on a missing required registry value (RecoveryConsole\\SetCommand, status 0x1F), the dashboard offers to create it and evaluate again.\r\n"
                + "  -  Reads each check from the verbose output: a check passed when the running bitmask changed on its line.\r\n"
                + "  -  Holds its own totals against the totals the tool prints, and reports a stopped run as stopped.\r\n"
                + "  -  Finds domain controllers by LDAP in the domain or forest you type. Trusts are never enumerated.\r\n"
                + "  -  Uses your Windows logon. With smart-card logon no password is needed anywhere.\r\n\r\n"
                + "Requirements\r\n"
                + "MSHardenedPolicyEval exists only on Windows Server 2028 preview builds. Windows Server 2025 is scored with the app's own rules; the Explore page can enable its settings. Older servers are listed and skipped. Score only needs read access to the event log of each server. "
                + "Full evaluation needs administrator rights on the target, and on a remote server the WMI and file-sharing firewall rules. The app itself needs .NET Framework 4.5 or later and asks for no elevation.\r\n\r\n"
                + "Logs\r\n"
                + "Each complete evaluation is kept in the Desktop folder ADHardenCheck\\Snapshots, so that the page What changed can compare it with the next one. Each session writes a log to the Desktop folder ADHardenCheck\\Logs (the newest 20 are kept). The App console page shows it live, with debug lines on request, and 'Collect logs' packs the logs and a diagnostics text into one ZIP for support. Passwords are never logged.\r\n\r\n"
                + "Usage and copyright\r\n"
                + Brand.Copyright + ". " + (Brand.License.Length > 0 ? Brand.License + ". " : "") + Brand.Usage + "\r\n"
                + "Reports and exports contain server names and security settings: treat them as confidential.\r\n"
                + "Questions, feedback and bug reports: " + Brand.Mail + "  -  " + Brand.Site + "\r\n\r\n"
                + "Independent research. Not affiliated with or endorsed by Microsoft. Windows Server 2028 is preview software; names and checks may change.";
            body.Location = new Point(x + 2, y); card.Controls.Add(body);
                        EventHandler lay = delegate
            {
                int w = Math.Max(Dpi.S(320), card.ClientSize.Width - body.Left - Dpi.S(40)); l2.MaximumSize = new Size(w, 0);
                Size m = TextRenderer.MeasureText(body.Text, body.Font, new Size(w, 10000), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);
                body.Size = new Size(w, m.Height + Dpi.S(24)); card.Height = body.Bottom + Dpi.S(24);
            };
            card.SizeChanged += lay; lay(null, EventArgs.Empty);
            page.Controls.Add(card);
            return page;
        }

        // ---------------------------------------------------------------- shared
        void SyncCombos()
        {
            syncing = true;
            ComboBox[] all = new ComboBox[] { cmbDash, cmbChecks, cmbA, cmbB, cmbHard, cmbExp, cmbDrift };
            int[] keep = new int[] { -1, -1, cmbA.SelectedIndex, cmbB.SelectedIndex };
            foreach (ComboBox c in all) { c.Items.Clear(); foreach (EvalRun r in runs) c.Items.Add(r.Server + "  (" + r.StateText + ")"); }
            int cur = current == null ? -1 : runs.IndexOf(current);
            cmbDash.SelectedIndex = cur; cmbChecks.SelectedIndex = cur; cmbHard.SelectedIndex = cur; cmbExp.SelectedIndex = cur; cmbDrift.SelectedIndex = cur;
            if (runs.Count > 0) { cmbA.SelectedIndex = keep[2] >= 0 && keep[2] < runs.Count ? keep[2] : 0; cmbB.SelectedIndex = keep[3] >= 0 && keep[3] < runs.Count ? keep[3] : Math.Min(1, runs.Count - 1);
                if (runs.Count > 1 && cmbA.SelectedIndex == cmbB.SelectedIndex) cmbB.SelectedIndex = cmbA.SelectedIndex == 0 ? 1 : 0; }
            syncing = false;
        }

        void RefreshAll()
        {
            if (gridFleet == null || cmbDash == null || gridCmpCat == null || gridHard == null || tree == null) return;
            if (current != null && !runs.Contains(current)) current = runs.Count > 0 ? runs[0] : null;
            Backfill();
            SyncCombos(); FillFleet(); FillDashboard(); FillChecks(); FillCompare(); FillHarden(); FillExplorer(); FillDrift();
        }

        // A stopped run lists only the categories it reached. When a complete run is loaded as well,
        // the categories that were never reached are added from it, marked "Not reached".
        void Backfill()
        {
            EvalRun reference = null;
            foreach (EvalRun r in runs) if (r.State == RunState.Complete && r.Rules.Length == 0 && r.Categories.Count > 0 && (reference == null || r.Categories.Count > reference.Categories.Count)) reference = r;
            if (reference == null) return;
            foreach (EvalRun r in runs)
            {
                if (r.State != RunState.Stopped || r.Backfilled || r.Categories.Count == 0) continue;
                foreach (CategoryResult c in reference.Categories)
                {
                    string name = c.Name;
                    if (r.Categories.Exists(delegate(CategoryResult x) { return string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase); })) continue;
                    CategoryResult n = new CategoryResult(); n.Name = c.Name; n.Order = r.Categories.Count; n.ToolTotal = c.Total; n.Reached = false;
                    r.Categories.Add(n);
                }
                r.Backfilled = true;
            }
        }

        string Ask(string title, string filter, string name)
        {
            using (SaveFileDialog d = new SaveFileDialog())
            {
                d.Title = title; d.Filter = filter; d.InitialDirectory = Report.DefaultFolder(); d.FileName = name;
                return d.ShowDialog(this) == DialogResult.OK ? d.FileName : null;
            }
        }
        static string Stamp() { return DateTime.Now.ToString("yyyyMMdd_HHmm", CultureInfo.InvariantCulture); }
        void ExportHtml()
        {
            if (runs.Count == 0) { MessageBox.Show(this, "There is nothing to export yet.", Brand.Name); return; }
            string f = Ask("Export HTML report", "HTML report (*.html)|*.html", "ADHardenCheck_report_" + Stamp() + ".html"); if (f == null) return;
            try { File.WriteAllText(f, Report.Html(runs), new UTF8Encoding(true)); Say("Report saved: " + f); try { Process.Start(f); } catch { } }
            catch (Exception ex) { MessageBox.Show(this, "The report could not be saved: " + ex.Message, Brand.Name); }
        }
        void ExportCsv()
        {
            bool any = false; foreach (EvalRun r in runs) if (r.HasChecks) any = true;
            if (!any) { MessageBox.Show(this, "No per-check data to export. Run a full evaluation or open saved output first.", Brand.Name); return; }
            string f = Ask("Export checks CSV", "CSV file (*.csv)|*.csv", "ADHardenCheck_checks_" + Stamp() + ".csv"); if (f == null) return;
            try { File.WriteAllText(f, Report.Csv(runs), new UTF8Encoding(true)); Say("CSV saved: " + f); }
            catch (Exception ex) { MessageBox.Show(this, "The file could not be saved: " + ex.Message, Brand.Name); }
        }
        void SaveRaw()
        {
            if (current == null || current.RawOutput.Length == 0) { MessageBox.Show(this, "The selected server has no raw output (score-only result).", Brand.Name); return; }
            string f = Ask("Save raw output", "Text file (*.txt)|*.txt", "ADHardenCheck_" + current.Server + "_" + Stamp() + ".txt"); if (f == null) return;
            try { File.WriteAllText(f, current.RawOutput, new UTF8Encoding(true)); Say("Raw output saved: " + f); }
            catch (Exception ex) { MessageBox.Show(this, "The file could not be saved: " + ex.Message, Brand.Name); }
        }
    }
}
