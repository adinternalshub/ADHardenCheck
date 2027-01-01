// ADInternals HardenCheck - branding, logo and custom controls
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace ADHardenCheck
{
    // Everything that names the tool is here. Change these texts to rebrand; nothing else needs to change.
    public static class Brand
    {
        public const string Name = "ADInternals HardenCheck";
        public const string Exe = "ADHardenCheck.exe";
        public const string Version = "2.9.1";
        public const string Tagline = "Evaluate, harden and monitor Windows Server 2028 and 2025";
        public const string Author = "Jinish Kunjilikkattil";
        public const string AuthorRole = "Active Directory Engineer & Researcher";
        public const string Team = "ADInternals Hub";
        public const string Site = "https://adinternalshub.com/";
        public const string Project = "https://github.com/adinternalshub/ADHardenCheck";   // hidden while empty
        public const string Mail = "support@adinternalshub.com";
        public const string License = "Released under the MIT License";   // see the LICENSE file; hidden while empty
        public const string Usage = "Free to use, copy and change under the terms of the MIT License. Provided as is, without warranty of any kind. Use it only on systems you are authorised to administer.";
        public const string Copyright = "Copyright (c) 2026 Jinish Kunjilikkattil";
    }

    public static class Ui
    {
        public static readonly Color Ink = Color.FromArgb(0x17, 0x21, 0x2F);
        public static readonly Color Sub = Color.FromArgb(0x4A, 0x57, 0x68);
        public static readonly Color Line = Color.FromArgb(0xD8, 0xDF, 0xE7);
        public static readonly Color Ground = Color.FromArgb(0xF2, 0xF5, 0xF9);
        public static readonly Color BrandDark = Color.FromArgb(0x0B, 0x25, 0x45);
        public static readonly Color Action = Color.FromArgb(0x0F, 0x62, 0xB8);
        public static readonly Color Tint = Color.FromArgb(0xE5, 0xF0, 0xFB);
        public static readonly Color Ok = Color.FromArgb(0x0B, 0x7A, 0x53);
        public static readonly Color OkBg = Color.FromArgb(0xE3, 0xF5, 0xEC);
        public static readonly Color OkGraph = Color.FromArgb(0x12, 0xA2, 0x6F);
        public static readonly Color Bad = Color.FromArgb(0xB4, 0x23, 0x18);
        public static readonly Color BadBg = Color.FromArgb(0xFD, 0xEC, 0xEA);
        public static readonly Color Warn = Color.FromArgb(0x8A, 0x52, 0x00);
        public static readonly Color WarnBg = Color.FromArgb(0xFF, 0xF3, 0xD6);
        public static readonly Color Amber = Color.FromArgb(0xE0, 0x8A, 0x00);
        public static readonly Color Track = Color.FromArgb(0xE1, 0xE7, 0xEE);

        // Semibold reads better than bold in names and headings. A server without that font gets bold.
        static readonly string SemiName = HasFont("Segoe UI Semibold") ? "Segoe UI Semibold" : "";
        static bool HasFont(string n) { try { using (FontFamily f = new FontFamily(n)) return f.Name == n; } catch { return false; } }
        public static Font Semi(float size) { return SemiName.Length > 0 ? Px(SemiName, size * 96f / 72f * Dpi.Factor, FontStyle.Regular) : F(size, FontStyle.Bold); }
        public static Font PSemi(float size) { return SemiName.Length > 0 ? Px(SemiName, size * 96f / 72f, FontStyle.Regular) : P(size, FontStyle.Bold); }

        public static Font F(float size, FontStyle style)
        {
            return Px("Segoe UI", size * 96f / 72f * Dpi.Factor, style);
        }
        // For Painted controls: their drawing is scaled as a whole, so these fonts are not.
        public static Font P(float size, FontStyle style) { return Px("Segoe UI", size * 96f / 72f, style); }
        static Font Px(string family, float px, FontStyle style)
        {
            try { return new Font(family, px, style, GraphicsUnit.Pixel); }
            catch { return new Font(SystemFonts.DefaultFont.FontFamily, px, style, GraphicsUnit.Pixel); }
        }
        public static readonly Font Mono = Px("Consolas", 12f * Dpi.Factor, FontStyle.Regular);
        public static readonly Font PBase = P(9f, FontStyle.Regular), PBold = P(9f, FontStyle.Bold), PSmall = P(8.25f, FontStyle.Regular), PBig = P(17f, FontStyle.Bold);

        // A thin border in the colour of the grids, for controls that only have a black one.
        public static Panel Frame(Control c) { Panel p = new Panel(); p.Dock = DockStyle.Fill; p.Padding = new Padding(1); p.BackColor = Line; c.Dock = DockStyle.Fill; p.Controls.Add(c); return p; }

        // A row of controls above a page. It wraps when the window is narrow, and lines up labels, boxes and buttons.
        public static void Bar(FlowLayoutPanel f)
        {
            f.Dock = DockStyle.Top; f.AutoSize = true; f.AutoSizeMode = AutoSizeMode.GrowAndShrink; f.WrapContents = true; f.Padding = new Padding(0, 2, 0, 4);
            f.ControlAdded += delegate(object s, ControlEventArgs e)
            {
                Control c = e.Control; int top = c is Button ? 3 : c is CheckBox ? 9 : c is Label ? 10 : c is ComboBox ? 6 : 7;
                // The first one starts at the edge of the page. A label has 3 px of its own in front of the text.
                c.Margin = new Padding(c is Button ? 0 : f.Controls.Count == 1 ? (c is Label ? -3 : 0) : c.Margin.Left, top, c is Label ? 2 : 8, 3);
            };
        }
        public static readonly Font Base = F(9f, FontStyle.Regular);
        public static readonly Font Bold = F(9f, FontStyle.Bold);
        public static readonly Font Small = F(8.25f, FontStyle.Regular);
        public static readonly Font H1 = Semi(16f);
        public static readonly Font H2 = Semi(11f);
        public static readonly Font Big = F(17f, FontStyle.Bold);

        public static string InstallText(string t)
        {
            if (string.IsNullOrEmpty(t)) return "";
            if (string.Equals(t, "Server", StringComparison.OrdinalIgnoreCase)) return "Desktop Experience";
            return t;
        }

        public static Color NoScoreColor(CategoryResult c) { return !c.Reached ? Sub : c.Unread > 0 ? Warn : Bad; }
        public static Color CheckColor(CheckState s) { return s == CheckState.Pass ? Ok : s == CheckState.NotRead ? Warn : Bad; }
        public static Color StateColor(RunState s)
        {
            switch (s)
            {
                case RunState.Complete: case RunState.ScoreOnly: return Ok;
                case RunState.Partial: return Warn;
                case RunState.Stopped: case RunState.Unverified: case RunState.Failed: return Bad;
                default: return Sub;
            }
        }

        public static GraphicsPath Round(RectangleF r, float rad)
        {
            GraphicsPath p = new GraphicsPath();
            float d = rad * 2;
            p.AddArc(r.X, r.Y, d, d, 180, 90); p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90); p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        // The logo is drawn in code: an indigo tile, a shield, a score gauge and an amber marker.
        public static Bitmap Logo(int size)
        {
            Bitmap bmp = new Bitmap(size, size);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias; g.Clear(Color.Transparent);
                float s = size / 48f;
                g.ScaleTransform(s, s);
                using (GraphicsPath tile = Round(new RectangleF(0, 0, 48, 48), 11f)) using (SolidBrush b = new SolidBrush(Action)) g.FillPath(b, tile);
                using (GraphicsPath sh = new GraphicsPath())
                {
                    sh.AddLine(24f, 8.5f, 36.5f, 13f); sh.AddLine(36.5f, 13f, 36.5f, 23f);
                    sh.AddBezier(36.5f, 23f, 36.5f, 31f, 31.2f, 36.8f, 24f, 40f);
                    sh.AddBezier(24f, 40f, 16.8f, 36.8f, 11.5f, 31f, 11.5f, 23f);
                    sh.AddLine(11.5f, 23f, 11.5f, 13f); sh.CloseFigure();
                    using (SolidBrush b = new SolidBrush(BrandDark)) g.FillPath(b, sh);
                    using (Pen p = new Pen(Color.White, 2.2f)) { p.LineJoin = LineJoin.Round; g.DrawPath(p, sh); }
                }
                RectangleF arc = new RectangleF(16.5f, 20f, 15f, 15f);
                using (Pen p = new Pen(Color.FromArgb(0x7F, 0xB2, 0xE5), 3f)) { p.StartCap = LineCap.Round; p.EndCap = LineCap.Round; g.DrawArc(p, arc, 180f, 180f); }
                using (Pen p = new Pen(Color.FromArgb(0x34, 0xD3, 0x99), 3f)) { p.StartCap = LineCap.Round; p.EndCap = LineCap.Round; g.DrawArc(p, arc, 180f, 120f); }
                using (SolidBrush b = new SolidBrush(Color.FromArgb(0xFB, 0xBF, 0x24))) g.FillEllipse(b, 25.15f, 18.4f, 5.2f, 5.2f);
                using (Pen p = new Pen(BrandDark, 1f)) g.DrawEllipse(p, 25.15f, 18.4f, 5.2f, 5.2f);
            }
            return bmp;
        }

        public static Button MakeButton(string text, bool primary)
        {
            Button b = new Button();
            b.Text = text; b.FlatStyle = FlatStyle.Flat; b.Font = Bold; b.Height = 30; b.AutoSize = false;
            b.BackColor = primary ? Action : Color.White; b.ForeColor = primary ? Color.White : BrandDark;
            b.FlatAppearance.BorderColor = primary ? Action : Color.FromArgb(0xA9, 0xB8, 0xC9);
            b.Cursor = Cursors.Hand; b.UseVisualStyleBackColor = false;
            // A disabled primary button turns grey so it never reads as clickable.
            b.EnabledChanged += delegate
            {
                if (!primary) { b.BackColor = b.Enabled ? Color.White : Ground; b.FlatAppearance.BorderColor = b.Enabled ? Color.FromArgb(0xA9, 0xB8, 0xC9) : Line; return; }
                b.BackColor = b.Enabled ? Action : Color.FromArgb(0xB4, 0xC3, 0xD4); b.FlatAppearance.BorderColor = b.BackColor; b.ForeColor = Color.White;
            };
            return b;
        }

        public static void StyleGrid(DataGridView g)
        {
            g.AllowUserToAddRows = false; g.AllowUserToDeleteRows = false; g.AllowUserToResizeRows = false; g.RowHeadersVisible = false;
            g.BackgroundColor = Color.White; g.GridColor = Line;
            // A real border, painted over in our colour: it is not part of the area that scrolls. Without it each scroll step left a line across the rows.
            g.BorderStyle = BorderStyle.FixedSingle;
            g.Paint += delegate(object s, PaintEventArgs e) { using (Pen p = new Pen(Line)) e.Graphics.DrawRectangle(p, 0, 0, g.Width - 1, g.Height - 1); };
            g.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal; g.SelectionMode = DataGridViewSelectionMode.FullRowSelect; g.MultiSelect = false;
            g.EnableHeadersVisualStyles = false; g.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
            g.ColumnHeadersDefaultCellStyle.BackColor = Ground; g.ColumnHeadersDefaultCellStyle.ForeColor = Sub; g.ColumnHeadersDefaultCellStyle.Font = Bold;
            g.ColumnHeadersDefaultCellStyle.SelectionBackColor = Ground; g.ColumnHeadersDefaultCellStyle.SelectionForeColor = Sub;
            g.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing; g.ColumnHeadersHeight = Dpi.S(32);
            // Cell text starts exactly under the heading; a tick box sits under the middle of its heading.
            g.DefaultCellStyle.Padding = Dpi.P(6, 0, 2, 0); g.ColumnHeadersDefaultCellStyle.Padding = Dpi.P(4, 0, 0, 0);
            g.ColumnAdded += delegate(object s, DataGridViewColumnEventArgs e) { if (!(e.Column is DataGridViewCheckBoxColumn)) return; e.Column.DefaultCellStyle.Padding = e.Column.HeaderCell.Style.Padding = new Padding(0); e.Column.DefaultCellStyle.Alignment = e.Column.HeaderCell.Style.Alignment = DataGridViewContentAlignment.MiddleCenter; };
            g.DefaultCellStyle.Font = Base; g.DefaultCellStyle.ForeColor = Ink; g.DefaultCellStyle.SelectionBackColor = Tint; g.DefaultCellStyle.SelectionForeColor = Ink;
            g.RowTemplate.Height = Dpi.S(27); g.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill; g.ReadOnly = true;
        }

        public static DataGridViewTextBoxColumn Col(string name, string header, int weight)
        {
            DataGridViewTextBoxColumn c = new DataGridViewTextBoxColumn();
            c.Name = name; c.HeaderText = header; c.FillWeight = weight; c.SortMode = DataGridViewColumnSortMode.Automatic; c.MinimumWidth = Math.Max(Dpi.S(50), TextRenderer.MeasureText(header, Bold).Width + Dpi.S(18));
            return c;
        }
    }

    // White rounded panel with a hairline border.
    public class CardPanel : Panel
    {
        public CardPanel() { BackColor = Color.White; Padding = new Padding(14); DoubleBuffered = true; ResizeRedraw = true; }
        public Color Edge = Color.Empty;      // a coloured bar at the left
        protected override void OnPaintBackground(PaintEventArgs e) { Draw(e.Graphics, this, Dpi.Factor, Edge); }
        // The corners take the colour of the page behind the card.
        public static void Draw(Graphics g, Control c, float scale, Color edge)
        {
            g.Clear(c.Parent == null ? Ui.Ground : c.Parent.BackColor); SmoothingMode was = g.SmoothingMode; g.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath p = Ui.Round(new RectangleF(0.5f, 0.5f, c.Width - 1.5f, c.Height - 1.5f), 7f * scale))
            {
                using (SolidBrush b = new SolidBrush(Color.White)) g.FillPath(b, p);
                if (!edge.IsEmpty) { Region old = g.Clip; g.SetClip(p, CombineMode.Intersect); using (SolidBrush b = new SolidBrush(edge)) g.FillRectangle(b, 0, 0, 5f * scale, c.Height); g.Clip = old; }
                using (Pen q = new Pen(Ui.Line)) g.DrawPath(q, p);
            }
            g.SmoothingMode = was;
        }
    }

    public class KpiBox : Painted
    {
        public string Caption = ""; public string Value = ""; public Color ValueColor = Ui.Ink;
        public void Set(string caption, string value, Color color) { Caption = caption; Value = value; ValueColor = color; Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            CardPanel.Draw(e.Graphics, this, Dpi.Factor, ValueColor == Ui.Ink ? Ui.Action : ValueColor); Graphics g = Begin(e); int mid = H / 2;
            using (StringFormat sf = new StringFormat())
            {
                sf.Trimming = StringTrimming.EllipsisCharacter; sf.FormatFlags = StringFormatFlags.NoWrap;
                using (SolidBrush b = new SolidBrush(Ui.Sub)) g.DrawString(Caption, Ui.PBase, b, new RectangleF(16, mid - 26, W - 20, 18), sf);
                float size = 17f; while (size > 10f) { using (Font t = Ui.P(size, FontStyle.Bold)) if (g.MeasureString(Value, t).Width <= W - 22) break; size -= 1f; }
                using (Font t = Ui.P(size, FontStyle.Bold)) using (SolidBrush b = new SolidBrush(ValueColor)) g.DrawString(Value, t, b, new RectangleF(14, mid - 8, W - 16, 32), sf);
            }
        }
    }

    public class ScoreRing : Control
    {
        public double Percent = -1; public double Marker = -1; public string Center = "No score"; public string Under = "";
        public ScoreRing() { DoubleBuffered = true; ResizeRedraw = true; BackColor = Color.White; }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            int d = Math.Min(Width, Height) - 24; if (d < 40) return;
            float w = Math.Max(8f, d / 11f);
            RectangleF r = new RectangleF((Width - d) / 2f, (Height - d) / 2f, d, d);
            if (Percent < 0)
            {
                using (Pen p = new Pen(Color.FromArgb(0x9A, 0xA8, 0xB8), w)) { p.DashStyle = DashStyle.Dot; g.DrawEllipse(p, r); }
            }
            else
            {
                using (Pen p = new Pen(Ui.Track, w)) g.DrawEllipse(p, r);
                if (Percent > 0) using (Pen p = new Pen(Ui.OkGraph, w)) { p.StartCap = LineCap.Round; p.EndCap = LineCap.Round; g.DrawArc(p, r, -90f, (float)(360.0 * Math.Min(100, Percent) / 100.0)); }
            }
            if (Marker >= 0)
            {
                double a = (Marker / 100.0 * 360.0 - 90.0) * Math.PI / 180.0;
                float cx = Width / 2f, cy = Height / 2f, rad = d / 2f;
                using (Pen p = new Pen(Ui.Amber, 3f)) { p.StartCap = LineCap.Round; p.EndCap = LineCap.Round;
                    g.DrawLine(p, cx + (float)Math.Cos(a) * (rad - w / 2f - 2), cy + (float)Math.Sin(a) * (rad - w / 2f - 2), cx + (float)Math.Cos(a) * (rad + w / 2f + 2), cy + (float)Math.Sin(a) * (rad + w / 2f + 2)); }
            }
            using (StringFormat sf = new StringFormat()) using (SolidBrush ink = new SolidBrush(Ui.Ink)) using (SolidBrush sub = new SolidBrush(Ui.Sub))
            {
                sf.Alignment = StringAlignment.Center; sf.LineAlignment = StringAlignment.Center;
                g.DrawString(Center, Ui.Big, ink, new RectangleF(0, Height / 2f - 22, Width, 30), sf);
                g.DrawString(Under, Ui.Base, sub, new RectangleF(0, Height / 2f + 8, Width, 20), sf);
            }
        }
    }

    // One row per category: name, bar, passed / total, percentage or state.
    public class CategoryBars : UserControl
    {
        List<CategoryResult> items = new List<CategoryResult>();
        const int RowH = 24;
        public CategoryBars() { DoubleBuffered = true; ResizeRedraw = true; BackColor = Color.White; AutoScroll = true; }
        public void SetData(List<CategoryResult> list) { items = list ?? new List<CategoryResult>(); AutoScrollMinSize = new Size(0, items.Count * RowH + 4); Invalidate(); }
        protected override void OnScroll(ScrollEventArgs se) { base.OnScroll(se); Invalidate(); }
        protected override void OnMouseWheel(MouseEventArgs e) { base.OnMouseWheel(e); Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.TranslateTransform(0, AutoScrollPosition.Y);
            int width = ClientSize.Width - 16;
            int nameW = Math.Min(230, Math.Max(120, width * 38 / 100)), fracW = 70, pctW = 86;
            int barX = nameW + 8, barW = Math.Max(30, width - nameW - fracW - pctW - 24);
            using (StringFormat left = new StringFormat()) using (StringFormat right = new StringFormat())
            {
                left.LineAlignment = StringAlignment.Center; left.Trimming = StringTrimming.EllipsisCharacter; left.FormatFlags = StringFormatFlags.NoWrap;
                right.LineAlignment = StringAlignment.Center; right.Alignment = StringAlignment.Far; right.FormatFlags = StringFormatFlags.NoWrap;
                for (int i = 0; i < items.Count; i++)
                {
                    CategoryResult c = items[i]; int y = i * RowH + 2;
                    Color col = c.Scored ? Ui.Ink : Ui.NoScoreColor(c);
                    using (SolidBrush b = new SolidBrush(col))
                    {
                        g.DrawString(c.Name, Ui.Base, b, new RectangleF(0, y, nameW, RowH), left);
                        g.DrawString(c.Scored ? c.Passed + " / " + c.Total : c.Total + " checks", Ui.Base, b, new RectangleF(barX + barW + 4, y, fracW, RowH), right);
                        g.DrawString(c.Scored ? c.PercentText : c.NoScoreText, Ui.Bold, b, new RectangleF(barX + barW + fracW + 8, y, pctW, RowH), right);
                    }
                    if (c.Scored)
                    {
                        RectangleF tr = new RectangleF(barX, y + 8, barW, 8);
                        using (GraphicsPath p = Ui.Round(tr, 4f)) using (SolidBrush b = new SolidBrush(Ui.Track)) g.FillPath(b, p);
                        float fw = c.Total > 0 ? barW * (float)c.Passed / c.Total : 0;
                        if (fw >= 8f) using (GraphicsPath p = Ui.Round(new RectangleF(barX, y + 8, fw, 8), 4f)) using (SolidBrush b = new SolidBrush(Ui.OkGraph)) g.FillPath(b, p);
                        else if (fw > 0) using (SolidBrush b = new SolidBrush(Ui.OkGraph)) g.FillEllipse(b, barX, y + 8, 8, 8);
                    }
                }
            }
        }
    }
}
