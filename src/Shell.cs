// ADInternals HardenCheck - window shell: display scaling, left menu, toolbars, texts that grow with their content
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace ADHardenCheck
{
    // Every size in the code is written for 100% display scaling. Factor is 1.25 at 125%, 1.5 at 150% and so on.
    public static class Dpi
    {
        public static float Factor = Detect();
        static float Detect() { try { using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) return Math.Max(1f, g.DpiX / 96f); } catch { return 1f; } }
        public static int S(int px) { return (int)Math.Round(px * Factor); }
        public static Padding P(int l, int t, int r, int b) { return new Padding(S(l), S(t), S(r), S(b)); }
        // Call once, when a window is complete: scales the window and everything in it.
        public static void Fit(Form f) { f.AutoScaleMode = AutoScaleMode.None; if (Factor > 1.01f) f.Scale(new SizeF(Factor, Factor)); }
    }

    // Base of the painted controls: paint in units of 100% scaling, W by H.
    public abstract class Painted : Control
    {
        protected Painted() { DoubleBuffered = true; ResizeRedraw = true; BackColor = Color.White; }
        protected int W { get { return (int)(Width / Dpi.Factor); } }
        protected int H { get { return (int)(Height / Dpi.Factor); } }
        protected static Point Units(Point p) { return new Point((int)(p.X / Dpi.Factor), (int)(p.Y / Dpi.Factor)); }
        protected static Graphics Begin(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            if (Dpi.Factor > 1.01f) g.ScaleTransform(Dpi.Factor, Dpi.Factor);
            return g;
        }
    }

    // A text line docked at the top or bottom. It wraps and takes the height it needs, so nothing is cut off.
    public class WrapLabel : Label
    {
        readonly int least; int asked;
        public WrapLabel(int minHeight) { least = minHeight; UseMnemonic = false; AutoSize = true; }
        // Label asks for its size again while it gets new bounds: that must use the new width, not the old one.
        protected override void SetBoundsCore(int x, int y, int width, int height, BoundsSpecified specified) { asked = width; base.SetBoundsCore(x, y, width, height, specified); }
        // The layout of the page asks for this, with the width that is free.
        public override Size GetPreferredSize(Size free)
        {
            int all = free.Width > 1 && free.Width < 30000 ? free.Width : Math.Max(asked, 40), w = Math.Max(20, all - Padding.Horizontal - 4);
            int h = Text.Length == 0 ? 0 : TextRenderer.MeasureText(Text, Font, new Size(w, 10000), TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height + Padding.Vertical + Dpi.S(6);
            return new Size(all, Math.Max(Dpi.S(least), h));
        }
        public Color Edge = Color.Empty;      // a coloured bar at the left, for notes
        // Without the inner margin of a normal label the text starts exactly at the edge of the page, under the title and above the boxes.
        protected override void OnPaint(PaintEventArgs e)
        {
            Rectangle r = new Rectangle(Padding.Left, Padding.Top, Math.Max(1, Width - Padding.Horizontal), Math.Max(1, Height - Padding.Vertical)); TextFormatFlags f = TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;
            if (TextAlign == ContentAlignment.MiddleLeft) { int h = TextRenderer.MeasureText(e.Graphics, Text, Font, new Size(r.Width, 10000), f).Height; if (h < r.Height) { r.Y += (r.Height - h) / 2; r.Height = h; } }
            TextRenderer.DrawText(e.Graphics, Text, Font, r, ForeColor, f); if (!Edge.IsEmpty) using (SolidBrush b = new SolidBrush(Edge)) e.Graphics.FillRectangle(b, 0, 0, Dpi.S(4), Height);
        }
    }

    // A page title whose first letter sits exactly at the left edge of the page.
    public sealed class TitleLabel : Label
    {
        public TitleLabel() { UseMnemonic = false; AutoEllipsis = true; SetStyle(ControlStyles.ResizeRedraw, true); }
        protected override void OnPaint(PaintEventArgs e) { TextRenderer.DrawText(e.Graphics, Text, Font, ClientRectangle, ForeColor, TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine); }
    }

    // One entry of the left menu: an icon in a coloured box and a name. A real button, so keyboard and screen readers work.
    public sealed class NavButton : Button
    {
        static readonly Font Names = Ui.F(9.75f, FontStyle.Bold); readonly string glyph, letter; readonly Color tone; bool hot, active, slim;
        static readonly string IconFont = FindIconFont();
        static string FindIconFont()
        {
            foreach (string n in new string[] { "Segoe Fluent Icons", "Segoe MDL2 Assets" }) try { using (FontFamily f = new FontFamily(n)) return n; } catch { }
            return "";
        }
        public NavButton(string text, string icon, Color color)
        {
            Text = text; AccessibleName = text; glyph = icon; letter = text.Substring(0, 1); tone = color; FlatStyle = FlatStyle.Flat; FlatAppearance.BorderSize = 0; BackColor = Color.White; Cursor = Cursors.Hand; UseMnemonic = false;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }
        public bool Active { get { return active; } set { active = value; Invalidate(); } }
        public bool Slim { get { return slim; } set { slim = value; Invalidate(); } }
        protected override void OnMouseEnter(EventArgs e) { hot = true; base.OnMouseEnter(e); Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { hot = false; base.OnMouseLeave(e); Invalidate(); }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.SmoothingMode = SmoothingMode.AntiAlias; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit; g.Clear(Color.White);
            RectangleF row = new RectangleF(Dpi.S(6), 1, Width - Dpi.S(12), Height - 2);
            if (active || hot) using (GraphicsPath p = Ui.Round(row, Dpi.S(7))) using (SolidBrush b = new SolidBrush(active ? Ui.Action : Ui.Tint)) g.FillPath(b, p);
            int s = Math.Min(Dpi.S(26), Height - Dpi.S(6)); RectangleF box = new RectangleF(slim ? (Width - s) / 2f : Dpi.S(16), (Height - s) / 2f, s, s);
            using (GraphicsPath p = Ui.Round(box, Dpi.S(6))) using (SolidBrush b = new SolidBrush(active ? Color.White : tone)) g.FillPath(b, p);
            bool icon = IconFont.Length > 0;
            using (Font f = icon ? new Font(IconFont, s * 0.56f, FontStyle.Regular, GraphicsUnit.Pixel) : new Font(Ui.Bold.FontFamily, s * 0.54f, FontStyle.Bold, GraphicsUnit.Pixel)) using (SolidBrush b = new SolidBrush(active ? Ui.Action : Color.White)) using (StringFormat c = new StringFormat(StringFormat.GenericTypographic))
            {
                c.Alignment = StringAlignment.Center; c.LineAlignment = StringAlignment.Center; g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;
                g.DrawString(icon ? glyph : letter, f, b, new RectangleF(box.X, box.Y + (icon ? s * 0.03f : 0), box.Width, box.Height), c);
            }
            if (!slim) using (SolidBrush b = new SolidBrush(active ? Color.White : Ui.Ink)) using (StringFormat t = new StringFormat(StringFormat.GenericTypographic))
            {
                t.FormatFlags |= StringFormatFlags.NoWrap; t.Trimming = StringTrimming.EllipsisCharacter; g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit; // The middle of the capitals, not of the line, sits at the middle of the icon.
                float y = Height / 2f + Names.Size * 0.35f - Names.Size * Names.FontFamily.GetCellAscent(Names.Style) / Names.FontFamily.GetEmHeight(Names.Style); g.DrawString(Text, Names, b, new RectangleF(Dpi.S(52), y, Width - Dpi.S(60), Height), t);
            }
            if (Focused && ShowFocusCues) using (Pen p = new Pen(active ? Color.White : Ui.Action)) { p.DashStyle = DashStyle.Dot; g.DrawRectangle(p, row.X, row.Y, row.Width - 1, row.Height - 1); }
        }
    }

    // The left menu. Groups with a heading; shrinks to a column of icons. The rows get lower in a low window, so every entry stays visible.
    public sealed class NavPanel : Panel
    {
        public const int Wide = 232, Narrow = 56;
        readonly List<Control> top = new List<Control>(), bottom = new List<Control>(); readonly ToolTip tip = new ToolTip(); bool slim;
        public NavPanel() { Dock = DockStyle.Left; BackColor = Color.White; Width = Wide; DoubleBuffered = true; AutoScroll = true; }
        public void AddGroup(string text)
        {
            Label l = new Label(); l.Text = text; l.Font = Ui.F(8.25f, FontStyle.Bold); l.ForeColor = Ui.Action; l.TextAlign = ContentAlignment.BottomLeft; l.AutoSize = false; top.Add(l); Controls.Add(l);
            l.Paint += delegate(object s, PaintEventArgs e) { if (slim) { e.Graphics.Clear(Color.White); using (Pen p = new Pen(Ui.Line)) e.Graphics.DrawLine(p, Dpi.S(12), l.Height / 2, l.Width - Dpi.S(12), l.Height / 2); } };
        }
        public NavButton Add(string text, string icon, Color tone, bool atBottom, EventHandler click)
        {
            NavButton b = new NavButton(text, icon, tone); b.Click += click; (atBottom ? bottom : top).Add(b); Controls.Add(b); return b;
        }
        public bool Slim
        {
            get { return slim; }
            set
            {
                slim = value; Width = Dpi.S(slim ? Narrow : Wide);
                foreach (Control c in Controls) { NavButton b = c as NavButton; if (b != null) { b.Slim = slim; tip.SetToolTip(b, slim ? b.Text : ""); } }
                PerformLayout();
            }
        }
        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e);
            int heads = 0, rows = 0; foreach (Control c in top) if (c is Label) heads++; else rows++; rows += bottom.Count;
            int head = Dpi.S(slim ? 12 : 26), line = Dpi.S(13), free = ClientSize.Height - heads * head - line - Dpi.S(12);
            int row = rows == 0 ? Dpi.S(34) : Math.Max(Dpi.S(25), Math.Min(Dpi.S(36), free / rows)); if (row < Dpi.S(28) && !slim) { head = Dpi.S(20); }
            int y = Dpi.S(4) + AutoScrollPosition.Y, w = ClientSize.Width - 1;
            foreach (Control c in top) { int h = c is Label ? head : row; c.SetBounds(0, y, w, h); if (c is Label) c.Padding = new Padding(Dpi.S(14), 0, 0, Dpi.S(3)); y += h; }
            int by = Math.Max(y + line, ClientSize.Height - bottom.Count * row - Dpi.S(4)); foreach (Control c in bottom) { c.SetBounds(0, by, w, row); by += row; }
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen p = new Pen(Ui.Line)) { e.Graphics.DrawLine(p, Width - 1, 0, Width - 1, Height); if (bottom.Count > 0) { int y = bottom[0].Top - Dpi.S(6); e.Graphics.DrawLine(p, Dpi.S(12), y, Width - Dpi.S(12), y); } }
        }
        protected override void OnResize(EventArgs e) { base.OnResize(e); Invalidate(); }
    }
}
