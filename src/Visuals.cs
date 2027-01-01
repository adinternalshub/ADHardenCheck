// ADInternals HardenCheck - dashboard visuals: hardening wheel, category map, posture gauge, trend sparkline, signal cards
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Globalization;
using System.Windows.Forms;

namespace ADHardenCheck
{
    public static class Palette
    {
        public static readonly Color Coral = Color.FromArgb(0xE2, 0x4B, 0x3C), Amber = Color.FromArgb(0xF0, 0xA2, 0x02), Lime = Color.FromArgb(0x8C, 0xC6, 0x3F), Green = Color.FromArgb(0x12, 0xA2, 0x6F), Teal = Color.FromArgb(0x0E, 0x9F, 0xA8), Slate = Color.FromArgb(0xAE, 0xBA, 0xC8), Indigo = Color.FromArgb(0x0F, 0x62, 0xB8), Navy = Color.FromArgb(0x17, 0x21, 0x2F);
        static Color Mix(Color a, Color b, double t) { return Color.FromArgb((int)(a.R + (b.R - a.R) * t), (int)(a.G + (b.G - a.G) * t), (int)(a.B + (b.B - a.B) * t)); }
        // 0 = coral, 0.5 = amber, 1 = green
        public static Color ForRatio(double r)
        {
            if (r < 0) return Slate;
            if (r < 0.5) return Mix(Coral, Amber, r / 0.5);
            return Mix(Amber, Green, (r - 0.5) / 0.5);
        }
        public static Color Tint(Color c, int alpha) { return Color.FromArgb(alpha, c); }
        public static Color Darker(Color c, double f) { return Color.FromArgb((int)(c.R * f), (int)(c.G * f), (int)(c.B * f)); }
        public static void Fill(Graphics g, RectangleF r, float rad, Color c) { using (GraphicsPath p = Ui.Round(r, rad)) using (SolidBrush b = new SolidBrush(c)) g.FillPath(b, p); }
        public static void Chip(Graphics g, float x, float y, string text, Color back, Color fore, Font f)
        {
            SizeF s = g.MeasureString(text, f);
            Fill(g, new RectangleF(x, y, s.Width + 14, 20), 10, back);
            using (SolidBrush b = new SolidBrush(fore)) g.DrawString(text, f, b, x + 7, y + 2);
        }
    }

    public class CategoryPickedEventArgs : EventArgs { public CategoryResult Category; }

    // The banner of the window: logo, name and tagline on the left; who works here, and with which rights, on the right.
    public sealed class HeaderBar : Painted
    {
        public const int High = 68; public static readonly Color Dark = Color.FromArgb(0x08, 0x1F, 0x3D), Mid = Color.FromArgb(0x0C, 0x3C, 0x72), Light = Color.FromArgb(0x0F, 0x62, 0xB8);
        readonly Bitmap logo = Ui.Logo(Dpi.S(42)); readonly string who; readonly bool elevated;
        static readonly Font name = Ui.PSemi(14.5f), sub = Ui.P(9f, FontStyle.Regular), user = Ui.PSemi(9.75f), pill = Ui.PSemi(8.25f);
        public HeaderBar(string account, bool isElevated) { who = account; elevated = isElevated; BackColor = Dark; AccessibleRole = AccessibleRole.TitleBar; AccessibleName = Brand.Name + ", " + account + ", " + Rights; }
        string Rights { get { return elevated ? "Elevated" : "Not elevated"; } }
        protected override void OnPaint(PaintEventArgs e)
        {
            using (LinearGradientBrush b = new LinearGradientBrush(new Rectangle(0, 0, Math.Max(1, Width), Math.Max(1, Height)), Dark, Light, 0f))
            {
                ColorBlend cb = new ColorBlend(); cb.Colors = new Color[] { Dark, Mid, Light }; cb.Positions = new float[] { 0f, 0.55f, 1f }; b.InterpolationColors = cb; e.Graphics.FillRectangle(b, ClientRectangle);
            }
            Graphics g = Begin(e);
            // Quiet rings behind the right half, like the score ring of the logo.
            for (int i = 0; i < 4; i++) using (Pen p = new Pen(Color.FromArgb(20, Color.White), 10f)) { float d = 90 + i * 62; g.DrawEllipse(p, W - 300 - d / 2, H - d / 2, d, d); }
            g.DrawImage(logo, new RectangleF(64, (H - 42) / 2f, 42, 42));
            // Typographic format: GDI+ adds no margin, so both lines and the right block have one common edge.
            using (StringFormat l = new StringFormat(StringFormat.GenericTypographic)) using (StringFormat r = new StringFormat(StringFormat.GenericTypographic)) using (SolidBrush white = new SolidBrush(Color.White)) using (SolidBrush soft = new SolidBrush(Color.FromArgb(0xC6, 0xDC, 0xF3)))
            {
                l.FormatFlags |= StringFormatFlags.NoWrap; l.Trimming = StringTrimming.EllipsisCharacter; r.FormatFlags |= StringFormatFlags.NoWrap; r.Trimming = StringTrimming.EllipsisCharacter; r.Alignment = StringAlignment.Far;
                int right = W - 22, block = Math.Min(300, W / 3), end = right - block - 20;
                g.DrawString(Brand.Name, name, white, new RectangleF(120, 11, end - 120, 26), l); g.DrawString(Brand.Tagline, sub, soft, new RectangleF(120, 39, end - 120, 18), l);
                g.DrawString(who, user, white, new RectangleF(right - block, 13, block, 18), r);
                float w = g.MeasureString(Rights, pill, 300, l).Width + 30; RectangleF box = new RectangleF(right - w, 36, w, 19); Palette.Fill(g, box, 9.5f, Color.FromArgb(52, Color.White));
                using (SolidBrush dot = new SolidBrush(elevated ? Color.FromArgb(0x4A, 0xDE, 0x80) : Color.FromArgb(0xFB, 0xBF, 0x24))) g.FillEllipse(dot, box.X + 9, box.Y + 6, 7, 7);
                l.LineAlignment = StringAlignment.Center; g.DrawString(Rights, pill, white, new RectangleF(box.X + 21, box.Y, w - 21, box.Height), l);
            }
        }
    }

    // Radial wheel: one segment per category, arc length by check count, fill by pass ratio, colour by ratio.
    public class HardeningWheel : Painted
    {
        List<CategoryResult> items = new List<CategoryResult>();
        int hover = -1; ToolTip tip = new ToolTip();
        public string Center = "", Under = "";
        public event EventHandler<CategoryPickedEventArgs> CategoryPicked;
        public HardeningWheel() { }
        public void SetData(List<CategoryResult> list) { items = list ?? new List<CategoryResult>(); hover = -1; Invalidate(); }

        int Total { get { int n = 0; foreach (CategoryResult c in items) n += Math.Max(1, c.Total); return n; } }
        int Hit(Point p)
        {
            int d = Math.Min(W, H) - 20; float cx = W / 2f, cy = H / 2f, ro = d / 2f, ri = ro - Math.Max(18f, d / 6.5f) - 4;
            double dx = p.X - cx, dy = p.Y - cy, dist = Math.Sqrt(dx * dx + dy * dy);
            if (dist < ri || dist > ro + 4) return -1;
            double ang = (Math.Atan2(dy, dx) * 180 / Math.PI + 90 + 360) % 360;
            float start = 0; int total = Total;
            for (int i = 0; i < items.Count; i++)
            {
                float sweep = 360f * Math.Max(1, items[i].Total) / total;
                if (ang >= start && ang < start + sweep) return i;
                start += sweep;
            }
            return -1;
        }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            int h = Hit(Units(e.Location));
            if (h != hover)
            {
                hover = h; Invalidate();
                if (h >= 0) { CategoryResult c = items[h]; tip.SetToolTip(this, c.Name + "\n" + (c.Scored ? c.Passed + " of " + c.Total + " checks passed, " + c.PercentText : c.Total + " checks, " + c.NoScoreText.ToLowerInvariant()) + "\nClick to explore"); Cursor = Cursors.Hand; }
                else { tip.SetToolTip(this, ""); Cursor = Cursors.Default; }
            }
        }
        protected override void OnMouseLeave(EventArgs e) { hover = -1; Invalidate(); }
        protected override void OnMouseClick(MouseEventArgs e)
        {
            int h = Hit(Units(e.Location));
            if (h >= 0 && CategoryPicked != null) { CategoryPickedEventArgs a = new CategoryPickedEventArgs(); a.Category = items[h]; CategoryPicked(this, a); }
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = Begin(e);
            int d = Math.Min(W, H) - 20; if (d < 60) return;
            float cx = W / 2f, cy = H / 2f, ro = d / 2f; float thick = Math.Max(18f, d / 6.5f); float rm = ro - thick / 2f;
            RectangleF ring = new RectangleF(cx - rm, cy - rm, rm * 2, rm * 2);
            if (items.Count == 0)
            {
                using (Pen p = new Pen(Palette.Slate, thick)) { p.DashStyle = DashStyle.Dot; g.DrawEllipse(p, ring); }
            }
            else
            {
                float start = -90f; int total = Total; float gap = items.Count > 1 ? 1.6f : 0f;
                for (int i = 0; i < items.Count; i++)
                {
                    CategoryResult c = items[i]; float sweep = 360f * Math.Max(1, c.Total) / total;
                    double ratio = c.Scored && c.Total > 0 ? (double)c.Passed / c.Total : -1;
                    Color col = Palette.ForRatio(ratio);
                    float sw = Math.Max(0.5f, sweep - gap);
                    float t = i == hover ? thick + 6 : thick; RectangleF rr = i == hover ? new RectangleF(cx - rm - 3, cy - rm - 3, rm * 2 + 6, rm * 2 + 6) : ring;
                    using (Pen p = new Pen(ratio < 0 ? Palette.Tint(Palette.Slate, 90) : Palette.Tint(col, 60), t)) g.DrawArc(p, rr, start + gap / 2, sw);
                    if (ratio > 0) using (Pen p = new Pen(col, t)) g.DrawArc(p, rr, start + gap / 2, (float)(sw * ratio));
                    if (!c.Scored && c.Reached) using (Pen p = new Pen(c.Unread > 0 ? Palette.Tint(Ui.Warn, 110) : Ui.Bad, t)) { p.DashStyle = DashStyle.Dot; g.DrawArc(p, rr, start + gap / 2, sw); }
                    start += sweep;
                }
            }
            using (StringFormat sf = new StringFormat()) using (SolidBrush ink = new SolidBrush(Ui.Ink)) using (SolidBrush sub = new SolidBrush(Ui.Sub))
            {
                sf.Alignment = StringAlignment.Center; sf.LineAlignment = StringAlignment.Center;
                string center = hover >= 0 && hover < items.Count ? (items[hover].Scored ? items[hover].PercentText : items[hover].NoScoreText) : Center;
                string under = hover >= 0 && hover < items.Count ? items[hover].Name : Under;
                float iw = Math.Max(40f, (rm - thick) * 2);
                using (Font big = Ui.P(Math.Max(12f, d / 11f), FontStyle.Bold)) g.DrawString(center ?? "", big, ink, new RectangleF(cx - iw / 2, cy - 24, iw, 34), sf);
                g.DrawString(under ?? "", Ui.PSmall, sub, new RectangleF(cx - iw / 2 - 10, cy + 10, iw + 20, 34), sf);
            }
        }
    }

    // Tile grid of categories, coloured by pass ratio. Click to explore.
    public class CategoryMap : Painted
    {
        List<CategoryResult> items = new List<CategoryResult>();
        int hover = -1; ToolTip tip = new ToolTip(); public int Columns = 5;
        public event EventHandler<CategoryPickedEventArgs> CategoryPicked;
        public CategoryMap() { }
        public void SetData(List<CategoryResult> list) { items = list ?? new List<CategoryResult>(); hover = -1; Invalidate(); }
        int Cols { get { return Math.Max(1, Math.Min(Columns, Math.Max(1, W / 150))); } }
        float TileH { get { int rows = Math.Max(1, (items.Count + Cols - 1) / Cols); return Math.Min(76f, (H - 4f) / rows); } }
        RectangleF Tile(int i)
        {
            int cols = Cols; float w = (W + 5f) / cols, h = TileH;
            return new RectangleF((i % cols) * w, 2 + (i / cols) * h + 3, w - 6, h - 6);
        }
        int Hit(Point p) { for (int i = 0; i < items.Count; i++) if (Tile(i).Contains(p)) return i; return -1; }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            int h = Hit(Units(e.Location));
            if (h != hover)
            {
                hover = h; Invalidate();
                if (h >= 0) { CategoryInfo ci = Catalog.Category(items[h].Name); tip.SetToolTip(this, items[h].Name + (ci != null ? "\n" + ci.Covers : "") + "\nClick to explore the checks"); Cursor = Cursors.Hand; }
                else { tip.SetToolTip(this, ""); Cursor = Cursors.Default; }
            }
        }
        protected override void OnMouseLeave(EventArgs e) { hover = -1; Invalidate(); }
        protected override void OnMouseClick(MouseEventArgs e)
        {
            int h = Hit(Units(e.Location));
            if (h >= 0 && CategoryPicked != null) { CategoryPickedEventArgs a = new CategoryPickedEventArgs(); a.Category = items[h]; CategoryPicked(this, a); }
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = Begin(e);
            using (StringFormat sf = new StringFormat()) using (Font nameF = Ui.P(8.5f, FontStyle.Bold)) using (Font shortF = Ui.P(7.9f, FontStyle.Bold)) using (Font smallF = Ui.P(7.5f, FontStyle.Regular)) using (Font pctF = Ui.P(10f, FontStyle.Bold))
            {
                sf.Trimming = StringTrimming.EllipsisCharacter; sf.FormatFlags = StringFormatFlags.NoWrap;
                for (int i = 0; i < items.Count; i++)
                {
                    CategoryResult c = items[i]; RectangleF r = Tile(i);
                    double ratio = c.Scored && c.Total > 0 ? (double)c.Passed / c.Total : -1;
                    Color col = Palette.ForRatio(ratio);
                    Palette.Fill(g, r, 6f, i == hover ? Palette.Tint(col, 70) : Palette.Tint(col, 32));
                    using (Pen p = new Pen(i == hover ? col : Palette.Tint(col, 120))) using (GraphicsPath gp = Ui.Round(r, 6f)) g.DrawPath(p, gp);
                    Palette.Fill(g, new RectangleF(r.X, r.Y + 6, 4, r.Height - 12), 2f, ratio < 0 ? (c.Reached ? Ui.NoScoreColor(c) : Palette.Slate) : col);
                    bool tall = r.Height >= 58;
                    string pct = c.Scored ? c.PercentText : c.NoScoreText;
                    using (SolidBrush ink = new SolidBrush(Ui.Ink)) using (SolidBrush sub = new SolidBrush(Ui.Sub)) using (SolidBrush pb = new SolidBrush(ratio < 0 ? Ui.NoScoreColor(c) : Palette.Darker(col, 0.8)))
                    {
                        if (tall)
                        {
                            g.DrawString(c.Name, nameF, ink, new RectangleF(r.X + 10, r.Y + 5, r.Width - 14, 16), sf);
                            g.DrawString(pct, pctF, pb, r.X + 10, r.Y + 22);
                            g.DrawString(c.Scored ? c.Passed + " / " + c.Total + " checks" : c.Total + " checks", smallF, sub, r.X + 10, r.Y + r.Height - 21);
                        }
                        else
                        {
                            SizeF ps = g.MeasureString(pct, nameF);
                            bool two = r.Height >= 35;   // the name gets a line of its own when there is room
                            float up = two ? Math.Max(1, (r.Height - 5 - 30) / 2f) : 3;
                            g.DrawString(c.Name, two ? shortF : nameF, ink, new RectangleF(r.X + 8, r.Y + up, r.Width - (two ? 10 : 18 + ps.Width), 16), sf);
                            g.DrawString(pct, two ? shortF : nameF, pb, two ? r.X + 8 : r.Right - ps.Width - 6, r.Y + up + (two ? 14 : 0));
                            if (two) { string n = c.Scored ? c.Passed + " / " + c.Total : c.Total + " checks"; g.DrawString(n, smallF, sub, r.Right - g.MeasureString(n, smallF).Width - 6, r.Y + up + 14); }
                        }
                    }
                    if (ratio >= 0)
                    {
                        RectangleF bar = new RectangleF(r.X + 10, r.Y + r.Height - (tall ? 6 : 4), r.Width - 20, tall ? 3 : 2);
                        Palette.Fill(g, bar, 1.5f, Palette.Tint(col, 60));
                        if (ratio > 0) Palette.Fill(g, new RectangleF(bar.X, bar.Y, (float)(bar.Width * ratio), 3), 1.5f, col);
                    }
                }
            }
        }
    }

    // Horizontal 0-100 gauge with the score and Microsoft's Server Core reference.
    public class PostureGauge : Painted
    {
        public bool ShowReference = true; public double Percent = -1, Reference = 80.59; public string ReferenceLabel = "Hardened Server Core 80.59%", PercentText = "";
        public PostureGauge() { }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = Begin(e);
            float x0 = 4, w = W - 8, y = 22, h = 12;
            using (LinearGradientBrush lb = new LinearGradientBrush(new RectangleF(x0, y, w, h), Palette.Coral, Palette.Green, 0f))
            {
                ColorBlend cb = new ColorBlend(); cb.Colors = new Color[] { Palette.Coral, Palette.Amber, Palette.Green }; cb.Positions = new float[] { 0f, 0.5f, 1f }; lb.InterpolationColors = cb;
                using (GraphicsPath p = Ui.Round(new RectangleF(x0, y, w, h), 6f)) g.FillPath(lb, p);
            }
            using (SolidBrush white = new SolidBrush(Color.FromArgb(150, Color.White))) using (GraphicsPath p = Ui.Round(new RectangleF(x0, y, w, h), 6f)) g.FillPath(white, p);
            using (SolidBrush sub = new SolidBrush(Ui.Sub))
            {
                Font f = Ui.PSmall;
                for (int t = 0; t <= 100; t += 25) { float tx = x0 + w * t / 100f; string s = t.ToString(CultureInfo.InvariantCulture) + "%"; float sw = g.MeasureString(s, f).Width; g.DrawString(s, f, sub, t == 0 ? 0 : t == 100 ? W - sw : tx - sw / 2, y + 16); }
            }
            float rx = x0 + w * (float)(Reference / 100.0);
            if (ShowReference) using (Pen p = new Pen(Ui.Amber, 2.5f)) g.DrawLine(p, rx, y - 10, rx, y + h + 4);
            if (ShowReference) using (SolidBrush b = new SolidBrush(Ui.Warn)) { Font f = Ui.PSmall; SizeF s = g.MeasureString(ReferenceLabel, f); g.DrawString(ReferenceLabel, f, b, Math.Min(W - s.Width - 2, Math.Max(2, rx - s.Width + 6)), 2); }
            if (Percent >= 0)
            {
                float px = x0 + w * (float)(Math.Min(100, Percent) / 100.0);
                Color col = Palette.ForRatio(Percent / 100.0);
                using (SolidBrush b = new SolidBrush(col)) g.FillEllipse(b, px - 9, y - 3, 18, 18);
                using (Pen p = new Pen(Color.White, 2.5f)) g.DrawEllipse(p, px - 9, y - 3, 18, 18);
                using (SolidBrush ink = new SolidBrush(Ui.Ink))
                {
                    Font f = Ui.PBold; string t = "This server " + (PercentText.Length > 0 ? PercentText : Percent.ToString("0.00", CultureInfo.InvariantCulture) + "%"); SizeF s = g.MeasureString(t, f);
                    g.DrawString(t, f, ink, Math.Max(2, Math.Min(W - s.Width - 2, px - s.Width / 2)), y + 32);
                }
            }
        }
    }

    // Score trend across collections of one server. The axis covers the range of the scores, and its labels have their own column.
    public class Sparkline : Painted
    {
        List<HistoryPoint> pts = new List<HistoryPoint>(); public double Reference = 80.59; public bool ShowReference = true;
        public void SetData(List<HistoryPoint> list) { pts = list ?? new List<HistoryPoint>(); Invalidate(); }
        // Full tens around all values, at least 20 points wide.
        public static void Range(List<double> values, out double lo, out double hi)
        {
            lo = 100; hi = 0; foreach (double d in values) { lo = Math.Min(lo, d); hi = Math.Max(hi, d); } if (lo > hi) { lo = 0; hi = 100; return; }
            lo = Math.Floor(lo / 10) * 10; hi = Math.Min(100, Math.Ceiling(hi / 10) * 10); if (hi - lo < 20) { lo = Math.Max(0, hi - 20); hi = Math.Max(hi, lo + 20); }
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = Begin(e); Font f = Ui.PSmall;
            List<HistoryPoint> v = new List<HistoryPoint>(); foreach (HistoryPoint p in pts) if (p.Total > 0 && p.Pass >= 0) v.Add(p);
            List<double> all = new List<double>(); foreach (HistoryPoint p in v) all.Add(p.Pass * 100.0 / p.Total); if (ShowReference && v.Count > 0) all.Add(Reference);
            double lo, hi; Range(all, out lo, out hi); float x0 = 40, x1 = W - 8, y0 = 22, y1 = H - 20; if (y1 - y0 < 16) return;
            using (SolidBrush sub = new SolidBrush(Ui.Sub)) using (Pen grid = new Pen(Ui.Line)) using (StringFormat right = new StringFormat())
            {
                right.Alignment = StringAlignment.Far; right.LineAlignment = StringAlignment.Center;
                for (int i = 0; i < 3; i++) { double at = hi - (hi - lo) * i / 2; float y = y0 + (y1 - y0) * i / 2f; g.DrawLine(grid, x0, y, x1, y); if (i != 1 || y1 - y0 > 40) g.DrawString(at.ToString("0", CultureInfo.InvariantCulture) + "%", f, sub, new RectangleF(0, y - 8, x0 - 4, 16), right); }
                if (v.Count == 0) { using (SolidBrush back = new SolidBrush(Color.White)) { string t = "No history yet. Each full evaluation adds a point."; SizeF s = g.MeasureString(t, f); g.FillRectangle(back, x0 + 6, (y0 + y1) / 2 - 9, s.Width + 4, 18); g.DrawString(t, f, sub, x0 + 8, (y0 + y1) / 2 - 8); } return; }
                string first = v[0].Time.ToString("dd MMM HH:mm", CultureInfo.InvariantCulture), last = v[v.Count - 1].Time.ToString("dd MMM HH:mm", CultureInfo.InvariantCulture);
                if (v.Count > 1) g.DrawString(first, f, sub, x0 - 2, y1 + 3); g.DrawString(last, f, sub, v.Count > 1 ? x1 - g.MeasureString(last, f).Width : (x0 + x1 - g.MeasureString(last, f).Width) / 2, y1 + 3);
            }
            if (ShowReference) { float ry = y1 - (y1 - y0) * (float)((Reference - lo) / (hi - lo)); using (Pen rp = new Pen(Ui.Amber, 1.5f)) { rp.DashStyle = DashStyle.Dash; g.DrawLine(rp, x0, ry, x1, ry); } }
            PointF[] P = new PointF[v.Count]; float a0 = x0 + 10, a1 = x1 - 10;
            for (int i = 0; i < v.Count; i++) P[i] = new PointF(v.Count == 1 ? (a0 + a1) / 2 : a0 + (a1 - a0) * i / (v.Count - 1), y1 - (y1 - y0) * (float)((v[i].Pass * 100.0 / v[i].Total - lo) / (hi - lo)));
            if (P.Length > 1)
            {
                using (GraphicsPath area = new GraphicsPath()) { area.AddLines(P); area.AddLine(P[P.Length - 1], new PointF(P[P.Length - 1].X, y1)); area.AddLine(new PointF(P[P.Length - 1].X, y1), new PointF(P[0].X, y1)); area.CloseFigure(); using (SolidBrush b = new SolidBrush(Palette.Tint(Palette.Indigo, 28))) g.FillPath(b, area); }
                using (Pen p = new Pen(Palette.Indigo, 2.2f)) { p.LineJoin = LineJoin.Round; g.DrawLines(p, P); }
            }
            float free = float.MinValue;   // labels never run into each other; the last one is always shown
            for (int i = 0; i < P.Length; i++)
            {
                using (SolidBrush b = new SolidBrush(Palette.ForRatio(v[i].Pass * 1.0 / v[i].Total))) g.FillEllipse(b, P[i].X - 4, P[i].Y - 4, 8, 8);
                using (Pen p = new Pen(Color.White, 1.5f)) g.DrawEllipse(p, P[i].X - 4, P[i].Y - 4, 8, 8);
                string t = EvalRun.Truncated(v[i].Pass, v[i].Total); SizeF s = g.MeasureString(t, f); float x = Math.Min(x1 - s.Width, Math.Max(x0, P[i].X - s.Width / 2));
                if (i != P.Length - 1 && (x < free || x + s.Width > x1 - s.Width - 6)) continue; free = x + s.Width + 6;
                using (SolidBrush ink = new SolidBrush(Ui.Ink)) g.DrawString(t, f, ink, x, Math.Max(0, P[i].Y - 20));
            }
        }
    }

    // A message card with a coloured edge, a title, a text and optional action buttons. The text is painted,
    // so wrapping and measuring use the same engine on every runtime.
    public class SignalCard : Panel
    {
        readonly string caption, body; readonly FlowLayoutPanel actions = new FlowLayoutPanel(); readonly Color tone; int textBottom;
        public SignalCard(Color toneColor, string captionText, string bodyText)
        {
            tone = toneColor; caption = captionText ?? ""; body = bodyText ?? ""; BackColor = Color.White; Padding = Dpi.P(16, 10, 12, 10); DoubleBuffered = true; ResizeRedraw = true;
            actions.AutoSize = true; actions.AutoSizeMode = AutoSizeMode.GrowAndShrink; actions.WrapContents = true; actions.Visible = false; actions.Padding = new Padding(0); actions.Margin = new Padding(0);
            Controls.Add(actions);
            SizeChanged += delegate { Relayout(); };
        }
        public void AddAction(string label, bool primary, EventHandler onClick)
        {
            Button b = Ui.MakeButton(label, primary); b.AutoSize = true; b.Height = Dpi.S(28); b.Padding = Dpi.P(6, 0, 6, 0); b.Margin = Dpi.P(0, 0, 6, 4); b.Click += onClick; actions.Controls.Add(b); actions.Visible = true; Relayout();
        }
        void Relayout()
        {
            int w = Math.Max(80, ClientSize.Width - Padding.Horizontal);
            int th, bh;
            using (Graphics g = CreateGraphics()) { th = (int)Math.Ceiling(g.MeasureString(caption, Ui.Bold, w).Height); bh = body.Length > 0 ? (int)Math.Ceiling(g.MeasureString(body, Ui.Base, w).Height) : 0; }
            textBottom = Padding.Top + th + (bh > 0 ? 4 + bh : 0);
            int bottom = textBottom;
            if (actions.Visible) { actions.MaximumSize = new Size(w, 0); actions.Location = new Point(Padding.Left, textBottom + Dpi.S(8)); bottom = actions.Bottom; }
            int h = bottom + Padding.Bottom;
            if (Height != h) Height = h;
            Invalidate();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics; g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;
            int w = Math.Max(80, ClientSize.Width - Padding.Horizontal);
            using (SolidBrush ink = new SolidBrush(Ui.Ink))
            {
                SizeF ts = g.MeasureString(caption, Ui.Bold, w);
                g.DrawString(caption, Ui.Bold, ink, new RectangleF(Padding.Left, Padding.Top, w, ts.Height + 2));
                if (body.Length > 0) g.DrawString(body, Ui.Base, ink, new RectangleF(Padding.Left, Padding.Top + ts.Height + 4, w, Math.Max(10, textBottom - Padding.Top - ts.Height - 2)));
            }
        }
        protected override void OnPaintBackground(PaintEventArgs e) { CardPanel.Draw(e.Graphics, this, Dpi.Factor, tone); }
    }
}
