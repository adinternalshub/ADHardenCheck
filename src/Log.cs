// ADInternals HardenCheck - application log, debug console feed and log collection
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace ADHardenCheck
{
    public enum LogLevel { Debug, Info, Warn, Error }

    public sealed class LogLine
    {
        public DateTime Time; public LogLevel Level; public string Area; public string Text; public int Thread;
        public override string ToString()
        {
            return Time.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture) + "  " + Level.ToString().ToUpperInvariant().PadRight(5) + "  [" + Area + "]  " + Text + "  (T" + Thread + ")";
        }
    }

    // One log file per session in Desktop\ADHardenCheck\Logs. Every line also goes to the App console page,
    // and with /debug to the console window the app was started from. Passwords are never written.
    public static class AppLog
    {
        static readonly object gate = new object();
        static readonly List<LogLine> buffer = new List<LogLine>();
        static StreamWriter writer;
        const int MaxBuffer = 6000, KeepFiles = 20;

        public static string Folder = "";
        public static string FilePath = "";
        public static bool ToConsole;
        public static event Action<LogLine> Added;

        [DllImport("kernel32.dll")]
        static extern bool AttachConsole(int processId);

        public static void Start(bool console)
        {
            try
            {
                Folder = Path.Combine(Report.DefaultFolder(), "Logs");
                Directory.CreateDirectory(Folder);
                FilePath = Path.Combine(Folder, "ADHardenCheck_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture) + ".log");
                FileStream fs = new FileStream(FilePath, FileMode.Create, FileAccess.Write, FileShare.Read);
                writer = new StreamWriter(fs, new UTF8Encoding(true)); writer.AutoFlush = true;
                Prune();
            }
            catch { writer = null; }
            if (console)
            {
                try
                {
                    if (AttachConsole(-1))
                    {
                        StreamWriter sw = new StreamWriter(Console.OpenStandardOutput()); sw.AutoFlush = true; Console.SetOut(sw);
                        ToConsole = true; Console.WriteLine();
                    }
                }
                catch { ToConsole = false; }
            }
        }

        // Old session logs are stale: only the newest ones are kept.
        static void Prune()
        {
            try
            {
                string[] files = Directory.GetFiles(Folder, "ADHardenCheck_*.log");
                Array.Sort(files, StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < files.Length - KeepFiles; i++) { try { File.Delete(files[i]); } catch { } }
            }
            catch { }
        }

        public static void Write(LogLevel level, string area, string text)
        {
            LogLine l = new LogLine();
            l.Time = DateTime.Now; l.Level = level; l.Area = area ?? ""; l.Text = (text ?? "").Replace("\r\n", " | ").Replace("\n", " | "); l.Thread = Thread.CurrentThread.ManagedThreadId;
            lock (gate)
            {
                buffer.Add(l); if (buffer.Count > MaxBuffer) buffer.RemoveRange(0, MaxBuffer / 10);
                string s = l.ToString();
                if (writer != null) { try { writer.WriteLine(s); } catch { } }
                if (ToConsole) { try { Console.WriteLine(s); } catch { } }
            }
            Action<LogLine> h = Added;
            if (h != null) { try { h(l); } catch { } }
        }
        public static void Debug(string area, string text) { Write(LogLevel.Debug, area, text); }
        public static void Info(string area, string text) { Write(LogLevel.Info, area, text); }
        public static void Warn(string area, string text) { Write(LogLevel.Warn, area, text); }
        public static void Error(string area, string text) { Write(LogLevel.Error, area, text); }
        public static void Error(string area, string text, Exception ex)
        {
            Write(LogLevel.Error, area, text + ": " + (ex == null ? "unknown error" : ex.Message));
            if (ex != null) Write(LogLevel.Debug, area, Detail(ex));
        }

        // Type, HRESULT, message and stack of an exception and its inner exceptions, on one line.
        public static string Detail(Exception ex)
        {
            StringBuilder b = new StringBuilder(); int depth = 0;
            while (ex != null && depth < 5)
            {
                int hr = 0; try { hr = Marshal.GetHRForException(ex); } catch { }
                b.Append(depth == 0 ? "Exception " : " <- inner ").Append(ex.GetType().FullName).Append(" 0x").Append(hr.ToString("X8", CultureInfo.InvariantCulture)).Append(": ").Append(ex.Message);
                if (!string.IsNullOrEmpty(ex.StackTrace)) b.Append(" | ").Append(ex.StackTrace.Replace("\r\n", " | "));
                ex = ex.InnerException; depth++;
            }
            return b.ToString();
        }

        public static List<LogLine> Snapshot() { lock (gate) return new List<LogLine>(buffer); }

        public static string Diagnostics(List<EvalRun> runs)
        {
            StringBuilder b = new StringBuilder();
            b.AppendLine(Brand.Name + " " + Brand.Version);
            b.AppendLine("Time: " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture));
            b.AppendLine("OS: " + Environment.OSVersion + (Environment.Is64BitOperatingSystem ? " x64" : " x86") + "   Process: " + (Environment.Is64BitProcess ? "64-bit" : "32-bit"));
            b.AppendLine(".NET runtime: " + Environment.Version);
            b.AppendLine("Machine: " + Environment.MachineName + "   User: " + Environment.UserDomainName + "\\" + Environment.UserName);
            b.AppendLine("Elevated: " + LocalRun.IsElevated() + "   Domain controller: " + LocalRun.IsDomainController());
            EvalRun f = new EvalRun(); LocalRun.Facts(f);
            b.AppendLine("Windows: " + f.Product + "   Build: " + f.Build + "   InstallationType: " + f.InstallType);
            b.AppendLine("Tool path: " + LocalRun.ToolPath + "   Present: " + File.Exists(LocalRun.ToolPath));
            b.AppendLine("Log file: " + FilePath);
            b.AppendLine("Results in the window: " + (runs == null ? 0 : runs.Count));
            if (runs != null)
                foreach (EvalRun r in runs)
                    b.AppendLine("  " + r.Server + " | host=" + r.Host + " | local=" + r.Local + " | dc=" + r.IsDc + " | build=" + r.Build + " | " + r.InstallType + " | " + r.StateText + " | " + r.PercentText
                        + " | categories=" + r.ScoredText + " | " + r.Source + " | " + r.Collected.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " | selfcheck=" + r.SelfCheck + " | " + r.Message);
            return b.ToString();
        }

        static void AddText(ZipArchive zip, string name, string text)
        {
            ZipArchiveEntry e = zip.CreateEntry(name);
            using (Stream s = e.Open()) { byte[] d = new UTF8Encoding(true).GetBytes(text); s.Write(d, 0, d.Length); }
        }
        static void AddFile(ZipArchive zip, string name, string path)
        {
            // The session log is open for writing, so it is read with sharing allowed.
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                ZipArchiveEntry e = zip.CreateEntry(name);
                using (Stream s = e.Open()) fs.CopyTo(s);
            }
        }

        // Puts the session logs, the action log, a crash file if there is one, and a diagnostics text into one ZIP.
        public static string Collect(List<EvalRun> runs, bool includeRaw)
        {
            string zipPath = Path.Combine(Report.DefaultFolder(), "ADHardenCheck_logs_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture) + ".zip");
            Info("Log", "Collecting logs into " + zipPath + (includeRaw ? " (with raw tool output)" : " (without raw tool output)"));
            int n = 0;
            using (FileStream z = new FileStream(zipPath, FileMode.Create))
            using (ZipArchive zip = new ZipArchive(z, ZipArchiveMode.Create))
            {
                AddText(zip, "diagnostics.txt", Diagnostics(runs)); n++;
                if (Directory.Exists(Folder))
                    foreach (string f in Directory.GetFiles(Folder, "ADHardenCheck_*.log")) { try { AddFile(zip, "Logs/" + Path.GetFileName(f), f); n++; } catch (Exception ex) { Warn("Log", "Skipped " + f + ": " + ex.Message); } }
                foreach (string extra in new string[] { "ADHardenCheck_actions.log", "ADHardenCheck_changes.log", "ADHardenCheck_history.csv" })
                {
                    string ep = Path.Combine(Report.DefaultFolder(), extra);
                    if (File.Exists(ep)) { try { AddFile(zip, extra, ep); n++; } catch { } }
                }
                string crash = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ADHardenCheck_crash.txt");
                if (File.Exists(crash)) { try { AddFile(zip, "ADHardenCheck_crash.txt", crash); n++; } catch { } }
                if (includeRaw && runs != null)
                    foreach (EvalRun r in runs)
                        if (r.RawOutput.Length > 0) { AddText(zip, "RawOutput/" + Safe(r.Server) + ".txt", r.RawOutput); n++; }
            }
            Info("Log", "Collected " + n + " file(s).");
            return zipPath;
        }
        static string Safe(string s)
        {
            StringBuilder b = new StringBuilder();
            foreach (char c in s ?? "") b.Append(char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_' ? c : '_');
            return b.Length == 0 ? "server" : b.ToString();
        }
    }
}
