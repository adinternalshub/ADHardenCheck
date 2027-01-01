// ADInternals HardenCheck - entry point
// (c) 2026 Jinish Kunjilikkattil - ADInternals Hub - https://adinternalshub.com/
using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace ADHardenCheck
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e) { Crash(e.Exception); };
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e) { Crash(e.ExceptionObject as Exception); };
            try
            {
                string open = null; bool debug = false;
                for (int i = 0; i < args.Length; i++)
                {
                    string a = args[i].TrimStart('/', '-').ToLowerInvariant();
                    if (a == "open" && i + 1 < args.Length) open = args[++i];
                    else if (a == "debug") debug = true;
                    else if (a == "?" || a == "help")
                    {
                        MessageBox.Show(Brand.Exe + "            start the window\r\n" + Brand.Exe + " /open <file>   open saved output of MSHardenedPolicyEval.exe -v\r\n" + Brand.Exe + " /debug      show debug lines, and print the log to the console the app was started from\r\n\r\n"
                            + Brand.Copyright + ". " + Brand.License + ".\r\n" + Brand.Site + "  -  " + Brand.Mail,
                            Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return 0;
                    }
                }
                AppLog.Start(debug);
                AppLog.Info("App", Brand.Name + " " + Brand.Version + " started. Arguments: " + (args.Length == 0 ? "(none)" : string.Join(" ", args)));
                AppLog.Debug("App", AppLog.Diagnostics(null));
                Application.Run(new MainForm(open, debug));
                AppLog.Info("App", "Closed.");
                return 0;
            }
            catch (Exception ex) { Crash(ex); return 1; }
        }

        // A start-up error must never close the window silently: say what happened and keep a copy on the Desktop.
        static void Crash(Exception ex)
        {
            string text = ex == null ? "Unknown error" : ex.ToString();
            try { AppLog.Error("App", "Unhandled error", ex); } catch { }
            string file = "";
            try
            {
                file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ADHardenCheck_crash.txt");
                File.WriteAllText(file, DateTime.Now.ToString("s") + "\r\n" + Brand.Name + " " + Brand.Version + "\r\n" + text);
            }
            catch { file = ""; }
            try { MessageBox.Show("An unexpected error occurred." + (file.Length > 0 ? "\r\nDetails were saved to " + file : "") + "\r\n\r\n" + (ex == null ? "" : ex.Message), Brand.Name, MessageBoxButtons.OK, MessageBoxIcon.Error); }
            catch { }
        }
    }
}
