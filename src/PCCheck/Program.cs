using System;
using System.Threading;
using System.Windows.Forms;

namespace PCCheck
{
    static class Program
    {
        /// <summary>
        /// Build check only ("Lucid.exe --window-test"): opens the window, waits for the page to load, then closes.
        /// The exit code says whether the page loaded. No check is run.
        /// </summary>
        internal static bool WindowTest;
        internal static int WindowTestCode = 6;   // 6: the page never finished loading

        [STAThread]
        static int Main(string[] args)
        {
            WindowTest = args != null && args.Length == 1 && args[0] == "--window-test";
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // One Lucid at a time: two copies would fight over the same window data and both misbehave.
            bool first;
            using (var mutex = new Mutex(true, @"Local\Lucid.SingleInstance", out first))
            {
                if (!first)
                {
                    MessageBox.Show("Lucid is already open. Switch to the window that's already running.", "Lucid",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 1;
                }
                if (WindowTest)
                {
                    var t = new System.Windows.Forms.Timer { Interval = 60000 };   // give up after a minute
                    t.Tick += (s, e) => Application.Exit();
                    t.Start();
                }
                Application.Run(new MainForm());
                GC.KeepAlive(mutex);
            }
            return WindowTest ? WindowTestCode : 0;
        }
    }
}
