using System;
using System.Threading;
using System.Windows.Forms;

namespace PCCheck
{
    static class Program
    {
        [STAThread]
        static void Main()
        {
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
                    return;
                }
                Application.Run(new MainForm());
                GC.KeepAlive(mutex);
            }
        }
    }
}
