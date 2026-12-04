using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;

namespace PCCheck
{
    /// <summary>
    /// The window's page area, shown with the Microsoft Edge WebView2 that comes with Windows 10 and 11.
    ///
    /// Lucid starts WebView2 itself instead of shipping Microsoft's WebView2Loader.dll: it finds the installed
    /// WebView2 Runtime through Microsoft's own registry entry, checks that the runtime file is signed by Microsoft,
    /// and calls it directly (the same way Microsoft's loader does). So Lucid.exe is one file with no other program
    /// inside it, nothing is unpacked or written to disk, and only the installed, Microsoft-signed runtime is used.
    /// </summary>
    public sealed class EdgeView : Control
    {
        /// <summary>The WebView2 Runtime isn't installed (it comes with Windows 10 and 11, but can be removed).</summary>
        public sealed class RuntimeMissingException : Exception
        {
            public RuntimeMissingException(string message) : base(message) { }
        }

        // Microsoft's registry entry for the stable WebView2 Runtime (the same place Microsoft's loader looks first).
        const string RuntimeKey = @"Software\Microsoft\EdgeUpdate\ClientState\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
        const string MinimumVersion = "86.0.616.0";

        ICoreWebView2Controller2 controller;
        CoreWebView2 core;
        Color background = Color.Black;

        public CoreWebView2 CoreWebView2 { get { return core; } }

        public EdgeView()
        {
            SetStyle(ControlStyles.Opaque | ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint, true);
            SetStyle(ControlStyles.Selectable, true);
        }

        public Color DefaultBackgroundColor
        {
            get { return background; }
            set { background = value; BackColor = value; ApplyBackground(); }
        }

        /// <summary>Starts WebView2 in this control and returns the page's CoreWebView2.</summary>
        public async Task<CoreWebView2> StartAsync(string userDataFolder)
        {
            if (core != null) return core;
            string dll = FindRuntime();

            // Ignore outside settings that change how WebView2 starts (for example extra browser switches that would
            // let another program attach to the page). An empty value also stops the registry equivalents being used.
            SetEnvironmentVariableW("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "");
            SetEnvironmentVariableW("WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER", "");
            SetEnvironmentVariableW("WEBVIEW2_RELEASE_CHANNEL_PREFERENCE", "0");
            SetEnvironmentVariableW("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "");
            SetEnvironmentVariableW("WEBVIEW2_USER_DATA_FOLDER", "");

            IntPtr module = LoadLibraryExW(dll, IntPtr.Zero, LOAD_WITH_ALTERED_SEARCH_PATH);
            if (module == IntPtr.Zero) throw new RuntimeMissingException("The WebView2 Runtime couldn't be loaded (error " + Marshal.GetLastWin32Error() + ").");
            IntPtr proc = GetProcAddress(module, "CreateWebViewEnvironmentWithOptionsInternal");
            if (proc == IntPtr.Zero) throw new RuntimeMissingException("This WebView2 Runtime is too old. Update Microsoft Edge WebView2, then open Lucid again.");
            var create = (CreateEnvironment)Marshal.GetDelegateForFunctionPointer(proc, typeof(CreateEnvironment));

            var envDone = new EnvironmentHandler();
            var options = new EnvironmentOptions();
            IntPtr optionsPtr = Marshal.GetComInterfaceForObject(options, typeof(ICoreWebView2EnvironmentOptions));
            IntPtr handlerPtr = Marshal.GetComInterfaceForObject(envDone, typeof(ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler));
            try
            {
                int hr = create(1, 0 /* installed runtime */, userDataFolder, optionsPtr, handlerPtr);
                if (hr < 0) Marshal.ThrowExceptionForHR(hr);
            }
            finally
            {
                Marshal.Release(optionsPtr);
                Marshal.Release(handlerPtr);
            }
            var environment = (ICoreWebView2Environment)await envDone.Result.Task;
            GC.KeepAlive(options);

            var controllerDone = new ControllerHandler();
            environment.CreateCoreWebView2Controller(Handle, controllerDone);
            object created = await controllerDone.Result.Task;

            controller = (ICoreWebView2Controller2)created;
            ApplyBackground();
            controller.put_Bounds(Bounds32());
            controller.put_IsVisible(Visible ? 1 : 0);

            IntPtr corePtr;
            controller.get_CoreWebView2(out corePtr);
            core = CoreWebView2.CreateFromComICoreWebView2(corePtr);
            return core;
        }

        /// <summary>
        /// The installed WebView2 Runtime's main file (EmbeddedBrowserWebView.dll), from Microsoft's registry entry,
        /// for all users first and then this user. It must exist, be new enough, and be signed by Microsoft.
        /// </summary>
        static string FindRuntime()
        {
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            {
                string folder;
                try
                {
                    using (var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry32))
                    using (var key = root.OpenSubKey(RuntimeKey))
                        folder = key == null ? null : key.GetValue("EBWebView") as string;
                }
                catch { continue; }
                if (string.IsNullOrEmpty(folder) || !Path.IsPathRooted(folder)) continue;

                Version version;
                if (!Version.TryParse(Path.GetFileName(folder.TrimEnd('\\')), out version) || version < new Version(MinimumVersion)) continue;

                string dll = Path.Combine(folder, "EBWebView", Environment.Is64BitProcess ? "x64" : "x86", "EmbeddedBrowserWebView.dll");
                if (File.Exists(dll) && IsSignedByMicrosoft(dll)) return dll;
            }
            throw new RuntimeMissingException("The WebView2 Runtime isn't installed.");
        }

        /// <summary>A valid Authenticode signature whose signer is Microsoft Corporation.</summary>
        public static bool IsSignedByMicrosoft(string path)
        {
            if (Engine.Native.IsSigned(path) != true) return false;
            try
            {
                var cert = X509Certificate.CreateFromSignedFile(path);
                return cert != null && cert.Subject.IndexOf("O=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch { return false; }
        }

        void ApplyBackground()
        {
            if (controller == null) return;
            try { controller.put_DefaultBackgroundColor(new COREWEBVIEW2_COLOR { A = 255, R = background.R, G = background.G, B = background.B }); }
            catch { }
        }

        RECT Bounds32()
        {
            var r = ClientRectangle;
            return new RECT { left = 0, top = 0, right = r.Width, bottom = r.Height };
        }

        protected override void OnSizeChanged(EventArgs e)
        {
            base.OnSizeChanged(e);
            if (controller != null) try { controller.put_Bounds(Bounds32()); } catch { }
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (controller != null) try { controller.put_IsVisible(Visible ? 1 : 0); } catch { }
        }

        protected override void OnGotFocus(EventArgs e)
        {
            base.OnGotFocus(e);
            if (controller != null) try { controller.MoveFocus(0 /* programmatic */); } catch { }
        }

        /// <summary>Call when the window moves, so drop-down lists open in the right place.</summary>
        public void NotifyMoved()
        {
            if (controller != null) try { controller.NotifyParentWindowPositionChanged(); } catch { }
        }

        protected override void OnPaintBackground(PaintEventArgs e) { }
        protected override void OnPaint(PaintEventArgs e)
        {
            if (controller == null) using (var b = new SolidBrush(background)) e.Graphics.FillRectangle(b, ClientRectangle);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && controller != null)
            {
                try { controller.Close(); } catch { }
                controller = null;
                core = null;
            }
            base.Dispose(disposing);
        }

        // ---- Microsoft's WebView2 COM interfaces (from WebView2.idl), only the parts Lucid uses ----

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        delegate int CreateEnvironment(int checkRunningInstance, int runtimeType, [MarshalAs(UnmanagedType.LPWStr)] string userDataFolder, IntPtr options, IntPtr handler);

        [StructLayout(LayoutKind.Sequential)]
        struct RECT { public int left, top, right, bottom; }

        [StructLayout(LayoutKind.Sequential)]
        struct COREWEBVIEW2_COLOR { public byte A, R, G, B; }

        [ComImport, Guid("b96d755e-0319-4e92-a296-23436f46a1fc"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface ICoreWebView2Environment
        {
            void CreateCoreWebView2Controller(IntPtr parentWindow, ICoreWebView2CreateCoreWebView2ControllerCompletedHandler handler);
        }

        [ComImport, Guid("4d00c0d1-9434-4eb6-8078-8697a560334f"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface ICoreWebView2Controller { }

        /// <summary>ICoreWebView2Controller2: every ICoreWebView2Controller method in order, then DefaultBackgroundColor.</summary>
        [ComImport, Guid("c979903e-d4ca-4228-92eb-47ee3fa96eab"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface ICoreWebView2Controller2
        {
            void get_IsVisible(out int isVisible);
            void put_IsVisible(int isVisible);
            void get_Bounds(out RECT bounds);
            void put_Bounds(RECT bounds);
            void get_ZoomFactor(out double zoomFactor);
            void put_ZoomFactor(double zoomFactor);
            void add_ZoomFactorChanged(IntPtr handler, out long token);
            void remove_ZoomFactorChanged(long token);
            void SetBoundsAndZoomFactor(RECT bounds, double zoomFactor);
            void MoveFocus(int reason);
            void add_MoveFocusRequested(IntPtr handler, out long token);
            void remove_MoveFocusRequested(long token);
            void add_GotFocus(IntPtr handler, out long token);
            void remove_GotFocus(long token);
            void add_LostFocus(IntPtr handler, out long token);
            void remove_LostFocus(long token);
            void add_AcceleratorKeyPressed(IntPtr handler, out long token);
            void remove_AcceleratorKeyPressed(long token);
            void get_ParentWindow(out IntPtr parentWindow);
            void put_ParentWindow(IntPtr parentWindow);
            void NotifyParentWindowPositionChanged();
            void Close();
            void get_CoreWebView2(out IntPtr coreWebView2);
            void get_DefaultBackgroundColor(out COREWEBVIEW2_COLOR value);
            void put_DefaultBackgroundColor(COREWEBVIEW2_COLOR value);
        }

        [ComVisible(true), Guid("4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler
        {
            [PreserveSig] int Invoke(int errorCode, IntPtr environment);
        }

        [ComVisible(true), Guid("6c4819f3-c9b7-4260-8127-c9f5bde7f68c"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface ICoreWebView2CreateCoreWebView2ControllerCompletedHandler
        {
            [PreserveSig] int Invoke(int errorCode, IntPtr controller);
        }

        [ComVisible(true), Guid("2fde08a8-1e9a-4766-8c05-95a9ceb9d1c5"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        public interface ICoreWebView2EnvironmentOptions
        {
            [PreserveSig] int get_AdditionalBrowserArguments(out IntPtr value);
            [PreserveSig] int put_AdditionalBrowserArguments(IntPtr value);
            [PreserveSig] int get_Language(out IntPtr value);
            [PreserveSig] int put_Language(IntPtr value);
            [PreserveSig] int get_TargetCompatibleBrowserVersion(out IntPtr value);
            [PreserveSig] int put_TargetCompatibleBrowserVersion(IntPtr value);
            [PreserveSig] int get_AllowSingleSignOnUsingOSPrimaryAccount(out int allow);
            [PreserveSig] int put_AllowSingleSignOnUsingOSPrimaryAccount(int allow);
        }

        /// <summary>Lucid's start options: no extra browser switches, default language, no Windows account sign-in.</summary>
        [ComVisible(true), ClassInterface(ClassInterfaceType.None)]
        public sealed class EnvironmentOptions : ICoreWebView2EnvironmentOptions
        {
            public int get_AdditionalBrowserArguments(out IntPtr value) { value = Marshal.StringToCoTaskMemUni(""); return 0; }
            public int put_AdditionalBrowserArguments(IntPtr value) { return 0; }
            public int get_Language(out IntPtr value) { value = Marshal.StringToCoTaskMemUni(""); return 0; }
            public int put_Language(IntPtr value) { return 0; }
            public int get_TargetCompatibleBrowserVersion(out IntPtr value) { value = Marshal.StringToCoTaskMemUni(MinimumVersion); return 0; }
            public int put_TargetCompatibleBrowserVersion(IntPtr value) { return 0; }
            public int get_AllowSingleSignOnUsingOSPrimaryAccount(out int allow) { allow = 0; return 0; }
            public int put_AllowSingleSignOnUsingOSPrimaryAccount(int allow) { return 0; }
        }

        [ComVisible(true), ClassInterface(ClassInterfaceType.None)]
        public sealed class EnvironmentHandler : ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler
        {
            internal readonly TaskCompletionSource<object> Result = new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);
            public int Invoke(int errorCode, IntPtr environment)
            {
                if (errorCode < 0 || environment == IntPtr.Zero) Result.TrySetException(Marshal.GetExceptionForHR(errorCode < 0 ? errorCode : unchecked((int)0x80004005)));
                else Result.TrySetResult(Marshal.GetObjectForIUnknown(environment));
                return 0;
            }
        }

        [ComVisible(true), ClassInterface(ClassInterfaceType.None)]
        public sealed class ControllerHandler : ICoreWebView2CreateCoreWebView2ControllerCompletedHandler
        {
            internal readonly TaskCompletionSource<object> Result = new TaskCompletionSource<object>(TaskCreationOptions.RunContinuationsAsynchronously);
            public int Invoke(int errorCode, IntPtr controller)
            {
                if (errorCode < 0 || controller == IntPtr.Zero) Result.TrySetException(Marshal.GetExceptionForHR(errorCode < 0 ? errorCode : unchecked((int)0x80004005)));
                else Result.TrySetResult(Marshal.GetObjectForIUnknown(controller));
                return 0;
            }
        }

        const uint LOAD_WITH_ALTERED_SEARCH_PATH = 0x00000008;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr LoadLibraryExW(string fileName, IntPtr reserved, uint flags);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true, BestFitMapping = false)]
        static extern IntPtr GetProcAddress(IntPtr module, string name);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool SetEnvironmentVariableW(string name, string value);
    }
}
