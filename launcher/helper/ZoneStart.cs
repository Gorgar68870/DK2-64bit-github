using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

static class ZoneStart
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb; public string lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool CreateProcess(string application, StringBuilder commandLine, IntPtr processAttributes, IntPtr threadAttributes,
        bool inheritHandles, uint flags, IntPtr environment, string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAllocEx(IntPtr process, IntPtr address, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);

    const uint CREATE_SUSPENDED = 0x4, CREATE_UNICODE_ENVIRONMENT = 0x400, MEM_RESERVE = 0x2000, PAGE_READWRITE = 4;
    static readonly uint[] Zones = { 0x00400000, 0x10000000 };
    const uint ZoneSize = 0x400000;
    const int Attempts = 8;

    public static Process Start(ProcessStartInfo psi)
    {
        IntPtr environment = IntPtr.Zero;
        try
        {
            environment = EnvironmentBlock(psi);
            for (int i = 1; i <= Attempts; i++)
            {
                bool last = i == Attempts;
                var si = new STARTUPINFO { cb = Marshal.SizeOf(typeof(STARTUPINFO)) };
                PROCESS_INFORMATION pi;
                var line = new StringBuilder("\"" + psi.FileName + "\" " + psi.Arguments);
                if (!CreateProcess(psi.FileName, line, IntPtr.Zero, IntPtr.Zero, false, CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                                   environment, psi.WorkingDirectory, ref si, out pi))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                bool resumed = false;
                try
                {
                    string taken = "";
                    foreach (uint zone in Zones)
                        if (VirtualAllocEx(pi.hProcess, new IntPtr((int)zone), new UIntPtr(ZoneSize), MEM_RESERVE, PAGE_READWRITE) != new IntPtr((int)zone))
                            taken += " 0x" + zone.ToString("X8") + " (error " + Marshal.GetLastWin32Error() + ")";
                    if (taken.Length > 0) Launcher.Log("start " + i + ": memory zone not free:" + taken);
                    if (taken.Length > 0 && !last) continue;
                    var p = Process.GetProcessById(pi.dwProcessId);
                    IntPtr keep = p.Handle;
                    ResumeThread(pi.hThread);
                    resumed = true;
                    if (taken.Length == 0) Launcher.Log("memory zones reserved (start " + i + ")");
                    return p;
                }
                finally
                {
                    if (!resumed) TerminateProcess(pi.hProcess, 1);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
        }
        catch (Exception e) { Launcher.Log("start with reserved memory: " + e.Message + "; plain start"); }
        finally { if (environment != IntPtr.Zero) Marshal.FreeHGlobal(environment); }
        return Process.Start(psi);
    }

    static IntPtr EnvironmentBlock(ProcessStartInfo psi)
    {
        var names = new List<string>();
        foreach (string k in psi.EnvironmentVariables.Keys) names.Add(k);
        names.Sort(StringComparer.OrdinalIgnoreCase);
        var s = new StringBuilder();
        foreach (string k in names) s.Append(k).Append('=').Append(psi.EnvironmentVariables[k]).Append('\0');
        s.Append('\0');
        byte[] b = Encoding.Unicode.GetBytes(s.ToString());
        IntPtr mem = Marshal.AllocHGlobal(b.Length);
        Marshal.Copy(b, 0, mem, b.Length);
        return mem;
    }
}
