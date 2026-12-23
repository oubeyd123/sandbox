// Registers Notepad to start at login, in the two places malware uses most.
using Microsoft.Win32;
static class Program
{
    static void Main()
    {
        Lab.Check();
        Registry.SetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                          "SandboxTest", "notepad.exe");
        Lab.Run("schtasks.exe", "/create /f /tn SandboxTest /tr notepad.exe /sc onlogon");
    }
}
