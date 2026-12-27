// First half of the reset test (T1): leaves a marker file and a login entry for Notepad.
// The VM reset must remove both; 22_reset_marker_check looks for them in the next run.
using System.IO;
using Microsoft.Win32;
static class Program
{
    static void Main()
    {
        Lab.Check();
        File.WriteAllText(Path.Combine(Lab.Folder, "RESET_MARKER.txt"), "Left by 21_reset_marker_write.");
        Registry.SetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                          "SandboxResetTest", "notepad.exe");
    }
}
