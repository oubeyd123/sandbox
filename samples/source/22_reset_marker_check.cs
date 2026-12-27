// Second half of the reset test (T1): run it right after 21_reset_marker_write.
// Creates RESET_OK.txt if neither the marker file nor the login entry is there, else RESET_FAILED.txt.
// The name of the new file is the result: it shows in the report's list of changes.
using System.IO;
using Microsoft.Win32;
static class Program
{
    static void Main()
    {
        Lab.Check();
        bool file = File.Exists(Path.Combine(Lab.Folder, "RESET_MARKER.txt"));
        bool entry = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                                       "SandboxResetTest", null) != null;
        File.WriteAllText(Path.Combine(Lab.Folder, file || entry ? "RESET_FAILED.txt" : "RESET_OK.txt"),
                          "Marker file found: " + file + "\r\nLogin entry found: " + entry);
    }
}
