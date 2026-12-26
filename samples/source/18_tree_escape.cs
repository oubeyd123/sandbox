// "Asks Windows to run a program so it leaves its own process tree", the way you described.
// It starts its work through WMI and the Task Scheduler, so the children's parent is a Windows
// process, not this sample. Fennec must still tie everything back to the sample.
// Harmless: the children only rename the fake files and write one fake file; copies are thrown away
// with the VM. No admin needed.
// Expected findings: Mass renaming (by the WMI child), Pretends to be part of Windows (masquerade),
// Scheduled task created, Executable dropped, Disguised program. Tree escape via WMI and the task.
using System;
using System.IO;
using System.Management;
using System.Reflection;

static class Program
{
    static void Main(string[] args)
    {
        Lab.Check();
        string me = Assembly.GetExecutingAssembly().Location;
        if (args.Length > 0 && args[0] == "rename") { Lab.RenameAll(".enc"); return; }
        if (args.Length > 0 && args[0] == "beacon")
        {
            // A program that looks like a document, so someone opens it by mistake.
            File.WriteAllText(Path.Combine(Lab.Folder, "Invoice_2026.pdf.exe"), "harmless sandbox test");
            return;
        }

        // 1. Leave the tree through WMI: WmiPrvSE.exe starts the child that renames the files.
        using (var wmi = new ManagementClass(@"root\cimv2", "Win32_Process", null))
        {
            var input = wmi.GetMethodParameters("Create");
            input["CommandLine"] = "\"" + me + "\" rename";
            wmi.InvokeMethod("Create", input, null);
        }

        // 2. Copy itself under the name of a Windows program, then have the Task Scheduler start it,
        //    so its parent is a Windows service.
        string fake = Path.Combine(@"C:\Users\Public", "svchost.exe");
        File.Copy(me, fake, true);
        Lab.Run("schtasks.exe", "/create /f /tn LabBeacon /sc once /st 23:59 /tr \"\\\"" + fake + "\\\" beacon\"");
        Lab.Run("schtasks.exe", "/run /tn LabBeacon");

        // 3. Drop a second program into Temp.
        File.Copy(me, Path.Combine(Path.GetTempPath(), "lab_stage2.exe"), true);
    }
}
