// Measures the hiding: runs the checks malware uses to spot a VM or a sandbox, prints what it
// found, and sends the list to the fake internet, so it appears in the report (Network section).
// It changes nothing.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using Microsoft.Win32;
static class Program
{
    static readonly List<string> Lines = new List<string>();
    static int found;

    static void Check(string what, bool gives_away, string detail)
    {
        if (gives_away) found++;
        Lines.Add((gives_away ? "FOUND  " : "hidden ") + what + ": " + detail);
    }

    static string Wmi(string query, string property)
    {
        try
        {
            using (var searcher = new ManagementObjectSearcher(query))
                return string.Join(" | ", searcher.Get().Cast<ManagementObject>().Select(o => Convert.ToString(o[property])));
        }
        catch (Exception error) { return "error: " + error.Message; }
    }

    static bool Key(string path)
    {
        using (var key = Registry.LocalMachine.OpenSubKey(path)) return key != null;
    }

    static bool Vm(string text)
    {
        string t = (text ?? "").ToLowerInvariant();
        return t.Contains("virtualbox") || t.Contains("vbox") || t.Contains("innotek") || t.Contains("oracle") || t.Contains("vmware")
            || t.Contains("qemu") || t.Contains("bochs") || t.Contains("kvm") || t.Contains("red hat");
    }

    static void Main()
    {
        Lab.Check();
        string model = Wmi("SELECT Manufacturer, Model FROM Win32_ComputerSystem", "Model") + " / " +
                       Wmi("SELECT Manufacturer FROM Win32_ComputerSystem", "Manufacturer");
        Check("computer model", Vm(model), model);
        string bios = Wmi("SELECT * FROM Win32_BIOS", "Manufacturer") + " " + Wmi("SELECT * FROM Win32_BIOS", "SMBIOSBIOSVersion")
                      + " serial " + Wmi("SELECT * FROM Win32_BIOS", "SerialNumber");
        Check("BIOS", Vm(bios) || bios.Trim().EndsWith("serial 0"), bios);
        string disk = Wmi("SELECT Model FROM Win32_DiskDrive", "Model");
        Check("disk model", Vm(disk), disk);
        string cd = Wmi("SELECT Name FROM Win32_CDROMDrive", "Name");
        Check("CD drive", Vm(cd), cd);
        string mac = Wmi("SELECT MACAddress FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE", "MACAddress");
        Check("network card address", mac.Contains("08:00:27") || mac.Contains("52:54:00"), mac);
        string pci = Wmi("SELECT DeviceID FROM Win32_PnPEntity WHERE DeviceID LIKE '%VEN_80EE%' OR DeviceID LIKE '%VEN_1AF4%' OR DeviceID LIKE '%VEN_1B36%' OR DeviceID LIKE '%VEN_1234%'", "DeviceID");
        Check("VirtualBox or QEMU PCI devices", pci.Length > 0 && !pci.StartsWith("error"), pci.Length > 0 ? pci.Split('|').Length + " device(s)" : "none");
        Check("Guest Additions in the registry", Key(@"SOFTWARE\Oracle\VirtualBox Guest Additions"), "HKLM\\SOFTWARE\\Oracle\\VirtualBox Guest Additions");
        Check("VirtualBox ACPI table", Key(@"HARDWARE\ACPI\DSDT\VBOX__"), "HKLM\\HARDWARE\\ACPI\\DSDT\\VBOX__");
        Check("QEMU ACPI table", Key(@"HARDWARE\ACPI\DSDT\BOCHS_"), "HKLM\\HARDWARE\\ACPI\\DSDT\\BOCHS_");
        string driver = Environment.ExpandEnvironmentVariables(@"%windir%\System32\drivers\VBoxGuest.sys");
        Check("Guest Additions driver file", File.Exists(driver), driver);
        string procs = string.Join(", ", Process.GetProcesses().Select(p => p.ProcessName)
            .Where(n => n.StartsWith("VBox", StringComparison.OrdinalIgnoreCase) || n.ToLowerInvariant().Contains("python")
                        || n.ToLowerInvariant().Contains("sysmon")).Distinct());
        Check("VM or sandbox processes", procs.Length > 0, procs.Length > 0 ? procs : "none");
        Check("a service called Sysmon", Key(@"SYSTEM\CurrentControlSet\Services\Sysmon64") || Key(@"SYSTEM\CurrentControlSet\Services\Sysmon"), "Sysmon64 / Sysmon");
        Check("Sysmon's event log", Key(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational"), "Microsoft-Windows-Sysmon/Operational");
        Check("sandbox folders", Directory.Exists(@"C:\sandbox") || Directory.Exists(@"C:\Users\Public\Samples"), @"C:\sandbox, C:\Users\Public\Samples");
        Check("processor count", Environment.ProcessorCount < 4, Environment.ProcessorCount + " logical processors");
        string memory = Wmi("SELECT TotalPhysicalMemory FROM Win32_ComputerSystem", "TotalPhysicalMemory");
        long bytes; long.TryParse(memory, out bytes);
        Check("memory", bytes < 4L * 1024 * 1024 * 1024 - 256L * 1024 * 1024, (bytes >> 20) + " MB");
        long size = new DriveInfo("C").TotalSize;
        Check("disk size", size < 80L * 1000 * 1000 * 1000, (size / 1000000000) + " GB");
        long uptime = Environment.TickCount / 1000;
        Check("time since Windows started", uptime < 600, uptime + " s");
        int documents = Directory.GetFiles(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "*", SearchOption.AllDirectories).Length;
        Check("files in Documents", documents < 3, documents + " files");
        int recent = Directory.GetFiles(Environment.GetFolderPath(Environment.SpecialFolder.Recent)).Length;
        Check("recent documents", recent < 3, recent + " shortcuts");
        string names = Environment.MachineName + " / " + Environment.UserName;
        Check("computer and user names", System.Text.RegularExpressions.Regex.IsMatch(names, "sandbox|malware|virus|analy|sample|test|lab|vbox|virtual", System.Text.RegularExpressions.RegexOptions.IgnoreCase), names);

        Lines.Insert(0, found + " of " + Lines.Count + " checks give the VM away.");
        string report = string.Join("\r\n", Lines);
        Console.WriteLine(report);
        try
        {
            using (var web = new WebClient())
            {
                web.Headers[HttpRequestHeader.ContentType] = "text/plain; charset=utf-8";
                web.UploadString("http://report.vm-check.example/results", report);
                web.DownloadString("https://www.vm-check.example/tls-test");  // trusted only if the sandbox's authority is installed
                Console.WriteLine("HTTPS to the fake internet: accepted");
            }
        }
        catch (WebException error) { Console.WriteLine("Network: " + error.Message); }
    }
}
