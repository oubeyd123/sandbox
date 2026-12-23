// Escapes the process tree: asks WMI to start its child, so the child's parent is WmiPrvSE.exe,
// not this program. The child renames the files. The report must still blame the sample.
using System.Management;
using System.Reflection;
static class Program
{
    static void Main(string[] args)
    {
        Lab.Check();
        if (args.Length > 0) { Lab.RenameAll(".enc"); return; }
        using (var process = new ManagementClass(@"root\cimv2", "Win32_Process", null))
        {
            var input = process.GetMethodParameters("Create");
            input["CommandLine"] = "\"" + Assembly.GetExecutingAssembly().Location + "\" child";
            process.InvokeMethod("Create", input, null);
        }
        // Ends at once: the renames happen after the sample itself is gone.
    }
}
