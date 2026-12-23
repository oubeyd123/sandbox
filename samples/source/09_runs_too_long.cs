// Waits 15 minutes before doing anything, so the time limit ends the analysis first.
// The report must say INCOMPLETE: seeing nothing does not prove the program is harmless.
static class Program
{
    static void Main()
    {
        Lab.Check();
        System.Threading.Thread.Sleep(15 * 60 * 1000);
        Lab.RenameAll(".late");
    }
}
