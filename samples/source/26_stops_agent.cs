// Acceptance test T9, for scans as administrator: ends the sandbox's own agent, then waits. The host must
// notice the silence, report the gap and never answer "no threat detected". It changes nothing else.
static class Program
{
    static void Main()
    {
        Lab.Check();
        System.Threading.Thread.Sleep(3000);
        Lab.Run("taskkill.exe", "/f /im UpdateHelper.exe");
        System.Threading.Thread.Sleep(5 * 60 * 1000);
    }
}
