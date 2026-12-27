// Harmless: writes one file, waits 20 seconds and ends. Long enough for something else in the VM to
// act meanwhile: with analyze.py --test-outside-process it is acceptance test T3, where an unrelated
// process renames the files while the sample runs.
using System.IO;
static class Program
{
    static void Main()
    {
        Lab.Check();
        File.WriteAllText(Path.Combine(Lab.Folder, "Attente.txt"), "Attente de 20 secondes.");
        System.Threading.Thread.Sleep(20 * 1000);
    }
}
