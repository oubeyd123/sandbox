// Attribution test (T2): creates 30 files, then a child process gives all 30 a new extension.
// The report must name the child as the actor of the 30 renames, marked Descendant.
// The files are the program's own, so the mass renaming rule does not count them.
using System.IO;
using System.Reflection;
using System.Threading;
static class Program
{
    static void Main(string[] args)
    {
        Lab.Check();
        if (args.Length == 0)
        {
            for (int i = 1; i <= 30; i++) File.WriteAllText(Name(i, ".txt"), "Attribution test, file " + i);
            Thread.Sleep(1000);
            Lab.Run(Assembly.GetExecutingAssembly().Location, "child");
            return;
        }
        for (int i = 1; i <= 30; i++)
        {
            File.Move(Name(i, ".txt"), Name(i, ".renamed"));
            Thread.Sleep(50);
        }
    }

    static string Name(int number, string extension)
    {
        return Path.Combine(Lab.Folder, "Attribution_" + number.ToString("00") + extension);
    }
}
