// The first process changes nothing: it starts a second one, which renames the files.
// The report must link the renames to the child, and the child to the sample.
using System.Reflection;
static class Program
{
    static void Main(string[] args)
    {
        Lab.Check();
        if (args.Length == 0) Lab.Run(Assembly.GetExecutingAssembly().Location, "child");
        else Lab.RenameAll(".enc");
    }
}
