// What the fake internet sends when a sample downloads a program: a harmless stand-in.
// It only writes one line to a file in Temp and ends, so a "second stage" shows up in the
// process tree without doing anything.
using System;
using System.IO;
static class Program
{
    static void Main()
    {
        string note = Path.Combine(Path.GetTempPath(), "sandbox_second_stage.txt");
        File.WriteAllText(note, "Harmless stand-in for a downloaded program, served by the sandbox's fake internet.\r\n");
        Console.WriteLine("Harmless stand-in for a downloaded program (sandbox fake internet).");
    }
}
