// Adds one line to every fake file: unusual, but not proof of malware.
using System.IO;
static class Program
{
    static void Main()
    {
        Lab.Check();
        foreach (string file in Lab.Files())
        {
            File.AppendAllText(file, "\r\nedited by the sandbox test");
            System.Threading.Thread.Sleep(50);
        }
    }
}
