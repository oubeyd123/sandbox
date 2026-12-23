// Writes a small script into Temp and runs it. The script only prints a line.
using System.IO;
static class Program
{
    static void Main()
    {
        Lab.Check();
        string script = Path.Combine(Path.GetTempPath(), "sandbox_test.bat");
        File.WriteAllText(script, "@echo Harmless script started by the sandbox test sample\r\n");
        Lab.Run("cmd.exe", "/c \"" + script + "\"");
    }
}
