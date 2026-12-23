// Deletes every fake file. Resetting the VM brings them back.
using System.IO;
static class Program
{
    static void Main()
    {
        Lab.Check();
        foreach (string file in Lab.Files())
        {
            File.Delete(file);
            System.Threading.Thread.Sleep(50);
        }
    }
}
