// Behaves like an ordinary installer (acceptance test T7): unpacks 25 temporary files into its own new
// folder, renames each to its final name, writes a settings file and removes what it no longer needs.
// It touches none of the files that were there before, so it must not be called suspicious.
using System.IO;
static class Program
{
    static void Main()
    {
        Lab.Check();
        string target = Path.Combine(Lab.Folder, "MonLogiciel");
        string unpack = Path.Combine(Path.GetTempPath(), "monlogiciel-setup");
        Directory.CreateDirectory(target);
        Directory.CreateDirectory(unpack);
        File.WriteAllText(Path.Combine(unpack, "contenu.txt"), "25 fichiers");
        for (int i = 1; i <= 25; i++)
        {
            string part = Path.Combine(target, "ressource_" + i + ".tmp");
            File.WriteAllText(part, "Ressource " + i);
            File.Move(part, Path.ChangeExtension(part, ".dat"));
        }
        File.WriteAllText(Path.Combine(target, "reglages.ini"), "langue=fr");
        Directory.Delete(unpack, true);
    }
}
