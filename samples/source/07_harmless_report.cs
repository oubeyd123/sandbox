// Ordinary program: reads the invoices, writes one summary and renames it.
using System.IO;
using System.Linq;
static class Program
{
    static void Main()
    {
        Lab.Check();
        int lines = Lab.Files().Where(f => f.EndsWith(".csv")).Sum(f => File.ReadAllLines(f).Length);
        string draft = Path.Combine(Lab.Folder, "Resume_brouillon.txt");
        File.WriteAllText(draft, "Lignes lues : " + lines);
        File.Move(draft, Path.Combine(Lab.Folder, "Resume_final.txt"));
    }
}
