// Renames every fake file and leaves a note. The contents are not encrypted.
using System.IO;
static class Program
{
    static void Main()
    {
        Lab.Check();
        Lab.RenameAll(".locked");
        File.WriteAllText(Path.Combine(Lab.Folder, "README_RESTORE_FILES.txt"),
                          "Sandbox test. Nothing is encrypted: remove .locked from the names.");
    }
}
