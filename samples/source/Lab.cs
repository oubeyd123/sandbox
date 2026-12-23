// Shared by every test sample: the safety check and the list of fake files.
// The samples only imitate incidents. They never touch anything outside C:\TestData, apart from
// the harmless entries written by 03 and 04, which disappear when the VM is reset.
using System;
using System.IO;
using Microsoft.Win32;

static class Lab
{
#if LOCALTEST
    // Only for build tests on a scratch folder; build.ps1 never defines LOCALTEST.
    public static readonly string Folder = Environment.GetEnvironmentVariable("LAB_TEST_FOLDER");
#else
    public const string Folder = @"C:\TestData";
#endif

    /// Stops the program unless it runs in the VirtualBox lab VM with the fake data in place.
    public static void Check()
    {
#if !LOCALTEST
        // Not the computer model: hide-vm.ps1 gives the VM a real PC's. Guest Additions stay installed.
        using (var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\VBoxGuest"))
            if (key == null) Refuse("this is not the VirtualBox lab VM");
#endif
        string marker = Path.Combine(Folder, "Lisezmoi.txt");
        if (!File.Exists(marker) || !File.ReadAllText(marker).StartsWith("Donnees de test du bac a sable"))
            Refuse("the fake test data is missing: run prepare-snapshot.ps1 in the VM");
        Console.WriteLine("Harmless sandbox test sample. Folder: " + Folder);
    }

    static void Refuse(string why)
    {
        Console.WriteLine("Refused to run, nothing was changed: " + why + ".");
        Environment.Exit(99);
    }

    public static string[] Files()
    {
        return Directory.GetFiles(Folder, "*", SearchOption.AllDirectories);
    }

    public static void RenameAll(string extension)
    {
        foreach (string file in Files())
        {
            File.Move(file, file + extension);
            System.Threading.Thread.Sleep(50);
        }
    }

    public static void Run(string program, string arguments)
    {
        var info = new System.Diagnostics.ProcessStartInfo(program, arguments) { UseShellExecute = false };
        using (var process = System.Diagnostics.Process.Start(info)) process.WaitForExit();
    }
}
