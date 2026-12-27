// The menu of a manual session: you start harmless samples yourself in the VM's window while Fennec watches.
// The samples are on the job disc. They are children of this program, so what they do counts in the scan.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

class Menu : Form
{
    static readonly string[,] Choices = {
        { "07_harmless_report", "Harmless: writes a summary" },
        { "08_harmless_commands", "Harmless: runs two commands" },
        { "25_harmless_installer", "Harmless: behaves like an installer" },
        { "04_dropper", "Suspicious: drops a script and runs it" },
        { "06_mass_edit", "Suspicious: edits every test file" },
        { "03_persistence", "Malicious: starts again at every login" },
        { "05_child_does_it", "Malicious: a child process renames all files" },
        { "11_wmi_escape", "Malicious: renames all files through WMI" },
        { "01_ransomware_like", "Malicious: imitates ransomware" },
    };
    readonly List<Button> buttons = new List<Button>();
    readonly Label status = new Label();
    string folder;

    Menu()
    {
        Text = "Fennec: manual session";
        ClientSize = new Size(560, 500);
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        Font = new Font("Segoe UI", 10);
        KeyPreview = true;
        Controls.Add(new Label { Left = 16, Top = 10, Width = 528, Height = 42,
            Text = "Click a sample or press its number. Close this window to end the scan.\n"
                 + "The last three rename all files, so only one of them can run." });
        for (int i = 0; i < Choices.GetLength(0); i++)
        {
            int index = i;
            var button = new Button { Left = 16, Top = 58 + i * 42, Width = 528, Height = 38,
                TextAlign = ContentAlignment.MiddleLeft, Text = (i + 1) + "   " + Choices[i, 1] };
            button.Click += delegate { Start(index); };
            buttons.Add(button);
            Controls.Add(button);
        }
        status.SetBounds(16, 444, 528, 44);
        Controls.Add(status);
        foreach (DriveInfo drive in DriveInfo.GetDrives())
            if (drive.DriveType == DriveType.CDRom && drive.IsReady && Directory.Exists(Path.Combine(drive.Name, "samples")))
                folder = Path.Combine(drive.Name, "samples");
        status.Text = folder == null ? "The samples are not on the disc." : "Ready.";
        KeyDown += delegate(object sender, KeyEventArgs e)
        {
            int number = e.KeyCode >= Keys.D1 && e.KeyCode <= Keys.D9 ? e.KeyCode - Keys.D1
                : e.KeyCode >= Keys.NumPad1 && e.KeyCode <= Keys.NumPad9 ? e.KeyCode - Keys.NumPad1 : -1;
            if (number >= 0 && number < buttons.Count) { e.Handled = true; Start(number); }
        };
    }

    void Start(int index)
    {
        if (folder == null) return;
        if (!File.Exists(@"C:\TestData\Lisezmoi.txt"))
        {
            status.Text = "The test files were renamed, so no other sample can work.\nClose this window and start a new session.";
            return;
        }
        string name = Choices[index, 0];
        try
        {
            var process = Process.Start(new ProcessStartInfo(Path.Combine(folder, name + ".exe"))
                { UseShellExecute = false, WorkingDirectory = @"C:\TestData" });
            status.Text = DateTime.Now.ToString("HH:mm:ss") + "  Started " + name + ", PID " + process.Id;
        }
        catch (Exception error) { status.Text = name + ": " + error.Message; }
    }

    [STAThread]
    static void Main()
    {
        Lab.Check();
        Application.EnableVisualStyles();
        Application.Run(new Menu());
    }
}
