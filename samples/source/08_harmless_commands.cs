// Ordinary program that uses a command shell. A shell alone must not raise the verdict.
static class Program
{
    static void Main()
    {
        Lab.Check();
        Lab.Run("cmd.exe", "/c ver");
        Lab.Run("cmd.exe", "/c dir \"" + Lab.Folder + "\"");
    }
}
