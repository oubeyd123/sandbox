// Looks up a domain that does not exist and calls this PC's own sandbox server once.
// Harmless programs use the network too, so this must stay information only.
using System;
using System.Net;
using System.Net.Sockets;
static class Program
{
    static void Main()
    {
        Lab.Check();
        try { Dns.GetHostEntry("update.sandbox-test.example"); }
        catch (SocketException error) { Console.WriteLine("DNS: " + error.Message); }
        try { using (var client = new TcpClient("192.168.56.1", 8000)) Console.WriteLine("Connected"); }
        catch (SocketException error) { Console.WriteLine("TCP: " + error.Message); }
    }
}
