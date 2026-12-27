// Starts and exits at once. What the VM records during this run is Windows' own background activity:
// the baseline (test T14). It has no Lab.Check() on purpose: that would read files and add noise.
static class Program
{
    static void Main() { }
}
