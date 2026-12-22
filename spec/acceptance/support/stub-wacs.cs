using System;
class P
{
    static int Main(string[] a)
    {
        Console.WriteLine("ARGC=" + a.Length);
        for (int i = 0; i < a.Length; i++)
        {
            Console.WriteLine(i + ": [" + a[i] + "]");
        }
        return 0;
    }
}
