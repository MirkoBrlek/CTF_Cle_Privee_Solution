using System.Security.Cryptography;
using System.Text;

public class Program {
    private static List<string> _flags = new List<string>(3);
    public static void Main()
    {
        using StreamReader sr = new StreamReader("flag.txt");
        {
            while (!sr.EndOfStream)
            {
                string? line = sr.ReadLine();
                if (line != null)
                {
                    line = line.Split('@')[0];
                    _flags.Add(line);
                }
            } 
        }        
        string pemPrivateKey = File.ReadAllText("prive.txt");
        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(pemPrivateKey);

        Span<byte> resultBuffer = stackalloc byte[rsa.KeySize / 8];
        foreach (string flag in _flags)
        {
            ReadOnlySpan<byte> flagSpan = Convert.FromBase64String(flag);

            if (rsa.TryDecrypt(flagSpan, resultBuffer, RSAEncryptionPadding.OaepSHA256, out int bytesWritten))
            {
                string decrypted = Encoding.UTF8.GetString(resultBuffer.Slice(0, bytesWritten));
                Console.WriteLine(decrypted);
            }
            else
            {
                Console.WriteLine($"Couldnt decrypt for {flag}");
            }
        }
    }
}