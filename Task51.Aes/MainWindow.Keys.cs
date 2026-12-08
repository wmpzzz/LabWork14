using System.IO;
using System.Security.Cryptography;

namespace LabWork14
{
    public partial class MainWindow
    {
        private const string TaskName = "5.1 — AES с общим ключом";

        private void ConfigureKeyField() => sharedKey.ToolTip = "Введите один ключ в обоих окнах.";

        private void PrepareKey()
        {
            byte[] key = new byte[32];
            if (!Convert.TryFromBase64String(sharedKey.Text, key, out int size) || size != key.Length)
                throw new FormatException("Введите одинаковый ключ AES-256 в формате Base64 в обоих окнах.");
            _aesKey = key;
        }

        private Task ExchangeKeyAsync(bool server) => Task.CompletedTask;
    }
}
