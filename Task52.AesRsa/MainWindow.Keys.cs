using System.IO;
using System.Security.Cryptography;

namespace LabWork14
{
    public partial class MainWindow
    {
        private const string TaskName = "5.2 — AES с передачей ключа через RSA";

        private void ConfigureKeyField()
        {
            sharedKey.Text = "Автоматический обмен через RSA";
            sharedKey.IsReadOnly = true;
            generateKey.IsEnabled = false;
        }

        private void PrepareKey() { }

        private async Task ExchangeKeyAsync(bool server)
        {
            using RSA rsa = RSA.Create(2048);
            if (server)
            {
                await SendPacketAsync(rsa.ExportSubjectPublicKeyInfo());
                byte[] encryptedKey = await ReceivePacketAsync() ?? throw new EndOfStreamException();
                _aesKey = rsa.Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
                if (_aesKey.Length != 32) throw new InvalidDataException("Ожидался ключ AES-256.");
                Log("[RSA] Получен и расшифрован сеансовый ключ.");
            }
            else
            {
                byte[] publicKey = await ReceivePacketAsync() ?? throw new EndOfStreamException();
                rsa.ImportSubjectPublicKeyInfo(publicKey, out _);
                _aesKey = RandomNumberGenerator.GetBytes(32);
                await SendPacketAsync(rsa.Encrypt(_aesKey, RSAEncryptionPadding.OaepSHA256));
                Log("[RSA] Сеансовый ключ зашифрован открытым ключом сервера и отправлен.");
            }
        }
    }
}
