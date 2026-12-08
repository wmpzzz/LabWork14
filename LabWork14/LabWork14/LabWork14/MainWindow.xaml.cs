using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;

namespace LabWork14
{
    public partial class MainWindow : Window
    {
        private NetworkStream? _stream;
        private byte[] _aesKey = Array.Empty<byte>();
        private bool _isConnected;
        private bool _sending;
        private const int MaxPacketSize = 1024 * 1024;

        public MainWindow() => InitializeComponent();

        private void Log(string message)
        {
            txtChat.AppendText(message + Environment.NewLine);
            txtChat.ScrollToEnd();
        }

        private void GenerateKey_Click(object sender, RoutedEventArgs e) =>
            sharedKey.Text = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        private async Task SendPacketAsync(byte[] data)
        {
            if (data.Length > MaxPacketSize) throw new InvalidDataException("Сообщение слишком большое.");
            await _stream!.WriteAsync(BitConverter.GetBytes(data.Length));
            await _stream.WriteAsync(data);
        }

        private async Task<byte[]?> ReceivePacketAsync()
        {
            byte[] header = new byte[4];
            if (await _stream!.ReadAsync(header.AsMemory(0, 1)) == 0) return null;
            await _stream.ReadExactlyAsync(header.AsMemory(1));
            int length = BitConverter.ToInt32(header);
            if (length <= 0 || length > MaxPacketSize) throw new InvalidDataException("Неверная длина пакета.");
            byte[] data = new byte[length];
            await _stream.ReadExactlyAsync(data);
            return data;
        }

        private async void BtnServer_Click(object sender, RoutedEventArgs e) => await ConnectAsync(true);
        private async void BtnClient_Click(object sender, RoutedEventArgs e) => await ConnectAsync(false);

        private async Task ConnectAsync(bool server)
        {
            btnServer.IsEnabled = btnClient.IsEnabled = settings.IsEnabled = false;
            TcpListener? listener = null;
            TcpClient? client = null;
            try
            {
                if (!int.TryParse(txtPort.Text, out int port) || port < 1 || port > 65535)
                    throw new FormatException("Введите порт от 1 до 65535.");
                bool useRsa = mode.SelectedIndex == 0;
                if (!useRsa)
                {
                    if (!Convert.TryFromBase64String(sharedKey.Text, _aesKey = new byte[32], out int size) || size != 32)
                        throw new FormatException("Введите одинаковый ключ AES-256 в формате Base64 в обоих окнах.");
                }
                Title = server ? "Мессенджер — сервер" : "Мессенджер — клиент";
                if (server)
                {
                    listener = new TcpListener(IPAddress.Parse(txtIp.Text), port);
                    listener.Start();
                    Log($"[Система] Ожидание подключения на порту {port}.");
                    client = await listener.AcceptTcpClientAsync();
                }
                else
                {
                    client = new TcpClient();
                    await client.ConnectAsync(txtIp.Text, port);
                }
                _stream = client.GetStream();
                if (useRsa) await ExchangeKeyAsync(server);
                EnableChat();
                await ReceiveLoopAsync();
            }
            catch (Exception ex)
            {
                Log($"[Ошибка] {ex.Message}");
            }
            finally
            {
                client?.Dispose();
                listener?.Stop();
                _stream = null;
                _isConnected = btnSend.IsEnabled = txtMessage.IsEnabled = false;
                btnServer.IsEnabled = btnClient.IsEnabled = settings.IsEnabled = true;
                CryptographicOperations.ZeroMemory(_aesKey);
            }
        }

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
        private void EnableChat()
        {
            _isConnected = true;
            txtMessage.IsEnabled = true;
            btnSend.IsEnabled = true;
            Log("--- Канал AES-256 установлен ---\n");
        }

        private void TxtMessage_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter) SendMessage();
        }

        private void BtnSend_Click(object sender, RoutedEventArgs e)
        {
            SendMessage();
        }

        private async void SendMessage()
        {
            string plainText = txtMessage.Text.Trim();
            if (string.IsNullOrEmpty(plainText) || !_isConnected || _sending) return;

            try
            {
                _sending = true;
                byte[] encryptedPacket = EncryptAes(plainText, _aesKey);
                await SendPacketAsync(encryptedPacket);

                Log($"Вы: {plainText}");
                txtMessage.Clear();
            }
            catch (Exception ex)
            {
                Log($"[Ошибка отправки] {ex.Message}");
            }
            finally { _sending = false; }
        }

        private async Task ReceiveLoopAsync()
        {
            while (_isConnected)
            {
                try
                {
                    byte[]? packet = await ReceivePacketAsync();
                    if (packet == null)
                    {
                        Log("[Система] Собеседник отключился.");
                        _isConnected = false;
                        break;
                    }

                    string hexPreview = BitConverter.ToString(packet).Replace("-", "");
                    if (hexPreview.Length > 32) hexPreview = hexPreview.Substring(0, 32) + "...";

                    string decryptedText = DecryptAes(packet, _aesKey);
                    Log($"[AES: {hexPreview}]");
                    Log($"Собеседник: {decryptedText}");
                }
                catch (Exception ex)
                {
                    Log($"[Ошибка приема] {ex.Message}");
                    break;
                }
            }
        }

        private byte[] EncryptAes(string plainText, byte[] key)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            aes.GenerateIV();

            using MemoryStream ms = new MemoryStream();
            ms.Write(aes.IV, 0, aes.IV.Length);

            using (CryptoStream cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            using (StreamWriter sw = new StreamWriter(cs, Encoding.UTF8))
            {
                sw.Write(plainText);
            }
            return ms.ToArray();
        }

        private string DecryptAes(byte[] cipherData, byte[] key)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;

            byte[] iv = new byte[16];
            Array.Copy(cipherData, 0, iv, 0, 16);
            aes.IV = iv;

            using MemoryStream ms = new MemoryStream(cipherData, 16, cipherData.Length - 16);
            using CryptoStream cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read);
            using StreamReader sr = new StreamReader(cs, Encoding.UTF8);
            return sr.ReadToEnd();
        }
    }
}

