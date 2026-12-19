using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLS12Handshake
{
    public enum HandshakeType : byte
    {
        HelloRequest = 0,
        ClientHello = 1,
        ServerHello = 2,
        Certificate = 11,
        ServerKeyExchange = 12,
        CertificateRequest = 13,
        ServerHelloDone = 14,
        CertificateVerify = 15,
        ClientKeyExchange = 16,
        Finished = 20
    }

    [Author("魏聿彣", "your_email@example.com", "NTCU", "")]
    [PluginInfo("TLS 1.2 Client Hello", "實作 TLS 1.2 交握的第一步：發送 ClientHello 封包", null, new string[] { "TLS12Handshake/images/TLSClientHello.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLSClientHello : ICrypComponent
    {
        private TLSClientHelloSettings _settings = new TLSClientHelloSettings();
        public ISettings Settings { get { return _settings; } }

        // ==================== 1. 宣告輸出接腳 ====================
        private byte[] _clientHelloOutput;
        [PropertyInfo(Direction.OutputData, "ClientHello Output", "輸出 ClientHello 的位元組陣列")]
        public byte[] ClientHelloOutput
        {
            get { return _clientHelloOutput; }
            set { _clientHelloOutput = value; OnPropertyChanged("ClientHelloOutput"); }
        }

        private byte[] _clientRandomOutput;
        [PropertyInfo(Direction.OutputData, "Client Random", "獨立輸出 32 Bytes 的 Client Random，供後續金鑰交換使用")]
        public byte[] ClientRandomOutput
        {
            get { return _clientRandomOutput; }
            set { _clientRandomOutput = value; OnPropertyChanged("ClientRandomOutput"); }
        }

        private string _statusOutput;
        [PropertyInfo(Direction.OutputData, "Status", "顯示目前的交握狀態文字")]
        public string StatusOutput
        {
            get { return _statusOutput; }
            set { _statusOutput = value; OnPropertyChanged("StatusOutput"); }
        }

        // 🌟 新增：將 Client 支援的套件清單輸出，讓 Server 可以接收
        private string _offeredSuitesOutput;
        [PropertyInfo(Direction.OutputData, "Offered Suites", "輸出 Client 支援的密碼套件清單字串")]
        public string OfferedSuitesOutput
        {
            get { return _offeredSuitesOutput; }
            set { _offeredSuitesOutput = value; OnPropertyChanged("OfferedSuitesOutput"); }
        }

        // ==================== 2. 核心執行邏輯 ====================
        public void Execute()
        {
            ProgressChanged(0, 100);

            List<byte> packet = new List<byte>();

            // 1. TLS 1.2 Record Header (0x16, 0x03, 0x03)
            packet.AddRange(new byte[] { 0x16, 0x03, 0x03 });
            packet.Add(0x01); // Handshake Type: Client Hello

            // 2. 產生 32 Bytes Client Random
            byte[] clientRandom = GenerateClientRandom();
            ClientRandomOutput = clientRandom;
            packet.AddRange(clientRandom);

            // 3. 讀取使用者下拉選單選擇的套件
            string[] suiteDictionary = new string[] {
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "None"
            };

            List<string> offeredList = new List<string>();

            string o1 = suiteDictionary[_settings.Offer1];
            if (o1 != "None" && !offeredList.Contains(o1)) offeredList.Add(o1);

            string o2 = suiteDictionary[_settings.Offer2];
            if (o2 != "None" && !offeredList.Contains(o2)) offeredList.Add(o2);

            string o3 = suiteDictionary[_settings.Offer3];
            if (o3 != "None" && !offeredList.Contains(o3)) offeredList.Add(o3);

            // 將選中的套件用逗號串接成字串，準備送給 Server
            string offeredSuites = string.Join(",", offeredList);

            // 4. 透過新接腳將清單字串送給 Server
            OfferedSuitesOutput = offeredSuites;

            ClientHelloOutput = packet.ToArray();
            StatusOutput = $"[ClientHello] 提議套件已送出";

            ProgressChanged(100, 100);
        }

        // ==================== 3. 實作安全亂數方法 ====================
        private byte[] GenerateClientRandom()
        {
            byte[] random = new byte[32];
            int unixTime = (int)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds;
            byte[] timeBytes = BitConverter.GetBytes(unixTime);

            if (BitConverter.IsLittleEndian)
            {
                Array.Reverse(timeBytes);
            }
            Array.Copy(timeBytes, 0, random, 0, 4);

            using (var rng = new System.Security.Cryptography.RNGCryptoServiceProvider())
            {
                byte[] secureRandom = new byte[28];
                rng.GetBytes(secureRandom);
                Array.Copy(secureRandom, 0, random, 4, 28);
            }
            return random;
        }

        // ==================== 4. CT2 必須實作的介面 ====================
        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;

        public UserControl Presentation { get { return null; } }

        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }
    }
}