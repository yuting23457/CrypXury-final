using System.ComponentModel;
using System.Collections.Generic;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    [Author("你的名字", "your_email@example.com", "NTCU", "")]
    [PluginInfo("TLS 1.2 Server Hello", "接收 ClientHello，並決定最終的加密套件與產生 Server Random", null, new string[] { "TLS12Handshake/images/TLSServerHello.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12ServerHello : ICrypComponent
    {
        // ================== 綁定設定檔 ==================
        private TLS12ServerHelloSettings _settings = new TLS12ServerHelloSettings();
        public ISettings Settings { get { return _settings; } }

        // ================== 輸入接腳 ==================
        private byte[] _clientHelloInput;
        [PropertyInfo(Direction.InputData, "ClientHello Input", "接收來自 ClientHello 的封包")]
        public byte[] ClientHelloInput
        {
            get { return _clientHelloInput; }
            set { _clientHelloInput = value; OnPropertyChanged("ClientHelloInput"); }
        }

        // 🌟 新增：接收來自 Client 端傳遞過來的密碼套件字串
        private string _clientOfferedSuitesInput;
        [PropertyInfo(Direction.InputData, "Client Offered Suites", "接收來自 Client 的密碼套件清單字串")]
        public string ClientOfferedSuitesInput
        {
            get { return _clientOfferedSuitesInput; }
            set { _clientOfferedSuitesInput = value; OnPropertyChanged("ClientOfferedSuitesInput"); }
        }

        // ================== 輸出接腳 ==================
        private byte[] _serverHelloOutput;
        [PropertyInfo(Direction.OutputData, "ServerHello Output", "輸出完整的 ServerHello 封包")]
        public byte[] ServerHelloOutput
        {
            get { return _serverHelloOutput; }
            set { _serverHelloOutput = value; OnPropertyChanged("ServerHelloOutput"); }
        }

        private byte[] _serverRandomOutput;
        [PropertyInfo(Direction.OutputData, "Server Random", "獨立輸出 32 Bytes 的 Server Random，供後續金鑰交換使用")]
        public byte[] ServerRandomOutput
        {
            get { return _serverRandomOutput; }
            set { _serverRandomOutput = value; OnPropertyChanged("ServerRandomOutput"); }
        }

        private string _statusOutput;
        [PropertyInfo(Direction.OutputData, "Status", "顯示目前的交握狀態文字")]
        public string StatusOutput
        {
            get { return _statusOutput; }
            set { _statusOutput = value; OnPropertyChanged("StatusOutput"); }
        }

        private string _selectedCipherOutput;
        [PropertyInfo(Direction.OutputData, "Selected Cipher", "Server 最終選擇的套件")]
        public string SelectedCipherOutput
        {
            get { return _selectedCipherOutput; }
            set { _selectedCipherOutput = value; OnPropertyChanged("SelectedCipherOutput"); }
        }

        // ================== 執行邏輯 ==================
        public void Execute()
        {
            ProgressChanged(0, 100);

            if (_clientHelloInput == null || _clientHelloInput.Length == 0) return;

            // --- 替換從這裡開始 ---
            // 對應選單的真實字串字典
            string[] suiteDictionary = new string[] {
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "None"
            };

            // 1. 將使用者在下拉選單選擇的三個優先級組裝成清單，並自動過濾重複或「無」的選項
            List<string> serverPreferredList = new List<string>();

            string p1 = suiteDictionary[_settings.Priority1];
            if (p1 != "None" && !serverPreferredList.Contains(p1)) serverPreferredList.Add(p1);

            string p2 = suiteDictionary[_settings.Priority2];
            if (p2 != "None" && !serverPreferredList.Contains(p2)) serverPreferredList.Add(p2);

            string p3 = suiteDictionary[_settings.Priority3];
            if (p3 != "None" && !serverPreferredList.Contains(p3)) serverPreferredList.Add(p3);

            string[] serverPreferred = serverPreferredList.ToArray();
            // --- 替換到這裡結束 ---

            // 2. 🌟 讀取從 Client 接腳傳遞過來的套件清單 (取代原本寫死的清單)
            string clientSuitesStr = string.IsNullOrEmpty(_clientOfferedSuitesInput) ? "" : _clientOfferedSuitesInput;
            List<string> clientOfferedSuites = new List<string>(
                clientSuitesStr.Split(new[] { ',', ' ', '\n', '\r' }, System.StringSplitOptions.RemoveEmptyEntries)
            );

            string selectedCipher = null;

            // 3. 依照 Server 優先順序挑選 (Server-Preferred 邏輯)
            foreach (var suite in serverPreferred)
            {
                if (clientOfferedSuites.Contains(suite))
                {
                    selectedCipher = suite;
                    break;
                }
            }

            if (selectedCipher == null)
            {
                GuiLogMessage("交握失敗：沒有共同支援的密碼套件！", NotificationLevel.Error);
                return;
            }

            // 4. 觸發安全警告機制
            SelectedCipherOutput = selectedCipher;
            if (selectedCipher.Contains("CBC"))
            {
                GuiLogMessage($"安全警告：最終選用的演算法為 {selectedCipher}，包含 CBC 模式。CBC 模式易受 Padding Oracle 攻擊，建議調整優先順序改用 GCM 模式！", NotificationLevel.Warning);
            }
            else
            {
                GuiLogMessage($"成功協商安全的密碼套件：{selectedCipher}", NotificationLevel.Info);
            }

            // 5. 組裝封包
            List<byte> packet = new List<byte>();
            packet.AddRange(new byte[] { 0x16, 0x03, 0x03, 0x02 }); // Record Header + Handshake Type

            byte[] serverRandom = new byte[32];
            new System.Random().NextBytes(serverRandom);
            ServerRandomOutput = serverRandom;
            packet.AddRange(serverRandom);

            // 根據選到的 Cipher 填入對應的 Byte Code
            if (selectedCipher == "TLS_RSA_WITH_AES_128_CBC_SHA")
                packet.AddRange(new byte[] { 0x00, 0x2F });
            else if (selectedCipher == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
                packet.AddRange(new byte[] { 0xC0, 0x2F });
            else if (selectedCipher == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
                packet.AddRange(new byte[] { 0xC0, 0x30 });
            else
                packet.AddRange(new byte[] { 0xFF, 0xFF }); // 未知暫代

            ServerHelloOutput = packet.ToArray();
            StatusOutput = $"[ServerHello] 選擇套件: {selectedCipher}";

            ProgressChanged(100, 100);
        }

        // ================== CT2 必備基礎設定 ==================
        public event PropertyChangedEventHandler PropertyChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event StatusChangedEventHandler OnPluginStatusChanged;

        public void Initialize() { }
        public void Dispose() { }
        public void PreExecution() { }
        public void PostExecution() { }
        public void Stop() { }
        public UserControl Presentation { get { return null; } }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }
    }
}