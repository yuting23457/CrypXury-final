using System.ComponentModel;
using System.Collections.Generic;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    [Author("你的名字", "your_email@example.com", "NTCU", "")]
    [PluginInfo("TLS 1.2 Server Certificate", "接收並發送真實的伺服器 X.509 憑證", null, new string[] { "TLS12Handshake/images/TLSServerCertificate.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12ServerCertificate : ICrypComponent
    {
        // ================== 輸入接腳 ==================
        private byte[] _serverHelloInput;
        [PropertyInfo(Direction.InputData, "Server Hello Input", "接收來自 Server Hello 的觸發")]
        public byte[] ServerHelloInput
        {
            get { return _serverHelloInput; }
            set { _serverHelloInput = value; OnPropertyChanged("ServerHelloInput"); }
        }

        // 🌟 新增：專門用來接收外部真實 PKI 憑證的接腳
        private byte[] _pkiCertificateInput;
        [PropertyInfo(Direction.InputData, "PKI Certificate", "接收來自真實 PKI 系統的 X.509 憑證")]
        public byte[] PKICertificateInput
        {
            get { return _pkiCertificateInput; }
            set { _pkiCertificateInput = value; OnPropertyChanged("PKICertificateInput"); }
        }

        // ================== 輸出接腳 ==================
        private byte[] _certificateOutput;
        [PropertyInfo(Direction.OutputData, "Certificate Output", "輸出完整的憑證封包資料")]
        public byte[] CertificateOutput
        {
            get { return _certificateOutput; }
            set { _certificateOutput = value; OnPropertyChanged("CertificateOutput"); }
        }

        private byte[] _publicKeyOutput;
        [PropertyInfo(Direction.OutputData, "Public Key", "獨立輸出公鑰，供 Client 加密使用")]
        public byte[] PublicKeyOutput
        {
            get { return _publicKeyOutput; }
            set { _publicKeyOutput = value; OnPropertyChanged("PublicKeyOutput"); }
        }

        private string _statusOutput;
        [PropertyInfo(Direction.OutputData, "Status", "顯示憑證與公鑰狀態")]
        public string StatusOutput
        {
            get { return _statusOutput; }
            set { _statusOutput = value; OnPropertyChanged("StatusOutput"); }
        }

        // ================== 核心邏輯 ==================
        public void Execute()
        {
            ProgressChanged(0, 100);

            if (_serverHelloInput == null || _serverHelloInput.Length == 0) return;

            List<byte> packet = new List<byte>();

            // TLS 1.2 Record Header + Handshake Type: 0x0B (Certificate)
            packet.AddRange(new byte[] { 0x16, 0x03, 0x03, 0x0B });

            byte[] certData;
            string statusMsg;

            // 判斷是否有接上真實的 PKI 憑證
            if (_pkiCertificateInput != null && _pkiCertificateInput.Length > 0)
            {
                certData = _pkiCertificateInput;
                statusMsg = "[Certificate] 成功載入並傳送真實 X.509 憑證";
            }
            else
            {
                // 防呆機制：如果沒接線，就退回產生隨機模擬資料
                certData = new byte[256];
                new System.Random().NextBytes(certData);
                statusMsg = "[Certificate] 警告: 未連接實體憑證，使用模擬公鑰";
            }

            packet.AddRange(certData);

            // 輸出資料
            CertificateOutput = packet.ToArray();
            PublicKeyOutput = certData;
            StatusOutput = statusMsg;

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
        public ISettings Settings { get { return null; } }
        public UserControl Presentation { get { return null; } }
        private void OnPropertyChanged(string name) { EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name)); }
        private void ProgressChanged(double value, double max) { EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max)); }
    }
}