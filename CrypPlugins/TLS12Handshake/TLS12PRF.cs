using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    [Author("你的名字", "your_email@example.com", "NTCU", "")]
    [PluginInfo("TLS 1.2 PRF (Key Derivation)", "使用 PRF 函數將預備主密鑰與隨機數混合，推導出 Master Secret", null, new string[] { "TLS12Handshake/images/TLS12handshake.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12PRF : ICrypComponent
    {
        // ================== 3 個輸入接腳 ==================
        private byte[] _preMasterSecret;
        [PropertyInfo(Direction.InputData, "Pre-Master Secret", "接收來自 Key Exchange 的預備主密鑰")]
        public byte[] PreMasterSecret
        {
            get { return _preMasterSecret; }
            set { _preMasterSecret = value; OnPropertyChanged("PreMasterSecret"); }
        }

        private byte[] _clientRandom;
        [PropertyInfo(Direction.InputData, "Client Random", "接收 Client Random")]
        public byte[] ClientRandom
        {
            get { return _clientRandom; }
            set { _clientRandom = value; OnPropertyChanged("ClientRandom"); }
        }

        private byte[] _serverRandom;
        [PropertyInfo(Direction.InputData, "Server Random", "接收 Server Random")]
        public byte[] ServerRandom
        {
            get { return _serverRandom; }
            set { _serverRandom = value; OnPropertyChanged("ServerRandom"); }
        }

        // ================== 2 個輸出接腳 ==================
        private byte[] _masterSecret;
        [PropertyInfo(Direction.OutputData, "Master Secret", "輸出最終的 Master Secret (48 Bytes)")]
        public byte[] MasterSecret
        {
            get { return _masterSecret; }
            set { _masterSecret = value; OnPropertyChanged("MasterSecret"); }
        }

        private string _statusOutput;
        [PropertyInfo(Direction.OutputData, "Status", "顯示推導狀態")]
        public string StatusOutput
        {
            get { return _statusOutput; }
            set { _statusOutput = value; OnPropertyChanged("StatusOutput"); }
        }

        // ================== 執行邏輯 ==================
        public void Execute()
        {
            ProgressChanged(0, 100);

            if (_preMasterSecret == null || _clientRandom == null || _serverRandom == null) return;

            // 模擬 TLS 1.2 的 PRF 運算 (實際會使用 HMAC-SHA256)
            byte[] masterSecret = new byte[48];
            new System.Random().NextBytes(masterSecret);

            MasterSecret = masterSecret;
            StatusOutput = "[PRF] 推導 Master Secret (48 Bytes)";

            ProgressChanged(100, 100);
        }

        // ================== CT2 必備設定 ==================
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