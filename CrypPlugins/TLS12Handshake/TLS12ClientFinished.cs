using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    [Author("你的名字", "your_email@example.com", "NTCU", "")]
    [PluginInfo("TLS 1.2 Client Finished", "客戶端發送 Finished 驗證訊息", null, new string[] { "TLS12Handshake/images/TLSFinished.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12ClientFinished : ICrypComponent
    {
        // 接收來自 PRF 的 Master Secret
        private byte[] _masterSecret;
        [PropertyInfo(Direction.InputData, "Master Secret", "接收 Master Secret")]
        public byte[] MasterSecret
        {
            get { return _masterSecret; }
            set { _masterSecret = value; OnPropertyChanged("MasterSecret"); }
        }

        // 輸出 Client 的驗證碼
        private byte[] _clientVerifyData;
        [PropertyInfo(Direction.OutputData, "Client Verify Data", "輸出 Client Finished 的驗證資料")]
        public byte[] ClientVerifyData
        {
            get { return _clientVerifyData; }
            set { _clientVerifyData = value; OnPropertyChanged("ClientVerifyData"); }
        }

        private string _statusOutput;
        [PropertyInfo(Direction.OutputData, "Status", "狀態")]
        public string StatusOutput
        {
            get { return _statusOutput; }
            set { _statusOutput = value; OnPropertyChanged("StatusOutput"); }
        }

        public void Execute()
        {
            ProgressChanged(0, 100);
            if (_masterSecret == null) return;

            // 模擬產生 12 bytes 的 client verify_data
            byte[] verifyData = new byte[12];
            new System.Random().NextBytes(verifyData);

            ClientVerifyData = verifyData;
            StatusOutput = "[Client Finished] 發送驗證碼";

            ProgressChanged(100, 100);
        }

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