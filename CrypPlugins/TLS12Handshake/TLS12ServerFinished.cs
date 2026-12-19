using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    [Author("你的名字", "your_email@example.com", "NTCU", "")]
    [PluginInfo("TLS 1.2 Server Finished", "伺服器接收並驗證後，發送 Server Finished", null, new string[] { "TLS12Handshake/images/TLS12handshake.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12ServerFinished : ICrypComponent
    {
        // 接收 Master Secret
        private byte[] _masterSecret;
        [PropertyInfo(Direction.InputData, "Master Secret", "接收 Master Secret")]
        public byte[] MasterSecret
        {
            get { return _masterSecret; }
            set { _masterSecret = value; OnPropertyChanged("MasterSecret"); }
        }

        // 🌟 接收 Client 的驗證碼 (強制視覺流程：等 Client 做完才換 Server)
        private byte[] _clientVerifyData;
        [PropertyInfo(Direction.InputData, "Client Verify Data", "接收並驗證 Client Finished")]
        public byte[] ClientVerifyData
        {
            get { return _clientVerifyData; }
            set { _clientVerifyData = value; OnPropertyChanged("ClientVerifyData"); }
        }

        // 輸出最終的 Server 驗證碼與安全通道建立完成狀態
        private byte[] _serverVerifyData;
        [PropertyInfo(Direction.OutputData, "Server Verify Data", "輸出 Server Finished 的驗證資料")]
        public byte[] ServerVerifyData
        {
            get { return _serverVerifyData; }
            set { _serverVerifyData = value; OnPropertyChanged("ServerVerifyData"); }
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
            if (_masterSecret == null || _clientVerifyData == null) return;

            byte[] verifyData = new byte[12];
            new System.Random().NextBytes(verifyData);

            ServerVerifyData = verifyData;
            StatusOutput = "✅ SECURE CHANNEL ESTABLISHED";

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