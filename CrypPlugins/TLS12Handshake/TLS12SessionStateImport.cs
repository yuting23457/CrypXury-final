using System;
using System.IO;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    [Author("CrypXplore Team", "your_email@example.com", "National Taichung University of Education", "")]
    [PluginInfo("TLS 1.2 Session State Import", "載入先前交握產生的 Master Secret (48 Bytes)", null, new string[] { "TLS12Handshake/images/TLS12SessionStateImport.jpg" })] // 如果有新圖示可在此補上路徑
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12SessionStateImport : ICrypComponent
    {
        private readonly TLS12SessionStateImportSettings _settings = new TLS12SessionStateImportSettings();
        private byte[] _masterSecret;

        public ISettings Settings => _settings;

        [PropertyInfo(Direction.OutputData, "Session Key (Master Secret)", "載入的 48 Bytes Session Key")]
        public byte[] MasterSecret
        {
            get { return _masterSecret; }
            set
            {
                _masterSecret = value;
                OnPropertyChanged("MasterSecret");
            }
        }

        public void PreExecution() { _masterSecret = null; }

        public void Execute()
        {
            if (string.IsNullOrEmpty(_settings.ImportPath) || !File.Exists(_settings.ImportPath))
            {
                GuiLogMessage("找不到指定的檔案路徑，請檢查設定檔。", NotificationLevel.Error);
                return;
            }

            try
            {
                // 讀取匯出的檔案內容
                byte[] fileData = File.ReadAllBytes(_settings.ImportPath);

                if (fileData.Length < 48)
                {
                    GuiLogMessage("檔案內容長度不足 48 Bytes，非有效的 Master Secret。", NotificationLevel.Error);
                    return;
                }

                // 擷取前 48 Bytes 作為金鑰
                byte[] secret = new byte[48];
                Buffer.BlockCopy(fileData, 0, secret, 0, 48);
                MasterSecret = secret;

                GuiLogMessage($"成功從 {_settings.ImportPath} 載入 Session Key", NotificationLevel.Info);
                ProgressChanged(100, 100);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"讀取檔案發生錯誤: {ex.Message}", NotificationLevel.Error);
            }
        }

        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public UserControl Presentation => null;

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
    }
}