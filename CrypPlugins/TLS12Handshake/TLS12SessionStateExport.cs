using System;
using System.IO;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    [Author("CrypXplore Team", "your_email@example.com", "National Taichung University of Education", "")]
    [PluginInfo("TLS 1.2 Session State Export", "將交握產生的 Master Secret 匯出為檔案，供其他畫布載入", null, new string[] { "TLS12Handshake/images/TLS12SessionStateExport.jpg" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12SessionStateExport : ICrypComponent
    {
        private readonly TLS12SessionStateExportSettings _settings = new TLS12SessionStateExportSettings();
        private byte[] _masterSecret;

        public ISettings Settings => _settings;

        // 這是輸入接腳，用來接收 TLS PRF 算出來的金鑰
        [PropertyInfo(Direction.InputData, "Session Key (Master Secret)", "輸入 48 Bytes 的 Master Secret 以進行匯出")]
        public byte[] MasterSecret
        {
            get { return _masterSecret; }
            set
            {
                _masterSecret = value;
                OnPropertyChanged("MasterSecret");
            }
        }

        public void PreExecution() { }

        public void Execute()
        {
            if (_masterSecret == null || _masterSecret.Length == 0)
            {
                return; // 沒有資料進來就不做事
            }

            if (string.IsNullOrEmpty(_settings.ExportPath))
            {
                GuiLogMessage("請在右側設定面板指定匯出的檔案路徑。", NotificationLevel.Warning);
                return;
            }

            try
            {
                // 將收到的金鑰寫入指定路徑
                File.WriteAllBytes(_settings.ExportPath, _masterSecret);
                GuiLogMessage($"成功將 Session Key 匯出至: {_settings.ExportPath}", NotificationLevel.Info);
                ProgressChanged(100, 100);
            }
            catch (Exception ex)
            {
                GuiLogMessage($"匯出檔案發生錯誤: {ex.Message}", NotificationLevel.Error);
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