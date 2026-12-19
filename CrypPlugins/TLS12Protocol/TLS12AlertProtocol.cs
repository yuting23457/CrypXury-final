using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    [Author("Your Name", "your.email@example.com", "Your Institution", "")]
    [PluginInfo("TLS 1.2 Alert Protocol", "Generates TLS 1.2 Alert messages based on RFC 5246", null, new string[] { "TLS12Protocol/images/TLS12Alert.png" })]
    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS12AlertProtocol : ICrypComponent
    {
        private readonly TLS12AlertSettings _settings = new TLS12AlertSettings();
        private byte[] _alertMessage;
        private string _alertDetails;

        public ISettings Settings => _settings;

        [PropertyInfo(Direction.OutputData, "Alert Message (位元組)", "輸出的 2 Bytes 警告訊息，用以傳遞給 Record 模組加密")]
        public byte[] AlertMessage
        {
            get { return _alertMessage; }
            set
            {
                _alertMessage = value;
                OnPropertyChanged("AlertMessage");
            }
        }

        [PropertyInfo(Direction.OutputData, "Alert Details (字串)", "文字格式的警告詳情，可連接 Text Output 顯示")]
        public string AlertDetails
        {
            get { return _alertDetails; }
            set
            {
                _alertDetails = value;
                OnPropertyChanged("AlertDetails");
            }
        }

        public void PreExecution()
        {
            _alertMessage = null;
            _alertDetails = null;
        }

        public void Execute()
        {
            int levelIndex = (int)_settings.Level;
            int descIndex = (int)_settings.Description;

            // RFC 5246 定義的 AlertLevel: warning(1), fatal(2)
            byte levelByte = 1;
            string levelName = "warning";

            byte descByte = 0;
            string descName = "close_notify";

            if (levelIndex == 0)
            {
                levelByte = 1;
                levelName = "warning";
            }
            else if (levelIndex == 1)
            {
                levelByte = 2;
                levelName = "fatal";
            }

            // RFC 5246 定義的 AlertDescription 完整對應表
            switch (descIndex)
            {
                case 0: descByte = 0; descName = "close_notify"; break;
                case 1: descByte = 10; descName = "unexpected_message"; break;
                case 2: descByte = 20; descName = "bad_record_mac"; break;
                case 3: descByte = 21; descName = "decryption_failed_RESERVED"; break;
                case 4: descByte = 22; descName = "record_overflow"; break;
                case 5: descByte = 30; descName = "decompression_failure"; break;
                case 6: descByte = 40; descName = "handshake_failure"; break;
                case 7: descByte = 41; descName = "no_certificate_RESERVED"; break;
                case 8: descByte = 42; descName = "bad_certificate"; break;
                case 9: descByte = 43; descName = "unsupported_certificate"; break;
                case 10: descByte = 44; descName = "certificate_revoked"; break;
                case 11: descByte = 45; descName = "certificate_expired"; break;
                case 12: descByte = 46; descName = "certificate_unknown"; break;
                case 13: descByte = 47; descName = "illegal_parameter"; break;
                case 14: descByte = 48; descName = "unknown_ca"; break;
                case 15: descByte = 49; descName = "access_denied"; break;
                case 16: descByte = 50; descName = "decode_error"; break;
                case 17: descByte = 51; descName = "decrypt_error"; break;
                case 18: descByte = 60; descName = "export_restriction_RESERVED"; break;
                case 19: descByte = 70; descName = "protocol_version"; break;
                case 20: descByte = 71; descName = "insufficient_security"; break;
                case 21: descByte = 80; descName = "internal_error"; break;
                case 22: descByte = 90; descName = "user_canceled"; break;
                case 23: descByte = 100; descName = "no_renegotiation"; break;
                case 24: descByte = 110; descName = "unsupported_extension"; break;
                default: descByte = 0; descName = "close_notify"; break; // 預設防呆
            }

            // 根據 RFC，Alert 訊息由 Level 與 Description 組成 (共 2 bytes)
            AlertMessage = new byte[] { levelByte, descByte };

            AlertDetails = $"[TLS Alert Message]\r\nLevel: {levelName} ({levelByte})\r\nDescription: {descName} ({descByte})";

            GuiLogMessage($"產生 Alert 訊息: {levelName} ({levelByte}) - {descName} ({descByte})", NotificationLevel.Info);
            ProgressChanged(100, 100);
        }

        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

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

        public UserControl Presentation => null;
    }
}