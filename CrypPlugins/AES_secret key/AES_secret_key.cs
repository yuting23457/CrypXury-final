using System;
using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.AES_secret_key
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo(
        "AES Secret Key",
        "Generates a random AES secret key (128/192/256 bits)",
        "AES_secret_key/userdoc.xml",
        new[] { "AES_secret key/Images/icon.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class AES_secret_key : ICrypComponent
    {
        private AES_secret_keySettings settings = new AES_secret_keySettings();
        public ISettings Settings => settings;

        #region ===== Properties =====

        [PropertyInfo(Direction.OutputData, "Secret Key", "The generated AES secret key as a byte array.", true)]
        public byte[] OutputKey { get; set; }

        [PropertyInfo(Direction.OutputData, "Secret Key (String)", "String version of the AES secret key (Base64 or Hex).", false)]
        public string OutputKeyString { get; set; }

        #endregion

        #region ===== CT2 Events =====
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event PropertyChangedEventHandler PropertyChanged;
        public UserControl Presentation => null;

        public void Initialize() { }
        public void Dispose() { }
        public void Stop() { }
        public void PreExecution() { }
        public void PostExecution() { }

        private void OnPropertyChanged(string name) =>
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));

        private void GuiLogMessage(string message, NotificationLevel level) =>
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, level));

        private void ProgressChanged(double value, double max) =>
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        #endregion

        public void Execute()
        {
            ProgressChanged(0, 1);
            try
            {
                // 解析金鑰長度設定
                int keySizeBits;
                switch (settings.KeySizeString)
                {
                    case "0":
                    case "128":
                        keySizeBits = 128;
                        break;
                    case "1":
                    case "192":
                        keySizeBits = 192;
                        break;
                    case "2":
                    case "256":
                    default:
                        keySizeBits = 256;
                        break;
                }

                int keySizeBytes = keySizeBits / 8;

                // 產生隨機 AES 金鑰
                byte[] generatedKey = new byte[keySizeBytes];
                using (var rng = new RNGCryptoServiceProvider())
                {
                    rng.GetBytes(generatedKey);
                }

                // 診斷輸出（確認產生端長度正確）
                string hex = BitConverter.ToString(generatedKey).Replace("-", "");
                string b64 = Convert.ToBase64String(generatedKey);
                GuiLogMessage($"[DIAG] GeneratedKey bytes={generatedKey.Length} ({keySizeBits} bits)", NotificationLevel.Info);
                GuiLogMessage($"[DIAG] Hex (len={hex.Length} chars): {hex}", NotificationLevel.Debug);
                GuiLogMessage($"[DIAG] Base64 (len={b64.Length} chars): {b64}", NotificationLevel.Debug);

                // 輸出
                OutputKey = generatedKey;
                OutputKeyString = ConvertKeyToString(generatedKey, settings.OutputFormat);

                GuiLogMessage($"Generated AES Secret Key ({keySizeBits} bits, format={settings.OutputFormat})", NotificationLevel.Info);
                GuiLogMessage($"[DIAG] OutputKeyString length={OutputKeyString?.Length ?? 0}", NotificationLevel.Info);

                OnPropertyChanged(nameof(OutputKey));
                OnPropertyChanged(nameof(OutputKeyString));
            }
            catch (Exception ex)
            {
                GuiLogMessage("AES Secret Key generation failed: " + ex.Message, NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }

        /// <summary>
        /// Converts key to a safe string format.
        /// UTF8 will be auto-converted to Base64 to prevent corruption.
        /// </summary>
        private string ConvertKeyToString(byte[] key, string format)
        {
            switch (format.ToUpper())
            {
                case "HEX":
                    return BitConverter.ToString(key).Replace("-", "");

                case "UTF8":
                    GuiLogMessage("⚠ UTF8 format may corrupt AES key bytes. Automatically converted to Base64.", NotificationLevel.Warning);
                    return Convert.ToBase64String(key);

                case "BASE64":
                default:
                    return Convert.ToBase64String(key);
            }
        }
    }
}
