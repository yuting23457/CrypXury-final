using System;
using System.ComponentModel;
using System.IO;
using System.Text;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;

namespace CrypTool.Plugins.RSA_MessageLengthChecker
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo(
        "RSA Message Length Checker",
        "Checks whether a message exceeds the maximum allowed length for RSA-OAEP encryption.",
        "RSA_MessageLengthChecker/userdoc.xml",
        new[] { "RSA_MessageLengthChecker/Images/checker.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class RSA_MessageLengthChecker : ICrypComponent
    {
        #region ===== Properties =====

        [PropertyInfo(Direction.InputData, "Message", "The input message to be checked before RSA encryption.", true)]
        public string InputMessage { get; set; }

        [PropertyInfo(Direction.InputData, "RSA Public Key (PEM)", "Public key in PEM format", true)]
        public string InputPublicKeyPem { get; set; }

        [PropertyInfo(Direction.OutputData, "Valid", "True if the message fits OAEP limits, false otherwise.", false)]
        public bool OutputValid { get; set; }

        [PropertyInfo(Direction.OutputData, "Result", "Detailed result message.", false)]
        public string OutputMessage { get; set; }

        #endregion

        #region ===== Settings =====
        private readonly RSA_MessageLengthCheckerSettings settings = new RSA_MessageLengthCheckerSettings();
        public ISettings Settings => settings;
        #endregion

        #region ===== ICrypComponent Methods =====

        public void Initialize() { }
        public void Dispose() { }
        public void Stop() { }
        public void PreExecution() { }
        public void PostExecution() { }

        public void Execute()
        {
            ProgressChanged(0, 1);

            try
            {
                if (string.IsNullOrEmpty(InputPublicKeyPem))
                {
                    GuiLogMessage("No RSA public key provided.", NotificationLevel.Warning);
                    OutputMessage = "⚠️ No RSA public key provided.";
                    OutputValid = false;
                    return;
                }

                if (string.IsNullOrEmpty(InputMessage))
                {
                    GuiLogMessage("No input message provided.", NotificationLevel.Warning);
                    OutputMessage = "⚠️ No message provided.";
                    OutputValid = false;
                    return;
                }

                // 解析 PEM
                RsaKeyParameters publicKey = null;
                using (var reader = new StringReader(InputPublicKeyPem))
                {
                    var pemReader = new PemReader(reader);
                    var obj = pemReader.ReadObject();
                    if (obj is RsaKeyParameters rkp)
                    {
                        publicKey = rkp;
                    }
                    else if (obj is AsymmetricCipherKeyPair kp)
                    {
                        publicKey = (RsaKeyParameters)kp.Public;
                    }

                    if (publicKey == null)
                        throw new Exception("Failed to parse RSA public key from PEM.");
                }

                // 取得 Key Size
                int keySizeBits = publicKey.Modulus.BitLength;
                int keySizeBytes = keySizeBits / 8;

                // 計算 hash 長度
                int hashLen;
                string hash = settings.SelectedHash;
                if (hash == "SHA-1")
                    hashLen = 20;
                else if (hash == "SHA-512")
                    hashLen = 64;
                else
                    hashLen = 32; // SHA-256 預設

                // 計算最大可加密訊息長度（OAEP）
                int maxMessageLen = keySizeBytes - 2 * hashLen - 2;

                // 實際訊息長度（UTF-8 bytes）
                int actualLen = Encoding.UTF8.GetByteCount(InputMessage);

                OutputValid = actualLen <= maxMessageLen;

                if (settings.ShowDetail)
                {
                    OutputMessage =
                        "RSA-OAEP Message Length Check\n" +
                        "------------------------------\n" +
                        $"Key Size: {keySizeBits} bits\n" +
                        $"Hash: {settings.SelectedHash}\n" +
                        $"Max Message Length: {maxMessageLen} bytes\n" +
                        $"Actual Length: {actualLen} bytes\n\n" +
                        (OutputValid
                            ? "✅ Message fits OAEP limit."
                            : "❌ Message too long for RSA OAEP encryption.");
                }
                else
                {
                    OutputMessage = OutputValid ? "Valid message length." : "Message too long.";
                }
            }
            catch (Exception ex)
            {
                GuiLogMessage("Error: " + ex.Message, NotificationLevel.Error);
                OutputMessage = "Error: " + ex.Message;
                OutputValid = false;
            }

            OnPropertyChanged("OutputValid");
            OnPropertyChanged("OutputMessage");
            ProgressChanged(1, 1);
        }

        #endregion

        #region ===== Event Helpers =====
        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        private void GuiLogMessage(string message, NotificationLevel level) =>
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, level));

        private void ProgressChanged(double value, double max) =>
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        public System.Windows.Controls.UserControl Presentation => null;

        #endregion
    }
}
